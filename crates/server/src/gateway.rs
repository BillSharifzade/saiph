//! Where agents connect. Every route except enrollment needs a client
//! certificate that belongs to an active device.

use crate::{
    App, audit,
    bundle::{self, Platform},
};
use anyhow::{Context, Result};
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, FromRequestParts, Path, State},
    http::{StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto,
    service::TowerToHyperService,
};
use rustls::{
    RootCertStore, ServerConfig,
    crypto::aws_lc_rs::default_provider,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::WebPkiClientVerifier,
};
use saiph_core::{
    crypto::{random, sha256_hex},
    model::{AgentHealth, CertResponse, CsrRequest, EnrollRequest, EnrollResponse, Envelope},
    policy::SignedPolicy,
};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const MAX_BATCH: usize = 80 * 1024 * 1024;
/// Beyond this, agents are told to hold on to their events for a while.
const MAX_QUEUED: i64 = 50_000;

#[derive(Clone)]
struct Fingerprint(Option<String>);

pub struct Failure(StatusCode, String);

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        (self.0, self.1).into_response()
    }
}

/// Details stay in the log; the device learns only that something failed.
impl<E: Into<anyhow::Error>> From<E> for Failure {
    fn from(e: E) -> Self {
        tracing::error!("gateway: {:#}", e.into());
        Self(StatusCode::INTERNAL_SERVER_ERROR, "internal error".into())
    }
}

/// The authenticated device behind a request.
struct Device(String);

impl FromRequestParts<Arc<App>> for Device {
    type Rejection = Failure;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, Failure> {
        let presented = parts
            .extensions
            .get::<Fingerprint>()
            .and_then(|f| f.0.clone());
        let Some(fingerprint) = presented else {
            return Err(Failure(
                StatusCode::UNAUTHORIZED,
                "a client certificate is required".into(),
            ));
        };
        let id: Option<String> = sqlx::query_scalar(
            "SELECT id FROM devices
             WHERE (cert_fingerprint = $1 OR previous_fingerprint = $1) AND status = 'active'",
        )
        .bind(fingerprint)
        .fetch_optional(&app.db)
        .await?;
        id.map(Self).ok_or_else(|| {
            Failure(
                StatusCode::FORBIDDEN,
                "this device is not enrolled or was revoked".into(),
            )
        })
    }
}

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/enroll/{token}/{file}", get(package))
        .route("/v1/enroll", post(enroll))
        .route("/v1/renew", post(renew))
        .route("/v1/heartbeat", post(heartbeat))
        .route("/v1/interception-ca", post(interception_ca))
        .route(
            "/v1/events",
            post(events).layer(DefaultBodyLimit::max(MAX_BATCH)),
        )
        .with_state(app)
}

/// The install package. Whoever holds a token may enroll with it, so it may
/// also fetch the program. A wrong one looks like any other missing page.
async fn package(
    State(app): State<Arc<App>>,
    Path((token, file)): Path<(String, String)>,
) -> Result<Response, Failure> {
    let missing = || {
        let text = "This link has expired or was used up. Create a new one in the console.\n";
        Failure(StatusCode::NOT_FOUND, text.into())
    };
    let platform = Platform::ALL
        .into_iter()
        .find(|p| p.archive() == file)
        .ok_or_else(missing)?;
    if !platform.available(&app) || !bundle::token_valid(&app, &token).await? {
        return Err(missing());
    }
    let data = tokio::task::spawn_blocking(move || bundle::build(&app, platform, &token)).await??;
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], data).into_response())
}

pub async fn serve(app: Arc<App>, listener: TcpListener) -> Result<()> {
    let provider = Arc::new(default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(
        app.keys.gateway_ca_pem.as_bytes(),
    )?)?;
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        // Enrollment happens before a device has a certificate.
        .allow_unauthenticated()
        .build()?;
    let mut tls = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            CertificateDer::pem_slice_iter(app.keys.gateway_cert_pem.as_bytes())
                .collect::<Result<_, _>>()
                .context("gateway certificate")?,
            PrivateKeyDer::from_pem_slice(app.keys.gateway_key_pem.as_bytes())?,
        )?;
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let router = router(app);

    loop {
        let (stream, _) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("accepting a connection: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let (acceptor, router) = (acceptor.clone(), router.clone());
        tokio::spawn(async move {
            let handshake = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream));
            let Ok(Ok(stream)) = handshake.await else {
                return;
            };
            let certificates = stream.get_ref().1.peer_certificates();
            let fingerprint = certificates.and_then(|c| c.first()).map(|c| sha256_hex(c));
            let service =
                TowerToHyperService::new(router.layer(Extension(Fingerprint(fingerprint))));
            let mut server = auto::Builder::new(TokioExecutor::new());
            server.http1().timer(TokioTimer::new());
            server.http2().timer(TokioTimer::new());
            let _ = server.serve_connection(TokioIo::new(stream), service).await;
        });
    }
}

async fn enroll(
    State(app): State<Arc<App>>,
    Json(ask): Json<EnrollRequest>,
) -> Result<Json<EnrollResponse>, Failure> {
    let device_id = format!("dv_{}", hex::encode(random::<6>()));
    let (cert, fingerprint) = app
        .keys
        .sign_client(&ask.client_csr_pem, &device_id)
        .map_err(|e| Failure(StatusCode::BAD_REQUEST, e.to_string()))?;

    let mut tx = app.db.begin().await?;
    let label: Option<String> = sqlx::query_scalar(
        "UPDATE enroll_tokens SET uses = uses + 1
         WHERE token_hash = $1 AND uses < max_uses AND expires_at > now() RETURNING label",
    )
    .bind(sha256_hex(ask.token.trim().as_bytes()))
    .fetch_optional(&mut *tx)
    .await?;
    let Some(label) = label else {
        return Err(Failure(
            StatusCode::FORBIDDEN,
            "the enrollment token is not valid".into(),
        ));
    };
    sqlx::query(
        "INSERT INTO devices (id, hostname, os, cert_fingerprint, agent_version)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&device_id)
    .bind(clip(&ask.hostname))
    .bind(clip(&ask.os))
    .bind(fingerprint)
    .bind(clip(&ask.agent_version))
    .execute(&mut *tx)
    .await?;
    audit::record(
        &mut tx,
        &app.keys,
        audit::Action {
            actor: "system",
            action: "device.enroll",
            target: &device_id,
            reason: None,
            detail: json!({ "hostname": clip(&ask.hostname), "token": label }),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(Json(EnrollResponse {
        device_id,
        client_cert_pem: cert,
        policy_public_key: hex::encode(app.keys.policy.public_key()),
        interception_root_pem: app.keys.interception_root_pem.clone(),
    }))
}

/// Device-supplied text ends up in the console; keep it short.
fn clip(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(120).collect()
}

async fn renew(
    State(app): State<Arc<App>>,
    Device(id): Device,
    Json(ask): Json<CsrRequest>,
) -> Result<Json<CertResponse>, Failure> {
    let (cert_pem, fingerprint) = app
        .keys
        .sign_client(&ask.csr_pem, &id)
        .map_err(|e| Failure(StatusCode::BAD_REQUEST, e.to_string()))?;
    sqlx::query(
        "UPDATE devices SET previous_fingerprint = cert_fingerprint, cert_fingerprint = $2
         WHERE id = $1",
    )
    .bind(id)
    .bind(fingerprint)
    .execute(&app.db)
    .await?;
    Ok(Json(CertResponse { cert_pem }))
}

async fn interception_ca(
    State(app): State<Arc<App>>,
    Device(id): Device,
    Json(ask): Json<CsrRequest>,
) -> Result<Json<CertResponse>, Failure> {
    let current = app.governance.current();
    if !current.policy.settings.capture_enabled {
        return Err(Failure(
            StatusCode::CONFLICT,
            "capture is not enabled".into(),
        ));
    }
    let hosts = current.catalog.host_patterns().map(str::to_owned);
    let cert_pem = app
        .keys
        .sign_interception(&ask.csr_pem, &id, hosts)
        .map_err(|e| Failure(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(CertResponse { cert_pem }))
}

#[derive(serde::Serialize)]
struct HeartbeatAnswer {
    policy: Option<SignedPolicy>,
}

async fn heartbeat(
    State(app): State<Arc<App>>,
    Device(id): Device,
    Json(health): Json<AgentHealth>,
) -> Result<Json<HeartbeatAnswer>, Failure> {
    sqlx::query(
        "UPDATE devices SET last_seen_at = now(), agent_version = $2, policy_version = $3,
                os = $4, hostname = $5, health = $6 WHERE id = $1",
    )
    .bind(id)
    .bind(clip(&health.agent_version))
    .bind(health.policy_version as i64)
    .bind(clip(&health.os))
    .bind(clip(&health.hostname))
    .bind(serde_json::to_value(&health)?)
    .execute(&app.db)
    .await?;
    let current = app.governance.current();
    let newer = current.policy.version > health.policy_version;
    Ok(Json(HeartbeatAnswer {
        policy: newer.then(|| current.signed.clone()),
    }))
}

async fn events(
    State(app): State<Arc<App>>,
    Device(device): Device,
    Json(batch): Json<Vec<Envelope>>,
) -> Result<Json<Value>, Failure> {
    let queued: i64 = sqlx::query_scalar("SELECT count(*) FROM ingest_queue")
        .fetch_one(&app.db)
        .await?;
    if queued > MAX_QUEUED {
        return Err(Failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy, try again later".into(),
        ));
    }
    let mut tx = app.db.begin().await?;
    for event in &batch {
        let body = app
            .keys
            .queue
            .seal(event.id.as_bytes(), &serde_json::to_vec(event)?);
        // A batch is re-sent when its acknowledgement was lost.
        sqlx::query(
            "INSERT INTO ingest_queue (id, device_id, body)
             SELECT $1, $2, $3 WHERE NOT EXISTS (SELECT FROM interactions WHERE id = $1)
             ON CONFLICT DO NOTHING",
        )
        .bind(event.id)
        .bind(&device)
        .bind(body)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    app.wake.notify_one();
    Ok(Json(json!({ "accepted": batch.len() })))
}
