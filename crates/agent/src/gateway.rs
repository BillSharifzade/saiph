//! HTTPS client for the backend. After enrollment every call is mutual TLS.

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, StatusCode, header::CONTENT_TYPE};
use hyper_rustls::HttpsConnector;
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use serde::{Serialize, de::DeserializeOwned};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(30);
const LONG_TIMEOUT: Duration = Duration::from_secs(900);
const MAX_RESPONSE: usize = 8 * 1024 * 1024;

pub struct Gateway {
    base: String,
    client: Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
}

/// The gateway answered, but not with success.
#[derive(Debug)]
pub struct Refused {
    pub status: StatusCode,
    pub message: String,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the gateway answered {}: {}", self.status, self.message)
    }
}

impl std::error::Error for Refused {}

/// The status, when the failure was an answer rather than a lost connection.
pub fn refused_with(e: &anyhow::Error) -> Option<StatusCode> {
    e.downcast_ref::<Refused>().map(|r| r.status)
}

impl Gateway {
    /// `identity` is the client certificate and key, absent while enrolling.
    pub fn new(base: &str, ca_pem: &str, identity: Option<(&str, &str)>) -> Result<Self> {
        if !base.starts_with("https://") {
            bail!("the gateway address must start with https://");
        }
        // Only the private CA counts here, not the system trust store.
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
            roots.add(cert.context("gateway CA")?)?;
        }
        let tls = crate::tls::client().with_root_certificates(roots);
        let tls = match identity {
            None => tls.with_no_client_auth(),
            Some((cert, key)) => tls.with_client_auth_cert(
                CertificateDer::pem_slice_iter(cert.as_bytes())
                    .collect::<Result<_, _>>()
                    .context("client certificate")?,
                PrivateKeyDer::from_pem_slice(key.as_bytes()).context("client key")?,
            )?,
        };
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_only()
            .enable_http1()
            .enable_http2()
            .build();
        Ok(Self {
            base: base.trim_end_matches('/').to_owned(),
            client: Client::builder(TokioExecutor::new()).build(connector),
        })
    }

    pub async fn post<R: DeserializeOwned>(&self, path: &str, body: &impl Serialize) -> Result<R> {
        let request = Request::post(format!("{}{path}", self.base))
            .header(CONTENT_TYPE, "application/json")
            .body(Full::from(serde_json::to_vec(body)?))?;
        let answer = self.send(request, MAX_RESPONSE, TIMEOUT).await?;
        serde_json::from_slice(&answer).context("decoding the gateway's answer")
    }

    pub async fn get(&self, path: &str, limit: usize) -> Result<Bytes> {
        let request = Request::get(format!("{}{path}", self.base)).body(Full::default())?;
        self.send(request, limit, LONG_TIMEOUT).await
    }

    async fn send(
        &self,
        request: Request<Full<Bytes>>,
        limit: usize,
        within: Duration,
    ) -> Result<Bytes> {
        let exchange = async {
            let response = self.client.request(request).await?;
            let status = response.status();
            let body = Limited::new(response.into_body(), limit)
                .collect()
                .await
                .map_err(|e| anyhow::anyhow!("reading the gateway's answer: {e}"))?
                .to_bytes();
            anyhow::Ok((status, body))
        };
        let (status, body) = tokio::time::timeout(within, exchange)
            .await
            .context("the gateway did not answer in time")??;
        if !status.is_success() {
            let message = String::from_utf8_lossy(&body[..body.len().min(200)]).into_owned();
            return Err(Refused { status, message }.into());
        }
        Ok(body)
    }
}
