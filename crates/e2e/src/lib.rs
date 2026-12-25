//! A whole deployment on loopback: PostgreSQL, the backend, one enrolled
//! device, and a stand-in for the internet.

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, StreamBody, combinators::BoxBody};
use hyper::{
    Request, Response,
    body::{Frame, Incoming},
    service::service_fn,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::{ServerConfig, crypto::aws_lc_rs::default_provider, pki_types::PrivateKeyDer};
use saiph_agent::{
    config::Config as AgentConfig, identity, supervisor::Agent, upstream::UpstreamOptions,
};
use saiph_core::{crypto::sha256_hex, policy::Disclosure};
use saiph_server::{
    App,
    auth::{self, Role},
    config::Config as ServerConfigFile,
    governance::Document,
    keys,
};
use sqlx::PgPool;
use std::{
    collections::HashMap,
    convert::Infallible,
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, copy_bidirectional},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message, handshake::derive_accept_key, protocol::Role as Side},
};

/// Removed, with everything in it, when the test ends.
pub struct TempDir(pub PathBuf);

impl TempDir {
    fn new() -> Self {
        // Kept short: PostgreSQL puts a socket below it.
        let id = uuid::Uuid::now_v7().simple().to_string();
        let dir = std::env::temp_dir().join(format!("saiph-{}", &id[20..]));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Postgres(Child);

impl Postgres {
    fn start(dir: &Path) -> Result<(Self, String)> {
        let data = dir.join("pg");
        let init = Command::new("initdb")
            .args([
                "-U",
                "saiph",
                "-A",
                "trust",
                "--no-sync",
                "-E",
                "UTF8",
                "--locale=C",
                "-D",
            ])
            .arg(&data)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .context("these tests need PostgreSQL's `initdb` and `postgres` on the PATH")?;
        ensure!(init.success(), "initdb failed");
        let child = Command::new("postgres")
            .args([
                "-c",
                "listen_addresses=",
                "-c",
                "fsync=off",
                "-c",
                "max_connections=40",
                "-k",
            ])
            .arg(dir)
            .arg("-D")
            .arg(&data)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let url = format!("postgres:///postgres?host={}&user=saiph", dir.display());
        Ok((Self(child), url))
    }
}

impl Drop for Postgres {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

type Body = BoxBody<Bytes, Infallible>;

/// What the stand-in services received, exactly as sent.
#[derive(Default)]
pub struct Received(Mutex<Vec<(String, String, Bytes)>>);

impl Received {
    pub fn bodies(&self, host: &str) -> Vec<Bytes> {
        let all = self.0.lock().unwrap();
        all.iter()
            .filter(|r| r.0 == host)
            .map(|r| r.2.clone())
            .collect()
    }
}

/// Queued answers by host; each is a list of chunks sent 40 ms apart.
pub type Answers = Arc<Mutex<HashMap<String, Vec<(u16, &'static str, Vec<String>)>>>>;

pub struct World {
    pub app: Arc<App>,
    pub db: PgPool,
    pub agent: Agent,
    pub proxy: SocketAddr,
    pub console: String,
    /// The gateway itself, without the switch in front of it.
    pub gateway: String,
    pub internet: SocketAddr,
    /// Signs the real services' certificates.
    pub internet_root: String,
    pub interception_root: String,
    pub received: Arc<Received>,
    pub answers: Answers,
    /// Whether the device can reach the backend.
    pub online: Arc<AtomicBool>,
    pub device_id: String,
    tasks: Vec<JoinHandle<()>>,
    // Dropped last, in this order.
    _postgres: Postgres,
    pub dir: TempDir,
}

pub const HOSTS: [&str; 8] = [
    "api.anthropic.com",
    "chatgpt.com",
    "claude.ai",
    "copilot.microsoft.com",
    "files.oaiusercontent.com",
    "geminiweb-pa.clients6.google.com",
    "intranet.example",
    "api.openai.com",
];

impl Drop for World {
    fn drop(&mut self) {
        self.tasks.iter().for_each(JoinHandle::abort);
    }
}

impl World {
    /// `capture` also publishes a disclosure already in effect.
    pub async fn start(capture: bool) -> Result<Self> {
        Self::start_at(capture, ([127, 0, 0, 1], 0).into()).await
    }

    /// The same, with the console on a chosen address.
    pub async fn start_at(capture: bool, console: SocketAddr) -> Result<Self> {
        Self::start_with(capture, console, |_| ()).await
    }

    /// The same, with changes to the server's configuration.
    pub async fn start_with(
        capture: bool,
        console: SocketAddr,
        adjust: impl FnOnce(&mut ServerConfigFile),
    ) -> Result<Self> {
        let dir = TempDir::new();
        let (postgres, database_url) = Postgres::start(&dir.0)?;
        let mut config = ServerConfigFile {
            database_url,
            key_dir: dir.0.join("keys"),
            content_store: format!("file://{}", dir.0.join("content").display()),
            gateway_names: vec!["localhost".into()],
            gateway_listen: ([127, 0, 0, 1], 0).into(),
            console_listen: console,
            workers: 2,
            public_url: None,
            gateway_url: None,
            agent_dir: dir.0.join("agents"),
            create_keys: false,
            smtp: None,
            sso: None,
            classifier: None,
        };
        adjust(&mut config);
        keys::generate(&config.key_dir)?;
        let mut tries = 0;
        let app = loop {
            match App::open(&config).await {
                Ok(app) => break app,
                Err(_) if tries < 100 => tries += 1,
                Err(e) => return Err(e),
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        if capture {
            publish(&app, enable).await?;
        }

        let gateway = TcpListener::bind(config.gateway_listen).await?;
        let gateway_addr = gateway.local_addr()?;
        let console = TcpListener::bind(config.console_listen).await?;
        let console_url = format!("http://{}", console.local_addr()?);
        let mut tasks = vec![tokio::spawn({
            let app = app.clone();
            async move {
                saiph_server::serve(app, 2, gateway, console, std::future::pending())
                    .await
                    .unwrap();
            }
        })];
        let online = Arc::new(AtomicBool::new(true));
        let (relay, task) = relay(gateway_addr, online.clone()).await?;
        tasks.push(task);

        let received = Arc::new(Received::default());
        let answers = Answers::default();
        let (internet, internet_root, task) = internet(received.clone(), answers.clone()).await?;
        tasks.push(task);

        sqlx::query(
            "INSERT INTO enroll_tokens (token_hash, label, max_uses, created_by, expires_at)
             VALUES ($1, 'test', 1, 'test', now() + interval '1 hour')",
        )
        .bind(sha256_hex(b"token"))
        .execute(&app.db)
        .await?;
        let proxy = free_port().await?;
        let agent_config = AgentConfig {
            gateway: format!("https://localhost:{}", relay.port()),
            gateway_ca: config.key_dir.join("gateway-ca.pem"),
            state_dir: dir.0.join("agent"),
            listen: proxy,
            transparent_listen: None,
            status_file: dir.0.join("status.json"),
            install_dir: dir.0.join("install"),
        };
        let device_id = identity::enroll(&agent_config, "token").await?;
        let options = UpstreamOptions {
            addresses: HOSTS.iter().map(|h| ((*h).to_owned(), internet)).collect(),
            extra_roots: vec![pem(&internet_root)],
        };
        let agent = Agent::start(agent_config, options).await?;
        agent.control.heartbeat().await?;
        Ok(Self {
            db: app.db.clone(),
            app,
            agent,
            proxy,
            console: console_url,
            gateway: format!("https://localhost:{}", gateway_addr.port()),
            internet,
            internet_root,
            interception_root: fs::read_to_string(dir.0.join("agent/interception-root.pem"))?,
            received,
            answers,
            online,
            device_id,
            tasks,
            _postgres: postgres,
            dir,
        })
    }

    /// Publishes a policy change and lets the device pick it up.
    pub async fn change(&self, edit: impl FnOnce(&mut Document) -> Result<()>) -> Result<()> {
        publish(&self.app, edit).await?;
        self.agent.control.heartbeat().await
    }

    /// An app on the device that trusts only `root`.
    pub fn client(&self, root: &str) -> reqwest::Client {
        reqwest::Client::builder()
            .tls_certs_only([reqwest::Certificate::from_pem(root.as_bytes()).unwrap()])
            .proxy(reqwest::Proxy::all(format!("http://{}", self.proxy)).unwrap())
            .user_agent("claude-cli/2.1 (external, cli)")
            .timeout(Duration::from_secs(20))
            .build()
            .unwrap()
    }

    pub fn answer(&self, host: &str, status: u16, kind: &'static str, chunks: &[&str]) {
        let chunks = chunks.iter().map(|c| (*c).to_owned()).collect();
        self.answers
            .lock()
            .unwrap()
            .entry(host.into())
            .or_default()
            .push((status, kind, chunks));
    }

    /// Waits until `n` interactions are stored and nothing is in flight.
    pub async fn stored(&self, n: i64) -> Result<()> {
        for _ in 0..200 {
            let (have, queued): (i64, i64) = sqlx::query_as(
                "SELECT (SELECT count(*) FROM interactions), (SELECT count(*) FROM ingest_queue)",
            )
            .fetch_one(&self.db)
            .await?;
            if have >= n && queued == 0 && self.agent.control.buffer.is_empty()? {
                ensure!(have == n, "expected {n} interactions, found {have}");
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let have: i64 = sqlx::query_scalar("SELECT count(*) FROM interactions")
            .fetch_one(&self.db)
            .await?;
        anyhow::bail!("waited for {n} interactions, found {have}")
    }

    /// Signs in to the console and returns a client that stays signed in.
    pub async fn sign_in(&self, role: Role, team: Option<i32>) -> Result<Console> {
        let email = format!("{}@corp.example", role.as_str());
        let password = auth::create_user(&self.app, "test", &email, role, team).await?;
        let console = self.log_in(&email, &password).await?;
        console.context("the new password was refused")
    }

    /// Signs in with a password, or returns `None` if it is refused.
    pub async fn log_in(&self, email: &str, password: &str) -> Result<Option<Console>> {
        let mut console = self.visitor()?;
        let answer = console
            .http
            .post(format!("{}/login", self.console))
            .header("origin", &self.console)
            .form(&[("email", email), ("password", password)])
            .send()
            .await?;
        let Some(cookie) = answer.headers().get("set-cookie") else {
            return Ok(None);
        };
        cookie
            .to_str()?
            .split(';')
            .next()
            .unwrap()
            .clone_into(&mut console.cookie);
        Ok(Some(console))
    }

    /// Someone who has not signed in.
    pub fn visitor(&self) -> Result<Console> {
        Ok(Console {
            cookie: String::new(),
            base: self.console.clone(),
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
        })
    }

    /// Every byte at rest: the database, the content store and the device.
    pub async fn everything_stored(&self) -> Result<Vec<u8>> {
        sqlx::query("CHECKPOINT").execute(&self.db).await?;
        let mut out = Vec::new();
        for part in ["pg", "content", "agent"] {
            read_all(&self.dir.0.join(part), &mut out);
        }
        Ok(out)
    }
}

pub struct Console {
    cookie: String,
    base: String,
    http: reqwest::Client,
}

impl Console {
    pub async fn get(&self, path: &str) -> Result<(u16, String)> {
        let r = self
            .http
            .get(format!("{}{path}", self.base))
            .header("cookie", &self.cookie)
            .send()
            .await?;
        Ok((r.status().as_u16(), r.text().await?))
    }

    pub async fn open_access(&self, reason: &str) -> Result<()> {
        let form = [("reason", reason), ("next", "/conversations")];
        let (status, page) = self.post("/access", &form).await?;
        ensure!(status == 303, "{page}");
        Ok(())
    }

    pub async fn post(&self, path: &str, form: &[(&str, &str)]) -> Result<(u16, String)> {
        let (status, body) = self.send(path, form).await?;
        Ok((status, String::from_utf8_lossy(&body).into_owned()))
    }

    pub async fn post_bytes(&self, path: &str, form: &[(&str, &str)]) -> Result<Bytes> {
        let (status, body) = self.send(path, form).await?;
        ensure!(status == 200, "{path} answered {status}");
        Ok(body)
    }

    async fn send(&self, path: &str, form: &[(&str, &str)]) -> Result<(u16, Bytes)> {
        let r = self
            .http
            .post(format!("{}{path}", self.base))
            .header("cookie", &self.cookie)
            .header("origin", &self.base)
            .form(form)
            .send()
            .await?;
        Ok((r.status().as_u16(), r.bytes().await?))
    }
}

pub fn enable(d: &mut Document) -> Result<()> {
    d.settings.capture_enabled = true;
    d.settings.heartbeat_secs = 3600;
    d.settings.disclosure = Some(Disclosure {
        notice_reference: "AUP-1".into(),
        notice_url: None,
        effective_from: "2026-01-01".parse()?,
        dpia_reference: "DPIA-1".into(),
    });
    Ok(())
}

async fn publish(app: &App, edit: impl FnOnce(&mut Document) -> Result<()>) -> Result<()> {
    app.governance
        .publish(&app.db, "setup", "Start recording", edit)
        .await?;
    Ok(())
}

pub fn pem(text: &str) -> rustls::pki_types::CertificateDer<'static> {
    use rustls::pki_types::pem::PemObject;
    rustls::pki_types::CertificateDer::from_pem_slice(text.as_bytes()).unwrap()
}

fn read_all(dir: &Path, out: &mut Vec<u8>) {
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        if entry.path().is_dir() {
            read_all(&entry.path(), out);
        } else {
            out.extend(fs::read(entry.path()).unwrap_or_default());
        }
    }
}

async fn free_port() -> Result<SocketAddr> {
    Ok(TcpListener::bind("127.0.0.1:0").await?.local_addr()?)
}

/// The network between device and backend, with a switch.
async fn relay(to: SocketAddr, online: Arc<AtomicBool>) -> Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        while let Ok((mut from, _)) = listener.accept().await {
            let online = online.clone();
            if !online.load(SeqCst) {
                continue;
            }
            tokio::spawn(async move {
                let Ok(mut to) = TcpStream::connect(to).await else {
                    return;
                };
                let cut = async {
                    while online.load(SeqCst) {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                };
                tokio::select! {
                    _ = copy_bidirectional(&mut from, &mut to) => {}
                    () = cut => {}
                }
            });
        }
    });
    Ok((addr, task))
}

async fn internet(
    received: Arc<Received>,
    answers: Answers,
) -> Result<(SocketAddr, String, JoinHandle<()>)> {
    let ca_key = KeyPair::generate()?;
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let root = ca.self_signed(&ca_key)?.pem();
    let issuer = Issuer::new(ca, ca_key);
    let key = KeyPair::generate()?;
    let cert =
        CertificateParams::new(HOSTS.map(str::to_owned).to_vec())?.signed_by(&key, &issuer)?;
    let mut tls = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
        )?;
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (acceptor, received, answers) =
                (acceptor.clone(), received.clone(), answers.clone());
            tokio::spawn(async move {
                let Ok(stream) = acceptor.accept(stream).await else {
                    return;
                };
                let service = service_fn(move |r| {
                    let (received, answers) = (received.clone(), answers.clone());
                    async move { Ok::<_, Infallible>(serve(r, received, answers).await) }
                });
                let mut server = auto::Builder::new(TokioExecutor::new());
                server.http2().max_header_list_size(1 << 20);
                let _ = server
                    .serve_connection_with_upgrades(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    Ok((addr, root, task))
}

async fn serve(
    mut request: Request<Incoming>,
    received: Arc<Received>,
    answers: Answers,
) -> Response<Body> {
    let host = request
        .uri()
        .host()
        .or_else(|| request.headers().get("host")?.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let empty = || http_body_util::Empty::new().boxed();
    if let Some(key) = request.headers().get("sec-websocket-key") {
        let accept = derive_accept_key(key.as_bytes());
        let extensions = request.headers().get("sec-websocket-extensions").cloned();
        let upgrade = hyper::upgrade::on(&mut request);
        tokio::spawn(async move {
            let stream = TokioIo::new(upgrade.await.unwrap());
            assert!(extensions.is_none(), "compression was offered");
            copilot(WebSocketStream::from_raw_socket(stream, Side::Server, None).await).await;
        });
        return Response::builder()
            .status(101)
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-accept", accept)
            .body(empty())
            .unwrap();
    }
    // A guard against bots, which lets a client in on its second visit.
    if request.uri().path() == "/guarded" {
        let mut seen = received.0.lock().unwrap();
        let again = seen.iter().any(|r| r.1 == "/guarded");
        seen.push((host, "/guarded".into(), Bytes::new()));
        let guard = Response::builder().header("cf-mitigated", "challenge");
        return match again {
            true => Response::new(empty()),
            false => guard.status(403).body(empty()).unwrap(),
        };
    }
    if let Some(count) = request.uri().path().strip_prefix("/long-headers/") {
        let mut response = Response::new(empty());
        for _ in 0..count.parse().unwrap() {
            let value = "x".repeat(8 << 10).parse().unwrap();
            response.headers_mut().append("set-cookie", value);
        }
        return response;
    }
    if request.headers().contains_key("upgrade") {
        let upgrade = hyper::upgrade::on(&mut request);
        tokio::spawn(async move {
            // Echoes whatever arrives, like a WebSocket test server.
            let (mut r, mut w) = tokio::io::split(TokioIo::new(upgrade.await.unwrap()));
            let _ = tokio::io::copy(&mut r, &mut w).await;
        });
        return Response::builder()
            .status(101)
            .header("connection", "upgrade")
            .header("upgrade", "echo")
            .body(empty())
            .unwrap();
    }
    let path = request.uri().path().to_owned();
    let body = request
        .into_body()
        .collect()
        .await
        .map(|b| b.to_bytes())
        .unwrap_or_default();
    received.0.lock().unwrap().push((host.clone(), path, body));
    let answer = {
        let mut answers = answers.lock().unwrap();
        answers
            .get_mut(&host)
            .filter(|a| !a.is_empty())
            .map(|a| a.remove(0))
    };
    let Some((status, kind, chunks)) = answer else {
        return Response::new(empty());
    };
    let stream = futures_util::stream::iter(chunks).then(|c| async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        Ok::<_, Infallible>(Frame::data(Bytes::from(c)))
    });
    Response::builder()
        .status(status)
        .header("content-type", kind)
        .body(BodyExt::boxed(StreamBody::new(stream)))
        .unwrap()
}

/// Answers each question in pieces, the way Microsoft Copilot does.
async fn copilot<S: AsyncRead + AsyncWrite + Unpin>(mut socket: WebSocketStream<S>) {
    while let Some(Ok(message)) = socket.next().await {
        let Ok(text) = message.to_text() else { break };
        if !text.contains("\"event\":\"send\"") {
            continue;
        }
        for reply in [
            r#"{"event":"startMessage"}"#,
            r#"{"event":"appendText","text":"Noted, "}"#,
            r#"{"event":"appendText","text":"and filed."}"#,
            r#"{"event":"done"}"#,
        ] {
            socket.send(Message::text(reply)).await.unwrap();
        }
    }
}
