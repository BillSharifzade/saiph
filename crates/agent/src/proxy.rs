//! The local proxy: decrypts catalogued AI hosts, splices everything else.

use crate::{
    attribution::{self, Link},
    block::{self, Held, Why},
    capture::{Head, Pending, Recorder},
    channel::{Channels, Describe, Line, Tap},
    extension::{self, Extension, Question, Report, Seen, Sockets, What},
    hello::{self, Rewind},
    state::{Active, EVERYONE, State},
    upstream::{MAX_HEADER_COUNT, MAX_HEADERS, ProxyBody, Upstream, misunderstood},
    ws::{self, Turns},
};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full, Limited};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode, Uri, Version,
    body::Incoming,
    header::{self, HeaderName, HeaderValue},
    service::service_fn,
    upgrade::OnUpgrade,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto,
};
use saiph_core::catalog::{MatchKind, WEBSOCKET};
use serde::de::DeserializeOwned;
use serde_json::json;
use std::{
    collections::{BTreeMap, HashMap},
    convert::Infallible,
    io,
    net::SocketAddr,
    pin::pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, copy_bidirectional},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

const HANDSHAKE: Duration = Duration::from_secs(15);
const HTTPS: u16 = 443;
/// One visit to a blocked service makes many requests and counts once.
const SAME_VISIT: Duration = Duration::from_secs(600);

pub struct Proxy {
    pub state: Arc<State>,
    pub recorder: Recorder,
    pub upstream: Upstream,
    pub extension: Extension,
    seen: Seen,
    sockets: Arc<Sockets>,
    channels: Arc<Channels>,
    /// When someone was last kept from a service, by account and service.
    kept: Mutex<HashMap<(String, String), Instant>>,
}

/// Where the requests of one intercepted connection come from.
struct From {
    host: String,
    client: u64,
    os_user: String,
}

fn plain(status: StatusCode, text: &str) -> Response<ProxyBody> {
    let body = Full::from(text.to_owned()).map_err(|e: Infallible| match e {});
    let mut response = Response::new(body.boxed());
    *response.status_mut() = status;
    response
}

/// Accepts forever. A failed accept, such as running out of file handles, is
/// not a reason to stop serving.
async fn accept(listener: &TcpListener) -> (TcpStream, SocketAddr) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let _ = stream.set_nodelay(true);
                return (stream, peer);
            }
            Err(e) => {
                tracing::warn!("accepting a connection: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

impl Proxy {
    pub fn new(
        state: Arc<State>,
        recorder: Recorder,
        upstream: Upstream,
        extension: Extension,
    ) -> Self {
        Self {
            state,
            recorder,
            upstream,
            extension,
            seen: Seen::default(),
            sockets: Arc::default(),
            channels: Arc::default(),
            kept: Mutex::default(),
        }
    }

    /// Serves clients that were told about the proxy, by PAC or environment.
    pub async fn serve_explicit(self: Arc<Self>, listener: TcpListener) {
        loop {
            let (stream, client) = accept(&listener).await;
            let Ok(server) = stream.local_addr() else {
                continue;
            };
            let link = Link { client, server };
            let proxy = self.clone();
            tokio::spawn(async move {
                let service = service_fn(move |request| {
                    let proxy = proxy.clone();
                    async move { Ok::<_, Infallible>(proxy.explicit(request, link).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .timer(TokioTimer::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .with_upgrades()
                    .await;
            });
        }
    }

    async fn explicit(
        self: Arc<Self>,
        request: Request<Incoming>,
        link: Link,
    ) -> Response<ProxyBody> {
        if request.method() != Method::CONNECT {
            return match request.uri().path() {
                _ if request.uri().host().is_some() => plain(
                    StatusCode::NOT_IMPLEMENTED,
                    "this proxy only handles https; use the PAC file\n",
                ),
                "/proxy.pac" => file("application/x-ns-proxy-autoconfig", self.pac(&request)),
                extension::UPDATES => {
                    let active = self.state.active.load_full();
                    file("text/xml", self.extension.updates(active.as_deref()))
                }
                extension::PACKAGE => {
                    let active = self.state.active.load_full();
                    match self.extension.package(active.as_deref()) {
                        Ok(package) => file("application/x-chrome-extension", package),
                        Err(e) => {
                            tracing::error!("packing the browser extension: {e:#}");
                            plain(StatusCode::INTERNAL_SERVER_ERROR, "no package\n")
                        }
                    }
                }
                extension::REPORTS => self.report(request, link).await,
                extension::QUESTIONS => self.question(request, link).await,
                "/healthz" => plain(StatusCode::OK, "ok\n"),
                _ => plain(StatusCode::NOT_FOUND, "not found\n"),
            };
        }
        let Some(target) = request.uri().authority().cloned() else {
            return plain(StatusCode::BAD_REQUEST, "CONNECT needs host:port\n");
        };
        let host = target.host().trim_matches(['[', ']']).to_ascii_lowercase();
        let port = target.port_u16().unwrap_or(HTTPS);

        if port == HTTPS && self.state.intercepting(&host).is_some() {
            tokio::spawn(async move {
                if let Ok(upgraded) = hyper::upgrade::on(request).await {
                    self.tunnel(TokioIo::new(upgraded), Some(host), None, link)
                        .await;
                }
            });
        } else {
            // Dial first, so the client hears about an unreachable host.
            let mut server = match self.upstream.connect(&host, port).await {
                Ok(s) => s,
                Err(_) => return plain(StatusCode::BAD_GATEWAY, "cannot reach that host\n"),
            };
            tokio::spawn(async move {
                if let Ok(upgraded) = hyper::upgrade::on(request).await {
                    let _ = copy_bidirectional(&mut TokioIo::new(upgraded), &mut server).await;
                }
            });
        }
        Response::new(Empty::new().map_err(|e: Infallible| match e {}).boxed())
    }

    /// What the browser extension sent, and nobody else could have.
    async fn read_from_extension<T: DeserializeOwned>(
        &self,
        request: Request<Incoming>,
    ) -> Result<(T, Option<HeaderValue>), Box<Response<ProxyBody>>> {
        let refuse = |status, why| Err(Box::new(plain(status, why)));
        let origin = request.headers().get(header::ORIGIN);
        if !origin.is_some_and(|o| self.extension.is_origin(o.as_bytes())) {
            return refuse(StatusCode::FORBIDDEN, "not for you\n");
        }
        let browser = request.headers().get(header::USER_AGENT).cloned();
        let Some(active) = self.state.active.load_full() else {
            return refuse(StatusCode::OK, "nothing is recorded\n");
        };
        // Two bodies, a third longer in this form, and what describes them.
        let most = active.policy.settings.max_body_bytes.saturating_mul(3) + (1 << 20);
        let Ok(body) = Limited::new(request.into_body(), most).collect().await else {
            return refuse(StatusCode::PAYLOAD_TOO_LARGE, "too long\n");
        };
        match serde_json::from_slice(&body.to_bytes()) {
            Ok(it) => Ok((it, browser)),
            Err(_) => refuse(StatusCode::BAD_REQUEST, "not a report\n"),
        }
    }

    /// Whether a page may send a message. The browser extension asks, because
    /// some sites are only seen from inside the page. Anything unclear passes.
    async fn question(&self, request: Request<Incoming>, link: Link) -> Response<ProxyBody> {
        let (it, browser) = match self.read_from_extension::<Question>(request).await {
            Ok(read) => read,
            Err(answer) => return *answer,
        };
        let (host, target) = extension::place(&it.url);
        let headers = extension::headers(&it.headers, browser);
        let user = attribution::os_user(link).await;
        let head = self
            .head(&it.method, &headers, &host, &target, user)
            .filter(block::checks);
        let refusal = match head {
            Some(head) => self.stop_secrets(head, it.request).await,
            None => None,
        };
        let answer = match refusal {
            Some(message) => json!({
                "allowed": false, "status": 400, "message": message,
                "body": block::error_body(&message),
            }),
            None => json!({"allowed": true}),
        };
        file("application/json", answer.to_string())
    }

    /// Looks for passwords and keys in a message. If there are any, records
    /// that it was stopped and returns what to tell the person.
    async fn stop_secrets(&self, head: Head, request: Vec<u8>) -> Option<String> {
        let recorder = self.recorder.clone();
        let checked = tokio::task::spawn_blocking(move || {
            let found = block::secrets(&head, &request);
            if found.is_empty() {
                return None;
            }
            let message = block::secret_message(&head.active, &found);
            let parsers = &head.active.catalog.catalog().parsers;
            if parsers
                .get(&head.parser)
                .is_some_and(|p| p.channel.is_some())
            {
                for question in block::messages(&head, &request) {
                    recorder.stopped(message_head(head.clone()), Why::Secret, &question);
                }
            } else {
                recorder.stopped(head, Why::Secret, &request);
            }
            Some(message)
        });
        // A failure here must not cost anyone their message.
        checked.await.unwrap_or_default()
    }

    /// The answer for everything under a blocked service.
    fn keep_out(&self, headers: &HeaderMap, from: &From) -> Option<Response<ProxyBody>> {
        let active = self.state.intercepting(&from.host)?;
        let service = active.catalog.blocked(&from.host)?;
        let first = {
            let mut kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
            kept.retain(|_, at| at.elapsed() < SAME_VISIT);
            let visit = (from.os_user.clone(), service.id.clone());
            kept.insert(visit, Instant::now()).is_none()
        };
        if first {
            let agent = headers.get(header::USER_AGENT);
            let (channel, app) = attribution::client(agent.and_then(|v| v.to_str().ok()));
            let head = Head {
                service: service.id.clone(),
                parser: String::new(),
                kind: MatchKind::Chat,
                channel,
                personal: false,
                os_user: from.os_user.clone(),
                app,
                host: from.host.clone(),
                method: String::new(),
                path: String::new(),
                request_type: String::new(),
                request_encoding: String::new(),
                active: active.clone(),
            };
            self.recorder.stopped(head, Why::Service, &[]);
        }
        Some(block::refuse_service(&active, &service.name, headers))
    }

    /// Takes what the browser extension saw in a page.
    async fn report(&self, request: Request<Incoming>, link: Link) -> Response<ProxyBody> {
        let (report, browser) = match self.read_from_extension::<Report>(request).await {
            Ok(read) => read,
            Err(answer) => return *answer,
        };
        let (host, target) = extension::place(&report.url);
        let headers = match &report.what {
            What::Exchange(e) => extension::headers(&e.headers, browser),
            What::Messages(_) => extension::headers(&BTreeMap::new(), browser),
        };
        let user = attribution::os_user(link).await;
        let method = extension::method(&report.what);
        let head = self.head(method, &headers, &host, &target, user.clone());
        let ago = report.ago();
        let known = || self.seen.take(&user, &host, report.url.path(), ago);
        match report.what {
            What::Exchange(e) => {
                let Some(head) = head.filter(|_| !known()) else {
                    return plain(StatusCode::OK, "known\n");
                };
                if let Some(mut line) = self.line(&head, &target) {
                    line.sent(&e.request, true);
                    line.received(&e.response);
                } else {
                    extension::record(&self.recorder, head, ago, &e);
                }
            }
            What::Messages(m) => {
                self.sockets.report(m, || {
                    let head = head.filter(|_| !known())?;
                    Some(Turns::new(self.recorder.clone(), self.describe(head)))
                });
            }
        }
        plain(StatusCode::OK, "thank you\n")
    }

    /// Describes the turns of a longer conversation. Capture may be switched
    /// off, or the policy changed, while it goes on.
    fn describe(&self, head: Head) -> Describe {
        let state = self.state.clone();
        Box::new(move || {
            let active = state.intercepting(&head.host)?;
            Some(message_head(Head {
                active,
                ..head.clone()
            }))
        })
    }

    fn line(&self, head: &Head, target: &str) -> Option<Line> {
        let (_, query) = target.split_once('?')?;
        let describe = self.describe(head.clone());
        Line::new(&self.channels, &self.recorder, head, query, describe)
    }

    /// `DIRECT` as the last resort keeps browsers working if the agent stops.
    fn pac(&self, request: &Request<Incoming>) -> String {
        let me = request
            .headers()
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .filter(|h| h.parse::<SocketAddr>().is_ok_and(|a| a.ip().is_loopback()))
            .unwrap_or("127.0.0.1:8877");
        let tests: Vec<String> = match self.state.active.load_full() {
            Some(active) if active.capturing() => active
                .hosts()
                .iter()
                .map(|p| match p.strip_prefix('*') {
                    Some(suffix) => format!("dnsDomainIs(host, \"{suffix}\")"),
                    None => format!("host == \"{p}\""),
                })
                .collect(),
            _ => vec!["false".into()],
        };
        format!(
            "function FindProxyForURL(url, host) {{\n  if (url.substring(0, 6) == \"https:\" && (\n    {}\n  )) return \"PROXY {me}; DIRECT\";\n  return \"DIRECT\";\n}}\n",
            tests.join(" ||\n    ")
        )
    }

    /// Serves connections the firewall redirected here.
    #[cfg(target_os = "linux")]
    pub async fn serve_transparent(self: Arc<Self>, listener: TcpListener) {
        loop {
            let (stream, client) = accept(&listener).await;
            let Some(original) = original_destination(&stream) else {
                continue;
            };
            // Someone connected to this port directly: there is no original
            // destination, and dialling it would loop.
            if stream.local_addr().is_ok_and(|own| own == original) {
                continue;
            }
            let proxy = self.clone();
            let link = Link {
                client,
                server: original,
            };
            tokio::spawn(async move { proxy.tunnel(stream, None, Some(original), link).await });
        }
    }

    /// Decides, from the client's first bytes, between intercepting and
    /// splicing. `expected` is the CONNECT host, `original` the redirected
    /// address; exactly one is known.
    async fn tunnel<S>(
        self: Arc<Self>,
        stream: S,
        expected: Option<String>,
        original: Option<SocketAddr>,
        link: Link,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Ok(Ok((hello, stream))) = timeout(HANDSHAKE, hello::read(stream)).await else {
            return;
        };
        if let Some(hello) = hello
            && let Some(name) = hello.server_name
            // A name that differs from the CONNECT target is not ours to judge.
            && expected.as_ref().is_none_or(|e| *e == name)
            && let Some(active) = self.state.intercepting(&name)
        {
            // Nothing passes to a blocked service. A program that refuses the
            // agent is turned away all the same, without being told why.
            let blocked = active.catalog.blocked(&name).is_some();
            if blocked || !self.state.pins.pass(&name, hello.fingerprint) {
                return self
                    .intercept(stream, active, name, hello.fingerprint, link)
                    .await;
            }
        }
        let _ = self.splice(stream, expected, original).await;
    }

    async fn splice<S>(
        &self,
        mut client: Rewind<S>,
        host: Option<String>,
        original: Option<SocketAddr>,
    ) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut server = match (original, host) {
            (Some(addr), _) => TcpStream::connect(addr).await?,
            (None, Some(host)) => self.upstream.connect(&host, HTTPS).await?,
            (None, None) => return Ok(()),
        };
        copy_bidirectional(&mut client, &mut server).await?;
        Ok(())
    }

    async fn intercept<S>(
        self: Arc<Self>,
        stream: Rewind<S>,
        active: Arc<Active>,
        host: String,
        client: u64,
        link: Link,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let config = match active.ca.as_ref().map(|ca| ca.server_config(&host)) {
            Some(Ok(config)) => config,
            Some(Err(e)) => return tracing::error!(host, "minting a certificate: {e:#}"),
            None => return,
        };
        let tls = match timeout(HANDSHAKE, TlsAcceptor::from(config).accept(stream)).await {
            Ok(Ok(tls)) => tls,
            Ok(Err(e)) => {
                if self.state.pins.refused(&host, client) {
                    tracing::info!(
                        host,
                        "a client keeps refusing interception ({e}); passing it through"
                    );
                }
                return;
            }
            Err(_) => return,
        };
        self.state.pins.accepted(&host, client);

        let blocked = active.catalog.blocked(&host).is_some();
        let os_user = attribution::os_user(link).await;
        let from = Arc::new(From {
            host,
            client,
            os_user,
        });
        let (state, here) = (self.state.clone(), from.clone());
        let service = service_fn(move |request| {
            let (proxy, from) = (self.clone(), from.clone());
            async move { Ok::<_, Infallible>(proxy.forward(request, &from).await) }
        });
        let mut server = auto::Builder::new(TokioExecutor::new());
        server
            .http1()
            .timer(TokioTimer::new())
            .max_headers(MAX_HEADER_COUNT);
        server
            .http2()
            .timer(TokioTimer::new())
            .max_header_list_size(MAX_HEADERS);
        let mut connection =
            pin!(server.serve_connection_with_upgrades(TokioIo::new(tls), service));
        tokio::select! {
            _ = connection.as_mut() => return,
            // Browsers keep spare connections, so every one of them has to go.
            () = state.pins.opened(&here.host, client), if !blocked => connection.as_mut().graceful_shutdown(),
        }
        let _ = connection.await;
    }

    /// Asks the client to repeat a request on a new connection, which then
    /// goes to the service itself. Chromium does so without telling the user.
    /// Firefox shows the page, so the page asks again.
    async fn repeat(http1: bool) -> Response<ProxyBody> {
        // The news that the old connections are closing has to arrive first, or
        // the repeated request would come back on one of them.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut again = file(
            "text/html; charset=utf-8",
            "<!DOCTYPE html><meta http-equiv=\"refresh\" content=\"0\"><title>Connecting</title><p>Connecting again. If nothing happens, reload the page.\n",
        );
        *again.status_mut() = StatusCode::MISDIRECTED_REQUEST;
        if http1 {
            let close = HeaderValue::from_static("close");
            again.headers_mut().insert(header::CONNECTION, close);
        }
        again
    }

    async fn forward(
        self: Arc<Self>,
        mut request: Request<Incoming>,
        from: &From,
    ) -> Response<ProxyBody> {
        if let Some(refusal) = self.keep_out(request.headers(), from) {
            return refusal;
        }
        let host = from.host.as_str();
        let http1 = request.version() != Version::HTTP_2;
        let target = request.uri().path_and_query();
        let target = target.map_or("/", |p| p.as_str()).to_owned();
        let Ok(uri) = format!("https://{host}{target}").parse::<Uri>() else {
            return plain(StatusCode::BAD_REQUEST, "unusable request target\n");
        };
        *request.uri_mut() = uri;
        *request.version_mut() = Version::HTTP_11;
        // The client library sets this again from the address.
        request.headers_mut().remove(header::HOST);

        if request.headers().contains_key(header::UPGRADE) {
            return self.upgrade(request, target, from).await;
        }
        strip_hop_by_hop(request.headers_mut());

        let started = Instant::now();
        let head = self.head(
            request.method().as_str(),
            request.headers(),
            host,
            &target,
            from.os_user.clone(),
        );
        let guarded = head.clone().filter(block::checks);
        let mut line = head.as_ref().and_then(|h| self.line(h, &target));
        let mut pending = head
            .filter(|h| h.is_whole_exchange())
            .map(|h| self.recorder.follow(h));
        if line.is_some() {
            // Its answer is read piece by piece, which plain text allows.
            request.headers_mut().remove(header::ACCEPT_ENCODING);
        }
        let path = target.split('?').next().unwrap_or_default();
        if pending.is_some() || line.is_some() {
            self.seen.add(&from.os_user, host, path);
        }
        let asks = line.is_some() && request.method() == Method::POST;
        let question = line.take_if(|_| asks);
        // The client will ask again, and then it will count.
        let forget = |pending: Option<Pending>| {
            if let Some(p) = pending {
                p.forget();
                self.seen.take(&from.os_user, host, path, started.elapsed());
            }
        };
        let (parts, body) = request.into_parts();
        let body = match guarded {
            Some(head) => {
                let limit = head.active.policy.settings.max_body_bytes;
                let (held, whole) = Held::read(body, limit).await;
                if whole && let Some(message) = self.stop_secrets(head, held.data()).await {
                    if let Some(p) = pending {
                        p.forget();
                    }
                    return block::refuse_message(&message, &parts.headers);
                }
                held
            }
            None => Held::from(body),
        };
        let body = match (&pending, question) {
            (Some(p), _) => p.request_body(body).boxed(),
            (None, Some(mut line)) => {
                Tap::new(body, move |piece, ended| line.sent(piece, ended)).boxed()
            }
            (None, None) => body.boxed(),
        };
        let mut response = match self
            .upstream
            .client
            .request(Request::from_parts(parts, body))
            .await
        {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(host, "the service could not be reached: {e:?}");
                if misunderstood(&e) && self.state.pins.refused(host, EVERYONE) {
                    tracing::warn!(host, "passing it through from now on");
                }
                if self.state.pins.pass(host, EVERYONE) {
                    forget(pending);
                    return Self::repeat(http1).await;
                }
                return plain(
                    StatusCode::BAD_GATEWAY,
                    "the service could not be reached\n",
                );
            }
        };
        if is_bot_check(response.headers()) {
            // The person would be asked to prove they are human, and fail,
            // because of the agent. The agent gives way instead.
            tracing::warn!(host, "the service refuses the agent; passing it through");
            self.state.pins.open(host, from.client);
            forget(pending);
            return Self::repeat(http1).await;
        }
        self.state.pins.accepted(host, EVERYONE);
        strip_hop_by_hop(response.headers_mut());
        if let Some(p) = &mut pending {
            p.status = response.status().as_u16();
            p.response_type = text(response.headers(), header::CONTENT_TYPE);
            p.response_encoding = text(response.headers(), header::CONTENT_ENCODING);
        }
        let (mut parts, body) = response.into_parts();
        parts.version = Version::HTTP_11;
        let body = match (pending, line) {
            (Some(p), _) => p.response_body(body).boxed(),
            (None, Some(mut line)) => Tap::new(body, move |piece, _| line.received(piece)).boxed(),
            (None, None) => body.boxed(),
        };
        Response::from_parts(parts, body)
    }

    /// `None` when this request is not one the catalog asks for.
    fn head(
        &self,
        method: &str,
        headers: &HeaderMap,
        host: &str,
        target: &str,
        os_user: String,
    ) -> Option<Head> {
        // Looked up per request: capture may have been switched off since the
        // connection was opened.
        let active = self.state.intercepting(host)?;
        let path = target.split('?').next().unwrap_or_default();
        let hit = active.catalog.find(host, method, path)?;
        let personal = active.policy.settings.exclude_personal_accounts
            && active
                .catalog
                .is_personal(&hit.service.id, |name| match name {
                    ":path" => Some(target),
                    _ => headers.get(name)?.to_str().ok(),
                });
        let agent = headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok());
        let (channel, app) = attribution::client(agent);
        Some(Head {
            service: hit.service.id.clone(),
            parser: hit.matcher.parser.clone(),
            kind: hit.matcher.kind,
            channel: hit.matcher.channel.unwrap_or(channel),
            personal,
            os_user,
            app,
            host: host.to_owned(),
            method: method.to_owned(),
            path: path.to_owned(),
            request_type: text(headers, header::CONTENT_TYPE),
            request_encoding: text(headers, header::CONTENT_ENCODING),
            active: active.clone(),
        })
    }

    /// Relays an upgraded connection. Catalogued WebSockets are read as well.
    async fn upgrade(
        self: Arc<Self>,
        mut request: Request<Incoming>,
        target: String,
        from: &From,
    ) -> Response<ProxyBody> {
        let (host, os_user) = (from.host.clone(), from.os_user.clone());
        let client: OnUpgrade = hyper::upgrade::on(&mut request);
        let headers = request.headers().clone();
        let head = {
            let (proxy, host) = (self.clone(), host.clone());
            move || {
                proxy
                    .head(WEBSOCKET, &headers, &host, &target, os_user.clone())
                    .map(message_head)
            }
        };
        let path = request.uri().path().to_owned();
        let is_websocket = request
            .headers()
            .get(header::UPGRADE)
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
        let read = is_websocket && head().is_some();
        if read {
            // Both sides then agree on plain messages instead of compressed.
            request
                .headers_mut()
                .remove(header::SEC_WEBSOCKET_EXTENSIONS);
        }
        let request = request.map(|b| b.boxed());
        let mut response = match self.upstream.http1.request(request).await {
            Ok(r) => r,
            Err(_) => {
                return plain(
                    StatusCode::BAD_GATEWAY,
                    "the service could not be reached\n",
                );
            }
        };
        if is_bot_check(response.headers()) {
            tracing::warn!(host, "the service refuses the agent; passing it through");
            self.state.pins.open(&host, from.client);
        }
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            if read {
                self.seen.add(&from.os_user, &from.host, &path);
            }
            let server = hyper::upgrade::on(&mut response);
            let recorder = self.recorder.clone();
            tokio::spawn(async move {
                let (Ok(client), Ok(server)) = tokio::join!(client, server) else {
                    return;
                };
                let (mut client, mut server) = (TokioIo::new(client), TokioIo::new(server));
                match self.state.intercepting(&host).filter(|_| read) {
                    Some(active) => {
                        let limit = active.policy.settings.max_body_bytes;
                        ws::relay(client, server, limit, recorder, head).await;
                    }
                    None => drop(copy_bidirectional(&mut client, &mut server).await),
                }
            });
        }
        response.map(|b| b.boxed())
    }
}

/// Cloudflare's way of saying that this is a challenge, not an answer.
fn is_bot_check(headers: &HeaderMap) -> bool {
    headers
        .get("cf-mitigated")
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"challenge"))
}

/// Messages are JSON, whatever the request that opened the socket was.
fn message_head(head: Head) -> Head {
    Head {
        request_type: "application/json".into(),
        request_encoding: String::new(),
        ..head
    }
}

fn file(kind: &'static str, content: impl Into<Bytes>) -> Response<ProxyBody> {
    let body = Full::new(content.into()).map_err(|e: Infallible| match e {});
    let mut response = Response::new(body.boxed());
    let kind = HeaderValue::from_static(kind);
    response.headers_mut().insert(header::CONTENT_TYPE, kind);
    response
}

fn text(headers: &HeaderMap, name: HeaderName) -> String {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

/// These describe one connection and must not be copied to another.
fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|n| n.trim().parse().ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in [
        "connection",
        "proxy-connection",
        "keep-alive",
        "transfer-encoding",
        "te",
    ] {
        headers.remove(name);
    }
}

#[cfg(target_os = "linux")]
fn original_destination(stream: &TcpStream) -> Option<SocketAddr> {
    use nix::sys::socket::{getsockopt, sockopt};
    use std::net::{Ipv4Addr, SocketAddrV4, SocketAddrV6};
    match stream.local_addr().ok()? {
        SocketAddr::V4(_) => {
            let raw = getsockopt(stream, sockopt::OriginalDst).ok()?;
            let ip = Ipv4Addr::from(u32::from_be(raw.sin_addr.s_addr));
            Some(SocketAddrV4::new(ip, u16::from_be(raw.sin_port)).into())
        }
        SocketAddr::V6(_) => {
            let raw = getsockopt(stream, sockopt::Ip6tOriginalDst).ok()?;
            let ip = raw.sin6_addr.s6_addr.into();
            Some(SocketAddrV6::new(ip, u16::from_be(raw.sin6_port), 0, 0).into())
        }
    }
}
