//! The local proxy: decrypts catalogued AI hosts, splices everything else.

use crate::{
    attribution,
    capture::{Head, Recorder},
    hello::{self, Rewind},
    state::{Active, State},
    upstream::{ProxyBody, Upstream},
    ws,
};
use http_body_util::{BodyExt, Empty, Full};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode, Uri, Version,
    body::Incoming,
    header::{self, HeaderName},
    service::service_fn,
    upgrade::OnUpgrade,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto,
};
use saiph_core::catalog::WEBSOCKET;
use std::{convert::Infallible, io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite, copy_bidirectional},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

const HANDSHAKE: Duration = Duration::from_secs(15);
const HTTPS: u16 = 443;

pub struct Proxy {
    pub state: Arc<State>,
    pub recorder: Recorder,
    pub upstream: Upstream,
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
    /// Serves clients that were told about the proxy, by PAC or environment.
    pub async fn serve_explicit(self: Arc<Self>, listener: TcpListener) {
        loop {
            let (stream, peer) = accept(&listener).await;
            let proxy = self.clone();
            tokio::spawn(async move {
                let service = service_fn(move |request| {
                    let proxy = proxy.clone();
                    async move { Ok::<_, Infallible>(proxy.explicit(request, peer).await) }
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
        peer: SocketAddr,
    ) -> Response<ProxyBody> {
        if request.method() != Method::CONNECT {
            return match request.uri().path() {
                _ if request.uri().host().is_some() => plain(
                    StatusCode::NOT_IMPLEMENTED,
                    "this proxy only handles https; use the PAC file\n",
                ),
                "/proxy.pac" => {
                    let mut response = plain(StatusCode::OK, &self.pac(&request));
                    response.headers_mut().insert(
                        header::CONTENT_TYPE,
                        header::HeaderValue::from_static("application/x-ns-proxy-autoconfig"),
                    );
                    response
                }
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
                    self.tunnel(TokioIo::new(upgraded), Some(host), None, peer)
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
            let (stream, peer) = accept(&listener).await;
            let Some(original) = original_destination(&stream) else {
                continue;
            };
            // Someone connected to this port directly: there is no original
            // destination, and dialling it would loop.
            if stream.local_addr().is_ok_and(|own| own == original) {
                continue;
            }
            let proxy = self.clone();
            tokio::spawn(async move { proxy.tunnel(stream, None, Some(original), peer).await });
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
        peer: SocketAddr,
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
            && !self.state.pins.pass(&name, hello.fingerprint)
        {
            return self
                .intercept(stream, active, name, hello.fingerprint, peer)
                .await;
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
        peer: SocketAddr,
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

        let os_user = attribution::os_user(peer).await;
        let service = service_fn(move |request| {
            let (proxy, host, os_user) = (self.clone(), host.clone(), os_user.clone());
            async move { Ok::<_, Infallible>(proxy.forward(request, host, os_user).await) }
        });
        let mut server = auto::Builder::new(TokioExecutor::new());
        server.http1().timer(TokioTimer::new());
        server.http2().timer(TokioTimer::new());
        let _ = server
            .serve_connection_with_upgrades(TokioIo::new(tls), service)
            .await;
    }

    async fn forward(
        self: Arc<Self>,
        mut request: Request<Incoming>,
        host: String,
        os_user: String,
    ) -> Response<ProxyBody> {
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
            return self.upgrade(request, host, target, os_user).await;
        }
        strip_hop_by_hop(request.headers_mut());

        let mut pending = self
            .head(
                request.method().as_str(),
                request.headers(),
                &host,
                &target,
                os_user,
            )
            .map(|head| self.recorder.follow(head));
        let (parts, body) = request.into_parts();
        let body = match &pending {
            Some(p) => p.request_body(body).boxed(),
            None => body.boxed(),
        };
        let mut response = match self
            .upstream
            .client
            .request(Request::from_parts(parts, body))
            .await
        {
            Ok(r) => r,
            Err(e) => {
                tracing::debug!(host, "upstream: {e}");
                return plain(
                    StatusCode::BAD_GATEWAY,
                    "the service could not be reached\n",
                );
            }
        };
        strip_hop_by_hop(response.headers_mut());
        if let Some(p) = &mut pending {
            p.status = response.status().as_u16();
            p.response_type = text(response.headers(), header::CONTENT_TYPE);
            p.response_encoding = text(response.headers(), header::CONTENT_ENCODING);
        }
        let (mut parts, body) = response.into_parts();
        parts.version = Version::HTTP_11;
        let body = match pending {
            Some(p) => p.response_body(body).boxed(),
            None => body.boxed(),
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
        host: String,
        target: String,
        os_user: String,
    ) -> Response<ProxyBody> {
        let client: OnUpgrade = hyper::upgrade::on(&mut request);
        let headers = request.headers().clone();
        let head = {
            let (proxy, host) = (self.clone(), host.clone());
            move || {
                proxy
                    .head(WEBSOCKET, &headers, &host, &target, os_user.clone())
                    .map(|head| Head {
                        request_type: "application/json".into(),
                        request_encoding: String::new(),
                        ..head
                    })
            }
        };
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
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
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
