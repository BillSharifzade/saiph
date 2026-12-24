//! Connections from the agent to the real services.

use anyhow::Result;
use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use hyper_rustls::HttpsConnector;
use hyper_util::{
    client::legacy::{
        Client,
        connect::{HttpConnector, dns::Name},
    },
    rt::{TokioExecutor, TokioTimer},
};
use rustls::{RootCertStore, pki_types::CertificateDer};
use std::{
    collections::HashMap,
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::net::TcpStream;

pub type ProxyBody = BoxBody<Bytes, hyper::Error>;
type HttpClient = Client<HttpsConnector<HttpConnector<Resolver>>, ProxyBody>;

/// Only reachable from code, so that tests can stand in for the internet. A
/// configuration option for this would be a way to redirect traffic.
#[derive(Default, Clone)]
pub struct UpstreamOptions {
    pub addresses: HashMap<String, SocketAddr>,
    pub extra_roots: Vec<CertificateDer<'static>>,
}

pub struct Upstream {
    pub client: HttpClient,
    /// Protocol upgrades, that is WebSockets, need HTTP/1.1.
    pub http1: HttpClient,
    resolver: Resolver,
}

impl Upstream {
    pub fn new(options: UpstreamOptions) -> Result<Self> {
        let mut roots = RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        for e in &native.errors {
            tracing::warn!("system trust store: {e}");
        }
        roots.add_parsable_certificates(native.certs);
        roots.add_parsable_certificates(options.extra_roots);
        anyhow::ensure!(!roots.is_empty(), "the system trust store is empty");
        let tls = crate::tls::client()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let resolver = Resolver(Arc::new(options.addresses));
        let client = |http2: bool| {
            let mut tcp = HttpConnector::new_with_resolver(resolver.clone());
            tcp.enforce_http(false);
            tcp.set_nodelay(true);
            tcp.set_connect_timeout(Some(Duration::from_secs(20)));
            let https = hyper_rustls::HttpsConnectorBuilder::new()
                .with_tls_config(tls.clone())
                .https_only()
                .enable_http1();
            let https = if http2 {
                https.enable_http2().wrap_connector(tcp)
            } else {
                https.wrap_connector(tcp)
            };
            Client::builder(TokioExecutor::new())
                .pool_timer(TokioTimer::new())
                .pool_idle_timeout(Duration::from_secs(60))
                .build(https)
        };
        Ok(Self {
            client: client(true),
            http1: client(false),
            resolver,
        })
    }

    pub async fn connect(&self, host: &str, port: u16) -> io::Result<TcpStream> {
        let stream = match self.resolver.0.get(host) {
            Some(addr) => TcpStream::connect(addr).await?,
            None => TcpStream::connect((host, port)).await?,
        };
        stream.set_nodelay(true)?;
        Ok(stream)
    }
}

#[derive(Clone)]
pub struct Resolver(Arc<HashMap<String, SocketAddr>>);

impl tower::Service<Name> for Resolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let fixed = self.0.get(name.as_str()).copied();
        Box::pin(async move {
            let found: Vec<SocketAddr> = match fixed {
                Some(addr) => vec![addr],
                None => tokio::net::lookup_host((name.as_str(), 0)).await?.collect(),
            };
            Ok(found.into_iter())
        })
    }
}
