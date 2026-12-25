//! Starts every module and stops the process if one of them ends, so the
//! service manager can bring it back clean.

use crate::{
    alive,
    buffer::Buffer,
    capture::{self, Recorder},
    config::{Config, create_private_dir},
    control::Control,
    extension::Extension,
    identity::Identity,
    proxy::Proxy,
    state::State,
    update,
    upstream::{Upstream, UpstreamOptions},
};
use anyhow::{Context, Result, bail};
use arc_swap::{ArcSwap, ArcSwapOption};
use std::{future::Future, net::SocketAddr, sync::Arc, time::Instant};
use tokio::{net::TcpListener, sync::Notify, task::JoinSet};

pub struct Agent {
    pub control: Arc<Control>,
    modules: JoinSet<()>,
}

impl Agent {
    pub async fn start(config: Config, upstream: UpstreamOptions) -> Result<Self> {
        create_private_dir(&config.state_dir)?;
        let identity = Identity::load(&config.state_dir)?;
        let buffer = Arc::new(Buffer::open(
            &config.state_dir.join("buffer.db"),
            &identity.buffer_key,
        )?);
        let state = Arc::new(State::default());
        let (recorder, queue) = Recorder::new();
        let control = Arc::new(Control {
            gateway: ArcSwap::from_pointee(identity.gateway(&config)?),
            identity: ArcSwap::from_pointee(identity),
            state: state.clone(),
            buffer: buffer.clone(),
            counters: recorder.counters.clone(),
            started: Instant::now(),
            beating: tokio::sync::Mutex::default(),
            contact: ArcSwapOption::empty(),
            release: update::installed(&config.install_dir).unwrap_or_default(),
            stopped: ArcSwapOption::from_pointee(alive::stopped(&config.state_dir)),
            config: config.clone(),
        });
        if let Err(e) = control.restore() {
            tracing::warn!("ignoring the saved policy: {e:#}");
        }

        let proxy = Arc::new(Proxy::new(
            state,
            recorder.clone(),
            Upstream::new(upstream)?,
            Extension::load(&config.state_dir, config.listen)?,
        ));
        let wake = Arc::new(Notify::new());
        let mut modules = JoinSet::new();
        let listener = bind(config.listen).await?;
        modules.spawn(proxy.clone().serve_explicit(listener));
        if let Some(addr) = config.transparent_listen {
            #[cfg(target_os = "linux")]
            {
                modules.spawn(proxy.clone().serve_transparent(bind(addr).await?));
                // Redirected IPv6 connections arrive on the IPv6 loopback.
                let v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, addr.port()));
                match bind(v6).await {
                    Ok(l) => drop(modules.spawn(proxy.clone().serve_transparent(l))),
                    Err(e) => tracing::warn!("IPv6 traffic will not be captured: {e:#}"),
                }
            }
            #[cfg(not(target_os = "linux"))]
            bail!("transparent_listen ({addr}) is only supported on Linux");
        }
        modules.spawn(capture::run(
            queue,
            buffer,
            recorder.counters.clone(),
            wake.clone(),
        ));
        modules.spawn({
            let control = control.clone();
            async move { control.heartbeat_loop().await }
        });
        modules.spawn({
            let control = control.clone();
            async move { control.send_loop(wake).await }
        });
        let state_dir = config.state_dir.clone();
        modules.spawn(async move { alive::note(&state_dir).await });
        #[cfg(target_os = "linux")]
        modules.spawn(watchdog(config.listen));
        tracing::info!(listen = %config.listen, version = crate::VERSION, "agent started");
        Ok(Self { control, modules })
    }

    /// Runs until `shutdown` resolves or a module fails.
    pub async fn run(mut self, shutdown: impl Future<Output = ()>) -> Result<()> {
        tokio::select! {
            () = shutdown => {
                tracing::info!("stopping");
                Ok(())
            }
            ended = self.modules.join_next() => match ended {
                Some(Err(e)) if e.is_panic() => bail!("a module panicked"),
                _ => bail!("a module stopped unexpectedly"),
            },
        }
    }
}

async fn bind(addr: SocketAddr) -> Result<TcpListener> {
    TcpListener::bind(addr)
        .await
        .with_context(|| format!("listening on {addr}"))
}

/// Tells systemd the agent is alive, but only while the proxy really answers.
/// If it hangs, systemd restarts it instead of leaving users without network.
#[cfg(target_os = "linux")]
async fn watchdog(proxy: SocketAddr) {
    use std::time::Duration;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        time::{sleep, timeout},
    };

    let answers = || async {
        let mut stream = TcpStream::connect(proxy).await?;
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await?;
        let mut head = [0; 12];
        stream.read_exact(&mut head).await?;
        std::io::Result::Ok(&head == b"HTTP/1.1 200")
    };
    let mut state = "READY=1";
    loop {
        if matches!(
            timeout(Duration::from_secs(5), answers()).await,
            Ok(Ok(true))
        ) {
            notify_systemd(state);
            state = "WATCHDOG=1";
        }
        sleep(Duration::from_secs(10)).await;
    }
}

#[cfg(target_os = "linux")]
fn notify_systemd(message: &str) {
    use std::os::{
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr, UnixDatagram},
    };
    let Ok(path) = std::env::var("NOTIFY_SOCKET") else {
        return;
    };
    let address = match path.strip_prefix('@') {
        Some(name) => SocketAddr::from_abstract_name(name),
        None => SocketAddr::from_pathname(&path),
    };
    if let (Ok(address), Ok(socket)) = (address, UnixDatagram::unbound()) {
        let _ = socket.send_to_addr(message.as_bytes(), &address);
    }
}
