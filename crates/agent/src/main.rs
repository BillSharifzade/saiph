use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use saiph_agent::{
    VERSION,
    config::{Config, DEFAULT_CONFIG, default_status_file},
    control::StatusReport,
    extension::Extension,
    identity,
    supervisor::Agent,
    update,
    upstream::UpstreamOptions,
};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "saiph-agent",
    version,
    about = "Records use of AI services on managed devices"
)]
struct Cli {
    #[arg(long, global = true, default_value = DEFAULT_CONFIG)]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Register this device, using a one-time token from the console
    Enroll {
        /// Read from SAIPH_ENROLL_TOKEN if omitted, which keeps it out of `ps`
        #[arg(long, env = "SAIPH_ENROLL_TOKEN", hide_env_values = true)]
        token: String,
    },
    /// Run in the foreground, as the service manager does
    Run,
    /// Show what is monitored on this device. Works for every user
    Status {
        #[arg(long, default_value_os_t = default_status_file())]
        file: PathBuf,
    },
    /// Print the browser extension's entry for `ExtensionInstallForcelist`
    Extension,
    /// Print the key that updates must be signed with, for the installer
    #[command(hide = true)]
    ReleaseKey,
    /// Install the update that the agent has fetched. Run by the system
    #[command(hide = true)]
    ApplyUpdate,
    /// Entry point for the Windows service manager
    #[cfg(windows)]
    Service,
    /// Entry point for the service that installs updates
    #[cfg(windows)]
    UpdateService,
    /// Entry point for the service that tells the agent who owns a process
    #[cfg(windows)]
    OwnerService,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if let Command::Status { file } = &cli.command {
        return status(file);
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("SAIPH_LOG")
                .unwrap_or_else(|_| "info".into()),
        )
        .with_ansi(false)
        .init();

    #[cfg(windows)]
    match cli.command {
        Command::Service => return windows_service_host::agent(cli.config),
        Command::OwnerService => return windows_service_host::owner(),
        Command::UpdateService => return windows_service_host::update(cli.config),
        _ => {}
    }
    let config = Config::load(&cli.config)?;
    if matches!(cli.command, Command::Extension) {
        let extension = Extension::load(&config.state_dir, config.listen)?;
        println!("{}", extension.policy_entry());
        return Ok(());
    }
    if matches!(cli.command, Command::ReleaseKey) {
        let identity = identity::Identity::load(&config.state_dir)?;
        println!("{}", hex::encode(identity.policy_public_key));
        return Ok(());
    }
    if matches!(cli.command, Command::ApplyUpdate) {
        return update::apply(&config);
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        // A background service should not compete for every core.
        .worker_threads(2)
        .enable_all()
        .build()?;
    runtime.block_on(async {
        match cli.command {
            Command::Enroll { token } => {
                let id = identity::enroll(&config, &token).await?;
                println!("Enrolled as {id}.");
                println!(
                    "Install this root in the device trust store: {}",
                    config.state_dir.join("interception-root.pem").display()
                );
                Ok(())
            }
            _ => {
                let agent = Agent::start(config, UpstreamOptions::default()).await?;
                agent.run(stop_signal()).await
            }
        }
    })
}

fn status(file: &PathBuf) -> Result<()> {
    let bytes = std::fs::read(file)
        .with_context(|| format!("reading {}; is the agent running?", file.display()))?;
    let s: StatusReport = serde_json::from_slice(&bytes)?;
    println!("Saiph agent {VERSION}, device {}", s.device_id);
    println!("Updated      {}", s.updated_at.format("%Y-%m-%d %H:%M UTC"));
    if s.capturing {
        println!("Recording    use of {}", s.services.join(", "));
    } else {
        println!("Recording    off");
    }
    match (s.notice_reference, s.notice_url) {
        (Some(r), Some(url)) => println!("Policy       {r}, {url}"),
        (Some(r), None) => println!("Policy       {r}"),
        _ => println!("Policy       no monitoring notice in effect"),
    }
    Ok(())
}

async fn stop_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("signal handlers can be installed");
        tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(windows)]
mod windows_service_host {
    use anyhow::Result;
    use saiph_agent::{
        config::Config, owner, supervisor::Agent, update, upstream::UpstreamOptions,
    };
    use std::{ffi::OsString, path::PathBuf, sync::OnceLock, time::Duration};
    use tokio::sync::watch::Receiver;
    use windows_service::{
        define_windows_service,
        service::{
            ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
            ServiceType,
        },
        service_control_handler::{self, ServiceControlHandlerResult},
        service_dispatcher,
    };

    enum Service {
        Agent(PathBuf),
        Owner,
        Update(PathBuf),
    }

    impl Service {
        fn name(&self) -> &'static str {
            match self {
                Self::Agent(_) => "SaiphAgent",
                Self::Owner => "SaiphOwner",
                Self::Update(_) => "SaiphUpdate",
            }
        }

        async fn run(&self, mut stopped: Receiver<bool>) -> Result<()> {
            let stop = async move {
                let _ = stopped.wait_for(|s| *s).await;
            };
            match self {
                Self::Agent(config) => {
                    let config = Config::load(config)?;
                    let agent = Agent::start(config, UpstreamOptions::default()).await?;
                    agent.run(stop).await
                }
                Self::Owner => owner::serve(stop).await,
                Self::Update(config) => {
                    let config = Config::load(config)?;
                    tokio::task::spawn_blocking(move || update::apply(&config)).await?
                }
            }
        }
    }

    static SERVICE: OnceLock<Service> = OnceLock::new();

    define_windows_service!(ffi_main, service_main);

    pub fn agent(config: PathBuf) -> Result<()> {
        dispatch(Service::Agent(config))
    }

    pub fn owner() -> Result<()> {
        dispatch(Service::Owner)
    }

    pub fn update(config: PathBuf) -> Result<()> {
        dispatch(Service::Update(config))
    }

    fn dispatch(service: Service) -> Result<()> {
        let service = SERVICE.get_or_init(|| service);
        service_dispatcher::start(service.name(), ffi_main)?;
        Ok(())
    }

    fn service_main(_: Vec<OsString>) {
        if let Err(e) = host() {
            tracing::error!("service: {e:#}");
        }
    }

    fn host() -> Result<()> {
        let service = SERVICE.get().expect("set before dispatch");
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let handle = service_control_handler::register(service.name(), move |event| match event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = stop.send(true);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        })?;
        let report = |state, exit| {
            handle.set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: state,
                controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
                exit_code: ServiceExitCode::Win32(exit),
                checkpoint: 0,
                wait_hint: Duration::from_secs(10),
                process_id: None,
            })
        };
        report(ServiceState::Running, 0)?;
        let result = tokio::runtime::Runtime::new()
            .map_err(Into::into)
            .and_then(|runtime| runtime.block_on(service.run(stopped)));
        // A failure code makes the configured recovery action restart us.
        report(ServiceState::Stopped, u32::from(result.is_err()))?;
        result
    }
}
