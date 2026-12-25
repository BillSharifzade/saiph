use anyhow::{Context, Result, anyhow};
use clap::{Parser, Subcommand};
use saiph_core::policy::Group;
use saiph_server::{App, audit, auth, bundle::Platform, config::Config, keys, serve};
use std::io::IsTerminal;
use std::path::PathBuf;
use tokio::net::TcpListener;

#[derive(Parser)]
#[command(name = "saiph-server", version, about = "Saiph backend")]
struct Cli {
    #[arg(long, global = true, default_value = "/etc/saiph/server.toml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create the keys. Run once, then back up the key directory
    Init,
    /// Run the gateway, workers and console
    Serve,
    /// Create a console account, such as the first administrator
    CreateUser {
        email: String,
        #[arg(long, default_value = "admin")]
        role: String,
    },
    /// Set a new password for a console account
    ResetPassword { email: String },
    /// Create a token that enrolls devices, for example from a script
    CreateToken {
        /// What it is for, as shown in the audit log
        purpose: String,
        #[arg(long, default_value_t = 1)]
        devices: i32,
        #[arg(long, default_value_t = 7)]
        days: i32,
        /// pilot, early or everyone: who gets changes first
        #[arg(long, default_value = "everyone")]
        group: String,
    },
    /// Ask the running server whether it works, for container health checks
    Healthcheck,
    /// Check that no audit entry was changed or removed
    VerifyAudit,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("SAIPH_LOG")
                .unwrap_or_else(|_| "info,sqlx=warn".into()),
        )
        .with_ansi(std::io::stdout().is_terminal())
        .init();
    let config = Config::load(&cli.config)?;
    match cli.command {
        Command::Init => {
            keys::generate(&config.key_dir)?;
            println!("Keys created in {}.", config.key_dir.display());
            println!("Back them up now: without them, stored content cannot be read.");
            println!("Ship gateway-ca.pem with the agent package.");
        }
        Command::Serve => {
            let app = App::open(&config).await?;
            let bind = |addr| async move {
                TcpListener::bind(addr)
                    .await
                    .with_context(|| format!("listening on {addr}"))
            };
            let gateway = bind(config.gateway_listen).await?;
            let console = bind(config.console_listen).await?;
            tracing::info!(gateway = %config.gateway_listen, console = %config.console_listen, "server started");
            if auth::unclaimed(&app).await? {
                let local = format!("http://{}", config.console_listen);
                let base = config.public_url.as_deref().unwrap_or(&local);
                tracing::warn!(
                    "no administrator yet; finish the setup at {}/setup?code={}",
                    base.trim_end_matches('/'),
                    app.setup_code
                );
            }
            serve(app, config.workers, gateway, console, stop_signal()).await?;
        }
        Command::CreateUser { email, role } => {
            let role = auth::Role::parse(&role).ok_or_else(|| {
                let all = auth::Role::ALL.map(auth::Role::as_str).join(", ");
                anyhow!("unknown role; choose one of {all}")
            })?;
            let app = App::open(&config).await?;
            let password = auth::create_user(&app, "command line", &email, role, None).await?;
            println!("Password for {email}: {password}");
        }
        Command::ResetPassword { email } => {
            let app = App::open(&config).await?;
            let email = email.trim().to_lowercase();
            let password = auth::reset_password(&app, "command line", &email).await?;
            println!("New password for {email}: {password}");
        }
        Command::CreateToken {
            purpose,
            devices,
            days,
            group,
        } => {
            let app = App::open(&config).await?;
            let group = Group::parse(&group).context("the group is pilot, early or everyone")?;
            let token =
                auth::create_enroll_token(&app, "command line", &purpose, devices, days, group)
                    .await?;
            println!("{token}");
            for platform in Platform::ALL.into_iter().filter(|p| p.available(&app)) {
                println!(
                    "\n{}:\n{}",
                    platform.label(),
                    platform.command(&app, &token)?
                );
            }
        }
        Command::Healthcheck => {
            let address = format!("http://127.0.0.1:{}/healthz", config.console_listen.port());
            reqwest::get(address).await?.error_for_status()?;
        }
        Command::VerifyAudit => {
            let app = App::open(&config).await?;
            let entries = audit::verify(&app.db, &app.keys).await?;
            println!("Intact: {entries} entries.");
        }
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
