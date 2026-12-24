use anyhow::{Context, Result, anyhow};
use clap::{Parser, Subcommand};
use saiph_server::{App, audit, auth, config::Config, keys, serve};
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
            keys::generate(&config.key_dir, &config.gateway_names)?;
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
        Command::VerifyAudit => {
            let app = App::open(&config).await?;
            let entries = audit::verify(&app.db, &app.keys).await?;
            println!("Intact: {entries} entries.");
        }
    }
    Ok(())
}

async fn stop_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).expect("signal handlers can be installed");
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}
