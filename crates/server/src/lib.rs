//! The backend in one process: gateway, workers, retention and console.
//! See `docs/ARCHITECTURE.md` for how to split them.

pub mod audit;
pub mod auth;
pub mod config;
pub mod console;
pub mod content;
pub mod gateway;
pub mod governance;
pub mod keys;
pub mod pipeline;
pub mod retention;

use anyhow::{Context, Result, bail};
use config::Config;
use governance::Governance;
use keys::Keys;
use sqlx::{PgPool, postgres::PgPoolOptions};
use std::{future::Future, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::Notify, task::JoinSet};

pub struct App {
    pub db: PgPool,
    pub keys: Arc<Keys>,
    pub governance: Governance,
    pub content: content::ContentStore,
    pub classifier: Box<dyn pipeline::Classifier>,
    pub attempts: auth::Attempts,
    /// Signals workers that events arrived.
    pub wake: Notify,
}

impl App {
    /// Connects to everything and brings the schema up to date.
    pub async fn open(config: &Config) -> Result<Arc<Self>> {
        let db = PgPoolOptions::new()
            .max_connections(20)
            .acquire_timeout(Duration::from_secs(10))
            .connect(&config.database_url)
            .await
            .context("connecting to PostgreSQL")?;
        sqlx::migrate!()
            .run(&db)
            .await
            .context("migrating the schema")?;
        let keys = Arc::new(Keys::load(&config.key_dir)?);
        Ok(Arc::new(Self {
            governance: Governance::open(&db, keys.clone()).await?,
            content: content::ContentStore::open(&config.content_store, keys.clone())?,
            classifier: Box::new(pipeline::KeywordClassifier),
            attempts: auth::Attempts::default(),
            wake: Notify::new(),
            keys,
            db,
        }))
    }
}

pub async fn serve(
    app: Arc<App>,
    workers: usize,
    gateway: TcpListener,
    console: TcpListener,
    shutdown: impl Future<Output = ()>,
) -> Result<()> {
    let mut parts = JoinSet::new();
    parts.spawn(gateway::serve(app.clone(), gateway));
    let pages = console::router(app.clone());
    parts.spawn(async move { Ok(axum::serve(console, pages).await?) });
    for _ in 0..workers.max(1) {
        let app = app.clone();
        parts.spawn(async move {
            pipeline::work(app).await;
            Ok(())
        });
    }
    parts.spawn({
        let app = app.clone();
        async move {
            retention::work(app).await;
            Ok(())
        }
    });
    parts.spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(10)).await;
            if let Err(e) = app.governance.refresh(&app.db).await {
                tracing::warn!("checking for a new policy: {e:#}");
            }
        }
    });
    tokio::select! {
        () = shutdown => Ok(()),
        ended = parts.join_next() => match ended {
            Some(Ok(Err(e))) => Err(e),
            _ => bail!("a part of the server stopped unexpectedly"),
        },
    }
}
