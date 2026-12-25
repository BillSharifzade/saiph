//! The backend in one process: gateway, workers, retention and console.
//! See `docs/ARCHITECTURE.md` for how to split them.

pub mod audit;
pub mod auth;
pub mod bundle;
pub mod classifier;
pub mod config;
pub mod console;
pub mod content;
pub mod gateway;
pub mod governance;
pub mod keys;
pub mod notify;
pub mod pipeline;
pub mod releases;
pub mod retention;
pub mod sso;
pub mod terms;

use anyhow::{Context, Result, bail, ensure};
use config::Config;
use governance::Governance;
use keys::Keys;
use saiph_core::crypto::random;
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
    pub releases: releases::Releases,
    pub config: Config,
    /// For the few services this server calls: webhooks, sign-in, a model.
    pub http: reqwest::Client,
    /// Proves that whoever creates the first administrator can read this
    /// server's output. New on every start.
    pub setup_code: String,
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
        if config.create_keys && keys::missing(&config.key_dir) {
            // New keys next to old data would make the old data unreadable.
            let used: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM policies)")
                .fetch_one(&db)
                .await?;
            ensure!(
                !used,
                "the keys in {} are gone but the database has data; restore the keys",
                config.key_dir.display()
            );
            keys::generate(&config.key_dir)?;
            tracing::warn!(
                "created the keys in {}; back them up now",
                config.key_dir.display()
            );
        }
        let keys = Arc::new(Keys::load(&config.key_dir, &config.gateway_names)?);
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent("saiph-server")
            .build()?;
        let classifier: Box<dyn pipeline::Classifier> = match &config.classifier {
            Some(model) => Box::new(classifier::Model::new(
                model.clone(),
                http.clone(),
                db.clone(),
            )),
            None => Box::new(pipeline::KeywordClassifier),
        };
        let (agent_dir, signing) = (config.agent_dir.clone(), keys.clone());
        let releases = tokio::task::spawn_blocking(move || {
            releases::Releases::load(&agent_dir, &signing.policy)
        });
        Ok(Arc::new(Self {
            releases: releases.await?,
            governance: Governance::open(&db, keys.clone()).await?,
            content: content::ContentStore::open(&config.content_store, keys.clone())?,
            classifier,
            attempts: auth::Attempts::default(),
            config: config.clone(),
            http,
            setup_code: hex::encode(random::<8>()),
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
    parts.spawn({
        let app = app.clone();
        async move {
            notify::work(app).await;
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
