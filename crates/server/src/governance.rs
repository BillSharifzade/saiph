//! The current policy: what is collected, from which services, for how long.
//! Every change is a new version with an author and a reason.

use crate::{
    audit,
    keys::Keys,
    terms::{Term, Terms},
};
use anyhow::{Context, Result, ensure};
use arc_swap::ArcSwap;
use chrono::{DateTime, Utc};
use saiph_core::{
    catalog::{Catalog, CompiledCatalog},
    policy::{Policy, Settings, SignedPolicy},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgPool, types::Json};
use std::sync::Arc;

/// Rules that only concern the backend, so agents never see them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Backend {
    /// How long redacted prompts and answers are kept.
    pub raw_days: i32,
    /// How long per-interaction metadata is kept.
    pub event_days: i32,
    /// Roles that may not see individuals never get a group smaller than this.
    pub min_cohort: i64,
    /// The company's own words to look for.
    #[serde(default)]
    pub terms: Vec<Term>,
}

impl Default for Backend {
    fn default() -> Self {
        Self {
            raw_days: 60,
            event_days: 395,
            min_cohort: 5,
            terms: vec![],
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Document {
    pub settings: Settings,
    pub catalog: Catalog,
    pub backend: Backend,
}

impl Document {
    fn validate(&self) -> Result<()> {
        self.settings.validate()?;
        self.catalog.validate()?;
        let b = &self.backend;
        ensure!(
            (1..=90).contains(&b.raw_days),
            "content can be kept for 1 to 90 days"
        );
        ensure!(
            (b.raw_days..=730).contains(&b.event_days),
            "event metadata must outlive content and is kept for at most 730 days"
        );
        ensure!(
            (3..=100).contains(&b.min_cohort),
            "the smallest group must be 3 to 100 people"
        );
        Terms::new(&b.terms)?;
        Ok(())
    }
}

pub struct Current {
    pub policy: Policy,
    pub backend: Backend,
    pub signed: SignedPolicy,
    pub catalog: CompiledCatalog,
    pub terms: Terms,
    pub note: String,
    pub created_by: String,
}

type Row = (
    i64,
    Json<Settings>,
    Json<Catalog>,
    Json<Backend>,
    String,
    String,
    DateTime<Utc>,
);

pub struct Governance {
    current: ArcSwap<Current>,
    keys: Arc<Keys>,
}

impl Governance {
    /// Loads the newest version, or writes the first: capture off, built-in
    /// catalog.
    pub async fn open(db: &PgPool, keys: Arc<Keys>) -> Result<Self> {
        sqlx::query(
            "INSERT INTO policies (version, settings, catalog, backend, note, created_by)
             SELECT 1, $1, $2, $3, 'Initial policy, capture off', 'system'
             WHERE NOT EXISTS (SELECT FROM policies) ON CONFLICT DO NOTHING",
        )
        .bind(Json(Settings::default()))
        .bind(Json(Catalog::builtin()))
        .bind(Json(Backend::default()))
        .execute(db)
        .await?;
        let current = ArcSwap::from_pointee(read(db, &keys).await?);
        Ok(Self { current, keys })
    }

    pub fn current(&self) -> Arc<Current> {
        self.current.load_full()
    }

    /// Picks up versions published by another instance.
    pub async fn refresh(&self, db: &PgPool) -> Result<()> {
        let newest: i64 = sqlx::query_scalar("SELECT max(version) FROM policies")
            .fetch_one(db)
            .await?;
        if newest as u64 > self.current().policy.version {
            self.current.store(Arc::new(read(db, &self.keys).await?));
        }
        Ok(())
    }

    pub async fn publish(
        &self,
        db: &PgPool,
        actor: &str,
        note: &str,
        edit: impl FnOnce(&mut Document) -> Result<()>,
    ) -> Result<u64> {
        let mut tx = db.begin().await?;
        // Two admins editing at once must not silently undo each other.
        sqlx::query("LOCK TABLE policies IN EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await?;
        let (version, settings, catalog, backend, ..) = newest(&mut *tx).await?;
        let mut doc = Document {
            settings: settings.0,
            catalog: catalog.0,
            backend: backend.0,
        };
        let before = doc.clone();
        edit(&mut doc)?;
        doc.validate()?;
        ensure!(doc != before, "nothing was changed");
        let version = version + 1;
        sqlx::query(
            "INSERT INTO policies (version, settings, catalog, backend, note, created_by)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(version)
        .bind(Json(&doc.settings))
        .bind(Json(&doc.catalog))
        .bind(Json(&doc.backend))
        .bind(note)
        .bind(actor)
        .execute(&mut *tx)
        .await?;
        audit::record(
            &mut tx,
            &self.keys,
            audit::Action {
                actor,
                action: "policy.publish",
                target: &format!("policy v{version}"),
                reason: Some(note),
                detail: json!({
                    "settings": doc.settings,
                    "backend": doc.backend,
                    "catalog_changed": doc.catalog != before.catalog,
                }),
            },
        )
        .await?;
        tx.commit().await?;
        self.current.store(Arc::new(read(db, &self.keys).await?));
        Ok(version as u64)
    }
}

async fn newest(db: impl sqlx::PgExecutor<'_>) -> Result<Row> {
    sqlx::query_as(
        "SELECT version, settings, catalog, backend, note, created_by, created_at
         FROM policies ORDER BY version DESC LIMIT 1",
    )
    .fetch_one(db)
    .await
    .context("reading the current policy")
}

async fn read(db: &PgPool, keys: &Keys) -> Result<Current> {
    let (version, settings, catalog, backend, note, created_by, issued_at) = newest(db).await?;
    let policy = Policy {
        version: version as u64,
        issued_at,
        settings: settings.0,
        catalog: catalog.0,
    };
    Ok(Current {
        signed: SignedPolicy::sign(&policy, &keys.policy),
        catalog: CompiledCatalog::new(policy.catalog.clone())?,
        terms: Terms::new(&backend.terms)?,
        policy,
        backend: backend.0,
        note,
        created_by,
    })
}
