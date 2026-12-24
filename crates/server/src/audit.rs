//! The append-only record of who did what, and why.

use crate::keys::Keys;
use anyhow::{Result, bail};
use chrono::{DateTime, SubsecRound, Utc};
use saiph_core::crypto::hmac_hex;
use serde_json::{Value, json};
use sqlx::{FromRow, PgConnection, PgPool};

/// Serialises writers, so the chain never forks.
const LOCK: i64 = 0x5a_19_a0_d1;

#[derive(Debug, FromRow)]
pub struct Entry {
    pub seq: i64,
    pub at: DateTime<Utc>,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub reason: Option<String>,
    pub detail: Value,
    pub prev_hash: String,
    pub hash: String,
}

pub struct Action<'a> {
    pub actor: &'a str,
    pub action: &'a str,
    pub target: &'a str,
    pub reason: Option<&'a str>,
    pub detail: Value,
}

impl Entry {
    fn expected_hash(&self, key: &[u8]) -> String {
        let body = json!([
            self.seq,
            self.at.timestamp_micros(),
            self.actor,
            self.action,
            self.target,
            self.reason,
            self.detail,
            self.prev_hash
        ]);
        hmac_hex(key, body.to_string().as_bytes())
    }
}

/// Call inside the transaction that performs the action: either both are
/// committed or neither is.
pub async fn record(tx: &mut PgConnection, keys: &Keys, action: Action<'_>) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(LOCK)
        .execute(&mut *tx)
        .await?;
    let last: Option<(i64, String)> =
        sqlx::query_as("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1")
            .fetch_optional(&mut *tx)
            .await?;
    let (seq, prev_hash) = last.map_or((1, String::new()), |(s, h)| (s + 1, h));
    let mut entry = Entry {
        seq,
        // PostgreSQL keeps microseconds; hash what will be read back.
        at: Utc::now().trunc_subsecs(6),
        actor: action.actor.to_owned(),
        action: action.action.to_owned(),
        target: action.target.to_owned(),
        reason: action.reason.map(str::to_owned),
        detail: action.detail,
        prev_hash,
        hash: String::new(),
    };
    entry.hash = entry.expected_hash(&keys.audit);
    sqlx::query(
        "INSERT INTO audit_log (seq, at, actor, action, target, reason, detail, prev_hash, hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(entry.seq)
    .bind(entry.at)
    .bind(&entry.actor)
    .bind(&entry.action)
    .bind(&entry.target)
    .bind(&entry.reason)
    .bind(&entry.detail)
    .bind(&entry.prev_hash)
    .bind(&entry.hash)
    .execute(&mut *tx)
    .await?;
    // Service logs usually leave the machine, which anchors the chain's end
    // outside the database.
    tracing::info!(target: "audit", seq, hash = entry.hash, "audit entry");
    Ok(())
}

/// Recomputes the whole chain. Returns how many entries it holds.
pub async fn verify(db: &PgPool, keys: &Keys) -> Result<i64> {
    let (mut seq, mut prev) = (0, String::new());
    loop {
        let page: Vec<Entry> =
            sqlx::query_as("SELECT * FROM audit_log WHERE seq > $1 ORDER BY seq LIMIT 1000")
                .bind(seq)
                .fetch_all(db)
                .await?;
        if page.is_empty() {
            return Ok(seq);
        }
        for entry in page {
            if entry.seq != seq + 1 || entry.prev_hash != prev {
                bail!("the chain is broken before entry {}", entry.seq);
            }
            if entry.hash != entry.expected_hash(&keys.audit) {
                bail!("entry {} was altered", entry.seq);
            }
            seq = entry.seq;
            prev = entry.hash;
        }
    }
}
