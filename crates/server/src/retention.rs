//! Enforces the retention clocks: content first, then metadata. Only totals
//! without any person in them stay.

use crate::App;
use anyhow::Result;
use sqlx::PgPool;
use std::{sync::Arc, time::Duration};
use uuid::Uuid;

pub async fn work(app: Arc<App>) {
    loop {
        if let Err(e) = enforce(&app).await {
            tracing::error!("retention: {e:#}");
        }
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
}

pub async fn enforce(app: &App) -> Result<()> {
    let limits = app.governance.current().backend.clone();
    roll_up(&app.db).await?;

    loop {
        let expired: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT id, content_ref FROM interactions
             WHERE content_ref IS NOT NULL AND occurred_at < now() - make_interval(days => $1)
             LIMIT 500",
        )
        .bind(limits.raw_days)
        .fetch_all(&app.db)
        .await?;
        if expired.is_empty() {
            break;
        }
        delete_content(app, &expired).await?;
    }
    sqlx::query("DELETE FROM interactions WHERE occurred_at < now() - make_interval(days => $1)")
        .bind(limits.event_days)
        .execute(&app.db)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE expires_at < now()")
        .execute(&app.db)
        .await?;
    sqlx::query("DELETE FROM enroll_tokens WHERE expires_at < now() - interval '30 days'")
        .execute(&app.db)
        .await?;
    Ok(())
}

/// Recounts recent days, because devices may deliver events late.
async fn roll_up(db: &PgPool) -> Result<()> {
    sqlx::query(
        "INSERT INTO usage_daily (day, team_id, service, channel, topic, interactions)
         SELECT (occurred_at AT TIME ZONE 'UTC')::date, coalesce(team_id, 0), service, channel,
                coalesce(topic, 'none'), count(*)
         FROM interactions
         WHERE NOT blocked AND occurred_at >= date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' - interval '14 days'
         GROUP BY 1, 2, 3, 4, 5
         ON CONFLICT (day, team_id, service, channel, topic)
         DO UPDATE SET interactions = excluded.interactions",
    )
    .execute(db)
    .await?;
    Ok(())
}

async fn delete_content(app: &App, rows: &[(Uuid, String)]) -> Result<()> {
    for (id, key) in rows {
        app.content.delete(key).await?;
        sqlx::query("UPDATE interactions SET content_ref = NULL WHERE id = $1")
            .bind(id)
            .execute(&app.db)
            .await?;
    }
    Ok(())
}

/// Removes one person from every store. The totals they contributed to are
/// not personal data and remain.
pub async fn erase_person(app: &App, pseud: &str) -> Result<u64> {
    let content: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT id, content_ref FROM interactions WHERE pseud = $1 AND content_ref IS NOT NULL",
    )
    .bind(pseud)
    .fetch_all(&app.db)
    .await?;
    delete_content(app, &content).await?;
    // Alerts go with their interactions.
    let gone = sqlx::query("DELETE FROM interactions WHERE pseud = $1")
        .bind(pseud)
        .execute(&app.db)
        .await?;
    Ok(gone.rows_affected())
}
