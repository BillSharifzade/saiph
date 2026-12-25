//! How well removal works, measured by people: they read a random text and
//! say whether anything was left in it that should have gone.

use super::{Done, Fail, Page, activity::log_view, invalid, ui};
use crate::{
    App,
    auth::{Area, Session},
    content::Content,
};
use axum::{
    Form,
    extract::{Query, State},
    response::Redirect,
};
use chrono::{DateTime, Utc};
use maud::{Markup, html};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use uuid::Uuid;

/// Fewer say little about a rate.
const ENOUGH: i64 = 100;

/// What can slip through. The words end up in the table below the figures.
const MISSED: [(&str, &str); 6] = [
    ("", "Nothing was missed"),
    ("secret", "A password or key"),
    ("contact", "An email address or phone number"),
    ("number", "A card, account or identity number"),
    ("name", "A person's name or address"),
    ("other", "Something else that identifies a person"),
];

fn missed_name(code: &str) -> &str {
    MISSED.iter().find(|m| m.0 == code).map_or(code, |m| m.1)
}

#[derive(Deserialize)]
pub struct Flash {
    done: Option<String>,
}

pub async fn page(State(app): State<Arc<App>>, s: Session, Query(q): Query<Flash>) -> Page {
    s.need(Area::Activity)?;
    let (checked, passed, latest): (i64, i64, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE missed IS NULL), max(checked_at) FROM redaction_checks",
    )
    .fetch_one(&app.db)
    .await?;
    let kinds: Vec<(String, i64)> = sqlx::query_as(
        "SELECT missed, count(*) FROM redaction_checks WHERE missed IS NOT NULL GROUP BY 1 ORDER BY 2 DESC",
    )
    .fetch_all(&app.db)
    .await?;
    let body = if s.access.is_some() {
        sample(&app, &s).await?
    } else {
        ui::gate(
            "/redaction",
            "Checking means reading what someone wrote, without their name.",
        )
    };
    Ok(ui::page(
        &s,
        "/redaction",
        "Redaction check",
        "Texts are picked at random and shown without a name.",
        html! {
            (ui::notice(q.done.as_deref()))
            p { "Passwords, keys and personal details are removed before anything is stored, but no method finds all of them. Read a few texts now and then to know how many slip through." }
            dl class="facts" {
                div {
                    dt { "Texts where nothing was missed" }
                    dd { (ui::percent(passed, checked)) }
                    dd class="context" {
                        (ui::number(passed)) " of " (ui::number(checked)) " checked"
                        @if checked < ENOUGH { ". Check at least " (ENOUGH) " for a figure to rely on" }
                    }
                }
                @if let Some(at) = latest { div { dt { "Last check" } dd class="small" { (ui::ago(at)) } } }
            }
            @if !kinds.is_empty() {
                table {
                    caption { "What was missed" }
                    thead { tr { th { "Kind" } th class="num" { "Texts" } } }
                    tbody { @for (kind, n) in &kinds { tr { td { (missed_name(kind)) } td class="num" { (ui::number(*n)) } } } }
                }
            }
            (body)
        },
    ))
}

async fn sample(app: &App, s: &Session) -> Result<Markup, Fail> {
    let picked: Option<(Uuid, String)> = sqlx::query_as(
        "SELECT id, content_ref FROM interactions i WHERE content_ref IS NOT NULL
           AND prompt_chars + context_chars > 0
           AND NOT EXISTS (SELECT FROM redaction_checks c WHERE c.interaction_id = i.id)
         ORDER BY random() LIMIT 1",
    )
    .fetch_optional(&app.db)
    .await?;
    let Some((id, key)) = picked else {
        return Ok(ui::empty(
            "No text to check",
            "Every text that is still kept was checked. New ones appear as people use AI services.",
        ));
    };
    // It may expire between the two reads.
    let Ok(Content {
        prompt, context, ..
    }) = app.content.get(id, &key).await
    else {
        return Err(Fail::NotFound);
    };
    log_view(app, s, "content.check", &format!("text {id}"), json!({})).await?;
    Ok(html! {
        section {
            h2 { "Read this text" }
            p { "Dark bars show what was removed. Look for passwords, contact details, numbers and names that are still there." }
            @if !prompt.is_empty() { div class="captured" tabindex="0" aria-label="What was written" { (ui::marked(&prompt)) } }
            @if !context.is_empty() {
                h3 { "Sent along" }
                div class="captured" tabindex="0" aria-label="What was sent along" { (ui::marked(&context)) }
            }
            form method="post" action="/redaction" class="stack" {
                input type="hidden" name="id" value=(id);
                fieldset {
                    legend { "What was missed?" }
                    @for (code, label) in MISSED {
                        label class="check" { input type="radio" name="missed" value=(code) required; span { (label) } }
                    }
                }
                button class="primary" { "Save and read the next one" }
            }
        }
    })
}

#[derive(Deserialize)]
pub struct Judgement {
    id: Uuid,
    missed: String,
}

pub async fn judge(State(app): State<Arc<App>>, s: Session, Form(f): Form<Judgement>) -> Done {
    s.need(Area::Activity)?;
    if !MISSED.iter().any(|m| m.0 == f.missed) {
        return Err(invalid("choose what was missed"));
    }
    sqlx::query(
        "INSERT INTO redaction_checks (interaction_id, missed, checked_by)
         SELECT id, nullif($2, ''), $3 FROM interactions WHERE id = $1
         ON CONFLICT (interaction_id) DO UPDATE SET missed = excluded.missed,
             checked_by = excluded.checked_by, checked_at = now()",
    )
    .bind(f.id)
    .bind(&f.missed)
    .bind(&s.email)
    .execute(&app.db)
    .await?;
    Ok(Redirect::to("/redaction?done=checked"))
}
