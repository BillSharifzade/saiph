//! Checks on the system itself: the auditor's log, and each employee's own
//! view of what is held about them.

use super::{Fail, Page, ui};
use crate::{
    App,
    audit::{self, Entry},
    auth::{Area, Session},
};
use axum::{
    extract::{Query, State},
    http::header,
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use maud::html;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::FromRow;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Deserialize)]
pub struct AuditQuery {
    only: Option<String>,
    before: Option<i64>,
}

fn describe(action: &str) -> &str {
    match action {
        "content.open" => "Opened captured text",
        "identity.reveal" => "Showed a person's name",
        "oversight.flag" => "Flagged unusual access",
        "alert.status" => "Changed an alert",
        "policy.publish" => "Published a policy",
        "device.enroll" => "Enrolled a device",
        "device.revoke" => "Revoked a device",
        "device.token" => "Created an enrollment token",
        "people.import" => "Imported people",
        "people.match" => "Matched an account",
        "people.erase" => "Deleted a person's data",
        "user.create" => "Created a console account",
        "user.disable" => "Disabled a console account",
        "session.start" => "Signed in",
        other => other,
    }
}

pub async fn audit(State(app): State<Arc<App>>, s: Session, Query(q): Query<AuditQuery>) -> Page {
    s.need(Area::Audit)?;
    let only = q.only.as_deref().unwrap_or("all");
    let actions: Vec<&str> = match only {
        "access" => vec!["content.open", "identity.reveal"],
        "flags" => vec!["oversight.flag"],
        "changes" => vec![
            "policy.publish",
            "user.create",
            "user.disable",
            "device.revoke",
            "people.erase",
            "people.match",
        ],
        _ => vec![],
    };
    let entries: Vec<Entry> = sqlx::query_as(
        "SELECT * FROM audit_log WHERE (cardinality($1::text[]) = 0 OR action = ANY($1))
           AND ($2::bigint IS NULL OR seq < $2) ORDER BY seq DESC LIMIT 100",
    )
    .bind(&actions)
    .bind(q.before)
    .fetch_all(&app.db)
    .await?;
    let chain = audit::verify(&app.db, &app.keys).await;
    let flags: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'oversight.flag' AND at > now() - interval '30 days'",
    )
    .fetch_one(&app.db)
    .await?;
    Ok(ui::page(
        &s,
        "/audit",
        "Audit log",
        "Who opened, showed or changed what. You cannot see captured text.",
        html! {
            @match &chain {
                Ok(n) => p class="state" { strong { "The log is intact." } " All " (ui::number(*n)) " entries were checked just now." },
                Err(e) => p class="warning" role="alert" { strong { "The log was tampered with. " } (ui::sentence(&e.to_string())) ". Preserve the database and compare it with the service logs, which hold a copy of each entry's hash." }
            }
            @if flags > 0 {
                p class="warning" { strong { (ui::plural(flags, "unusual access pattern", "unusual access patterns")) " in the last 30 days. " } a href="/audit?only=flags" { "Review" } }
            }
            nav class="chips" aria-label="Kind of entry" {
                @for (code, label) in [("all", "Everything"), ("access", "Text and names"), ("flags", "Flags"), ("changes", "Changes")] {
                    a href={ "/audit?only=" (code) } aria-current=[(code == only).then_some("true")] { (label) }
                }
            }
            @if entries.is_empty() { (ui::empty("No entries of this kind", "Entries appear as people use the console.")) }
            @else {
                table class="rows" {
                    thead { tr { th class="num" { "No." } th { "When (UTC)" } th { "Who" } th { "Action" } th { "What" } th { "Reason" } } }
                    tbody {
                        @for e in &entries {
                            tr {
                                td class="num" { (e.seq) }
                                td { time datetime=(e.at.to_rfc3339()) { (e.at.format("%Y-%m-%d %H:%M")) } }
                                td { (e.actor) }
                                td { (describe(&e.action)) }
                                td { code { (e.target) } @if let Some(p) = e.detail.get("person").and_then(Value::as_str) { div class="muted" { "of " code { (p) } } } }
                                td { (e.reason.as_deref().unwrap_or("–")) }
                            }
                        }
                    }
                }
                @if entries.len() == 100 { @if let Some(last) = entries.last() {
                    p { a href={ "/audit?only=" (only) "&before=" (last.seq) } { "Older entries" } }
                } }
            }
        },
    ))
}

#[derive(FromRow)]
struct Mine {
    id: Uuid,
    occurred_at: DateTime<Utc>,
    service: String,
    kind: String,
    topic: Option<String>,
    prompt_chars: i32,
    response_chars: i32,
    content_ref: Option<String>,
}

async fn mine(app: &App, person: Uuid, limit: i64) -> Result<Vec<Mine>, Fail> {
    Ok(sqlx::query_as(
        "SELECT i.id, i.occurred_at, i.service, i.kind, i.topic, i.prompt_chars, i.response_chars, i.content_ref
         FROM interactions i JOIN people p ON p.pseud = i.pseud WHERE p.id = $1
         ORDER BY i.occurred_at DESC LIMIT $2",
    )
    .bind(person)
    .bind(limit)
    .fetch_all(&app.db)
    .await?)
}

pub async fn me(State(app): State<Arc<App>>, s: Session) -> Page {
    let current = app.governance.current();
    let settings = &current.policy.settings;
    let name = |id: &str| {
        current
            .policy
            .catalog
            .service(id)
            .map_or(id.to_owned(), |x| x.name.clone())
    };
    let rows = match s.person_id {
        Some(p) => mine(&app, p, 100).await?,
        None => vec![],
    };
    let services: Vec<&str> = current
        .policy
        .catalog
        .services
        .iter()
        .filter(|x| x.status != saiph_core::catalog::Status::Disabled)
        .map(|x| x.name.as_str())
        .collect();
    Ok(ui::page(
        &s,
        "/me",
        "My data",
        "Only you see this page.",
        html! {
            section {
                h2 { "What is recorded" }
                p { "On company devices, your use of " (services.join(", ")) ": what you send, what comes back, when and from which app, and the names and sizes of files. Nothing else you do is recorded." }
                @if settings.exclude_personal_accounts {
                    p { "If a service shows that you signed in with a personal account, only the fact of use is recorded, not the text." }
                }
                p { "Whatever looks like a password, key, email, phone number or card number is removed on your device, and again on arrival before anything is stored. This finds most of them, not all." }
                p { "Uploaded files are not copied. If a service puts a document's text into your message, that text is treated like the rest of the message." }
                p { "Text is deleted after " (current.backend.raw_days) " days, and the rest after " (current.backend.event_days) ". Your team sees totals only. Security can open a text or your name when a case requires it; each time is logged with a reason and checked by an auditor." }
                @if let Some(d) = &settings.disclosure {
                    p { "Basis: " (d.notice_reference) ", in effect from " (d.effective_from.format("%-d %B %Y")) "." @if let Some(url) = &d.notice_url { " " a href=(url) rel="noreferrer" { "Read the policy" } } }
                }
            }
            section {
                h2 { "What is held about you" }
                @if s.person_id.is_none() {
                    (ui::empty("Your account is not linked to a person", "Ask an administrator to add your work email to the directory."))
                } @else if rows.is_empty() {
                    (ui::empty("Nothing", "No use of an AI service is stored under your name."))
                } @else {
                    p { a href="/me/export" download { "Download everything, with the text" } }
                    table class="rows" {
                        caption { "The latest " (rows.len()) }
                        thead { tr { th { "When" } th { "Service" } th { "Topic" } th class="num" { "Sent" } th class="num" { "Received" } th { "Text" } } }
                        tbody {
                            @for r in &rows {
                                tr {
                                    td { (ui::ago(r.occurred_at)) }
                                    td { (name(&r.service)) }
                                    td { (r.topic.as_deref().map_or("–".into(), ui::topic)) }
                                    td class="num" { @if r.kind == "upload" { "File" } @else { (ui::number(r.prompt_chars.into())) } }
                                    td class="num" { (ui::number(r.response_chars.into())) }
                                    td { @if r.content_ref.is_some() { "Kept" } @else { "Not kept" } }
                                }
                            }
                        }
                    }
                }
            }
        },
    ))
}

pub async fn export(State(app): State<Arc<App>>, s: Session) -> Result<Response, Fail> {
    let person = s.person_id.ok_or(Fail::NotFound)?;
    let mut out = Vec::new();
    for r in mine(&app, person, 10_000).await? {
        let content = match &r.content_ref {
            Some(key) => serde_json::to_value(app.content.get(r.id, key).await?)?,
            None => Value::Null,
        };
        out.push(json!({
            "id": r.id, "at": r.occurred_at, "service": r.service, "kind": r.kind,
            "topic": r.topic, "text": content,
        }));
    }
    let body =
        serde_json::to_string_pretty(&json!({ "exported_at": Utc::now(), "interactions": out }))?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/json"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"my-ai-usage.json\"",
            ),
        ],
        body,
    )
        .into_response())
}
