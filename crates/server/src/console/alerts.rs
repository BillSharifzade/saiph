//! The security desk: the alert queue, and the two gated steps beyond it.
//!
//! Alerts name a pseudonym. Reading the text and learning the name are
//! separate actions; each needs a reason and leaves an audit entry. Both
//! answer a POST, so there is no address that reopens them unlogged.

use super::{Done, Fail, Page, ui};
use crate::{
    App, audit,
    auth::{Area, Session},
};
use axum::{
    Form,
    extract::{Path, Query, State},
    response::Redirect,
};
use chrono::{DateTime, Utc};
use maud::{Markup, html};
use saiph_core::model::FileMeta;
use serde::Deserialize;
use serde_json::json;
use sqlx::{FromRow, types::Json};
use std::{collections::BTreeMap, sync::Arc};
use uuid::Uuid;

const VISIBILITY: &str = "People appear as pseudonyms. Opening text or a name is logged.";
/// Reading more than this in a day is brought to the auditor's attention.
const MANY_READS: i64 = 25;
const MANY_READS_ONE_PERSON: i64 = 10;

#[derive(FromRow)]
struct Alert {
    id: i64,
    interaction_id: Uuid,
    conversation_id: Option<String>,
    pseud: String,
    service: String,
    severity: i16,
    categories: Vec<String>,
    rules: Vec<String>,
    status: String,
    occurrences: i32,
    first_seen_at: DateTime<Utc>,
    last_seen_at: DateTime<Utc>,
    handled_by: Option<String>,
}

const STATUSES: [(&str, &str); 4] = [
    ("open", "Open"),
    ("investigating", "Investigating"),
    ("resolved", "Resolved"),
    ("false_positive", "False alarm"),
];

fn status_label(code: &str) -> &str {
    STATUSES.iter().find(|s| s.0 == code).map_or(code, |s| s.1)
}

fn categories(codes: &[String]) -> String {
    codes
        .iter()
        .map(|c| ui::category(c))
        .collect::<Vec<_>>()
        .join(", ")
}

fn service_name(app: &App, id: &str) -> String {
    let current = app.governance.current();
    current
        .policy
        .catalog
        .service(id)
        .map_or(id.to_owned(), |s| s.name.clone())
}

#[derive(Deserialize)]
pub struct QueueFilter {
    status: Option<String>,
    q: Option<String>,
    done: Option<String>,
}

pub async fn queue(State(app): State<Arc<App>>, s: Session, Query(f): Query<QueueFilter>) -> Page {
    s.need(Area::Alerts)?;
    let status = f
        .status
        .as_deref()
        .filter(|v| STATUSES.iter().any(|s| s.0 == *v))
        .unwrap_or("open");
    let search = f.q.as_deref().unwrap_or("").trim();
    let counts: BTreeMap<String, i64> =
        sqlx::query_as("SELECT status, count(*) FROM alerts GROUP BY status")
            .fetch_all(&app.db)
            .await?
            .into_iter()
            .collect();
    let alerts: Vec<Alert> = sqlx::query_as(
        "SELECT * FROM alerts WHERE status = $1
           AND ($2 = '' OR pseud = $2 OR service ILIKE '%' || $2 || '%')
         ORDER BY severity DESC, last_seen_at DESC LIMIT 200",
    )
    .bind(status)
    .bind(search)
    .fetch_all(&app.db)
    .await?;
    let total = counts.get(status).copied().unwrap_or(0);
    Ok(ui::page(
        &s,
        "/alerts",
        "Alerts",
        VISIBILITY,
        html! {
            (ui::notice(f.done.as_deref()))
            div class="toolbar" {
                nav class="chips" aria-label="Status" {
                    @for (code, label) in STATUSES {
                        a href={ "/alerts?status=" (code) } aria-current=[(code == status).then_some("true")] {
                            (label) " " span class="count" { (ui::number(counts.get(code).copied().unwrap_or(0))) }
                        }
                    }
                }
                form method="get" action="/alerts" role="search" {
                    input type="hidden" name="status" value=(status);
                    input type="search" name="q" value=(search) aria-label="Pseudonym or service" placeholder="u_… or service" data-search;
                }
            }
            @if alerts.is_empty() {
                @if search.is_empty() && status == "open" {
                    (ui::empty("Nothing needs attention", "An alert appears here when credentials, personal data, contracts, financial data or internal plans are sent to an AI service."))
                } @else {
                    (ui::empty("No matching alerts", "Try another status, or clear the search."))
                    p { a href={ "/alerts?status=" (status) } { "Clear the search" } }
                }
            } @else {
                table class="rows" {
                    thead { tr {
                        th { "Severity" } th { "Data sent" } th { "Service" } th { "Person" }
                        th class="num" { "Times" } th { "Last seen" }
                    } }
                    tbody {
                        @for a in &alerts {
                            tr {
                                td { (ui::severity(a.severity)) }
                                td {
                                    a href={ "/alerts/" (a.id) } { (categories(&a.categories)) }
                                    @if !a.rules.is_empty() {
                                        div class="muted" { (a.rules.iter().map(|r| ui::rule(r)).collect::<Vec<_>>().join(", ")) }
                                    }
                                }
                                td {
                                    (service_name(&app, &a.service))
                                    @if crate::pipeline::is_shadow(&app, &a.service) { " " span class="tag" { "Not approved" } }
                                }
                                td { code { (a.pseud) } }
                                td class="num" { (ui::number(a.occurrences.into())) }
                                td { (ui::ago(a.last_seen_at)) }
                            }
                        }
                    }
                }
                @if total > alerts.len() as i64 && search.is_empty() {
                    p class="muted" { "Showing the " (alerts.len()) " most severe of " (ui::number(total)) "." }
                }
            }
        },
    ))
}

#[derive(FromRow)]
struct Turn {
    id: Uuid,
    occurred_at: DateTime<Utc>,
    kind: String,
    model: Option<String>,
    channel: String,
    prompt_chars: i32,
    context_chars: i32,
    sensitivity: i16,
    files: Json<Vec<FileMeta>>,
    has_content: bool,
}

async fn find(app: &App, id: i64) -> Result<Alert, Fail> {
    sqlx::query_as("SELECT * FROM alerts WHERE id = $1")
        .bind(id)
        .fetch_optional(&app.db)
        .await?
        .ok_or(Fail::NotFound)
}

#[derive(Deserialize)]
pub struct DetailQuery {
    done: Option<String>,
}

pub async fn detail(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<i64>,
    Query(q): Query<DetailQuery>,
) -> Page {
    s.need(Area::Alerts)?;
    let alert = find(&app, id).await?;
    render_detail(&app, &s, &alert, ui::notice(q.done.as_deref()), None).await
}

async fn render_detail(
    app: &App,
    s: &Session,
    a: &Alert,
    notice: Markup,
    name: Option<Markup>,
) -> Page {
    let turns: Vec<Turn> = sqlx::query_as(
        "SELECT id, occurred_at, kind, model, channel, prompt_chars, context_chars, sensitivity, files,
                content_ref IS NOT NULL AS has_content
         FROM interactions WHERE id = $1 OR (conversation_id = $2 AND pseud = $3)
         ORDER BY occurred_at DESC LIMIT 100",
    )
    .bind(a.interaction_id)
    .bind(&a.conversation_id)
    .bind(&a.pseud)
    .fetch_all(&app.db)
    .await?;
    let kept = app.governance.current().backend.raw_days;
    Ok(ui::page(
        s,
        "/alerts",
        &categories(&a.categories),
        VISIBILITY,
        html! {
            p class="crumbs" { a href="/alerts" { "Alerts" } " / Alert " (a.id) }
            (notice)
            dl class="record" {
                div { dt { "Severity" } dd { (ui::severity(a.severity)) } }
                div { dt { "Service" } dd { (service_name(app, &a.service)) } }
                div { dt { "Person" } dd { @match name { Some(n) => (n), None => code { (a.pseud) } } } }
                div { dt { "Seen" } dd { (ui::ago(a.first_seen_at)) @if a.occurrences > 1 { ", " (a.occurrences) " times, last " (ui::ago(a.last_seen_at)) } } }
                div { dt { "Removed" } dd { @if a.rules.is_empty() { "Nothing: the subject itself is sensitive" } @else { (a.rules.iter().map(|r| ui::rule(r)).collect::<Vec<_>>().join(", ")) } } }
                div { dt { "Status" } dd { (status_label(&a.status)) @if let Some(by) = &a.handled_by { ", by " (by) } } }
            }
            @let next = if a.status == "open" { "investigating" } else { "resolved" };
            form method="post" action={ "/alerts/" (a.id) "/status" } class="actions" {
                @for (code, label) in STATUSES.iter().filter(|x| x.0 != a.status) {
                    button name="status" value=(code) class=[(*code == next).then_some("primary")] {
                        (match *code { "open" => "Reopen", "investigating" => "Start investigating", "resolved" => "Resolve", _ => label })
                    }
                }
            }
            section {
                h2 { "In this conversation" }
                table class="rows" {
                    thead { tr { th { "When" } th { "Severity" } th { "Sent" } th { "Model" } th { "Files" } th { "Text" } } }
                    tbody {
                        @for t in &turns {
                            tr {
                                td { (ui::ago(t.occurred_at)) }
                                td { (ui::severity(t.sensitivity)) }
                                td {
                                    @if t.kind == "upload" { "File upload" }
                                    @else { (ui::plural((t.prompt_chars + t.context_chars).into(), "character", "characters")) }
                                    ", " (ui::channel(t.channel.as_str()).to_lowercase())
                                }
                                td { (t.model.as_deref().unwrap_or("–")) }
                                td {
                                    @if t.files.is_empty() { "–" }
                                    @for f in t.files.iter() {
                                        div { (f.name.as_deref().unwrap_or("Unnamed")) @if let Some(k) = &f.classification { span class="muted" { " " (ui::sentence(&k.replace('_', " "))) } } }
                                    }
                                }
                                td {
                                    @if t.has_content {
                                        details class="gate" {
                                            summary { "Open text" }
                                            (reason_form(&format!("/interactions/{}/content", t.id), "Open and log"))
                                        }
                                    } @else { span class="muted" title={ "Text is kept for " (kept) " days" } { "Not kept" } }
                                }
                            }
                        }
                    }
                }
            }
            section {
                h2 { "Identify the person" }
                p { "Do this only when the case needs a conversation with them. The auditor sees each request." }
                details class="gate" { summary { "Show the name" } (reason_form(&format!("/alerts/{}/identity", a.id), "Show and log")) }
            }
        },
    ))
}

fn reason_form(action: &str, button: &str) -> Markup {
    html! {
        form method="post" action=(action) class="stack" {
            (ui::field_with_help("Reason", "A case number or a sentence, at least 10 characters.", html! {
                input name="reason" required minlength="10" maxlength="300" autocomplete="off";
            }))
            button { (button) }
        }
    }
}

#[derive(Deserialize)]
pub struct Status {
    status: String,
}

pub async fn set_status(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<i64>,
    Form(f): Form<Status>,
) -> Done {
    s.need(Area::Alerts)?;
    if !STATUSES.iter().any(|x| x.0 == f.status) {
        return Err(Fail::NotFound);
    }
    let mut tx = app.db.begin().await?;
    let changed = sqlx::query(
        "UPDATE alerts SET status = $2, handled_by = $3, handled_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(&f.status)
    .bind(&s.email)
    .execute(&mut *tx)
    .await?;
    if changed.rows_affected() == 0 {
        return Err(Fail::NotFound);
    }
    audit::record(
        &mut tx,
        &app.keys,
        audit::Action {
            actor: &s.email,
            action: "alert.status",
            target: &format!("alert {id}"),
            reason: None,
            detail: json!({ "status": f.status }),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to(&format!("/alerts/{id}?done=status")))
}

#[derive(Deserialize)]
pub struct Reason {
    reason: String,
}

impl Reason {
    fn check(&self) -> Result<&str, Fail> {
        let reason = self.reason.trim();
        if reason.chars().count() < 10 {
            return Err(super::invalid("give a reason of at least 10 characters"));
        }
        Ok(reason)
    }
}

pub async fn open_content(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
    Form(f): Form<Reason>,
) -> Page {
    s.need(Area::Alerts)?;
    let reason = f.check()?;
    let found: Option<(String, String, DateTime<Utc>, String)> = sqlx::query_as(
        "SELECT pseud, service, occurred_at, content_ref FROM interactions
         WHERE id = $1 AND content_ref IS NOT NULL",
    )
    .bind(id)
    .fetch_optional(&app.db)
    .await?;
    let (pseud, service, at, key) = found.ok_or(Fail::NotFound)?;

    // Logged first: if the log cannot be written, nothing is shown.
    let mut tx = app.db.begin().await?;
    audit::record(
        &mut tx,
        &app.keys,
        audit::Action {
            actor: &s.email,
            action: "content.open",
            target: &format!("interaction {id}"),
            reason: Some(reason),
            detail: json!({ "person": pseud }),
        },
    )
    .await?;
    let (all, one): (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE detail->>'person' = $2) FROM audit_log
         WHERE actor = $1 AND action = 'content.open' AND at > now() - interval '24 hours'",
    )
    .bind(&s.email)
    .bind(&pseud)
    .fetch_one(&mut *tx)
    .await?;
    if all == MANY_READS || one == MANY_READS_ONE_PERSON {
        audit::record(
            &mut tx,
            &app.keys,
            audit::Action {
                actor: "system",
                action: "oversight.flag",
                target: &s.email,
                reason: Some("Unusually many prompts opened within 24 hours"),
                detail: json!({ "opened": all, "of_one_person": one, "person": pseud }),
            },
        )
        .await?;
    }
    tx.commit().await?;

    let content = app.content.get(id, &key).await?;
    Ok(ui::page(
        &s,
        "/alerts",
        "Captured text",
        "You are reading one person's words. This view was logged.",
        html! {
            p class="crumbs" { button type="button" class="link" data-back { "Back to the alert" } }
            dl class="record" {
                div { dt { "Person" } dd { code { (pseud) } } }
                div { dt { "Service" } dd { (service_name(&app, &service)) } }
                div { dt { "When" } dd { (at.format("%Y-%m-%d %H:%M UTC")) } }
                div { dt { "Your reason" } dd { (reason) } }
            }
            @for (title, text) in [("Prompt", &content.prompt), ("Attached material", &content.context), ("Answer", &content.response)] {
                @if !text.is_empty() { section { h2 { (title) } (ui::redacted(text)) } }
            }
        },
    ))
}

pub async fn reveal_identity(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<i64>,
    Form(f): Form<Reason>,
) -> Page {
    s.need(Area::Alerts)?;
    let reason = f.check()?;
    let alert = find(&app, id).await?;
    let mut tx = app.db.begin().await?;
    audit::record(
        &mut tx,
        &app.keys,
        audit::Action {
            actor: &s.email,
            action: "identity.reveal",
            target: &alert.pseud,
            reason: Some(reason),
            detail: json!({ "alert": id }),
        },
    )
    .await?;
    let person: (Option<String>, Option<String>, Option<String>) = sqlx::query_as(
        "SELECT p.full_name, p.email, t.name FROM people p LEFT JOIN teams t ON t.id = p.team_id
         WHERE p.pseud = $1",
    )
    .bind(&alert.pseud)
    .fetch_one(&mut *tx)
    .await?;
    let accounts: Vec<(String, String)> = sqlx::query_as(
        "SELECT a.os_user, d.hostname FROM accounts a JOIN people p ON p.id = a.person_id
         JOIN devices d ON d.id = a.device_id WHERE p.pseud = $1 ORDER BY 2",
    )
    .bind(&alert.pseud)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let name = html! {
        strong { (person.0.as_deref().or(person.1.as_deref()).unwrap_or("Not matched to anyone in the directory")) }
        @if let (Some(_), Some(email)) = (&person.0, &person.1) { ", " (email) }
        @if let Some(team) = &person.2 { ", " (team) }
        @for (user, host) in &accounts { div class="muted" { (user) " on " (host) } }
    };
    let notice = html! { p class="notice" role="status" { "Name shown once, and logged with your reason." } };
    render_detail(&app, &s, &alert, notice, Some(name)).await
}

#[derive(FromRow)]
struct Cell {
    team: String,
    category: String,
    n: i64,
}

pub async fn exposure(State(app): State<Arc<App>>, s: Session) -> Page {
    s.need(Area::Alerts)?;
    let min = app.governance.current().backend.min_cohort;
    let cells: Vec<Cell> = sqlx::query_as(
        "WITH recent AS (SELECT * FROM interactions WHERE occurred_at >= now() - interval '30 days'),
              big AS (SELECT team_id FROM recent GROUP BY 1 HAVING count(DISTINCT pseud) >= $1)
         SELECT CASE WHEN b.team_id IS NULL THEN '' ELSE t.name END AS team, c AS category, count(*) AS n
         FROM recent r CROSS JOIN unnest(r.data_categories) c
         LEFT JOIN big b ON b.team_id = r.team_id LEFT JOIN teams t ON t.id = b.team_id
         GROUP BY 1, 2",
    )
    .bind(min)
    .fetch_all(&app.db)
    .await?;
    let columns = [
        "credentials",
        "customer_pii",
        "financial",
        "contract",
        "internal_strategy",
        "source_code",
    ];
    let mut grid: BTreeMap<&str, BTreeMap<&str, i64>> = BTreeMap::new();
    for c in &cells {
        grid.entry(&c.team).or_default().insert(&c.category, c.n);
    }
    // The combined row reads last, whatever it sorts as.
    let combined = grid.remove("");
    let rows: Vec<(&str, BTreeMap<&str, i64>)> = grid
        .into_iter()
        .chain(combined.map(|c| ("Smaller teams and unassigned", c)))
        .collect();
    let max = cells.iter().map(|c| c.n).max().unwrap_or(1).max(1);

    let used: Vec<(String, i64, i64, i64)> = sqlx::query_as(
        "SELECT service, count(*), count(DISTINCT pseud), count(*) FILTER (WHERE sensitivity >= 2)
         FROM interactions WHERE occurred_at >= now() - interval '30 days' GROUP BY 1 ORDER BY 4 DESC, 2 DESC",
    )
    .fetch_all(&app.db)
    .await?;
    let shadow: Vec<_> = used
        .iter()
        .filter(|u| crate::pipeline::is_shadow(&app, &u.0))
        .collect();
    Ok(ui::page(
        &s,
        "/exposure",
        "Data exposure",
        &format!("Totals only, last 30 days. Teams under {min} active people are combined."),
        html! {
            section {
                h2 { "What each team sent" }
                @if rows.is_empty() { (ui::empty("Nothing sensitive was sent", "Interactions with recognisable sensitive data are counted here by team.")) }
                @else {
                    table class="heat" {
                        thead { tr { th { "Team" } @for c in columns { th { (ui::category(c)) } } } }
                        tbody {
                            @for (team, row) in &rows {
                                tr {
                                    th scope="row" { (team) }
                                    @for c in columns {
                                        @let n = row.get(c).copied().unwrap_or(0);
                                        // Square root, or one busy team would flatten the rest.
                                        @let step = if n == 0 { 0 } else { 1 + ((n as f64 / max as f64).sqrt() * 5.99) as i64 };
                                        td class={ "h" (step.min(6)) } data-tip={ (team) ": " (ui::plural(n, "interaction", "interactions")) " with " (ui::category(c).to_lowercase()) } { (ui::number(n)) }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            section {
                h2 { "AI services in use without approval" }
                @if shadow.is_empty() { (ui::empty("None in the last 30 days", "Services that are not marked as approved in the catalog are listed here once someone uses them.")) }
                @else {
                    table {
                        thead { tr { th { "Service" } th class="num" { "People" } th class="num" { "Interactions" } th class="num" { "Highly sensitive" } } }
                        tbody {
                            @for (service, n, people, sensitive) in shadow {
                                tr {
                                    td { (service_name(&app, service)) }
                                    td class="num" { @if *people < min { "Under " (min) } @else { (ui::number(*people)) } }
                                    td class="num" { (ui::number(*n)) }
                                    td class="num" { (ui::number(*sensitive)) }
                                }
                            }
                        }
                    }
                }
            }
        },
    ))
}
