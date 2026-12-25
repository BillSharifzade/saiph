//! The alert queue, one alert with its conversation, and exposure by team.

use super::{Done, Fail, Page, activity, activity::service_name, ui};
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
use maud::html;
use serde::Deserialize;
use serde_json::json;
use sqlx::FromRow;
use std::{collections::BTreeMap, sync::Arc};
use uuid::Uuid;

#[derive(FromRow)]
struct Alert {
    id: i64,
    interaction_id: Uuid,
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

pub fn status_label(code: &str) -> &str {
    STATUSES.iter().find(|s| s.0 == code).map_or(code, |s| s.1)
}

#[derive(Deserialize)]
pub struct QueueFilter {
    status: Option<String>,
    q: Option<String>,
    done: Option<String>,
}

pub async fn queue(State(app): State<Arc<App>>, s: Session, Query(f): Query<QueueFilter>) -> Page {
    s.need(Area::Activity)?;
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
    let people: Vec<String> = alerts.iter().map(|a| a.pseud.clone()).collect();
    let names = activity::names(&app, &s, &people).await?;
    Ok(ui::page(
        &s,
        "/alerts",
        "Alerts",
        if s.access.is_some() {
            "Names are shown while access is open."
        } else {
            "People appear as pseudonyms."
        },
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
                                    a href={ "/alerts/" (a.id) } { (ui::categories(&a.categories)) }
                                    @if !a.rules.is_empty() {
                                        div class="muted" { (a.rules.iter().map(|r| ui::rule(r)).collect::<Vec<_>>().join(", ")) }
                                    }
                                }
                                td {
                                    (service_name(&app, &a.service))
                                    @if crate::pipeline::is_shadow(&app, &a.service) { " " span class="tag" { "Not approved" } }
                                }
                                td { (activity::person(&a.pseud, &names)) }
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
    s.need(Area::Activity)?;
    let a = find(&app, id).await?;
    let body = activity::thread(&app, &s, a.interaction_id, &format!("/alerts/{id}")).await?;
    let who = activity::person_of(&app, &s, &a.pseud).await?;
    Ok(ui::page(
        &s,
        "/alerts",
        &ui::categories(&a.categories),
        if s.access.is_some() {
            "You are reading one person's words. This view was logged."
        } else {
            "Text is closed."
        },
        html! {
            p class="crumbs" { a href="/alerts" { "Alerts" } " / Alert " (a.id) }
            (ui::notice(q.done.as_deref()))
            dl class="record" {
                div { dt { "Severity" } dd { (ui::severity(a.severity)) } }
                div { dt { "Service" } dd { (service_name(&app, &a.service)) } }
                div { dt { "Person" } dd { (who) } }
                div { dt { "Seen" } dd { (ui::ago(a.first_seen_at)) @if a.occurrences > 1 { ", " (a.occurrences) " times, last " (ui::ago(a.last_seen_at)) } } }
                div { dt { "Found" } dd { @if a.rules.is_empty() { "The subject itself is sensitive" } @else { (a.rules.iter().map(|r| ui::rule(r)).collect::<Vec<_>>().join(", ")) } } }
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
            section { h2 { "The conversation" } (body) }
        },
    ))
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
    s.need(Area::Activity)?;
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

#[derive(FromRow)]
struct Cell {
    team: String,
    category: String,
    n: i64,
}

pub async fn exposure(State(app): State<Arc<App>>, s: Session) -> Page {
    s.need(Area::Activity)?;
    let cells: Vec<Cell> = sqlx::query_as(
        "SELECT coalesce(t.name, '') AS team, c AS category, count(*) AS n
         FROM interactions i CROSS JOIN unnest(i.data_categories) c LEFT JOIN teams t ON t.id = i.team_id
         WHERE NOT i.blocked AND i.occurred_at >= now() - interval '30 days' GROUP BY 1, 2",
    )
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
    // Reads last, whatever it sorts as.
    let teamless = grid.remove("");
    let rows: Vec<(&str, BTreeMap<&str, i64>)> = grid
        .into_iter()
        .chain(teamless.map(|c| ("Not in a team", c)))
        .collect();
    let max = cells.iter().map(|c| c.n).max().unwrap_or(1).max(1);

    let used: Vec<(String, i64, i64, i64)> = sqlx::query_as(
        "SELECT service, count(*), count(DISTINCT pseud), count(*) FILTER (WHERE sensitivity >= 2)
         FROM interactions WHERE NOT blocked AND occurred_at >= now() - interval '30 days' GROUP BY 1 ORDER BY 4 DESC, 2 DESC",
    )
    .fetch_all(&app.db)
    .await?;
    let stopped: Vec<(String, bool, i64, i64)> = sqlx::query_as(
        "SELECT service, kind = 'metadata', count(*), count(DISTINCT pseud)
         FROM interactions WHERE blocked AND occurred_at >= now() - interval '30 days' GROUP BY 1, 2 ORDER BY 3 DESC",
    )
    .fetch_all(&app.db)
    .await?;
    let current = app.governance.current();
    let blocking = current.policy.settings.block_secrets
        || current.policy.catalog.services.iter().any(|x| x.blocked);
    let shadow: Vec<_> = used
        .iter()
        .filter(|u| crate::pipeline::is_shadow(&app, &u.0))
        .collect();
    Ok(ui::page(
        &s,
        "/exposure",
        "Data exposure",
        "Totals of the last 30 days.",
        html! {
            // Focusable, because it scrolls sideways on narrow screens.
            section tabindex="0" aria-labelledby="sent" {
                h2 id="sent" { "What each team sent" }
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
                h2 { "What was stopped" }
                @if stopped.is_empty() && !blocking {
                    (ui::empty("Nothing is blocked", "The agent can stop messages with a password or key in them, under Collection policy, and whole services, under AI services."))
                } @else if stopped.is_empty() {
                    (ui::empty("Nothing in the last 30 days", "Messages and visits that the agent stopped are counted here. They are not part of the figures above."))
                } @else {
                    table {
                        thead { tr { th { "Service" } th { "Why" } th class="num" { "People" } th class="num" { "Times" } } }
                        tbody {
                            @for (service, whole, n, people) in &stopped {
                                tr {
                                    td { (service_name(&app, service)) }
                                    td { @if *whole { "The service is blocked" } @else { "A password or key in the message" } }
                                    td class="num" { (ui::number(*people)) }
                                    td class="num" { (ui::number(*n)) }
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
                                    td class="num" { (ui::number(*people)) }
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
