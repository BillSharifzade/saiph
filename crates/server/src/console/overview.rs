//! Aggregate usage, for the organisation or one team. Nobody can be singled
//! out here: any group smaller than the policy's minimum is folded away.

use super::{Fail, Page, ui};
use crate::{
    App,
    auth::{Area, Role, Session},
};
use axum::extract::{Path, Query, State};
use chrono::NaiveDate;
use maud::{Markup, html};
use serde::Deserialize;
use sqlx::FromRow;
use std::sync::Arc;

#[derive(Deserialize)]
pub struct Period {
    days: Option<i32>,
}

impl Period {
    fn days(&self) -> i32 {
        self.days.filter(|d| [7, 30, 90].contains(d)).unwrap_or(30)
    }
}

#[derive(FromRow)]
struct Totals {
    people: i64,
    interactions: i64,
    sensitive: i64,
    previous: i64,
}

#[derive(FromRow)]
struct Group {
    name: String,
    interactions: i64,
    people: i64,
}

/// Rows with too few people are added together under one neutral name.
fn fold_small(groups: Vec<Group>, min: i64) -> Vec<Group> {
    let (mut shown, small): (Vec<_>, Vec<_>) = groups.into_iter().partition(|g| g.people >= min);
    let rest: i64 = small.iter().map(|g| g.interactions).sum();
    if rest > 0 {
        shown.push(Group {
            name: String::new(),
            interactions: rest,
            people: 0,
        });
    }
    shown
}

async fn by(
    app: &App,
    column: &'static str,
    team: Option<i32>,
    days: i32,
) -> Result<Vec<Group>, Fail> {
    let sql = match column {
        "service" => {
            "SELECT service AS name, count(*) AS interactions, count(DISTINCT pseud) AS people
             FROM interactions WHERE occurred_at >= now() - make_interval(days => $1)
             AND ($2::int IS NULL OR team_id = $2) GROUP BY 1 ORDER BY 2 DESC"
        }
        "topic" => {
            "SELECT topic AS name, count(*) AS interactions, count(DISTINCT pseud) AS people
             FROM interactions WHERE occurred_at >= now() - make_interval(days => $1)
             AND ($2::int IS NULL OR team_id = $2) AND topic IS NOT NULL GROUP BY 1 ORDER BY 2 DESC"
        }
        _ => {
            "SELECT channel AS name, count(*) AS interactions, count(DISTINCT pseud) AS people
             FROM interactions WHERE occurred_at >= now() - make_interval(days => $1)
             AND ($2::int IS NULL OR team_id = $2) GROUP BY 1 ORDER BY 2 DESC"
        }
    };
    let rows = sqlx::query_as(sql)
        .bind(days)
        .bind(team)
        .fetch_all(&app.db)
        .await?;
    Ok(fold_small(
        rows,
        app.governance.current().backend.min_cohort,
    ))
}

fn bars(groups: &[Group], total: i64, label: impl Fn(&str) -> Markup) -> Vec<ui::Bar> {
    groups
        .iter()
        .map(|g| {
            let share = ui::percent(g.interactions, total);
            if g.name.is_empty() {
                return ui::Bar {
                    label: html! { span class="muted" { "Small groups" } },
                    value: g.interactions,
                    note: format!(
                        "{share} of interactions, combined because few people are behind each"
                    ),
                };
            }
            ui::Bar {
                label: label(&g.name),
                value: g.interactions,
                note: format!(
                    "{share} of interactions, {}",
                    ui::plural(g.people, "person", "people")
                ),
            }
        })
        .collect()
}

/// The shared body of the organisation and team pages. `None` when the group
/// is too small to describe.
async fn usage(app: &App, team: Option<i32>, days: i32) -> Result<Option<Markup>, Fail> {
    let current = app.governance.current();
    let min = current.backend.min_cohort;
    let totals: Totals = sqlx::query_as(
        "SELECT count(DISTINCT pseud) FILTER (WHERE recent) AS people,
                count(*) FILTER (WHERE recent) AS interactions,
                count(*) FILTER (WHERE recent AND sensitivity >= 2) AS sensitive,
                count(*) FILTER (WHERE NOT recent) AS previous
         FROM (SELECT *, occurred_at >= now() - make_interval(days => $1) AS recent
               FROM interactions WHERE occurred_at >= now() - make_interval(days => 2 * $1)
               AND ($2::int IS NULL OR team_id = $2)) i",
    )
    .bind(days)
    .bind(team)
    .fetch_one(&app.db)
    .await?;
    if totals.people < min {
        return Ok(None);
    }
    let known: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM people WHERE email IS NOT NULL AND ($1::int IS NULL OR team_id = $1)",
    )
    .bind(team)
    .fetch_one(&app.db)
    .await?;
    let daily: Vec<(NaiveDate, i64)> = sqlx::query_as(
        "SELECT d::date, count(i.id) FROM generate_series(
                (now() AT TIME ZONE 'UTC')::date - ($1 - 1), (now() AT TIME ZONE 'UTC')::date, '1 day') d
         LEFT JOIN interactions i ON (i.occurred_at AT TIME ZONE 'UTC')::date = d::date
              AND ($2::int IS NULL OR i.team_id = $2)
         GROUP BY 1 ORDER BY 1",
    )
    .bind(days)
    .bind(team)
    .fetch_all(&app.db)
    .await?;
    let services = by(app, "service", team, days).await?;
    let topics = by(app, "topic", team, days).await?;
    let channels = by(app, "channel", team, days).await?;
    let total = totals.interactions;
    let shadow: i64 = services
        .iter()
        .filter(|g| !g.name.is_empty() && crate::pipeline::is_shadow(app, &g.name))
        .map(|g| g.interactions)
        .sum();
    let change = match totals.previous {
        0 => "no earlier period to compare".to_owned(),
        p => {
            let diff = (total - p) * 100 / p;
            let direction = if diff < 0 { "down" } else { "up" };
            format!("{direction} {}% on the previous {days} days", diff.abs())
        }
    };
    let name_of = |id: &str| {
        let catalog = &current.policy.catalog;
        let service = catalog.service(id);
        html! {
            (service.map_or(id, |s| s.name.as_str()))
            @if crate::pipeline::is_shadow(app, id) { " " span class="tag" { "Not approved" } }
        }
    };
    Ok(Some(html! {
        dl class="facts" {
            div {
                dt { "People using AI" }
                dd { (ui::number(totals.people)) }
                dd class="context" {
                    @if known >= totals.people { (ui::percent(totals.people, known)) " of " (ui::number(known)) " in the directory" }
                    @else { "directory not imported yet" }
                }
            }
            div { dt { "Interactions" } dd { (ui::number(total)) } dd class="context" { (change) } }
            div {
                dt { "Through services not approved" }
                dd { (ui::percent(shadow, total)) }
                dd class="context" { (ui::plural(shadow, "interaction", "interactions")) }
            }
            div {
                dt { "With highly sensitive data" }
                dd { (ui::percent(totals.sensitive, total)) }
                dd class="context" { (ui::plural(totals.sensitive, "interaction", "interactions")) }
            }
        }
        (ui::columns("Interactions per day", ("interaction", "interactions"), "%-d %b", &daily))
        div class="pair" {
            (ui::ranked("What people ask about", "Interactions", &bars(&topics, total, |t| html! { (ui::topic(t)) })))
            div {
                (ui::ranked("Which services they use", "Interactions", &bars(&services, total, name_of)))
                (ui::ranked("Where they use them", "Interactions", &bars(&channels, total, |c| html! {
                    (ui::channel(c))
                })))
            }
        }
    }))
}

fn too_small(min: i64) -> Markup {
    ui::empty(
        "Not enough people to show",
        &format!(
            "Figures appear once at least {min} people have used an AI service in this period, so that nobody can be singled out."
        ),
    )
}

pub async fn org(State(app): State<Arc<App>>, s: Session, Query(q): Query<Period>) -> Page {
    s.need(Area::Overview)?;
    let days = q.days();
    let min = app.governance.current().backend.min_cohort;
    let body = usage(&app, None, days).await?;
    // Totals only: these outlive the events they were counted from.
    let monthly: Vec<(NaiveDate, i64)> = sqlx::query_as(
        "SELECT m::date, coalesce(sum(u.interactions), 0)::bigint FROM generate_series(
                date_trunc('month', now()) - interval '11 months', date_trunc('month', now()), '1 month') m
         LEFT JOIN usage_daily u ON date_trunc('month', u.day) = m::date::timestamp
         GROUP BY 1 ORDER BY 1",
    )
    .fetch_all(&app.db)
    .await?;
    Ok(ui::page(
        &s,
        "/overview",
        "Overview",
        &format!("Totals only. Groups under {min} people are combined."),
        html! {
            (ui::period("/overview", days))
            @match body {
                Some(body) => {
                    (body)
                    (ui::columns("Interactions per month", ("interaction", "interactions"), "%b %Y", &monthly))
                }
                None => (too_small(min)),
            }
        },
    ))
}

pub async fn teams(
    State(app): State<Arc<App>>,
    s: Session,
) -> Result<axum::response::Response, Fail> {
    use axum::response::{IntoResponse, Redirect};
    s.need(Area::Teams)?;
    if s.role == Role::Lead {
        let own = s.team_id.ok_or(Fail::Denied)?;
        return Ok(Redirect::to(&format!("/teams/{own}")).into_response());
    }
    let min = app.governance.current().backend.min_cohort;
    let teams: Vec<(i32, String, i64, i64, i64)> = sqlx::query_as(
        "SELECT t.id, t.name,
                (SELECT count(*) FROM people p WHERE p.team_id = t.id),
                count(DISTINCT i.pseud), count(i.id)
         FROM teams t LEFT JOIN interactions i ON i.team_id = t.id
              AND i.occurred_at >= now() - interval '30 days'
         GROUP BY t.id ORDER BY t.name",
    )
    .fetch_all(&app.db)
    .await?;
    let body = html! {
        @if teams.is_empty() {
            (ui::empty("No teams yet", "Teams appear when an administrator imports people from the directory."))
        } @else {
            table {
                caption { "Last 30 days" }
                thead { tr { th { "Team" } th class="num" { "Members" } th class="num" { "Using AI" } th class="num" { "Interactions per user" } } }
                tbody {
                    @for (id, name, members, active, interactions) in &teams {
                        tr {
                            td { a href={ "/teams/" (id) } { (name) } }
                            td class="num" { (ui::number(*members)) }
                            @if *active >= min {
                                td class="num" { (ui::percent(*active, *members)) }
                                td class="num" { (ui::number(interactions / active)) }
                            } @else {
                                td class="num muted" colspan="2" { "Fewer than " (min) " active" }
                            }
                        }
                    }
                }
            }
        }
    };
    let visibility = "Totals per team. No individual figures.";
    Ok(ui::page(&s, "/teams", "Teams", visibility, body).into_response())
}

#[derive(FromRow)]
struct Struggle {
    topic: String,
    threads: i64,
    turns: f64,
    long: i64,
}

pub async fn team(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<i32>,
    Query(q): Query<Period>,
) -> Page {
    s.need(Area::Teams)?;
    if s.role == Role::Lead && s.team_id != Some(id) {
        return Err(Fail::Denied);
    }
    let name: String = sqlx::query_scalar("SELECT name FROM teams WHERE id = $1")
        .bind(id)
        .fetch_optional(&app.db)
        .await?
        .ok_or(Fail::NotFound)?;
    let days = q.days();
    let min = app.governance.current().backend.min_cohort;
    let body = usage(&app, Some(id), days).await?;
    // Many follow-ups on one subject suggest people are not getting there.
    // It points at training to offer, never at a person.
    let struggles: Vec<Struggle> = sqlx::query_as(
        "SELECT topic, count(*) AS threads, avg(turns)::float8 AS turns, count(*) FILTER (WHERE turns >= 6) AS long
         FROM (SELECT mode() WITHIN GROUP (ORDER BY topic) AS topic, count(*) AS turns, min(pseud) AS pseud
               FROM interactions WHERE team_id = $1 AND kind = 'chat' AND conversation_id IS NOT NULL
               AND occurred_at >= now() - make_interval(days => $2) GROUP BY conversation_id) c
         WHERE topic IS NOT NULL AND topic <> 'other'
         GROUP BY topic HAVING count(DISTINCT pseud) >= $3
         ORDER BY long DESC, threads DESC LIMIT 8",
    )
    .bind(id)
    .bind(days)
    .bind(min)
    .fetch_all(&app.db)
    .await?;
    Ok(ui::page(
        &s,
        "/teams",
        &name,
        &format!("Team totals only. Groups under {min} people are combined."),
        html! {
            (ui::period(&format!("/teams/{id}"), days))
            @match body {
                Some(body) => {
                    (body)
                    section {
                        h2 { "Where training may help" }
                        @if struggles.is_empty() {
                            p class="muted" { "No topic has enough people yet to say." }
                        } @else {
                            p { "Conversations with six or more turns often mean that an answer was hard to get." }
                            table {
                                thead { tr { th { "Topic" } th class="num" { "Conversations" } th class="num" { "Average turns" } th class="num" { "Six turns or more" } } }
                                tbody {
                                    @for t in &struggles {
                                        tr {
                                            td { (ui::topic(&t.topic)) }
                                            td class="num" { (ui::number(t.threads)) }
                                            td class="num" { (format!("{:.1}", t.turns)) }
                                            td class="num" { (ui::percent(t.long, t.threads)) }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                None => (too_small(min)),
            }
        },
    ))
}
