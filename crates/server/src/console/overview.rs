//! Usage as totals: the company, one team, or one person. What the agent
//! stopped does not count as use. Roles that may not see individuals get no
//! group smaller than the policy's minimum.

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

/// Folding protects people from being singled out. For someone who may open
/// single conversations it would only hide what they can see anyway.
pub fn smallest_group(app: &App, s: &Session) -> i64 {
    if s.role.may(Area::Activity) {
        1
    } else {
        app.governance.current().backend.min_cohort
    }
}

/// Whose usage a figure covers.
#[derive(Clone, Copy)]
struct Scope<'a> {
    team: Option<i32>,
    person: Option<&'a str>,
    days: i32,
    min: i64,
}

#[derive(FromRow)]
struct Totals {
    people: i64,
    interactions: i64,
    sensitive: i64,
    files: i64,
    active_days: i64,
    previous: i64,
}

#[derive(Clone, FromRow)]
struct Group {
    /// The column this counts.
    by: String,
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
            by: String::new(),
            name: String::new(),
            interactions: rest,
            people: 0,
        });
    }
    shown
}

/// Every figure of a usage page. Counting combinations first and summing them
/// up afterwards reads the events once instead of once per chart.
struct Usage {
    totals: Totals,
    daily: Vec<(NaiveDate, i64)>,
    groups: Vec<Group>,
    min: i64,
}

impl Usage {
    async fn of(app: &App, scope: Scope<'_>) -> Result<Self, Fail> {
        let groups = sqlx::query_as(
            "WITH u AS MATERIALIZED (
                 SELECT pseud, topic, intent, service, model, channel, language, count(*) AS n
                 FROM interactions WHERE NOT blocked AND occurred_at >= now() - make_interval(days => $1)
                 AND ($2::int IS NULL OR team_id = $2) AND ($3::text IS NULL OR pseud = $3)
                 GROUP BY 1, 2, 3, 4, 5, 6, 7)
             SELECT v.by, v.name, sum(n)::bigint AS interactions, count(DISTINCT pseud) AS people
             FROM u CROSS JOIN LATERAL (VALUES ('topic', topic), ('intent', intent), ('service', service),
                  ('model', model), ('channel', channel), ('language', language)) v(by, name)
             WHERE v.name IS NOT NULL GROUP BY 1, 2 ORDER BY 3 DESC",
        )
        .bind(scope.days)
        .bind(scope.team)
        .bind(scope.person)
        .fetch_all(&app.db);
        let daily = sqlx::query_as(
            "SELECT d::date, coalesce(n, 0) FROM generate_series(
                    (now() AT TIME ZONE 'UTC')::date - ($1 - 1), (now() AT TIME ZONE 'UTC')::date, '1 day') d
             LEFT JOIN (SELECT (occurred_at AT TIME ZONE 'UTC')::date AS day, count(*) AS n
                        FROM interactions WHERE NOT blocked AND occurred_at >= now() - make_interval(days => $1)
                        AND ($2::int IS NULL OR team_id = $2) AND ($3::text IS NULL OR pseud = $3)
                        GROUP BY 1) i ON i.day = d::date ORDER BY 1",
        )
        .bind(scope.days)
        .bind(scope.team)
        .bind(scope.person)
        .fetch_all(&app.db);
        let (totals, daily, groups) =
            tokio::try_join!(totals(app, scope), async { Ok(daily.await?) }, async {
                Ok(groups.await?)
            })?;
        Ok(Self {
            totals,
            daily,
            groups,
            min: scope.min,
        })
    }

    fn by(&self, column: &str) -> Vec<Group> {
        let fitting = self.groups.iter().filter(|g| g.by == column);
        fold_small(fitting.take(40).cloned().collect(), self.min)
    }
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

async fn totals(app: &App, scope: Scope<'_>) -> Result<Totals, Fail> {
    Ok(sqlx::query_as(
        "SELECT count(DISTINCT pseud) FILTER (WHERE recent) AS people,
                coalesce(sum(n) FILTER (WHERE recent), 0)::bigint AS interactions,
                coalesce(sum(sensitive) FILTER (WHERE recent), 0)::bigint AS sensitive,
                coalesce(sum(files) FILTER (WHERE recent), 0)::bigint AS files,
                count(DISTINCT day) FILTER (WHERE recent) AS active_days,
                coalesce(sum(n) FILTER (WHERE NOT recent), 0)::bigint AS previous
         FROM (SELECT pseud, (occurred_at AT TIME ZONE 'UTC')::date AS day,
                      occurred_at >= now() - make_interval(days => $1) AS recent, count(*) AS n,
                      count(*) FILTER (WHERE sensitivity >= 2) AS sensitive,
                      sum(jsonb_array_length(files)) AS files
               FROM interactions WHERE NOT blocked AND occurred_at >= now() - make_interval(days => 2 * $1)
               AND ($2::int IS NULL OR team_id = $2) AND ($3::text IS NULL OR pseud = $3)
               GROUP BY 1, 2, 3) i",
    )
    .bind(scope.days)
    .bind(scope.team)
    .bind(scope.person)
    .fetch_one(&app.db)
    .await?)
}

/// The charts every kind of usage page shares.
fn charts(app: &App, u: &Usage) -> Markup {
    let total = u.totals.interactions;
    let current = app.governance.current();
    let name_of = |id: &str| {
        html! {
            (current.policy.catalog.service(id).map_or(id, |s| s.name.as_str()))
            @if crate::pipeline::is_shadow(app, id) { " " span class="tag" { "Not approved" } }
        }
    };
    html! {
        (ui::columns("Interactions per day", ("interaction", "interactions"), "%-d %b", &u.daily))
        div class="pair" {
            div {
                (ui::ranked("Topics", "Interactions", &bars(&u.by("topic"), total, |t| html! { (ui::topic(t)) })))
                (ui::ranked("Kinds of task", "Interactions", &bars(&u.by("intent"), total, |t| html! { (ui::topic(t)) })))
            }
            div {
                (ui::ranked("Services", "Interactions", &bars(&u.by("service"), total, name_of)))
                (ui::ranked("Models", "Interactions", &bars(&u.by("model"), total, |m| html! { (m) })))
                (ui::ranked("Where AI is used", "Interactions", &bars(&u.by("channel"), total, |c| html! { (ui::channel(c)) })))
                (ui::ranked("Languages", "Interactions", &bars(&u.by("language"), total, |l| html! { (ui::language(l)) })))
            }
        }
    }
}

fn change(t: &Totals, days: i32) -> String {
    match t.previous {
        0 => "no earlier period to compare".to_owned(),
        p => {
            let diff = (t.interactions - p) * 100 / p;
            let direction = if diff < 0 { "down" } else { "up" };
            format!("{direction} {}% on the previous {days} days", diff.abs())
        }
    }
}

/// The body of the company and team pages. `None` when the group is too
/// small to describe.
async fn usage(app: &App, scope: Scope<'_>) -> Result<Option<Markup>, Fail> {
    let usage = Usage::of(app, scope).await?;
    let t = &usage.totals;
    if t.people < scope.min {
        return Ok(None);
    }
    let known: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM people WHERE email IS NOT NULL AND ($1::int IS NULL OR team_id = $1)",
    )
    .bind(scope.team)
    .fetch_one(&app.db)
    .await?;
    let total = t.interactions;
    let shadow: i64 = usage
        .by("service")
        .iter()
        .filter(|g| !g.name.is_empty() && crate::pipeline::is_shadow(app, &g.name))
        .map(|g| g.interactions)
        .sum();
    Ok(Some(html! {
        dl class="facts" {
            div {
                dt { "People using AI" }
                dd { (ui::number(t.people)) }
                dd class="context" {
                    @if known >= t.people { (ui::percent(t.people, known)) " of " (ui::number(known)) " in the directory" }
                    @else { "more than the directory lists" }
                }
            }
            div { dt { "Interactions" } dd { (ui::number(total)) } dd class="context" { (change(t, scope.days)) } }
            div {
                dt { "Through services not approved" }
                dd { (ui::percent(shadow, total)) }
                dd class="context" { (ui::plural(shadow, "interaction", "interactions")) }
            }
            div {
                dt { "With highly sensitive data" }
                dd { (ui::percent(t.sensitive, total)) }
                dd class="context" { (ui::plural(t.sensitive, "interaction", "interactions")) }
            }
        }
        (charts(app, &usage))
    }))
}

/// One person's usage, for the page that shows their name.
pub async fn of_person(app: &App, pseud: &str, days: i32) -> Result<Markup, Fail> {
    let scope = Scope {
        team: None,
        person: Some(pseud),
        days,
        min: 1,
    };
    let usage = Usage::of(app, scope).await?;
    let t = &usage.totals;
    if t.interactions == 0 {
        return Ok(ui::empty(
            "Nothing recorded in this period",
            "Choose a longer one.",
        ));
    }
    Ok(html! {
        dl class="facts" {
            div { dt { "Interactions" } dd { (ui::number(t.interactions)) } dd class="context" { (change(t, days)) } }
            div { dt { "Days active" } dd { (ui::number(t.active_days)) } dd class="context" { "of " (days) } }
            div { dt { "Files shared" } dd { (ui::number(t.files)) } }
            div {
                dt { "With highly sensitive data" }
                dd { (ui::percent(t.sensitive, t.interactions)) }
                dd class="context" { (ui::plural(t.sensitive, "interaction", "interactions")) }
            }
        }
        (charts(app, &usage))
    })
}

fn visibility(min: i64) -> String {
    if min > 1 {
        format!("Totals only. Groups under {min} people are combined.")
    } else {
        "Totals. Single conversations are under Conversations.".into()
    }
}

fn too_small(min: i64) -> Markup {
    if min == 1 {
        return ui::empty(
            "Nothing recorded in this period",
            "Figures appear here a few seconds after someone on an enrolled device uses an AI service.",
        );
    }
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
    let min = smallest_group(&app, &s);
    let scope = Scope {
        team: None,
        person: None,
        days,
        min,
    };
    let body = usage(&app, scope).await?;
    let start = if s.role == Role::Admin {
        super::start::panel(&app).await?
    } else {
        html! {}
    };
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
        &visibility(min),
        html! {
            (start)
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
    let min = smallest_group(&app, &s);
    let teams: Vec<(i32, String, i64, i64, i64)> = sqlx::query_as(
        "SELECT t.id, t.name,
                (SELECT count(*) FROM people p WHERE p.team_id = t.id),
                count(DISTINCT i.pseud), count(i.id)
         FROM teams t LEFT JOIN interactions i ON i.team_id = t.id AND NOT i.blocked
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
                            @if *active == 0 {
                                td class="num" { "0%" } td class="num" { "–" }
                            } @else if *active >= min {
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
    let visibility = "Totals per team.";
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
    let min = smallest_group(&app, &s);
    let scope = Scope {
        team: Some(id),
        person: None,
        days,
        min,
    };
    let body = usage(&app, scope).await?;
    // Many follow-ups on one subject suggest people are not getting there.
    // It points at training to offer, never at a person.
    let struggles: Vec<Struggle> = sqlx::query_as(
        "SELECT topic, count(*) AS threads, avg(turns)::float8 AS turns, count(*) FILTER (WHERE turns >= 6) AS long
         FROM (SELECT mode() WITHIN GROUP (ORDER BY topic) AS topic, count(*) AS turns, min(pseud) AS pseud
               FROM interactions WHERE team_id = $1 AND kind = 'chat' AND NOT blocked AND conversation_id IS NOT NULL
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
        &visibility(min),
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
