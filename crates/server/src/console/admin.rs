//! People, console accounts and the collection policy: what it takes to run the
//! system, without showing usage.

use super::{Done, Fail, Page, invalid, ui};
use crate::{
    App, audit,
    auth::{self, Area, Role, Session},
    retention,
};
use axum::{
    Form,
    extract::{Path, Query, State},
    response::{IntoResponse, Redirect, Response},
};
use chrono::{DateTime, NaiveDate, Utc};
use maud::html;
use saiph_core::policy::{Disclosure, Group, ParseAt, WhenFull};
use serde::Deserialize;
use serde_json::json;
use sqlx::{FromRow, PgConnection};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Deserialize)]
pub struct Flash {
    pub done: Option<String>,
}

pub const PSEUDONYMS: &str = "No usage is shown here, only what is needed to run the system.";

#[derive(FromRow)]
struct Person {
    id: Uuid,
    full_name: Option<String>,
    email: Option<String>,
    team: Option<String>,
    accounts: i64,
}

#[derive(Deserialize)]
pub struct PeopleQuery {
    done: Option<String>,
    q: Option<String>,
}

pub async fn people(State(app): State<Arc<App>>, s: Session, Query(q): Query<PeopleQuery>) -> Page {
    s.need(Area::People)?;
    let usage = s.role.may(Area::Activity);
    let search = q.q.as_deref().unwrap_or("").trim();
    let people: Vec<Person> = sqlx::query_as(
        "SELECT p.id, p.full_name, p.email, t.name AS team, count(a.os_user) AS accounts
         FROM people p LEFT JOIN teams t ON t.id = p.team_id LEFT JOIN accounts a ON a.person_id = p.id
         WHERE p.email IS NOT NULL
           AND ($1 = '' OR p.full_name ILIKE '%' || $1 || '%' OR p.email ILIKE '%' || $1 || '%' OR t.name ILIKE '%' || $1 || '%')
         GROUP BY p.id, t.name ORDER BY p.full_name, p.email LIMIT 200",
    )
    .bind(search)
    .fetch_all(&app.db)
    .await?;
    let unmatched: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT a.device_id, a.os_user, d.hostname FROM accounts a
         JOIN people p ON p.id = a.person_id JOIN devices d ON d.id = a.device_id
         WHERE p.email IS NULL ORDER BY d.hostname, a.os_user LIMIT 100",
    )
    .fetch_all(&app.db)
    .await?;
    Ok(ui::page(
        &s,
        "/people",
        "People",
        if usage {
            "Names. What one person did opens after you give a reason."
        } else {
            "Names, but no usage. Who did what cannot be seen from here."
        },
        html! {
            (ui::notice(q.done.as_deref()))
            @if !unmatched.is_empty() {
                section {
                    h2 { "Accounts to match" }
                    p { "These accounts used an AI service but fit nobody in the directory. Until matched, they count without a team." }
                    table class="rows" {
                        thead { tr { th { "Account" } th { "Device" } th { "Belongs to" } } }
                        tbody {
                            @for (device, user, host) in &unmatched {
                                tr {
                                    td { (user) } td { (host) }
                                    td {
                                        form method="post" action="/people/accounts" class="actions" {
                                            input type="hidden" name="device_id" value=(device);
                                            input type="hidden" name="os_user" value=(user);
                                            input type="email" name="email" required placeholder="name@company.com" aria-label={ "Work email for " (user) };
                                            button { "Match" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            section {
                h2 { "Directory" }
                form method="get" action="/people" role="search" class="toolbar" {
                    input type="search" name="q" value=(search) aria-label="Name, email or team" placeholder="Name, email or team" data-search;
                }
                @if people.is_empty() && search.is_empty() {
                    (ui::empty("The directory is empty", "Import a list below to give usage a team. Accounts are matched to people by login name."))
                } @else if people.is_empty() {
                    (ui::empty("Nobody matches", "Search by name, email or team."))
                    p { a href="/people" { "Clear the search" } }
                } @else {
                    table class="rows" {
                        thead { tr { th { "Name" } th { "Team" } th class="num" { "Accounts" } th { "Data request" } } }
                        tbody {
                            @for p in &people {
                                @let label = p.full_name.as_deref().or(p.email.as_deref()).unwrap_or("");
                                tr {
                                    td {
                                        @if usage { a href={ "/people/" (p.id) } { (label) } } @else { (label) }
                                        div class="muted" { (p.email.as_deref().unwrap_or("")) }
                                    }
                                    td { (p.team.as_deref().unwrap_or("–")) }
                                    td class="num" { (p.accounts) }
                                    td {
                                        details class="gate" {
                                            summary { "Delete data" }
                                            form method="post" action={ "/people/" (p.id) "/erase" } class="stack" {
                                                p { "Deletes every prompt, answer, event and alert of " (label) ". This cannot be undone." }
                                                (ui::field("Request reference", html! { input name="reason" required minlength="5" maxlength="200" autocomplete="off"; }))
                                                button class="danger" { "Delete this person's data" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            section {
                h2 { "Import from the directory" }
                form method="post" action="/people/import" class="stack" {
                    (ui::field_with_help("People as CSV", "One person per line: email, name, team. Existing people are updated; nobody is removed.", html! {
                        textarea id="csv" name="csv" rows="6" required placeholder="a.karimov@company.com,Amir Karimov,Finance" {}
                    }))
                    (ui::field("Or fill it from a file", html! { input type="file" accept=".csv,text/csv,text/plain" data-fill="csv"; }))
                    button { "Import people" }
                }
            }
        },
    ))
}

#[derive(Deserialize)]
pub struct Import {
    csv: String,
}

pub async fn import_people(State(app): State<Arc<App>>, s: Session, Form(f): Form<Import>) -> Page {
    s.need(Area::People)?;
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .trim(csv::Trim::All)
        .flexible(true)
        .from_reader(f.csv.as_bytes());
    let mut tx = app.db.begin().await?;
    let (mut done, mut skipped) = (0i64, Vec::new());
    for (i, row) in reader.records().enumerate() {
        let row = row.map_err(|e| invalid(format!("line {} is not valid CSV: {e}", i + 1)))?;
        let email = row.get(0).unwrap_or("").to_lowercase();
        if !email.contains('@') {
            // Also what a header line looks like.
            skipped.push(i + 1);
            continue;
        }
        let name = row.get(1).filter(|n| !n.is_empty());
        let team: Option<i32> = match row.get(2).filter(|t| !t.is_empty()) {
            Some(t) => Some(
                sqlx::query_scalar(
                    "INSERT INTO teams (name) VALUES ($1)
                     ON CONFLICT (name) DO UPDATE SET name = excluded.name RETURNING id",
                )
                .bind(t)
                .fetch_one(&mut *tx)
                .await?,
            ),
            None => None,
        };
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO people (id, pseud, email, full_name, team_id) VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (email) DO UPDATE SET full_name = excluded.full_name, team_id = excluded.team_id",
        )
        .bind(id)
        .bind(app.keys.pseudonym(id))
        .bind(&email)
        .bind(name)
        .bind(team)
        .execute(&mut *tx)
        .await?;
        done += 1;
    }
    // Accounts made before their owner was in the directory.
    sqlx::query(
        "UPDATE users u SET person_id = p.id FROM people p WHERE u.person_id IS NULL AND lower(p.email) = u.email",
    )
    .execute(&mut *tx)
    .await?;
    // The same rule as for new accounts: `CORP\a.karimov` belongs to
    // a.karimov@…, if exactly one person fits.
    let fitting: Vec<(Uuid, String, Uuid, String, Option<i32>)> = sqlx::query_as(
        "SELECT DISTINCT ON (s.id) s.id, s.pseud, p.id, p.pseud, p.team_id
         FROM people s
         JOIN accounts a ON a.person_id = s.id
         JOIN people p ON split_part(lower(p.email), '@', 1) = lower(regexp_replace(a.os_user, '^.*\\\\', ''))
         WHERE s.email IS NULL AND NOT EXISTS (
             SELECT FROM people q
             WHERE q.id <> p.id AND split_part(lower(q.email), '@', 1) = split_part(lower(p.email), '@', 1))",
    )
    .fetch_all(&mut *tx)
    .await?;
    for (id, old, person, pseud, team) in &fitting {
        adopt(&mut tx, (*id, old), (*person, pseud, *team)).await?;
    }
    let matched = fitting.len() as i64;
    audit::record(
        &mut tx,
        &app.keys,
        audit::Action {
            actor: &s.email,
            action: "people.import",
            target: "directory",
            reason: None,
            detail: json!({ "people": done, "accounts_matched": matched }),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(ui::page(
        &s,
        "/people",
        "Import finished",
        "Names, but no usage.",
        html! {
            p { (ui::plural(done, "person", "people")) " added or updated." }
            @if matched > 0 { p { (ui::plural(matched, "account", "accounts")) " on devices matched." } }
            @if !skipped.is_empty() {
                p { "Skipped without an email address: line " (skipped.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")) "." }
            }
            p { a href="/people" { "Back to people" } }
        },
    ))
}

#[derive(Deserialize)]
pub struct Match {
    device_id: String,
    os_user: String,
    email: String,
}

/// Gives a person the account of a stand-in, and what it already did.
async fn adopt(
    tx: &mut PgConnection,
    (stand_in, old): (Uuid, &str),
    (person, pseud, team): (Uuid, &str, Option<i32>),
) -> sqlx::Result<()> {
    sqlx::query("UPDATE interactions SET pseud = $1, team_id = $2 WHERE pseud = $3")
        .bind(pseud)
        .bind(team)
        .bind(old)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE alerts SET pseud = $1 WHERE pseud = $2")
        .bind(pseud)
        .bind(old)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE accounts SET person_id = $1 WHERE person_id = $2")
        .bind(person)
        .bind(stand_in)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM people WHERE id = $1")
        .bind(stand_in)
        .execute(&mut *tx)
        .await?;
    Ok(())
}

/// Matches an account by hand where the names do not fit.
pub async fn match_account(State(app): State<Arc<App>>, s: Session, Form(f): Form<Match>) -> Done {
    s.need(Area::People)?;
    let email = f.email.trim().to_lowercase();
    let mut tx = app.db.begin().await?;
    let person: Option<(Uuid, String, Option<i32>)> =
        sqlx::query_as("SELECT id, pseud, team_id FROM people WHERE lower(email) = $1")
            .bind(&email)
            .fetch_optional(&mut *tx)
            .await?;
    let (person, pseud, team) = person.ok_or_else(|| {
        invalid(format!(
            "{email} is not in the directory; import them first"
        ))
    })?;
    let stand_in: Option<(Uuid, String)> = sqlx::query_as(
        "SELECT p.id, p.pseud FROM accounts a JOIN people p ON p.id = a.person_id
         WHERE a.device_id = $1 AND a.os_user = $2 AND p.email IS NULL",
    )
    .bind(&f.device_id)
    .bind(&f.os_user)
    .fetch_optional(&mut *tx)
    .await?;
    let (old_id, old_pseud) = stand_in.ok_or(Fail::NotFound)?;
    adopt(&mut tx, (old_id, &old_pseud), (person, &pseud, team)).await?;
    audit::record(
        &mut tx,
        &app.keys,
        audit::Action {
            actor: &s.email,
            action: "people.match",
            target: &pseud,
            reason: None,
            detail: json!({ "device": f.device_id, "account": f.os_user }),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/people?done=matched"))
}

#[derive(Deserialize)]
pub struct Erase {
    reason: String,
}

pub async fn erase(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
    Form(f): Form<Erase>,
) -> Done {
    s.need(Area::People)?;
    if f.reason.trim().chars().count() < 5 {
        return Err(invalid("give the reference of the request"));
    }
    let pseud: String = sqlx::query_scalar("SELECT pseud FROM people WHERE id = $1")
        .bind(id)
        .fetch_optional(&app.db)
        .await?
        .ok_or(Fail::NotFound)?;
    let removed = retention::erase_person(&app, &pseud).await?;
    let mut tx = app.db.begin().await?;
    audit::record(
        &mut tx,
        &app.keys,
        audit::Action {
            actor: &s.email,
            action: "people.erase",
            target: &pseud,
            reason: Some(f.reason.trim()),
            detail: json!({ "interactions": removed }),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/people?done=erased"))
}

#[derive(FromRow)]
struct User {
    id: Uuid,
    email: String,
    role: String,
    team_id: Option<i32>,
    team: Option<String>,
    disabled: bool,
    last_seen: Option<DateTime<Utc>>,
}

fn role_choice(mine: Role, current: Role) -> maud::Markup {
    html! {
        select name="role" required {
            @for r in Role::ALL.into_iter().filter(|r| mine.may_grant(*r)) {
                option value=(r.as_str()) selected[r == current] { (r.label()) }
            }
        }
    }
}

fn team_choice(teams: &[(i32, String)], current: Option<i32>) -> maud::Markup {
    html! {
        select name="team" {
            option value="" { "None" }
            @for (id, name) in teams { option value=(id) selected[Some(*id) == current] { (name) } }
        }
    }
}

pub async fn users(State(app): State<Arc<App>>, s: Session, Query(q): Query<Flash>) -> Page {
    s.need(Area::People)?;
    let users: Vec<User> = sqlx::query_as(
        "SELECT u.id, u.email, u.role, u.team_id, t.name AS team, u.disabled,
                (SELECT max(at) FROM audit_log a WHERE a.action = 'session.start' AND a.actor = u.email) AS last_seen
         FROM users u LEFT JOIN teams t ON t.id = u.team_id
         ORDER BY u.disabled, u.role, u.email",
    )
    .fetch_all(&app.db)
    .await?;
    let teams: Vec<(i32, String)> = sqlx::query_as("SELECT id, name FROM teams ORDER BY name")
        .fetch_all(&app.db)
        .await?;
    Ok(ui::page(
        &s,
        "/users",
        "Console access",
        PSEUDONYMS,
        html! {
            (ui::notice(q.done.as_deref()))
            form method="post" action="/users" class="inline" {
                (ui::field("Work email", html! { input name="email" type="email" required autocomplete="off"; }))
                (ui::field("Role", role_choice(s.role, Role::Employee)))
                (ui::field("Team, for a lead", team_choice(&teams, None)))
                button class="primary" { "Create account" }
            }
            table class="rows" {
                thead { tr { th { "Email" } th { "Role" } th { "Team" } th { "Last signed in" } th { "Change" } } }
                tbody {
                    @for u in &users {
                        @let role = Role::parse(&u.role).unwrap_or(Role::Employee);
                        tr {
                            td { (u.email) }
                            td { (role.label()) div class="muted" { (role.sees()) } }
                            td { (u.team.as_deref().unwrap_or("–")) }
                            td { @match u.last_seen { Some(at) => (ui::ago(at)), None => "Never" } }
                            td {
                                @if u.email == s.email { span class="muted" { "You" } }
                                @else if !s.role.may_grant(role) { span class="muted" { "Only an administrator can" } }
                                @else if u.disabled {
                                    form method="post" action={ "/users/" (u.id) "/enable" } class="actions" { span class="muted" { "Disabled" } button { "Enable" } }
                                } @else {
                                    details class="gate" {
                                        summary { "Change" }
                                        form method="post" action={ "/users/" (u.id) "/role" } class="stack" {
                                            (ui::field("Role", role_choice(s.role, role)))
                                            (ui::field("Team, for a lead", team_choice(&teams, u.team_id)))
                                            button { "Save role" }
                                        }
                                        div class="actions" {
                                            form method="post" action={ "/users/" (u.id) "/password" } { button { "Set a new password" } }
                                            form method="post" action={ "/users/" (u.id) "/disable" } { button class="danger" { "Disable account" } }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            details {
                summary { "What each role sees" }
                table { tbody { @for r in Role::ALL { tr { th scope="row" { (r.label()) } td { (r.sees()) } } } } }
            }
        },
    ))
}

fn show_password(s: &Session, title: &str, email: &str, password: &str) -> maud::Markup {
    ui::page(
        s,
        "/users",
        title,
        PSEUDONYMS,
        html! {
            p { "Give this password to " (email) " in person or through a password manager. It is not shown again. They can change it under Password." }
            div class="copy" { pre { (password) } button type="button" data-copy { "Copy" } }
            p { a href="/users" { "Back to console access" } }
        },
    )
}

#[derive(Deserialize)]
pub struct NewUser {
    email: String,
    role: String,
    team: String,
}

pub async fn create_user(State(app): State<Arc<App>>, s: Session, Form(f): Form<NewUser>) -> Page {
    s.need(Area::People)?;
    let role = Role::parse(&f.role).ok_or(Fail::NotFound)?;
    if !s.role.may_grant(role) {
        return Err(Fail::Denied);
    }
    let team = f.team.parse::<i32>().ok().filter(|_| role == Role::Lead);
    let password = auth::create_user(&app, &s.email, &f.email, role, team)
        .await
        .map_err(invalid)?;
    Ok(show_password(
        &s,
        "Account created",
        f.email.trim(),
        &password,
    ))
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct UserChange {
    role: String,
    team: String,
}

pub async fn change_user(
    State(app): State<Arc<App>>,
    s: Session,
    Path((id, change)): Path<(Uuid, String)>,
    Form(f): Form<UserChange>,
) -> Result<Response, Fail> {
    s.need(Area::People)?;
    let user: Option<(String, String)> =
        sqlx::query_as("SELECT email, role FROM users WHERE id = $1")
            .bind(id)
            .fetch_optional(&app.db)
            .await?;
    let (email, held) = user.ok_or(Fail::NotFound)?;
    if email == s.email {
        // Nobody can lock themselves out, so an administrator always remains.
        return Err(invalid("you cannot change your own account here"));
    }
    if !Role::parse(&held).is_some_and(|r| s.role.may_grant(r)) {
        return Err(Fail::Denied);
    }
    match change.as_str() {
        "password" => {
            let password = auth::reset_password(&app, &s.email, &email).await?;
            Ok(show_password(&s, "New password", &email, &password).into_response())
        }
        "role" => {
            let role = Role::parse(&f.role).ok_or(Fail::NotFound)?;
            if !s.role.may_grant(role) {
                return Err(Fail::Denied);
            }
            let team = f.team.parse::<i32>().ok().filter(|_| role == Role::Lead);
            auth::change_role(&app, &s.email, id, role, team)
                .await
                .map_err(invalid)?;
            Ok(Redirect::to("/users?done=role").into_response())
        }
        "disable" | "enable" => {
            let disabled = change == "disable";
            auth::set_disabled(&app, &s.email, id, disabled).await?;
            let done = if disabled { "disabled" } else { "enabled" };
            Ok(Redirect::to(&format!("/users?done={done}")).into_response())
        }
        _ => Err(Fail::NotFound),
    }
}

pub async fn policy(State(app): State<Arc<App>>, s: Session, Query(q): Query<Flash>) -> Page {
    s.need(Area::Policy)?;
    let current = app.governance.current();
    let p = &current.policy.settings;
    let b = &current.backend;
    let d = p.disclosure.as_ref();
    let today = Utc::now().date_naive();
    let history: Vec<(i64, String, String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT version, note, created_by, created_at FROM policies ORDER BY version DESC LIMIT 20",
    )
    .fetch_all(&app.db)
    .await?;
    Ok(ui::page(
        &s,
        "/policy",
        "Collection policy",
        PSEUDONYMS,
        html! {
            (ui::notice(q.done.as_deref()))
            p class="state" {
                @if p.may_capture(today) {
                    strong { "Recording is on" @if b.record_for != Group::Everyone { " for some devices" } "." }
                    " Version " (current.policy.version) ", " (current.note) "."
                }
                @else if p.capture_enabled { strong { "Recording starts " (d.map_or(String::new(), |d| d.effective_from.format("%-d %B %Y").to_string())) "." } " That is when the notice to employees takes effect." }
                @else { strong { "Recording is off." } " Fill in the notice to employees, then turn it on." }
            }
            form method="post" action="/policy" class="settings" {
                fieldset {
                    legend { "Notice to employees" }
                    p { "Recording cannot start until employees have been told and the assessment is done." }
                    (ui::field("Policy they were given", html! { input name="notice_reference" value=(d.map_or("", |d| d.notice_reference.as_str())) maxlength="120" placeholder="AUP-2026-04"; }))
                    (ui::field("Where they can read it", html! { input name="notice_url" type="url" value=(d.and_then(|d| d.notice_url.as_deref()).unwrap_or("")) placeholder="https://intranet.example.com/ai-policy"; }))
                    (ui::field("In effect from", html! { input name="effective_from" type="date" value=(d.map_or(String::new(), |d| d.effective_from.to_string())); }))
                    (ui::field("Data protection impact assessment", html! { input name="dpia_reference" value=(d.map_or("", |d| d.dpia_reference.as_str())) maxlength="120" placeholder="DPIA-2026-02"; }))
                }
                fieldset {
                    legend { "Recording" }
                    label class="check" { input type="checkbox" name="capture_enabled" value="1" checked[p.capture_enabled]; span { "Record use of the catalogued AI services" } }
                    label class="check" { input type="checkbox" name="exclude_personal" value="1" checked[p.exclude_personal_accounts]; span { "For personal accounts, count usage but record no text" } }
                    (ui::select("Which devices record", "record_for", b.record_for.as_str(), "everyone", &REACH))
                    (ui::field_with_help("Where text is parsed", "On the device, only the new turn is sent. In the backend, the redacted thread is sent and a parser fix applies to it at once.", html! {
                        select name="parse_at" {
                            option value="backend" selected[p.parse_at == ParseAt::Backend] { "In the backend" }
                            option value="edge" selected[p.parse_at == ParseAt::Edge] { "On the device" }
                        }
                    }))
                    (ui::field("When a device is offline and its buffer is full", html! {
                        select name="when_full" {
                            option value="drop_oldest" selected[p.when_full == WhenFull::DropOldest] { "Drop the oldest events" }
                            option value="stop_capturing" selected[p.when_full == WhenFull::StopCapturing] { "Stop recording" }
                        }
                    }))
                }
                fieldset {
                    legend { "Blocking" }
                    p { "Works while recording is on. The person is told what was stopped and why. To keep people from a whole service, block it under " a href="/services" { "AI services" } "." }
                    label class="check" { input type="checkbox" name="block_secrets" value="1" checked[p.block_secrets]; span { "Stop messages and files that contain a password or key" } }
                    (ui::select("Which devices block", "block_for", b.block_for.as_str(), "everyone", &REACH))
                }
                fieldset {
                    legend { "Keeping and showing" }
                    (ui::field_with_help("Days to keep text", "1 to 90. Redacted prompts and answers.", html! { input name="raw_days" type="number" min="1" max="90" required value=(b.raw_days); }))
                    (ui::field_with_help("Days to keep events", "Up to 730. Time, service, topic and size, under a pseudonym.", html! { input name="event_days" type="number" min="1" max="730" required value=(b.event_days); }))
                    (ui::field_with_help("Smallest group shown", "At least 3 people. Smaller groups are combined.", html! { input name="min_cohort" type="number" min="3" max="100" required value=(b.min_cohort); }))
                }
                fieldset {
                    legend { "Publish" }
                    (ui::field_with_help("What changed and why", "Kept in the history and in the audit log.", html! { input name="note" required minlength="5" maxlength="200" autocomplete="off"; }))
                    button class="primary" { "Publish policy" }
                }
            }
            section {
                h2 { "History" }
                table { thead { tr { th class="num" { "Version" } th { "Change" } th { "By" } th { "When" } } }
                    tbody { @for (v, note, by, at) in &history { tr { td class="num" { (v) } td { (note) } td { (by) } td { (ui::ago(*at)) } } } }
                }
            }
        },
    ))
}

/// How far a change reaches. Devices are put into groups under Devices.
const REACH: [(&str, &str); 3] = [
    ("pilot", "Only the pilot group"),
    ("early", "The pilot and early groups"),
    ("everyone", "All devices"),
];

#[derive(Deserialize)]
pub struct PolicyForm {
    notice_reference: String,
    notice_url: String,
    effective_from: String,
    dpia_reference: String,
    capture_enabled: Option<String>,
    exclude_personal: Option<String>,
    block_secrets: Option<String>,
    /// Without these two, what was chosen before stays.
    record_for: Option<String>,
    block_for: Option<String>,
    parse_at: String,
    when_full: String,
    raw_days: i32,
    event_days: i32,
    min_cohort: i64,
    note: String,
}

pub async fn save_policy(
    State(app): State<Arc<App>>,
    s: Session,
    Form(f): Form<PolicyForm>,
) -> Done {
    s.need(Area::Policy)?;
    let given = |v: &str| Some(v.trim().to_owned()).filter(|v| !v.is_empty());
    let disclosure = match (
        given(&f.notice_reference),
        given(&f.effective_from),
        given(&f.dpia_reference),
    ) {
        (None, None, None) => None,
        (Some(notice_reference), Some(from), Some(dpia_reference)) => Some(Disclosure {
            notice_reference,
            notice_url: given(&f.notice_url),
            effective_from: from
                .parse::<NaiveDate>()
                .map_err(|_| invalid("the date is not valid"))?,
            dpia_reference,
        }),
        _ => {
            return Err(invalid(
                "the notice needs a policy reference, a date and an impact assessment",
            ));
        }
    };
    if f.note.trim().chars().count() < 5 {
        return Err(invalid("say what changed and why"));
    }
    let reach = |chosen: &Option<String>| chosen.as_deref().and_then(Group::parse);
    app.governance
        .publish(&app.db, &s.email, f.note.trim(), |d| {
            d.backend.record_for = reach(&f.record_for).unwrap_or(d.backend.record_for);
            d.backend.block_for = reach(&f.block_for).unwrap_or(d.backend.block_for);
            d.settings.block_secrets = f.block_secrets.is_some();
            d.settings.disclosure = disclosure;
            d.settings.capture_enabled = f.capture_enabled.is_some();
            d.settings.exclude_personal_accounts = f.exclude_personal.is_some();
            d.settings.parse_at = if f.parse_at == "edge" {
                ParseAt::Edge
            } else {
                ParseAt::Backend
            };
            d.settings.when_full = if f.when_full == "stop_capturing" {
                WhenFull::StopCapturing
            } else {
                WhenFull::DropOldest
            };
            d.backend.raw_days = f.raw_days;
            d.backend.event_days = f.event_days;
            d.backend.min_cohort = f.min_cohort;
            Ok(())
        })
        .await
        .map_err(invalid)?;
    Ok(Redirect::to("/policy?done=policy"))
}
