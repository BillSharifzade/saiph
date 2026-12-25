//! Devices: their health, their groups, and which agent they run.

use super::{Done, Fail, Page, admin::PSEUDONYMS, invalid, ui};
use crate::{
    App, audit,
    auth::{self, Area, Session},
    bundle::{self, Platform},
    releases,
};
use axum::{
    Form,
    extract::{Path, Query, State},
    http::header,
    response::{IntoResponse, Redirect, Response},
};
use chrono::{DateTime, TimeDelta, Utc};
use maud::{Markup, html};
use saiph_core::{
    model::{AgentHealth, Stopped},
    policy::Group,
};
use serde::Deserialize;
use serde_json::json;
use sqlx::{FromRow, types::Json};
use std::sync::Arc;

const PAGE: usize = 200;

const GROUPS: [(&str, &str); 3] = [
    ("pilot", "Pilot"),
    ("early", "Early"),
    ("everyone", "Everyone else"),
];

fn group_name(group: Group) -> &'static str {
    GROUPS[group as usize].1
}

#[derive(FromRow)]
struct Device {
    id: String,
    hostname: String,
    os: String,
    status: String,
    stage: String,
    agent_version: String,
    policy_version: i64,
    health: Json<serde_json::Value>,
    last_stop: Option<Json<Stopped>>,
    enrolled_at: DateTime<Utc>,
    last_seen_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
pub struct DeviceQuery {
    done: Option<String>,
    q: Option<String>,
}

/// What a device lacks, most pressing first.
fn state_of(app: &App, d: &Device, h: &AgentHealth, reached: Option<Group>) -> Markup {
    if d.status == "revoked" {
        return html! { "Revoked" };
    }
    let group = Group::parse(&d.stage).unwrap_or_default();
    let newest = app.governance.current().policy.version as i64;
    let seen = d.last_seen_at.unwrap_or(d.enrolled_at);
    let silent = Utc::now() - seen > TimeDelta::days(1);
    let behind = d.policy_version < newest || h.policy_group.is_some_and(|g| g != group);
    let lacking = app.releases.lacking(h).map(|o| &o.signed.release);
    let failed = h
        .failed_update
        .as_ref()
        .filter(|f| lacking.is_some_and(|r| r.id == f.release));
    let stop = d.last_stop.as_ref().map(|s| &s.0);
    let stop = stop.filter(|s| Utc::now() - s.until < TimeDelta::days(7));
    let mut notes = Vec::new();
    if let Some(f) = failed {
        let tries = ui::plural(f.attempts.into(), "time", "times");
        let text = format!(
            "Update to {} failed {tries} and was undone: {}",
            f.version, f.reason
        );
        notes.push(html! { (text) });
    } else if lacking.is_some() && reached.is_some_and(|r| group <= r) {
        notes.push(html! { "Update on its way" });
    }
    if let Some(s) = stop {
        notes.push(html! { "Did not run for " (length(s.until - s.since)) ", until " (ui::clock(s.until)) });
    }
    if h.buffered_events > 0 {
        let n = ui::plural(h.buffered_events as i64, "event", "events");
        notes.push(html! { (n) " waiting to be sent" });
    }
    if h.dropped_total > 0 {
        let n = ui::plural(h.dropped_total as i64, "event", "events");
        notes.push(html! { (n) " lost" });
    }
    if !h.pinned_hosts.is_empty() {
        notes
            .push(html! { "Not read, because a program refuses it: " (h.pinned_hosts.join(", ")) });
    }
    let attention = silent || failed.is_some() || stop.is_some();
    html! {
        span class=[attention.then_some("attention")] {
            @if silent { "Silent" }
            @else if failed.is_some() { "Update failed" }
            @else if stop.is_some() { "Was stopped" }
            @else if behind { "Gets the new policy" }
            @else { "Working" }
        }
        @for note in notes { div class="muted" { (note) } }
    }
}

fn length(time: TimeDelta) -> String {
    match time.num_minutes() {
        m @ ..120 => ui::plural(m, "minute", "minutes"),
        m @ 120..2880 => ui::plural(m / 60, "hour", "hours"),
        m => ui::plural(m / 1440, "day", "days"),
    }
}

/// Active devices of one group, by what they still lack.
#[derive(Clone, Copy)]
pub struct Progress {
    pub group: Group,
    pub devices: i64,
    pub updated: i64,
    pub failed: i64,
    /// Installed in a way that cannot update itself.
    pub by_hand: i64,
}

impl Progress {
    pub fn waiting(&self) -> i64 {
        self.devices - self.updated - self.by_hand
    }
}

pub async fn progress(app: &App) -> Result<[Progress; 3], Fail> {
    let rows: Vec<(String, Json<AgentHealth>)> = sqlx::query_as(
        "SELECT stage, health FROM devices WHERE status = 'active' AND health <> '{}'",
    )
    .fetch_all(&app.db)
    .await?;
    let mut all = Group::ALL.map(|group| Progress {
        group,
        devices: 0,
        updated: 0,
        failed: 0,
        by_hand: 0,
    });
    for (stage, health) in rows {
        let group = Group::parse(&stage).unwrap_or_default();
        let row = &mut all[group as usize];
        row.devices += 1;
        match app.releases.lacking(&health) {
            Some(lacking) => {
                let id = &lacking.signed.release.id;
                let failed = health.failed_update.as_ref();
                row.failed += i64::from(failed.is_some_and(|f| f.release == *id));
            }
            None if health.updates_as.is_empty() && health.agent_version != releases::VERSION => {
                row.by_hand += 1;
            }
            None => row.updated += 1,
        }
    }
    Ok(all)
}

/// One step after another, each with its own button.
fn rollout(all: &[Progress; 3], reached: Option<Group>) -> Markup {
    let total: i64 = all.iter().map(|p| p.devices).sum();
    let updated: i64 = all.iter().map(|p| p.updated).sum();
    let by_hand: i64 = all.iter().map(|p| p.by_hand).sum();
    if all.iter().all(|p| p.waiting() == 0) && by_hand == 0 {
        return html! {};
    }
    html! {
        section {
            h2 { "Agent " (releases::VERSION) }
            p {
                (ui::number(updated)) " of " (ui::plural(total, "device has", "devices have")) " it. "
                "Devices update themselves once you let the update through to their group, and go back to the version before if the new one does not work."
            }
            table class="rows" {
                thead { tr { th { "Group" } th class="num" { "Devices" } th class="num" { "Updated" } th class="num" { "Failed" } th { "Update" } } }
                tbody {
                    @for p in all {
                        tr {
                            td { (group_name(p.group)) }
                            td class="num" { (ui::number(p.devices)) }
                            td class="num" { (ui::number(p.updated)) }
                            td class="num" { (ui::number(p.failed)) }
                            td {
                                @if reached.is_some_and(|r| p.group <= r) { "Let through" }
                                @else {
                                    form method="post" action="/devices/rollout" {
                                        button name="to" value=(p.group.as_str()) {
                                            @match p.group {
                                                Group::Pilot => "Update the pilot group",
                                                Group::Early => "Update up to the early group",
                                                Group::Everyone => "Update all devices",
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            @if by_hand > 0 {
                p class="muted" { (ui::plural(by_hand, "device has", "devices have")) " an older agent that cannot update itself. Run a new install command there once; its settings stay." }
            }
            @if reached.is_some() {
                form method="post" action="/devices/rollout" { button name="to" value="none" { "Hold the update back" } }
            }
        }
    }
}

pub async fn devices(
    State(app): State<Arc<App>>,
    s: Session,
    Query(q): Query<DeviceQuery>,
) -> Page {
    s.need(Area::Devices)?;
    let search = q.q.as_deref().unwrap_or("").trim();
    let mut rows: Vec<Device> = sqlx::query_as(
        "SELECT id, hostname, os, status, stage, agent_version, policy_version, health, last_stop,
                enrolled_at, last_seen_at
         FROM devices WHERE $1 = '' OR hostname ILIKE '%' || $1 || '%' OR id = $1 OR os ILIKE '%' || $1 || '%' OR stage = lower($1)
         ORDER BY status, last_seen_at ASC NULLS FIRST, id LIMIT $2",
    )
    .bind(search)
    .bind(PAGE as i64 + 1)
    .fetch_all(&app.db)
    .await?;
    let more = rows.len() > PAGE;
    rows.truncate(PAGE);
    let none = rows.is_empty() && search.is_empty();
    let reached = releases::reached(&app).await?;
    let progress = progress(&app).await?;
    Ok(ui::page(
        &s,
        "/devices",
        "Devices",
        PSEUDONYMS,
        html! {
            (ui::notice(q.done.as_deref()))
            details class="gate" open[none] {
                summary { "Add devices" }
                form method="post" action="/devices" class="stack" {
                    p { "Creates a command that installs the agent on Linux or Windows. The same command works for as many devices as you allow." }
                    (ui::field("What it is for", html! { input name="label" required maxlength="80" placeholder="Finance laptops, January" autocomplete="off"; }))
                    div class="inline" {
                        (ui::field("Number of devices", html! { input name="uses" type="number" min="1" max="5000" value="1" required; }))
                        (ui::field("Valid for days", html! { input name="days" type="number" min="1" max="30" value="7" required; }))
                        (ui::select("Group", "group", "", "everyone", &GROUPS))
                    }
                    button class="primary" { "Create install command" }
                }
            }
            (rollout(&progress, reached))
            @if none {
                (ui::empty("No devices enrolled", "Create an install command above and run it on a managed device."))
            } @else {
                section {
                    h2 { "All devices" }
                    form method="get" action="/devices" role="search" class="toolbar" {
                        input type="search" name="q" value=(search) aria-label="Name, system or group" placeholder="Name, system or group" data-search;
                    }
                    @if rows.is_empty() {
                        (ui::empty("No device matches", "Search by name, system, group or id."))
                        p { a href="/devices" { "Clear the search" } }
                    } @else {
                        table class="rows" {
                            caption { "Longest silent first" }
                            thead { tr { th { span class="sr" { "Select" } } th { "Device" } th { "Group" } th { "Agent" } th { "State" } th { "Last seen" } th { "Change" } } }
                            tbody { @for d in &rows { (row(&app, d, reached)) } }
                        }
                        form id="move" method="post" action="/devices/group" class="inline" {
                            (ui::select("Move the selected devices to", "group", "", "pilot", &GROUPS))
                            button { "Move" }
                        }
                        p class="muted" { "Pilot devices get changes first, then the early group, then everyone else. How far recording and blocking reach is set in the collection policy." }
                    }
                }
                @if more { p class="muted" { "Showing the first " (PAGE) ". Search to find others." } }
            }
        },
    ))
}

fn row(app: &App, d: &Device, reached: Option<Group>) -> Markup {
    let health: AgentHealth = serde_json::from_value(d.health.0.clone()).unwrap_or_default();
    let active = d.status == "active";
    html! {
        tr {
            td { @if active { input type="checkbox" name="id" value=(d.id) form="move" aria-label={ "Select " (d.hostname) }; } }
            td { (d.hostname) div class="muted" { (d.os) ", " code { (d.id) } } }
            td class="whole" { (group_name(Group::parse(&d.stage).unwrap_or_default())) }
            td { (d.agent_version) }
            td { (state_of(app, d, &health, reached)) }
            td class="whole" { @match d.last_seen_at { Some(t) => (ui::ago(t)), None => "Never" } }
            td {
                @if active {
                    details class="gate" {
                        summary class="whole" { "Revoke" }
                        form method="post" action={ "/devices/" (d.id) "/revoke" } {
                            p { (d.hostname) " will stop recording and must enroll again to resume." }
                            button class="danger" { "Revoke this device" }
                        }
                    }
                }
            }
        }
    }
}

#[derive(Deserialize)]
pub struct Rollout {
    to: String,
}

pub async fn let_through(State(app): State<Arc<App>>, s: Session, Form(f): Form<Rollout>) -> Done {
    s.need(Area::Devices)?;
    let to = match f.to.as_str() {
        "none" => None,
        group => Some(Group::parse(group).ok_or(Fail::NotFound)?),
    };
    releases::let_through(&app, &s.email, to)
        .await
        .map_err(invalid)?;
    let done = if to.is_some() { "rollout" } else { "held" };
    Ok(Redirect::to(&format!("/devices?done={done}")))
}

/// Takes `id` once for every selected device.
pub async fn move_devices(
    State(app): State<Arc<App>>,
    s: Session,
    Form(f): Form<Vec<(String, String)>>,
) -> Done {
    s.need(Area::Devices)?;
    let group = f.iter().find(|(name, _)| name == "group");
    let group = group
        .and_then(|(_, value)| Group::parse(value))
        .ok_or(Fail::NotFound)?;
    let chosen = f.iter().filter(|(name, _)| name == "id");
    let chosen: Vec<&str> = chosen.map(|(_, id)| id.as_str()).collect();
    if chosen.is_empty() {
        return Err(invalid("select at least one device first"));
    }
    let mut tx = app.db.begin().await?;
    let moved: Vec<String> = sqlx::query_scalar(
        "UPDATE devices SET stage = $1 WHERE id = ANY($2) AND stage <> $1 RETURNING id",
    )
    .bind(group.as_str())
    .bind(&chosen)
    .fetch_all(&mut *tx)
    .await?;
    if !moved.is_empty() {
        audit::record(
            &mut tx,
            &app.keys,
            audit::Action {
                actor: &s.email,
                action: "device.group",
                target: &ui::plural(moved.len() as i64, "device", "devices"),
                reason: None,
                detail: json!({ "group": group, "devices": moved }),
            },
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Redirect::to("/devices?done=moved"))
}

#[derive(Deserialize)]
pub struct NewDevices {
    label: String,
    uses: i32,
    days: i32,
    #[serde(default)]
    group: String,
}

pub async fn add_devices(
    State(app): State<Arc<App>>,
    s: Session,
    Form(f): Form<NewDevices>,
) -> Page {
    s.need(Area::Devices)?;
    let group = Group::parse(&f.group).unwrap_or_default();
    let token = auth::create_enroll_token(&app, &s.email, &f.label, f.uses, f.days, group)
        .await
        .map_err(invalid)?;
    let mut ways = Vec::new();
    for platform in Platform::ALL {
        ways.push((
            platform,
            platform.available(&app),
            platform.command(&app, &token)?,
        ));
    }
    Ok(ui::page(
        &s,
        "/devices",
        "Install the agent",
        PSEUDONYMS,
        html! {
            p { "Works for " (ui::plural(f.uses.into(), "device", "devices")) " within " (ui::plural(f.days.into(), "day", "days")) ". Copy it now: it cannot be shown again. Anyone who has it can add a device." }
            @for (platform, available, command) in &ways {
                section {
                    h2 { (platform.label()) }
                    @if *available {
                        p { @match platform {
                            Platform::Linux => "Run in a terminal, on a 64-bit system with systemd:",
                            Platform::Windows => "Run in PowerShell as administrator, on Windows 10 or later:",
                        } }
                        div class="copy" { pre { (command) } button type="button" data-copy { "Copy" } }
                        form method="post" action="/devices/package" data-again {
                            input type="hidden" name="token" value=(token);
                            input type="hidden" name="platform" value=(platform.archive());
                            button { "Download the package" }
                            span class="muted" { " for Intune, Ansible or another deployment tool" }
                        }
                    } @else {
                        p class="muted" { "This server has no agent for " (platform.label()) ". Put it at " code { (platform.file(&app.config.agent_dir).display()) } "." }
                    }
                }
            }
            section {
                h2 { "Afterwards" }
                p { "The device appears in the list within a minute. Open browsers need a restart before they are recorded." }
                p { a href="/devices" { "Back to devices" } }
            }
        },
    ))
}

#[derive(Deserialize)]
pub struct Package {
    token: String,
    platform: String,
}

pub async fn package(
    State(app): State<Arc<App>>,
    s: Session,
    Form(f): Form<Package>,
) -> Result<Response, Fail> {
    s.need(Area::Devices)?;
    let platform = Platform::ALL
        .into_iter()
        .find(|p| p.archive() == f.platform)
        .ok_or(Fail::NotFound)?;
    if !bundle::token_valid(&app, &f.token).await? {
        return Err(invalid("this command has expired. Create a new one"));
    }
    let data =
        tokio::task::spawn_blocking(move || bundle::build(&app, platform, &f.token)).await??;
    let name = format!(
        "attachment; filename=\"saiph-agent-{}\"",
        platform.archive()
    );
    let headers = [
        (header::CONTENT_TYPE, "application/octet-stream".to_owned()),
        (header::CONTENT_DISPOSITION, name),
    ];
    Ok((headers, data).into_response())
}

pub async fn revoke(State(app): State<Arc<App>>, s: Session, Path(id): Path<String>) -> Done {
    s.need(Area::Devices)?;
    let mut tx = app.db.begin().await?;
    let changed =
        sqlx::query("UPDATE devices SET status = 'revoked' WHERE id = $1 AND status = 'active'")
            .bind(&id)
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
            action: "device.revoke",
            target: &id,
            reason: None,
            detail: json!({}),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/devices?done=revoked"))
}
