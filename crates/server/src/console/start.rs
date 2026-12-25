//! What an administrator should do next: finishing setup, then whatever
//! needs attention.

use super::{Fail, ui};
use crate::App;
use maud::{Markup, html};
use saiph_core::catalog::Status;
use sqlx::FromRow;

#[derive(FromRow)]
struct State {
    devices: i64,
    silent: i64,
    people: i64,
    unmatched: i64,
    alerts: i64,
    severe: i64,
    flags: i64,
    unread: i64,
    undelivered: i64,
    stopped: i64,
}

pub async fn panel(app: &App) -> Result<Markup, Fail> {
    let s: State = sqlx::query_as(
        "SELECT (SELECT count(*) FROM devices WHERE status = 'active') AS devices,
                (SELECT count(*) FROM devices WHERE status = 'active'
                    AND coalesce(last_seen_at, enrolled_at) < now() - interval '1 day') AS silent,
                (SELECT count(*) FROM people WHERE email IS NOT NULL) AS people,
                (SELECT count(*) FROM accounts a JOIN people p ON p.id = a.person_id WHERE p.email IS NULL) AS unmatched,
                (SELECT count(*) FROM alerts WHERE status = 'open') AS alerts,
                (SELECT count(*) FROM alerts WHERE status = 'open' AND severity = 3) AS severe,
                (SELECT count(*) FROM audit_log WHERE action = 'oversight.flag' AND at > now() - interval '7 days') AS flags,
                (SELECT count(*) FROM (SELECT FROM interactions WHERE kind = 'chat' AND NOT blocked AND occurred_at >= now() - interval '1 day'
                    GROUP BY service HAVING count(*) >= 5 AND 5 * count(*) FILTER (WHERE parse = 'failed') >= count(*)) x) AS unread,
                (SELECT count(*) FROM outbox WHERE sent_at IS NULL AND attempts >= 3) AS undelivered,
                (SELECT count(*) FROM devices WHERE status = 'active'
                    AND (last_stop->>'until')::timestamptz > now() - interval '7 days') AS stopped",
    )
    .fetch_one(&app.db)
    .await?;
    let progress = super::devices::progress(app).await?;
    let reached = crate::releases::reached(app).await?;
    let beyond = progress
        .iter()
        .filter(|p| reached.is_none_or(|r| p.group > r));
    let waiting: i64 = beyond.map(|p| p.waiting()).sum();
    let failed: i64 = progress.iter().map(|p| p.failed).sum();
    let current = app.governance.current();
    let settings = &current.policy.settings;
    let approved = current
        .policy
        .catalog
        .services
        .iter()
        .any(|x| x.sanctioned && x.status != Status::Disabled);

    let steps = [
        (
            settings.capture_enabled,
            "/policy",
            "Turn recording on",
            "Enter the notice employees were given and the impact assessment. Until then nothing is recorded.",
        ),
        (
            s.devices > 0,
            "/devices",
            "Add a device",
            "One command installs the agent on Linux or Windows.",
        ),
        (
            approved,
            "/services",
            "Approve the services your company allows",
            "Use of any other AI service then shows up as not approved.",
        ),
        (
            s.people > 0,
            "/people",
            "Import people",
            "Gives usage a name and a team. Paste a list of email, name and team.",
        ),
    ];
    let attention = [
        (
            s.alerts,
            "/alerts",
            match s.severe {
                0 => ui::plural(s.alerts, "open alert", "open alerts"),
                n => format!(
                    "{}, {} critical",
                    ui::plural(s.alerts, "open alert", "open alerts"),
                    ui::number(n)
                ),
            },
        ),
        (
            s.silent,
            "/devices",
            format!(
                "{} for more than a day",
                ui::plural(s.silent, "device silent", "devices silent")
            ),
        ),
        (
            s.stopped,
            "/devices",
            format!(
                "{} this week",
                ui::plural(s.stopped, "agent was stopped", "agents were stopped")
            ),
        ),
        (
            failed,
            "/devices",
            ui::plural(
                failed,
                "device could not be updated",
                "devices could not be updated",
            ),
        ),
        (
            waiting,
            "/devices",
            format!(
                "Agent {} is ready for {}",
                crate::releases::VERSION,
                ui::plural(waiting, "device", "devices")
            ),
        ),
        (
            s.unmatched,
            "/people",
            ui::plural(
                s.unmatched,
                "account not matched to a person",
                "accounts not matched to a person",
            ),
        ),
        (
            s.unread,
            "/services",
            ui::plural(
                s.unread,
                "service can no longer be read correctly",
                "services can no longer be read correctly",
            ),
        ),
        (
            s.flags,
            "/audit?only=flags",
            ui::plural(
                s.flags,
                "unusual access pattern this week",
                "unusual access patterns this week",
            ),
        ),
        (
            s.undelivered,
            "/reports",
            ui::plural(
                s.undelivered,
                "message could not be delivered",
                "messages could not be delivered",
            ),
        ),
    ];
    let next = steps.iter().position(|step| !step.0);
    Ok(html! {
        @if let Some(next) = next {
            section class="setup" {
                h2 { "Finish setting up" }
                ol {
                    @for (i, (done, href, title, text)) in steps.iter().enumerate() {
                        li class=[done.then_some("done")] {
                            @if *done { span { (title) } span class="muted" { "Done" } }
                            @else { a href=(href) class=[(i == next).then_some("primary")] { (title) } p { (text) } }
                        }
                    }
                }
            }
        }
        @if attention.iter().any(|a| a.0 > 0) {
            section class="attention-list" {
                h2 { "Needs attention" }
                ul { @for (n, href, text) in &attention { @if *n > 0 { li { a href=(href) { (text) } } } } }
            }
        }
    })
}
