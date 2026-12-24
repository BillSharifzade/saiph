//! Figures to take away, and where alerts and summaries are sent.

use super::{Done, Fail, Page, invalid, overview::smallest_group, ui};
use crate::{
    App,
    auth::{Area, Session},
    notify,
};
use axum::{
    Form,
    extract::{Query, State},
    http::header,
    response::{IntoResponse, Redirect, Response},
};
use chrono::{DateTime, Datelike, Days, Months, NaiveDate, Utc};
use maud::html;
use serde::Deserialize;
use std::sync::Arc;

#[derive(Deserialize)]
pub struct ReportQuery {
    #[serde(default)]
    period: String,
    done: Option<String>,
}

/// The period's first day, and the day after its last.
fn period(code: &str, today: NaiveDate) -> Option<(NaiveDate, NaiveDate)> {
    let monday = today - Days::new(u64::from(today.weekday().num_days_from_monday()));
    let first = today.with_day(1)?;
    let tomorrow = today + Days::new(1);
    Some(match code {
        "this-week" => (monday, tomorrow),
        "last-month" => (first - Months::new(1), first),
        "this-month" => (first, tomorrow),
        _ => (monday - Days::new(7), monday),
    })
}

pub async fn reports(
    State(app): State<Arc<App>>,
    s: Session,
    Query(q): Query<ReportQuery>,
) -> Page {
    s.need(Area::Overview)?;
    let (from, until) = period(&q.period, Utc::now().date_naive()).ok_or(Fail::NotFound)?;
    let summary = notify::summary(&app, from, until).await?;
    let manage = s.role.may(Area::Policy);
    let to = if manage {
        notify::settings(&app, &mut *app.db.acquire().await?).await?
    } else {
        notify::Settings::default()
    };
    let level = to.alert_severity.map_or("".into(), |n| n.to_string());
    type Sent = (
        String,
        String,
        DateTime<Utc>,
        Option<DateTime<Utc>>,
        i32,
        Option<String>,
    );
    let sent: Vec<Sent> = if manage {
        sqlx::query_as(
            "SELECT subject, channel, created_at, sent_at, attempts, error FROM outbox ORDER BY id DESC LIMIT 15",
        )
        .fetch_all(&app.db)
        .await?
    } else {
        vec![]
    };
    Ok(ui::page(
        &s,
        "/reports",
        "Reports",
        "Totals only. Nobody is named.",
        html! {
            (ui::notice(q.done.as_deref()))
            section {
                h2 { "Summary" }
                nav class="chips" aria-label="Period" {
                    @for (code, label) in [("last-week", "Last week"), ("this-week", "This week"), ("last-month", "Last month"), ("this-month", "This month")] {
                        a href={ "/reports?period=" (code) } aria-current=[(code == q.period || (q.period.is_empty() && code == "last-week")).then_some("true")] { (label) }
                    }
                }
                @match &summary {
                    Some((_, body)) => pre class="report" { (body) },
                    None => (ui::empty("Nothing was recorded in this period", "Choose another one.")),
                }
            }
            section {
                h2 { "Figures for a spreadsheet" }
                p { "One line per day, team, service, topic and place of use. These totals stay after single records are deleted." }
                p { a href="/reports/usage.csv" download { "Download usage.csv" } }
            }
            @if manage {
                section {
                    h2 { "Send automatically" }
                    p { "Messages name pseudonyms and kinds of data, never people or text." }
                    form method="post" action="/reports" class="stack" {
                        (ui::field_with_help("Webhook", "The incoming webhook of Slack, Mattermost, Google Chat or another tool that accepts {\"text\": …}.", html! {
                            input name="webhook" type="url" value=(to.webhook.as_deref().unwrap_or("")) autocomplete="off" placeholder="https://hooks.example.com/…";
                        }))
                        @if app.config.smtp.is_some() || !to.emails.is_empty() {
                            (ui::field_with_help("Email", "Addresses separated by commas.", html! { input name="emails" value=(to.emails.join(", ")) autocomplete="off"; }))
                        } @else { p class="muted" { "To send email too, add a mail server to the server's configuration." } }
                        (ui::select("Send alerts at once", "alert_severity", &level, "", &[("", "Never"), ("3", "Critical only"), ("2", "High and critical")]))
                        label class="check" { input type="checkbox" name="weekly" value="1" checked[to.weekly]; span { "A summary every Monday" } }
                        label class="check" { input type="checkbox" name="monthly" value="1" checked[to.monthly]; span { "A summary on the first of each month" } }
                        button class="primary" { "Save" }
                    }
                    form method="post" action="/reports/test" { button { "Send a test message" } }
                }
                @if !sent.is_empty() {
                    section {
                        h2 { "Latest messages" }
                        table class="rows" {
                            thead { tr { th { "Message" } th { "By" } th { "Created" } th { "Delivered" } } }
                            tbody { @for (subject, channel, created, sent, attempts, error) in &sent { tr {
                                td { (subject) } td { (ui::sentence(channel)) } td { (ui::ago(*created)) }
                                td { @match (sent, error) {
                                    (Some(at), _) => (ui::ago(*at)),
                                    (None, Some(e)) => { span class="attention" { "Not yet, tried " (ui::plural((*attempts).into(), "time", "times")) } div class="muted" { (e) } }
                                    (None, None) => "Waiting",
                                } }
                            } } }
                        }
                    }
                }
            }
        },
    ))
}

#[derive(Deserialize)]
pub struct Delivery {
    #[serde(default)]
    webhook: String,
    #[serde(default)]
    emails: String,
    #[serde(default)]
    alert_severity: String,
    weekly: Option<String>,
    monthly: Option<String>,
}

pub async fn save(State(app): State<Arc<App>>, s: Session, Form(f): Form<Delivery>) -> Done {
    s.need(Area::Policy)?;
    let split = f.emails.split([',', ';', '\n']).map(str::trim);
    let new = notify::Settings {
        webhook: Some(f.webhook.trim().to_owned()).filter(|w| !w.is_empty()),
        emails: split.filter(|e| !e.is_empty()).map(str::to_owned).collect(),
        alert_severity: f
            .alert_severity
            .parse()
            .ok()
            .filter(|n| (0..=3).contains(n)),
        weekly: f.weekly.is_some(),
        monthly: f.monthly.is_some(),
    };
    notify::save(&app, &s.email, &new).await.map_err(invalid)?;
    Ok(Redirect::to("/reports?done=notify"))
}

pub async fn test(State(app): State<Arc<App>>, s: Session) -> Done {
    s.need(Area::Policy)?;
    notify::test(&app).await.map_err(invalid)?;
    Ok(Redirect::to("/reports?done=test"))
}

/// A cell that begins like a formula would run in a spreadsheet.
fn cell(text: &str) -> String {
    if text.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{text}")
    } else {
        text.to_owned()
    }
}

pub async fn usage_csv(State(app): State<Arc<App>>, s: Session) -> Result<Response, Fail> {
    s.need(Area::Overview)?;
    // Small teams would point at people, unless this role sees people anyway.
    let min = smallest_group(&app, &s);
    let rows: Vec<(NaiveDate, String, String, String, String, i64)> = sqlx::query_as(
        "SELECT day, CASE WHEN u.team_id = 0 THEN 'No team' WHEN n.members >= $1 THEN t.name ELSE 'Small teams' END,
                service, channel, topic, sum(interactions)::bigint
         FROM usage_daily u LEFT JOIN teams t ON t.id = u.team_id
         LEFT JOIN (SELECT team_id, count(*) AS members FROM people GROUP BY 1) n ON n.team_id = u.team_id
         GROUP BY 1, 2, 3, 4, 5 ORDER BY 1 DESC, 2, 3, 4, 5",
    )
    .bind(min)
    .fetch_all(&app.db)
    .await?;
    let mut out = csv::Writer::from_writer(vec![]);
    out.write_record(["day", "team", "service", "place", "topic", "interactions"])?;
    for (day, team, service, channel, topic, n) in rows {
        out.write_record([
            day.to_string(),
            cell(&team),
            cell(&super::activity::service_name(&app, &service)),
            ui::channel(&channel).to_owned(),
            ui::topic(&topic),
            n.to_string(),
        ])?;
    }
    let headers = [
        (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
        (
            header::CONTENT_DISPOSITION,
            "attachment; filename=\"usage.csv\"",
        ),
    ];
    Ok((headers, out.into_inner()?).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn periods_cover_whole_weeks_and_months() {
        let d = |s: &str| s.parse::<NaiveDate>().unwrap();
        // A Thursday.
        let today = d("2026-12-24");
        assert_eq!(period("", today), Some((d("2026-12-14"), d("2026-12-21"))));
        assert_eq!(
            period("this-week", today),
            Some((d("2026-12-21"), d("2026-12-25")))
        );
        assert_eq!(
            period("last-month", today),
            Some((d("2026-11-01"), d("2026-12-01")))
        );
        assert_eq!(cell("=SUM(A1)"), "'=SUM(A1)");
    }
}
