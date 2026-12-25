//! Sends alerts and summaries by webhook and email.
//!
//! Messages carry pseudonyms and kinds of data, never names or text: a chat
//! channel or a mailbox has none of the console's protections.

use crate::{
    App, audit,
    config::Security,
    console::ui::{number, topic as topic_name},
};
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Datelike, Days, Months, NaiveDate, Utc};
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::{Mailbox, header::ContentType},
    transport::smtp::authentication::Credentials,
};
use saiph_core::classify::Classification;
use serde_json::json;
use sqlx::{FromRow, PgConnection};
use std::{fmt::Write, sync::Arc, time::Duration};

/// Roughly a day of retries with growing pauses.
const MAX_ATTEMPTS: i32 = 12;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
    pub webhook: Option<String>,
    pub emails: Vec<String>,
    pub alert_severity: Option<i16>,
    pub weekly: bool,
    pub monthly: bool,
}

#[derive(FromRow)]
struct Row {
    webhook: Option<Vec<u8>>,
    emails: Vec<String>,
    alert_severity: Option<i16>,
    weekly: bool,
    monthly: bool,
}

pub async fn settings(app: &App, db: &mut PgConnection) -> Result<Settings> {
    let row: Row = sqlx::query_as(
        "SELECT webhook, emails, alert_severity, weekly, monthly FROM notify_settings",
    )
    .fetch_one(db)
    .await?;
    let webhook = match row.webhook {
        Some(sealed) => Some(String::from_utf8(
            app.keys.queue.open(b"webhook", &sealed)?,
        )?),
        None => None,
    };
    Ok(Settings {
        webhook,
        emails: row.emails,
        alert_severity: row.alert_severity,
        weekly: row.weekly,
        monthly: row.monthly,
    })
}

pub async fn save(app: &App, actor: &str, new: &Settings) -> Result<()> {
    if let Some(url) = &new.webhook {
        let url = url::Url::parse(url).context("the webhook address is not valid")?;
        ensure!(
            matches!(url.scheme(), "https" | "http"),
            "the webhook address must start with https://"
        );
    }
    for email in &new.emails {
        ensure!(
            email.parse::<Mailbox>().is_ok(),
            "{email} is not an email address"
        );
    }
    ensure!(
        new.emails.is_empty() || app.config.smtp.is_some(),
        "email needs a mail server: add [smtp] to the server's configuration first"
    );
    let mut tx = app.db.begin().await?;
    let webhook = new.webhook.as_deref();
    sqlx::query(
        "UPDATE notify_settings SET webhook = $1, emails = $2, alert_severity = $3, weekly = $4, monthly = $5",
    )
    .bind(webhook.map(|u| app.keys.queue.seal(b"webhook", u.as_bytes())))
    .bind(&new.emails)
    .bind(new.alert_severity)
    .bind(new.weekly)
    .bind(new.monthly)
    .execute(&mut *tx)
    .await?;
    audit::record(
        &mut tx,
        &app.keys,
        audit::Action {
            actor,
            action: "notify.change",
            target: "alerts and summaries",
            reason: None,
            detail: json!({
                "webhook": webhook.is_some(), "emails": new.emails, "alert_severity": new.alert_severity,
                "weekly": new.weekly, "monthly": new.monthly,
            }),
        },
    )
    .await?;
    Ok(tx.commit().await?)
}

/// Puts a message in the outbox, once for each way it is to be sent.
async fn queue(
    db: &mut PgConnection,
    to: &Settings,
    name: Option<&str>,
    subject: &str,
    body: &str,
) -> Result<()> {
    let ways = [
        ("webhook", to.webhook.is_some()),
        ("email", !to.emails.is_empty()),
    ];
    for (channel, _) in ways.iter().filter(|w| w.1) {
        sqlx::query(
            "INSERT INTO outbox (name, subject, body, channel) VALUES ($1, $2, $3, $4)
             ON CONFLICT (name) DO NOTHING",
        )
        .bind(name.map(|n| format!("{n}:{channel}")))
        .bind(subject)
        .bind(body)
        .bind(channel)
        .execute(&mut *db)
        .await?;
    }
    Ok(())
}

fn link(app: &App, path: &str) -> String {
    match &app.config.public_url {
        Some(base) => format!("\n{}{path}", base.trim_end_matches('/')),
        None => String::new(),
    }
}

const LEVELS: [&str; 4] = ["Low", "Medium", "High", "Critical"];

/// Called in the transaction that stores the alert, so neither can be lost.
pub async fn alert(
    app: &App,
    tx: &mut PgConnection,
    id: i64,
    service: &str,
    pseud: &str,
    class: &Classification,
) -> Result<()> {
    let to = settings(app, tx).await?;
    if to
        .alert_severity
        .is_none_or(|least| (class.sensitivity as i16) < least)
    {
        return Ok(());
    }
    let current = app.governance.current();
    let service = current
        .policy
        .catalog
        .service(service)
        .map_or(service, |s| s.name.as_str());
    let data: Vec<String> = class
        .data_categories
        .iter()
        .map(|c| c.replace('_', " "))
        .collect();
    let level = LEVELS[class.sensitivity as usize];
    let subject = format!("{level} alert: {} sent to {service}", data.join(", "));
    let body = format!(
        "{subject}.\nPerson: {pseud} (a pseudonym; the name is in the console).{}",
        link(app, &format!("/alerts/{id}"))
    );
    queue(tx, &to, None, &subject, &body).await
}

pub async fn test(app: &App) -> Result<()> {
    let mut db = app.db.acquire().await?;
    let to = settings(app, &mut db).await?;
    ensure!(
        to.webhook.is_some() || !to.emails.is_empty(),
        "enter a webhook or an email address and save first"
    );
    queue(
        &mut db,
        &to,
        None,
        "Test message from Saiph",
        "This is a test. Alerts and summaries will arrive here.",
    )
    .await
}

pub async fn work(app: Arc<App>) {
    let mut summaries_due = tokio::time::Instant::now();
    loop {
        if summaries_due <= tokio::time::Instant::now() {
            summaries_due += Duration::from_secs(900);
            if let Err(e) = make_summaries(&app, Utc::now()).await {
                tracing::error!("summaries: {e:#}");
            }
        }
        match deliver(&app).await {
            Ok(true) => continue,
            Ok(false) => {}
            Err(e) => tracing::error!("outbox: {e:#}"),
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

#[derive(FromRow)]
struct Outgoing {
    id: i64,
    subject: String,
    body: String,
    channel: String,
    attempts: i32,
}

/// Sends one message. Returns whether there was one.
pub async fn deliver(app: &App) -> Result<bool> {
    let next: Option<Outgoing> = sqlx::query_as(
        "UPDATE outbox SET attempts = attempts + 1,
                ready_at = now() + make_interval(mins => least(power(2, attempts)::int, 240))
         WHERE id = (SELECT id FROM outbox WHERE sent_at IS NULL AND ready_at <= now() AND attempts < $1
                     ORDER BY ready_at LIMIT 1 FOR UPDATE SKIP LOCKED)
         RETURNING id, subject, body, channel, attempts",
    )
    .bind(MAX_ATTEMPTS)
    .fetch_optional(&app.db)
    .await?;
    let Some(m) = next else {
        return Ok(false);
    };
    let to = settings(app, &mut *app.db.acquire().await?).await?;
    let sent = match m.channel.as_str() {
        "webhook" => webhook(app, &to, &m).await,
        _ => email(app, &to, &m).await,
    };
    let error = sent.err().map(|e| {
        tracing::warn!(id = m.id, attempt = m.attempts, "message not sent: {e:#}");
        format!("{e:#}").chars().take(300).collect::<String>()
    });
    sqlx::query(
        "UPDATE outbox SET error = $2, sent_at = CASE WHEN $2::text IS NULL THEN now() END WHERE id = $1",
    )
    .bind(m.id)
    .bind(error)
    .execute(&app.db)
    .await?;
    Ok(true)
}

/// Slack, Mattermost, Google Chat and many others accept `{"text": …}`.
async fn webhook(app: &App, to: &Settings, m: &Outgoing) -> Result<()> {
    let url = to.webhook.as_ref().context("no webhook is set any more")?;
    let answer = app
        .http
        .post(url)
        .json(&json!({ "text": m.body }))
        .send()
        .await
        // The address may hold a token and must not reach the log.
        .map_err(reqwest::Error::without_url)?;
    if !answer.status().is_success() {
        bail!("the webhook answered {}", answer.status());
    }
    Ok(())
}

async fn email(app: &App, to: &Settings, m: &Outgoing) -> Result<()> {
    let smtp = app
        .config
        .smtp
        .as_ref()
        .context("no mail server is configured")?;
    ensure!(!to.emails.is_empty(), "nobody receives email any more");
    let mut transport = match smtp.security {
        Security::Starttls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&smtp.host)?,
        Security::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(&smtp.host)?,
        Security::None => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&smtp.host),
    };
    if let Some(port) = smtp.port {
        transport = transport.port(port);
    }
    if let (Some(user), Some(password)) = (&smtp.user, &smtp.password) {
        transport = transport.credentials(Credentials::new(user.clone(), password.clone()));
    }
    let mut message = Message::builder()
        .from(smtp.from.parse().context("`from` is not an address")?)
        .subject(&m.subject)
        .header(ContentType::TEXT_PLAIN);
    for address in &to.emails {
        message = message.to(address.parse()?);
    }
    let message = message.body(m.body.clone())?;
    transport.build().send(message).await?;
    Ok(())
}

/// Queues the summaries of the last finished week and month. The names make
/// this safe to repeat and to run from several servers.
pub async fn make_summaries(app: &App, now: DateTime<Utc>) -> Result<()> {
    let mut db = app.db.acquire().await?;
    let to = settings(app, &mut db).await?;
    let today = now.date_naive();
    let monday = today - Days::new(u64::from(today.weekday().num_days_from_monday()));
    let first = today.with_day(1).context("every month has a first day")?;
    let mut due = Vec::new();
    if to.weekly {
        due.push(("week", monday - Days::new(7), monday));
    }
    if to.monthly {
        due.push(("month", first - Months::new(1), first));
    }
    for (kind, from, until) in due {
        let name = format!("{kind}:{from}");
        let done: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT FROM outbox WHERE name IN ($1 || ':webhook', $1 || ':email'))",
        )
        .bind(&name)
        .fetch_one(&mut *db)
        .await?;
        if done || (to.webhook.is_none() && to.emails.is_empty()) {
            continue;
        }
        let Some((subject, body)) = summary(app, from, until).await? else {
            continue;
        };
        queue(&mut db, &to, Some(&name), &subject, &body).await?;
    }
    Ok(())
}

pub fn dates(from: NaiveDate, until: NaiveDate) -> String {
    let last = until - Days::new(1);
    if from.month() == last.month() {
        format!("{}–{}", from.day(), last.format("%-d %B %Y"))
    } else {
        format!("{} – {}", from.format("%-d %B"), last.format("%-d %B %Y"))
    }
}

#[derive(FromRow)]
struct Totals {
    people: i64,
    interactions: i64,
    sensitive: i64,
    before: i64,
}

/// Subject and text for `from` up to but not including `until`. `None` when
/// nothing was recorded.
pub async fn summary(
    app: &App,
    from: NaiveDate,
    until: NaiveDate,
) -> Result<Option<(String, String)>> {
    let t: Totals = sqlx::query_as(
        "SELECT count(DISTINCT pseud) FILTER (WHERE at >= $1) AS people, count(*) FILTER (WHERE at >= $1) AS interactions,
                count(*) FILTER (WHERE at >= $1 AND sensitivity >= 2) AS sensitive,
                count(*) FILTER (WHERE at < $1) AS before
         FROM (SELECT *, (occurred_at AT TIME ZONE 'UTC')::date AS at FROM interactions WHERE NOT blocked) i
         WHERE at >= $1 - ($2 - $1) AND at < $2",
    )
    .bind(from)
    .bind(until)
    .fetch_one(&app.db)
    .await?;
    if t.interactions == 0 {
        return Ok(None);
    }
    let top = |column: &'static str| {
        let sql = match column {
            "service" => {
                "SELECT service, count(*) FROM interactions WHERE (occurred_at AT TIME ZONE 'UTC')::date >= $1
                 AND (occurred_at AT TIME ZONE 'UTC')::date < $2 AND NOT blocked GROUP BY 1 ORDER BY 2 DESC LIMIT 5"
            }
            _ => {
                "SELECT topic, count(*) FROM interactions WHERE (occurred_at AT TIME ZONE 'UTC')::date >= $1
                 AND (occurred_at AT TIME ZONE 'UTC')::date < $2 AND NOT blocked AND topic IS NOT NULL AND topic <> 'other'
                 GROUP BY 1 ORDER BY 2 DESC LIMIT 5"
            }
        };
        sqlx::query_as::<_, (String, i64)>(sql)
            .bind(from)
            .bind(until)
            .fetch_all(&app.db)
    };
    let (services, topics) = (top("service").await?, top("topic").await?);
    let (raised, open, silent): (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM alerts WHERE (first_seen_at AT TIME ZONE 'UTC')::date >= $1
                    AND (first_seen_at AT TIME ZONE 'UTC')::date < $2),
                (SELECT count(*) FROM alerts WHERE status = 'open'),
                (SELECT count(*) FROM devices WHERE status = 'active'
                    AND coalesce(last_seen_at, enrolled_at) < now() - interval '1 day')",
    )
    .bind(from)
    .bind(until)
    .fetch_one(&app.db)
    .await?;

    let share = |n: i64| (n * 100 + t.interactions / 2) / t.interactions;
    let current = app.governance.current();
    let mut body = format!("AI use, {}\n\n", dates(from, until));
    writeln!(body, "People using AI: {}", number(t.people))?;
    write!(body, "Interactions: {}", number(t.interactions))?;
    if t.before > 0 {
        match (t.interactions - t.before) * 100 / t.before {
            0 => write!(body, ", as many as in the period before")?,
            change => write!(body, " ({change:+}% on the period before)")?,
        }
    }
    writeln!(
        body,
        "\nWith highly sensitive data: {} ({}%)",
        number(t.sensitive),
        share(t.sensitive)
    )?;
    writeln!(
        body,
        "Alerts: {} new, {} open now",
        number(raised),
        number(open)
    )?;
    if silent > 0 {
        writeln!(body, "Devices silent for more than a day: {silent}")?;
    }
    writeln!(body, "\nServices")?;
    for (id, n) in &services {
        let name = current
            .policy
            .catalog
            .service(id)
            .map_or(id.as_str(), |s| &s.name);
        let note = if crate::pipeline::is_shadow(app, id) {
            ", not approved"
        } else {
            ""
        };
        writeln!(body, "- {name}: {} ({}%){note}", number(*n), share(*n))?;
    }
    if !topics.is_empty() {
        writeln!(body, "\nTopics")?;
        for (topic, n) in &topics {
            writeln!(
                body,
                "- {}: {} ({}%)",
                topic_name(topic),
                number(*n),
                share(*n)
            )?;
        }
    }
    body.push_str(&link(app, "/overview"));
    Ok(Some((format!("AI use, {}", dates(from, until)), body)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn periods_read_naturally() {
        let d = |s: &str| s.parse().unwrap();
        assert_eq!(
            dates(d("2026-12-14"), d("2026-12-21")),
            "14–20 December 2026"
        );
        assert_eq!(
            dates(d("2026-11-30"), d("2026-12-07")),
            "30 November – 6 December 2026"
        );
    }
}
