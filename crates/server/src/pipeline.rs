//! Parse, redact again, classify, attribute, store.

use crate::{App, content::Content, notify};
use anyhow::{Context, Result};
use futures_util::future::BoxFuture;
use saiph_core::{
    catalog::{RequestFormat, Status},
    classify::{self, Classification},
    crypto::{hmac_hex, sha256_hex},
    model::{Envelope, FileMeta, Finding, Parsed, Payload, Severity},
    parse::{Exchange, parse},
    redact,
};
use serde_json::json;
use sqlx::{PgConnection, types::Json};
use std::{sync::Arc, time::Duration};
use uuid::Uuid;

const CLAIM: i64 = 20;
const MAX_ATTEMPTS: i32 = 5;

pub struct ToClassify {
    pub prompt: String,
    pub context: String,
    pub findings: Vec<Finding>,
    pub files: Vec<FileMeta>,
}

/// The seam for a model: self-hosted or an API, chosen by data policy.
/// Text arrives redacted and holds only the new turn.
pub trait Classifier: Send + Sync {
    fn classify<'a>(&'a self, input: &'a ToClassify) -> BoxFuture<'a, Result<Classification>>;
}

/// Runs in-process, so nothing leaves the backend.
pub struct KeywordClassifier;

impl Classifier for KeywordClassifier {
    fn classify<'a>(&'a self, i: &'a ToClassify) -> BoxFuture<'a, Result<Classification>> {
        Box::pin(async move {
            Ok(classify::classify(
                &i.prompt,
                &i.context,
                &i.findings,
                &i.files,
            ))
        })
    }
}

pub async fn work(app: Arc<App>) {
    loop {
        match claim_and_process(&app).await {
            Ok(0) => {
                let _ = tokio::time::timeout(Duration::from_secs(2), app.wake.notified()).await;
            }
            Ok(_) => {}
            Err(e) => {
                tracing::error!("worker: {e:#}");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
}

/// Claims a few events, leaving them queued until each one is stored. If this
/// process dies they become ready again. Returns how many were claimed.
async fn claim_and_process(app: &App) -> Result<usize> {
    let claimed: Vec<(Uuid, String, Vec<u8>, i32)> = sqlx::query_as(
        "UPDATE ingest_queue q SET attempts = attempts + 1, ready_at = now() + interval '2 minutes'
         FROM (SELECT id FROM ingest_queue WHERE ready_at <= now()
               ORDER BY ready_at LIMIT $1 FOR UPDATE SKIP LOCKED) next
         WHERE q.id = next.id RETURNING q.id, q.device_id, q.body, q.attempts",
    )
    .bind(CLAIM)
    .fetch_all(&app.db)
    .await?;
    for (id, device, body, attempts) in &claimed {
        match process(app, *id, device, body).await {
            Ok(()) => {}
            Err(e) if *attempts >= MAX_ATTEMPTS => {
                tracing::error!(%id, "giving up on an event: {e:#}");
                sqlx::query("DELETE FROM ingest_queue WHERE id = $1")
                    .bind(id)
                    .execute(&app.db)
                    .await?;
            }
            Err(e) => tracing::warn!(%id, attempts, "will retry an event: {e:#}"),
        }
    }
    Ok(claimed.len())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParseResult {
    Mapped,
    Heuristic,
    Failed,
    NotNeeded,
}

impl ParseResult {
    fn as_str(self) -> &'static str {
        match self {
            Self::Mapped => "mapped",
            Self::Heuristic => "heuristic",
            Self::Failed => "failed",
            Self::NotNeeded => "none",
        }
    }
}

struct Read {
    kind: &'static str,
    parse: ParseResult,
    parsed: Parsed,
    edge_missed: u32,
}

/// `None` for traffic of an unmapped service that holds no text at all, such
/// as telemetry. For mapped services the same outcome is a drift signal.
fn read(event: &Envelope, spec: Option<&saiph_core::catalog::ParserSpec>) -> Option<Read> {
    let (kind, parse, mut parsed) = match &event.payload {
        Payload::MetadataOnly { .. } => ("metadata", ParseResult::NotNeeded, Parsed::default()),
        Payload::Upload { files } => (
            "upload",
            ParseResult::NotNeeded,
            Parsed {
                files: files.clone(),
                ..Parsed::default()
            },
        ),
        Payload::Parsed(p) => ("chat", ParseResult::Mapped, p.clone()),
        Payload::Raw {
            request, response, ..
        } => {
            let exchange = Exchange {
                path: &event.path,
                request,
                response,
                cut_short: event.truncated,
            };
            match spec.and_then(|s| parse(s, &exchange)) {
                Some(p) => ("chat", ParseResult::Mapped, p),
                None if spec.is_some_and(|s| s.request.format == RequestFormat::Heuristic) => {
                    return None;
                }
                None => ("chat", ParseResult::Failed, Parsed::default()),
            }
        }
    };
    let parse = if parsed.heuristic {
        ParseResult::Heuristic
    } else {
        parse
    };

    // The second pass. Counting before and after shows what the device let
    // through, most often a secret split across stream events.
    let count = |p: &Parsed| -> u32 {
        redact::findings([p.prompt.as_str(), &p.context, &p.response])
            .iter()
            .map(|f| f.count)
            .sum()
    };
    let before = count(&parsed);
    for text in [
        &mut parsed.prompt,
        &mut parsed.context,
        &mut parsed.response,
    ] {
        *text = redact::text(text);
    }
    for name in parsed.files.iter_mut().filter_map(|f| f.name.as_mut()) {
        *name = redact::text(name);
    }
    let edge_missed = count(&parsed).saturating_sub(before);
    Some(Read {
        kind,
        parse,
        parsed,
        edge_missed,
    })
}

async fn process(app: &App, id: Uuid, device: &str, sealed: &[u8]) -> Result<()> {
    let event: Envelope = serde_json::from_slice(&app.keys.queue.open(id.as_bytes(), sealed)?)?;
    let current = app.governance.current();
    let parsers = &current.policy.catalog.parsers;
    let spec = parsers.get(&event.parser).cloned();
    // Regular expressions over megabytes of text would stall other tasks.
    let (event, read) = tokio::task::spawn_blocking(move || {
        let r = read(&event, spec.as_ref());
        (event, r)
    })
    .await
    .context("parsing panicked")?;
    let Some(Read {
        kind,
        parse,
        parsed,
        edge_missed,
    }) = read
    else {
        return done(&mut *app.db.acquire().await?, id).await;
    };

    // Only what was sent counts as a leak; the answer is redacted all the same.
    let input = ToClassify {
        findings: redact::findings([parsed.prompt.as_str(), &parsed.context]),
        prompt: parsed.prompt,
        context: parsed.context,
        files: parsed.files,
    };
    let mut class = app.classifier.classify(&input).await?;
    let ToClassify {
        prompt,
        context,
        mut findings,
        files,
    } = input;
    let names = files.iter().filter_map(|f| f.name.as_deref());
    for (finding, category) in current
        .terms
        .find([prompt.as_str(), &context].into_iter().chain(names))
    {
        class.sensitivity = class.sensitivity.max(finding.severity);
        if !class.data_categories.contains(&category) {
            class.data_categories.push(category);
            class.data_categories.sort_unstable();
        }
        findings.push(finding);
    }
    let content = Content {
        prompt,
        context,
        response: parsed.response,
    };

    // Services without conversation ids are threaded by their first message,
    // which may be a plain "hi", so the device and account are mixed in.
    let conversation = parsed.conversation_id.or_else(|| {
        let key = parsed.thread_key?;
        let whole = format!("{device}\n{}\n{}\n{key}", event.os_user, event.service);
        Some(format!("t_{}", &sha256_hex(whole.as_bytes())[..24]))
    });
    let content_hash = (kind == "chat" && parse != ParseResult::Failed)
        .then(|| sha256_hex(format!("{}\0{}", content.prompt, content.context).as_bytes()));

    let mut tx = app.db.begin().await?;
    let (pseud, team) = attribute(&mut tx, app, device, &event.os_user).await?;

    // Clients repeat a request that failed or timed out.
    let repeated: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM interactions
         WHERE pseud = $1 AND service = $2 AND content_hash = $3
           AND conversation_id IS NOT DISTINCT FROM $4
           AND (http_status NOT BETWEEN 200 AND 299 OR truncated) AND NOT blocked
           AND occurred_at BETWEEN $5 - interval '10 minutes' AND $5)",
    )
    .bind(&pseud)
    .bind(&event.service)
    .bind(&content_hash)
    .bind(&conversation)
    .bind(event.captured_at)
    .fetch_one(&mut *tx)
    .await?;
    if repeated && !event.blocked && !(200..300).contains(&event.status) {
        done(&mut tx, id).await?;
        return Ok(tx.commit().await?);
    }

    let has_text =
        !(content.prompt.is_empty() && content.context.is_empty() && content.response.is_empty());
    let content_ref = if has_text {
        Some(app.content.put(id, event.captured_at, &content).await?)
    } else {
        None
    };
    let removed = json!({
        "mode": "destructive",
        "prompt": redact::removed(&content.prompt),
        "context": redact::removed(&content.context),
        "response": redact::removed(&content.response),
    });
    let chars = |s: &str| s.chars().count() as i32;
    let failed = parse == ParseResult::Failed;
    let classified = kind != "metadata" && !failed;
    let inserted = sqlx::query(
        "INSERT INTO interactions (id, occurred_at, pseud, team_id, device_id, service, model,
             channel, app, kind, parse, conversation_id, http_status, duration_ms, tokens_in,
             tokens_out, prompt_chars, context_chars, response_chars, topic, intent, language,
             sensitivity, data_categories, findings, files, redaction, edge_missed, content_ref,
             content_hash, truncated, blocked)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18,
             $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $31, $32)
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(id)
    .bind(event.captured_at)
    .bind(&pseud)
    .bind(team)
    .bind(device)
    .bind(&event.service)
    .bind(&parsed.model)
    .bind(event.channel.as_str())
    .bind(&event.app)
    .bind(kind)
    .bind(parse.as_str())
    .bind(&conversation)
    .bind(i32::from(event.status))
    .bind(event.duration_ms as i64)
    .bind(parsed.tokens_in.map(|n| n as i64))
    .bind(parsed.tokens_out.map(|n| n as i64))
    .bind(chars(&content.prompt))
    .bind(chars(&content.context))
    .bind(chars(&content.response))
    .bind((classified && kind == "chat").then_some(&class.topic))
    .bind((classified && kind == "chat").then_some(&class.intent))
    .bind((classified && kind == "chat").then_some(&class.language))
    .bind(if classified {
        class.sensitivity as i16
    } else {
        0
    })
    .bind(&class.data_categories)
    .bind(Json(&findings))
    .bind(Json(&files))
    .bind(removed)
    .bind(edge_missed as i32)
    .bind(&content_ref)
    .bind(&content_hash)
    .bind(event.truncated || parsed.truncated)
    .bind(event.blocked)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    // What was stopped did no harm, so nobody has to follow it up.
    if inserted == 1 && !event.blocked && classified && class.sensitivity >= Severity::High {
        raise_alert(
            app,
            &mut tx,
            id,
            &event,
            &pseud,
            conversation.as_deref(),
            &class,
            &findings,
            &files,
        )
        .await?;
    }
    done(&mut tx, id).await?;
    tx.commit().await?;
    Ok(())
}

async fn done(db: &mut PgConnection, id: Uuid) -> Result<()> {
    sqlx::query("DELETE FROM ingest_queue WHERE id = $1")
        .bind(id)
        .execute(db)
        .await?;
    Ok(())
}

/// Resolves an OS account to a pseudonym, creating one on first sight.
async fn attribute(
    tx: &mut PgConnection,
    app: &App,
    device: &str,
    os_user: &str,
) -> Result<(String, Option<i32>)> {
    // Workers may meet the same new account at the same moment.
    let lock = i64::from_str_radix(
        &hmac_hex(b"account", format!("{device}\n{os_user}").as_bytes())[..15],
        16,
    )?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(lock)
        .execute(&mut *tx)
        .await?;
    let known: Option<(String, Option<i32>)> = sqlx::query_as(
        "SELECT p.pseud, p.team_id FROM accounts a JOIN people p ON p.id = a.person_id
         WHERE a.device_id = $1 AND a.os_user = $2",
    )
    .bind(device)
    .bind(os_user)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(found) = known {
        return Ok(found);
    }

    // `CORP\a.karimov` belongs to a.karimov@…, if exactly one person fits.
    let login = os_user
        .rsplit('\\')
        .next()
        .unwrap_or(os_user)
        .to_lowercase();
    let mut fitting: Vec<(Uuid, String, Option<i32>)> = sqlx::query_as(
        "SELECT id, pseud, team_id FROM people WHERE split_part(lower(email), '@', 1) = $1 LIMIT 2",
    )
    .bind(&login)
    .fetch_all(&mut *tx)
    .await?;
    let (person, pseud, team) = if fitting.len() == 1 {
        fitting.remove(0)
    } else {
        let person = Uuid::now_v7();
        let pseud = app.keys.pseudonym(person);
        sqlx::query("INSERT INTO people (id, pseud) VALUES ($1, $2)")
            .bind(person)
            .bind(&pseud)
            .execute(&mut *tx)
            .await?;
        (person, pseud, None)
    };
    sqlx::query("INSERT INTO accounts (device_id, os_user, person_id) VALUES ($1, $2, $3)")
        .bind(device)
        .bind(os_user)
        .bind(person)
        .execute(&mut *tx)
        .await?;
    Ok((pseud, team))
}

/// One alert per conversation and kind of data. Repeats raise its count, so a
/// long thread about one contract is one item of work, not forty.
#[allow(clippy::too_many_arguments)]
async fn raise_alert(
    app: &App,
    tx: &mut PgConnection,
    id: Uuid,
    event: &Envelope,
    pseud: &str,
    conversation: Option<&str>,
    class: &Classification,
    findings: &[Finding],
    files: &[FileMeta],
) -> Result<()> {
    let mut rules: Vec<&str> = findings
        .iter()
        .chain(files.iter().flat_map(|f| &f.findings))
        .filter(|f| f.severity > Severity::Low)
        .map(|f| f.rule.as_str())
        .collect();
    rules.sort_unstable();
    rules.dedup();
    let merged = sqlx::query(
        "UPDATE alerts SET occurrences = occurrences + 1, last_seen_at = greatest(last_seen_at, $1),
                severity = greatest(severity, $2)
         WHERE conversation_id = $3 AND pseud = $4 AND categories = $5
           AND status IN ('open', 'investigating')",
    )
    .bind(event.captured_at)
    .bind(class.sensitivity as i16)
    .bind(conversation)
    .bind(pseud)
    .bind(&class.data_categories)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if merged == 0 {
        let alert: i64 = sqlx::query_scalar(
            "INSERT INTO alerts (interaction_id, conversation_id, pseud, service, severity,
                                 categories, rules, first_seen_at, last_seen_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8) RETURNING id",
        )
        .bind(id)
        .bind(conversation)
        .bind(pseud)
        .bind(&event.service)
        .bind(class.sensitivity as i16)
        .bind(&class.data_categories)
        .bind(rules)
        .bind(event.captured_at)
        .fetch_one(&mut *tx)
        .await?;
        notify::alert(app, tx, alert, &event.service, pseud, class).await?;
    }
    Ok(())
}

/// Whether a catalogued service is approved, for wherever that matters.
pub fn is_shadow(app: &App, service: &str) -> bool {
    let current = app.governance.current();
    let known = current.policy.catalog.service(service);
    known.is_none_or(|s| !s.sanctioned || s.status == Status::Provisional)
}
