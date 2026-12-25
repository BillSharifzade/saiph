//! What individual people did: conversations, their text, and one person's
//! page.
//!
//! Without open access these pages show pseudonyms and figures. A stated
//! reason opens names and text for an hour, and from then on every view is
//! logged with that reason before anything is shown.

use super::{Done, Fail, Page, overview, ui};
use crate::{
    App, audit,
    auth::{self, Area, Session},
    content::Content,
};
use axum::{
    Form,
    extract::{Path, Query, State},
    http::header,
    response::{IntoResponse, Redirect, Response},
};
use chrono::{DateTime, Utc};
use futures_util::{StreamExt, stream};
use maud::{Markup, html};
use saiph_core::model::{FileMeta, Finding};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{FromRow, types::Json};
use std::{collections::HashMap, sync::Arc};
use uuid::Uuid;

/// Reading more than this in a day is brought to the auditor's attention.
const MANY_READS: i64 = 50;
const MANY_READS_ONE_PERSON: i64 = 20;
const PAGE: usize = 50;
/// Text is encrypted, so a search opens records one by one, newest first.
const SEARCH_LIMIT: i64 = 3000;
const PARALLEL: usize = 32;
/// Longer messages are folded after this many characters.
const FOLD: usize = 6000;

pub fn service_name(app: &App, id: &str) -> String {
    let current = app.governance.current();
    let service = current.policy.catalog.service(id);
    service.map_or(id.to_owned(), |s| s.name.clone())
}

/// Writes the log entry for one view. If that fails, nothing is shown.
pub async fn log_view(
    app: &App,
    s: &Session,
    action: &str,
    target: &str,
    detail: Value,
) -> Result<(), Fail> {
    let access = s.access.as_ref().ok_or(Fail::Denied)?;
    let mut tx = app.db.begin().await?;
    audit::record(
        &mut tx,
        &app.keys,
        audit::Action {
            actor: &s.email,
            action,
            target,
            reason: Some(&access.reason),
            detail: detail.clone(),
        },
    )
    .await?;
    if let (Some(person), "content.open") = (detail["person"].as_str(), action) {
        let (all, one): (i64, i64) = sqlx::query_as(
            "SELECT count(*), count(*) FILTER (WHERE detail->>'person' = $2) FROM audit_log
             WHERE actor = $1 AND action = 'content.open' AND at > now() - interval '24 hours'",
        )
        .bind(&s.email)
        .bind(person)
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
                    reason: Some("Unusually many conversations opened within 24 hours"),
                    detail: json!({ "opened": all, "of_one_person": one, "person": person }),
                },
            )
            .await?;
        }
    }
    Ok(tx.commit().await?)
}

/// Names by pseudonym, for people whose names may be shown right now.
pub async fn names(
    app: &App,
    s: &Session,
    pseuds: &[String],
) -> Result<HashMap<String, String>, Fail> {
    if s.access.is_none() || pseuds.is_empty() {
        return Ok(HashMap::new());
    }
    Ok(sqlx::query_as::<_, (String, String)>(
        "SELECT p.pseud, coalesce(p.full_name, p.email,
                (SELECT a.os_user || ' on ' || d.hostname FROM accounts a JOIN devices d ON d.id = a.device_id
                 WHERE a.person_id = p.id ORDER BY 1 LIMIT 1), p.pseud)
         FROM people p WHERE p.pseud = ANY($1)",
    )
    .bind(pseuds)
    .fetch_all(&app.db)
    .await?
    .into_iter()
    .collect())
}

/// A person as they may be shown: by name while access is open.
pub fn person(pseud: &str, names: &HashMap<String, String>) -> Markup {
    html! {
        a href={ "/people/" (pseud) } {
            @match names.get(pseud) { Some(name) => (name), None => code { (pseud) } }
        }
    }
}

pub async fn person_of(app: &App, s: &Session, pseud: &str) -> Result<Markup, Fail> {
    Ok(person(pseud, &names(app, s, &[pseud.to_owned()]).await?))
}

#[derive(Deserialize)]
pub struct Opening {
    reason: String,
    next: String,
}

/// Only paths within the console, so this cannot send anyone elsewhere.
fn local(path: &str) -> &str {
    if path.starts_with('/') && !path.starts_with("//") && !path.contains(['\\', '\r', '\n']) {
        path
    } else {
        "/"
    }
}

pub async fn open_access(State(app): State<Arc<App>>, s: Session, Form(f): Form<Opening>) -> Done {
    s.need(Area::Activity)?;
    let reason = f.reason.trim();
    if reason.chars().count() < 10 {
        return Err(super::invalid("give a reason of at least 10 characters"));
    }
    auth::open_access(&app, &s, reason).await?;
    Ok(Redirect::to(local(&f.next)))
}

pub async fn close_access(State(app): State<Arc<App>>, s: Session) -> Done {
    auth::close_access(&app, &s).await?;
    Ok(Redirect::to("/conversations"))
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Filter {
    days: String,
    service: String,
    team: String,
    topic: String,
    level: String,
    person: String,
    q: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    before: String,
}

impl Filter {
    fn days(&self) -> i32 {
        self.days
            .parse()
            .ok()
            .filter(|d| [1, 7, 30, 90].contains(d))
            .unwrap_or(30)
    }

    fn narrowed(&self) -> bool {
        [
            &self.service,
            &self.team,
            &self.topic,
            &self.level,
            &self.person,
            &self.q,
        ]
        .iter()
        .any(|v| !v.trim().is_empty())
    }

    /// The address of the same list with something changed.
    fn link(&self, change: impl FnOnce(&mut Self)) -> String {
        let mut next = Self {
            days: self.days.clone(),
            service: self.service.clone(),
            team: self.team.clone(),
            topic: self.topic.clone(),
            level: self.level.clone(),
            person: self.person.clone(),
            q: self.q.clone(),
            before: String::new(),
        };
        change(&mut next);
        let mut url = url::form_urlencoded::Serializer::new(String::new());
        for (name, value) in [
            ("days", &next.days),
            ("service", &next.service),
            ("team", &next.team),
            ("topic", &next.topic),
            ("level", &next.level),
            ("person", &next.person),
            ("q", &next.q),
            ("before", &next.before),
        ] {
            if !value.is_empty() {
                url.append_pair(name, value);
            }
        }
        format!("/conversations?{}", url.finish())
    }
}

#[derive(FromRow)]
struct Thread {
    pseud: String,
    service: String,
    team: Option<String>,
    turns: i64,
    stopped: i64,
    last_at: DateTime<Utc>,
    sensitivity: i16,
    topic: Option<String>,
    categories: Vec<String>,
    files: i64,
    latest: Uuid,
    first: Uuid,
    first_ref: Option<String>,
    /// The newest turn the search found.
    hit: Option<Uuid>,
}

/// Threads with at least one turn that fits, each counted whole.
async fn threads(
    app: &App,
    f: &Filter,
    only: Option<&[Uuid]>,
    limit: usize,
) -> Result<Vec<Thread>, Fail> {
    Ok(sqlx::query_as(
        // Finding the newest threads comes first and is cheap. Only those few
        // are then described.
        "WITH k AS (
             SELECT i.conversation_id, CASE WHEN i.conversation_id IS NULL THEN i.id END AS lone,
                    i.pseud, i.service, max(i.occurred_at) AS last_at
             FROM interactions i
             WHERE i.occurred_at >= now() - make_interval(days => $1)
               AND ($2 = '' OR i.service = $2) AND ($3::int IS NULL OR i.team_id = $3)
               AND ($6 = '' OR i.pseud = $6)
             GROUP BY 1, 2, 3, 4
             HAVING ($4 = '' OR bool_or(i.topic = $4)) AND max(i.sensitivity) >= $5
                AND ($7::uuid[] IS NULL OR bool_or(i.id = ANY($7)))
                AND ($8::timestamptz IS NULL OR max(i.occurred_at) < $8)
             ORDER BY last_at DESC LIMIT $9)
         SELECT k.pseud, k.service, max(t.name) AS team, count(*) AS turns, count(*) FILTER (WHERE i.blocked) AS stopped, k.last_at,
                max(i.sensitivity) AS sensitivity,
                mode() WITHIN GROUP (ORDER BY i.topic) AS topic,
                (SELECT coalesce(array_agg(DISTINCT c), '{}') FROM unnest(string_to_array(
                    string_agg(array_to_string(i.data_categories, ','), ','), ',')) c WHERE c <> '') AS categories,
                sum(jsonb_array_length(i.files))::bigint AS files,
                (array_agg(i.id ORDER BY i.occurred_at DESC))[1] AS latest,
                (array_agg(i.id ORDER BY i.content_ref IS NULL, i.occurred_at))[1] AS first,
                (array_agg(i.content_ref ORDER BY i.content_ref IS NULL, i.occurred_at))[1] AS first_ref,
                (array_agg(i.id ORDER BY i.occurred_at DESC) FILTER (WHERE i.id = ANY($7)))[1] AS hit
         FROM k JOIN interactions i ON (i.conversation_id = k.conversation_id OR i.id = k.lone)
              AND i.pseud = k.pseud AND i.service = k.service
              AND i.occurred_at >= now() - make_interval(days => $1)
              AND ($3::int IS NULL OR i.team_id = $3)
         LEFT JOIN teams t ON t.id = i.team_id
         GROUP BY k.conversation_id, k.lone, k.pseud, k.service, k.last_at
         ORDER BY k.last_at DESC",
    )
    .bind(f.days())
    .bind(f.service.trim())
    .bind(f.team.parse::<i32>().ok())
    .bind(f.topic.trim())
    .bind(f.level.parse::<i16>().unwrap_or(0))
    .bind(f.person.trim())
    .bind(only)
    .bind(f.before.parse::<DateTime<Utc>>().ok())
    .bind(limit as i64)
    .fetch_all(&app.db)
    .await?)
}

/// Opens many records at once. A missing one is skipped: it may have expired
/// since the list was read.
async fn open_many(app: &App, wanted: Vec<(Uuid, String)>) -> Vec<(Uuid, Content)> {
    stream::iter(wanted)
        .map(|(id, key)| async move { Some((id, app.content.get(id, &key).await.ok()?)) })
        .buffered(PARALLEL)
        .filter_map(|found| async { found })
        .collect()
        .await
}

struct Search {
    /// The passage around each hit.
    hits: HashMap<Uuid, String>,
    opened: usize,
    more: bool,
}

async fn search(app: &App, f: &Filter) -> Result<Search, Fail> {
    let needle = f.q.trim().to_lowercase();
    let mut wanted: Vec<(Uuid, Option<String>, Json<Vec<FileMeta>>)> = sqlx::query_as(
        "SELECT id, content_ref, files FROM interactions i
         WHERE i.occurred_at >= now() - make_interval(days => $1)
           AND ($2 = '' OR i.service = $2) AND ($3::int IS NULL OR i.team_id = $3)
           AND ($4 = '' OR i.topic = $4) AND i.sensitivity >= $5 AND ($6 = '' OR i.pseud = $6)
           AND (content_ref IS NOT NULL OR files <> '[]')
         ORDER BY occurred_at DESC LIMIT $7",
    )
    .bind(f.days())
    .bind(f.service.trim())
    .bind(f.team.parse::<i32>().ok())
    .bind(f.topic.trim())
    .bind(f.level.parse::<i16>().unwrap_or(0))
    .bind(f.person.trim())
    .bind(SEARCH_LIMIT + 1)
    .fetch_all(&app.db)
    .await?;
    let more = wanted.len() > SEARCH_LIMIT as usize;
    wanted.truncate(SEARCH_LIMIT as usize);
    let opened = wanted.len();
    let mut hits = HashMap::new();
    for (id, _, files) in &wanted {
        let names = files.iter().filter_map(|f| f.name.as_deref());
        if let Some(name) = names
            .into_iter()
            .find(|n| n.to_lowercase().contains(&needle))
        {
            hits.insert(*id, format!("File: {name}"));
        }
    }
    let texts = wanted
        .into_iter()
        .filter_map(|(id, key, _)| Some((id, key?)));
    for (id, c) in open_many(app, texts.collect()).await {
        let found = [&c.prompt, &c.context, &c.response]
            .into_iter()
            .find_map(|t| passage(t, &needle));
        if let Some(text) = found {
            hits.insert(id, text);
        }
    }
    Ok(Search { hits, opened, more })
}

/// The words around the first match, or `None`.
fn passage(text: &str, needle: &str) -> Option<String> {
    let lower = text.to_lowercase();
    let at = lower[..lower.find(needle)?].chars().count();
    let from = at.saturating_sub(60);
    let shown: String = text.chars().skip(from).take(180).collect();
    let (before, after) = (from > 0, text.chars().count() > from + 180);
    Some(format!(
        "{}{}{}",
        if before { "… " } else { "" },
        shown.split_whitespace().collect::<Vec<_>>().join(" "),
        if after { " …" } else { "" }
    ))
}

fn first_words(text: &str) -> String {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let short: String = line.chars().take(140).collect();
    if short.len() < line.len() {
        format!("{short} …")
    } else {
        short
    }
}

/// The list's rows. With access open, each starts with its first words.
async fn rows(
    app: &App,
    s: &Session,
    threads: &[Thread],
    hits: &HashMap<Uuid, String>,
    show_person: bool,
) -> Result<Markup, Fail> {
    let pseuds: Vec<String> = threads.iter().map(|t| t.pseud.clone()).collect();
    let names = names(app, s, &pseuds).await?;
    let mut openings: HashMap<Uuid, String> = HashMap::new();
    if s.access.is_some() {
        let wanted = threads
            .iter()
            .filter(|t| t.hit.is_none())
            .filter_map(|t| Some((t.first, t.first_ref.clone()?)))
            .collect();
        for (id, c) in open_many(app, wanted).await {
            let text = if c.prompt.trim().is_empty() {
                &c.context
            } else {
                &c.prompt
            };
            openings.insert(id, first_words(text));
        }
    }
    Ok(html! {
        table class="rows threads" {
            thead { tr {
                th { "Conversation" } @if show_person { th { "Person" } } th { "Service" }
                th class="num" { "Turns" } th { "Sensitivity" } th { "Last activity" }
            } }
            tbody {
                @for t in threads {
                    @let words = t.hit.and_then(|id| hits.get(&id)).or_else(|| openings.get(&t.first));
                    tr {
                        td {
                            a href={ "/conversations/" (t.latest) } {
                                @match words {
                                    Some(w) if !w.is_empty() => (ui::marked(w)),
                                    _ => { @match t.topic.as_deref() { Some("other") => "Conversation", Some(topic) => (ui::topic(topic)), None if t.files > 0 => "File upload", None => "No text recorded" } }
                                }
                            }
                            @if t.stopped > 0 { " " span class="tag" { @if t.stopped == t.turns { "Stopped" } @else { (t.stopped) " stopped" } } }
                            div class="muted" {
                                @let topic = t.topic.as_deref().filter(|x| words.is_some() && *x != "other");
                                @if let Some(topic) = topic { (ui::topic(topic)) }
                                @if t.files > 0 { @if topic.is_some() { ", " } (ui::plural(t.files, "file", "files")) }
                            }
                        }
                        @if show_person { td { (person(&t.pseud, &names)) @if let Some(team) = &t.team { div class="muted" { (team) } } } }
                        td { (service_name(app, &t.service)) }
                        td class="num" { (ui::number(t.turns)) }
                        td {
                            (ui::severity(t.sensitivity))
                            @if !t.categories.is_empty() { div class="muted" { (ui::categories(&t.categories)) } }
                        }
                        td { (ui::ago(t.last_at)) }
                    }
                }
            }
        }
    })
}

pub async fn list(State(app): State<Arc<App>>, s: Session, Query(f): Query<Filter>) -> Page {
    s.need(Area::Activity)?;
    let searching = !f.q.trim().is_empty() && s.access.is_some();
    let found = if searching {
        Some(search(&app, &f).await?)
    } else {
        None
    };
    let only: Option<Vec<Uuid>> = found.as_ref().map(|x| x.hits.keys().copied().collect());
    let mut list = threads(&app, &f, only.as_deref(), PAGE + 1).await?;
    let more = list.len() > PAGE;
    list.truncate(PAGE);
    if let Some(found) = &found {
        log_view(
            &app,
            &s,
            "content.search",
            f.q.trim(),
            json!({ "opened": found.opened, "found": found.hits.len() }),
        )
        .await?;
    } else if s.access.is_some() && !list.is_empty() {
        let ids: Vec<Uuid> = list.iter().map(|t| t.latest).collect();
        log_view(
            &app,
            &s,
            "content.list",
            &ui::plural(ids.len() as i64, "conversation", "conversations"),
            json!({ "conversations": ids }),
        )
        .await?;
    }
    let hits = found.as_ref().map(|f| &f.hits);
    let body = rows(&app, &s, &list, hits.unwrap_or(&HashMap::new()), true).await?;

    let current = app.governance.current();
    let teams: Vec<(i32, String)> = sqlx::query_as("SELECT id, name FROM teams ORDER BY name")
        .fetch_all(&app.db)
        .await?;
    let topics: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT topic FROM interactions WHERE topic IS NOT NULL
         AND occurred_at >= now() - interval '90 days' ORDER BY 1",
    )
    .fetch_all(&app.db)
    .await?;
    let who = if f.person.is_empty() {
        None
    } else {
        Some(person_of(&app, &s, &f.person).await?)
    };
    let here = f.link(|n| n.before = f.before.clone());
    Ok(ui::page(
        &s,
        "/conversations",
        "Conversations",
        if s.access.is_some() {
            "Names and text are shown. This view was logged."
        } else {
            "People appear as pseudonyms, and text is closed."
        },
        html! {
            form method="get" action="/conversations" class="filters" role="search" {
                @if s.access.is_some() {
                    label class="field wide" { span { "Text or file name" } input type="search" name="q" value=(f.q) autocomplete="off" data-search; }
                }
                (ui::select("Period", "days", &f.days, "30", &[("1", "Last 24 hours"), ("7", "Last 7 days"), ("30", "Last 30 days"), ("90", "Last 90 days")]))
                label class="field" { span { "Service" } select name="service" {
                    option value="" { "All" }
                    @for x in &current.policy.catalog.services { option value=(x.id) selected[x.id == f.service] { (x.name) } }
                } }
                @if !teams.is_empty() {
                    label class="field" { span { "Team" } select name="team" {
                        option value="" { "All" }
                        @for (id, name) in &teams { option value=(id) selected[id.to_string() == f.team] { (name) } }
                    } }
                }
                @if !topics.is_empty() {
                    label class="field" { span { "Topic" } select name="topic" {
                        option value="" { "All" }
                        @for x in &topics { option value=(x) selected[*x == f.topic] { (ui::topic(x)) } }
                    } }
                }
                (ui::select("Sensitivity", "level", &f.level, "", &[("", "Any"), ("1", "Medium and up"), ("2", "High and up"), ("3", "Critical")]))
                @if !f.person.is_empty() { input type="hidden" name="person" value=(f.person); }
                button { "Show" }
                @if f.narrowed() { a href=(Filter { days: f.days.clone(), ..Filter::default() }.link(|_| ())) { "Clear" } }
            }
            @if let Some(who) = &who { p { "Only " (who) ". " a href=(f.link(|n| n.person.clear())) { "Show everyone" } } }
            @if let Some(found) = &found {
                p class="muted" {
                    "Searched " (ui::plural(found.opened as i64, "record", "records")) "."
                    @if found.more { " There are older ones: choose a shorter period or another filter to reach them." }
                }
            }
            @if s.access.is_none() { (ui::gate(&here, "To read conversations, search their text or see names, say why.")) }
            @if list.is_empty() {
                @if f.narrowed() { (ui::empty("No conversation matches", "Choose a longer period or fewer filters.")) }
                @else { (ui::empty("Nothing recorded in this period", "Conversations appear here a few seconds after someone on an enrolled device uses an AI service.")) }
            } @else {
                (body)
                @if more { @if let Some(last) = list.last() {
                    p { a href=(f.link(|n| n.before = last.last_at.to_rfc3339())) { "Older conversations" } }
                } }
            }
        },
    ))
}

#[derive(FromRow)]
struct Turn {
    id: Uuid,
    occurred_at: DateTime<Utc>,
    kind: String,
    parse: String,
    model: Option<String>,
    channel: String,
    app: Option<String>,
    http_status: i32,
    tokens_in: Option<i64>,
    tokens_out: Option<i64>,
    prompt_chars: i32,
    context_chars: i32,
    response_chars: i32,
    sensitivity: i16,
    findings: Json<Vec<Finding>>,
    files: Json<Vec<FileMeta>>,
    content_ref: Option<String>,
    truncated: bool,
    blocked: bool,
}

impl Turn {
    fn circumstances(&self) -> String {
        let tokens = self.tokens_in.zip(self.tokens_out);
        [
            Some(ui::channel(&self.channel).to_owned()),
            self.app.clone(),
            self.model.clone(),
            tokens.map(|(a, b)| format!("{} tokens in, {} out", ui::number(a), ui::number(b))),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(", ")
    }
}

/// Why a turn has no text, in words.
fn no_text(t: &Turn, raw_days: i32) -> String {
    match (t.kind.as_str(), t.parse.as_str()) {
        ("metadata", _) if t.blocked => "Nothing was sent: the service is blocked.".into(),
        ("metadata", _) => "A personal account: use is counted, text is not recorded.".into(),
        ("upload", _) => "A file upload. Files are described, not copied.".into(),
        (_, "failed") => "The service sent this in a form that could not be read.".into(),
        _ if t.prompt_chars + t.context_chars + t.response_chars == 0 => "No text was sent.".into(),
        _ => format!("The text was deleted after {raw_days} days."),
    }
}

fn message(who: &str, text: &str, side: &str) -> Markup {
    let folded = text.char_indices().nth(FOLD).map(|(i, _)| i);
    let shown = &text[..folded.unwrap_or(text.len())];
    html! {
        div class={ "message " (side) } {
            h4 { (who) }
            div class="captured" { (ui::marked(shown)) }
            @if let Some(at) = folded {
                details { summary { "Show the rest, " (ui::plural(text[at..].chars().count() as i64, "character", "characters")) }
                    div class="captured" { (ui::marked(&text[at..])) } }
            }
        }
    }
}

fn file_list(files: &[FileMeta]) -> Markup {
    html! {
        @if !files.is_empty() {
            ul class="files" {
                @for f in files {
                    li {
                        strong { (f.name.as_deref().unwrap_or("Unnamed file")) }
                        span class="muted" {
                            @if let Some(size) = f.size { " " (ui::bytes(size)) }
                            @if let Some(kind) = &f.classification { ", " (ui::sentence(&kind.replace('_', " ")).to_lowercase()) }
                        }
                        @if !f.findings.is_empty() { div class="muted" { "Contains " (ui::found(&f.findings, false)) } }
                    }
                }
            }
        }
    }
}

/// A thread, as figures or, with access open, as a transcript.
pub async fn thread(app: &App, s: &Session, id: Uuid, here: &str) -> Page {
    let (conversation, pseud, service): (Option<String>, String, String) =
        sqlx::query_as("SELECT conversation_id, pseud, service FROM interactions WHERE id = $1")
            .bind(id)
            .fetch_optional(&app.db)
            .await?
            .ok_or(Fail::NotFound)?;
    let mut turns: Vec<Turn> = sqlx::query_as(
        "SELECT id, occurred_at, kind, parse, model, channel, app, http_status, tokens_in, tokens_out,
                prompt_chars, context_chars, response_chars, sensitivity, findings, files, content_ref, truncated, blocked
         FROM interactions WHERE id = $1 OR (conversation_id = $2 AND pseud = $3 AND service = $4)
         ORDER BY occurred_at DESC LIMIT 200",
    )
    .bind(id)
    .bind(&conversation)
    .bind(&pseud)
    .bind(&service)
    .fetch_all(&app.db)
    .await?;
    turns.reverse();
    let raw_days = app.governance.current().backend.raw_days;
    let service = service_name(app, &service);
    let who = names(app, s, std::slice::from_ref(&pseud)).await?;
    let mut texts: HashMap<Uuid, Content> = HashMap::new();
    if s.access.is_some() {
        log_view(
            app,
            s,
            "content.open",
            &format!("conversation {id}"),
            json!({ "person": pseud, "turns": turns.len() }),
        )
        .await?;
        let wanted = turns
            .iter()
            .filter_map(|t| Some((t.id, t.content_ref.clone()?)))
            .collect();
        texts = open_many(app, wanted).await.into_iter().collect();
    }
    let name = who.get(&pseud).map_or(pseud.as_str(), String::as_str);
    Ok(html! {
        @if s.access.is_none() { (ui::gate(here, "To read this conversation and see who had it, say why.")) }
        ol class="transcript" {
            @for t in &turns {
                li {
                    h3 {
                        (ui::clock(t.occurred_at))
                        span class="muted" { (t.circumstances()) }
                        @if t.sensitivity > 0 { " " (ui::severity(t.sensitivity)) }
                        @if t.blocked { " " span class="tag" { "Stopped" } }
                    }
                    @if t.blocked && t.kind != "metadata" { p { "The agent stopped this before it was sent, because of the password or key in it." } }
                    @for (label, own) in [("Removed: ", false), ("Mentions: ", true)] {
                        @let found = ui::found(&t.findings, own);
                        @if !found.is_empty() { p class="muted" { (label) (found) "." } }
                    }
                    @if let Some(c) = texts.get(&t.id) {
                        @if !c.prompt.is_empty() { (message(name, &c.prompt, "person")) }
                        @if !c.context.is_empty() {
                            details class="attached" { summary { "Material sent along, " (ui::plural(t.context_chars.into(), "character", "characters")) } (message("Sent along", &c.context, "person")) }
                        }
                        (file_list(&t.files))
                        @if !c.response.is_empty() { (message(&service, &c.response, "service")) }
                        @if t.blocked {}
                        @else if !(200..300).contains(&t.http_status) { p class="muted" { (service) " refused this request (" (t.http_status) ")." } }
                        @else if t.truncated { p class="muted" { "The answer was cut off." } }
                    } @else {
                        (file_list(&t.files))
                        p class="muted" {
                            @if t.content_ref.is_some() && s.access.is_none() {
                                (ui::plural(t.prompt_chars.into(), "character", "characters")) " asked, "
                                @if t.context_chars > 0 { (ui::number(t.context_chars.into())) " sent along, " }
                                (ui::number(t.response_chars.into())) " answered"
                            } @else { (no_text(t, raw_days)) }
                        }
                    }
                }
            }
        }
    })
}

#[derive(FromRow)]
struct Summary {
    pseud: String,
    service: String,
    team: Option<String>,
    device: String,
    turns: i64,
    first_at: DateTime<Utc>,
    last_at: DateTime<Utc>,
    sensitivity: i16,
    topic: Option<String>,
    language: Option<String>,
}

pub async fn conversation(State(app): State<Arc<App>>, s: Session, Path(id): Path<Uuid>) -> Page {
    s.need(Area::Activity)?;
    let summary: Summary = sqlx::query_as(
        "WITH one AS (SELECT * FROM interactions WHERE id = $1)
         SELECT max(i.pseud) AS pseud, max(i.service) AS service, max(t.name) AS team, max(d.hostname) AS device,
                count(*) AS turns, min(i.occurred_at) AS first_at, max(i.occurred_at) AS last_at,
                max(i.sensitivity) AS sensitivity, mode() WITHIN GROUP (ORDER BY i.topic) AS topic,
                mode() WITHIN GROUP (ORDER BY i.language) AS language
         FROM interactions i JOIN one ON i.id = one.id OR (i.conversation_id = one.conversation_id
              AND i.pseud = one.pseud AND i.service = one.service)
         LEFT JOIN teams t ON t.id = i.team_id JOIN devices d ON d.id = i.device_id
         HAVING count(*) > 0",
    )
    .bind(id)
    .fetch_optional(&app.db)
    .await?
    .ok_or(Fail::NotFound)?;
    let alerts: Vec<(i64, Vec<String>, i16)> = sqlx::query_as(
        "SELECT a.id, a.categories, a.severity FROM alerts a JOIN interactions i ON i.id = $1
         WHERE a.interaction_id = i.id OR (a.conversation_id = i.conversation_id AND a.pseud = i.pseud)
         ORDER BY a.severity DESC",
    )
    .bind(id)
    .fetch_all(&app.db)
    .await?;
    let body = thread(&app, &s, id, &format!("/conversations/{id}")).await?;
    let who = person_of(&app, &s, &summary.pseud).await?;
    Ok(ui::page(
        &s,
        "/conversations",
        &match summary.topic.as_deref() {
            Some(topic) if topic != "other" => ui::topic(topic),
            _ => "Conversation".into(),
        },
        if s.access.is_some() {
            "You are reading one person's words. This view was logged."
        } else {
            "Text is closed."
        },
        html! {
            p class="crumbs" { a href="/conversations" { "Conversations" } }
            dl class="record" {
                div { dt { "Person" } dd { (who) @if let Some(t) = &summary.team { ", " (t) } } }
                div { dt { "Service" } dd { (service_name(&app, &summary.service)) } }
                div { dt { "Device" } dd { (summary.device) } }
                div { dt { "Started" } dd { (ui::clock(summary.first_at)) } }
                div { dt { "Turns" } dd { (ui::number(summary.turns)) @if summary.turns > 1 { ", last " (ui::ago(summary.last_at)) } @if summary.turns > 200 { ", newest 200 shown" } } }
                div { dt { "Sensitivity" } dd { (ui::severity(summary.sensitivity)) } }
                @if let Some(l) = &summary.language { div { dt { "Language" } dd { (ui::language(l)) } } }
                @if !alerts.is_empty() { div { dt { "Alerts" } dd { @for (id, categories, _) in &alerts { div { a href={ "/alerts/" (id) } { (ui::categories(categories)) } } } } } }
            }
            h2 { "Turns" }
            (body)
        },
    ))
}

#[derive(FromRow)]
struct Profile {
    id: Uuid,
    pseud: String,
    full_name: Option<String>,
    email: Option<String>,
    team: Option<String>,
}

/// Finds a person by directory id or pseudonym.
async fn profile(app: &App, key: &str) -> Result<Profile, Fail> {
    let id: Option<Uuid> = key.parse().ok();
    sqlx::query_as(
        "SELECT p.id, p.pseud, p.full_name, p.email, t.name AS team FROM people p
         LEFT JOIN teams t ON t.id = p.team_id WHERE p.id = $1 OR ($1 IS NULL AND p.pseud = $2)",
    )
    .bind(id)
    .bind(key)
    .fetch_optional(&app.db)
    .await?
    .ok_or(Fail::NotFound)
}

#[derive(Deserialize)]
pub struct Period {
    #[serde(default)]
    days: String,
}

pub async fn one_person(
    State(app): State<Arc<App>>,
    s: Session,
    Path(key): Path<String>,
    Query(q): Query<Period>,
) -> Page {
    s.need(Area::Activity)?;
    let p = profile(&app, &key).await?;
    let here = format!("/people/{key}");
    if s.access.is_none() {
        return Ok(ui::page(
            &s,
            "/conversations",
            "One person",
            "Closed until you give a reason.",
            ui::gate(
                &here,
                "This page shows a name together with everything recorded about them. Say why you need it.",
            ),
        ));
    }
    log_view(&app, &s, "person.open", &p.pseud, json!({})).await?;
    let filter = Filter {
        person: p.pseud.clone(),
        days: q.days,
        ..Filter::default()
    };
    let days = filter.days();
    let accounts: Vec<(String, String, Option<DateTime<Utc>>)> = sqlx::query_as(
        "SELECT a.os_user, d.hostname, d.last_seen_at FROM accounts a JOIN devices d ON d.id = a.device_id
         WHERE a.person_id = $1 ORDER BY 2, 1",
    )
    .bind(p.id)
    .fetch_all(&app.db)
    .await?;
    type Raised = (i64, Vec<String>, i16, String, DateTime<Utc>);
    let alerts: Vec<Raised> = sqlx::query_as(
        "SELECT id, categories, severity, status, last_seen_at FROM alerts WHERE pseud = $1
         ORDER BY status = 'open' DESC, last_seen_at DESC LIMIT 20",
    )
    .bind(&p.pseud)
    .fetch_all(&app.db)
    .await?;
    let usage = overview::of_person(&app, &p.pseud, days).await?;
    let latest = threads(&app, &filter, None, 10).await?;
    let conversations = rows(&app, &s, &latest, &HashMap::new(), false).await?;
    let name = p.full_name.as_deref().or(p.email.as_deref());
    Ok(ui::page(
        &s,
        "/conversations",
        name.unwrap_or("Not matched to anyone in the directory"),
        "Everything recorded about one person. This view was logged.",
        html! {
            dl class="record" {
                @if let (Some(_), Some(email)) = (&p.full_name, &p.email) { div { dt { "Email" } dd { (email) } } }
                div { dt { "Team" } dd { (p.team.as_deref().unwrap_or("None")) } }
                div { dt { "Pseudonym" } dd { code { (p.pseud) } } }
                div { dt { "Accounts" } dd {
                    @if accounts.is_empty() { "None seen" }
                    @for (user, host, seen) in &accounts { div { (user) " on " (host) @if let Some(t) = seen { span class="muted" { ", seen " (ui::ago(*t)) } } } }
                } }
            }
            (ui::period(&here, days))
            (usage)
            @if !alerts.is_empty() {
                section {
                    h2 { "Alerts" }
                    table class="rows" {
                        thead { tr { th { "Data sent" } th { "Severity" } th { "Status" } th { "Last seen" } } }
                        tbody { @for (id, categories, severity, status, at) in &alerts { tr {
                            td { a href={ "/alerts/" (id) } { (ui::categories(categories)) } }
                            td { (ui::severity(*severity)) }
                            td { (super::alerts::status_label(status)) }
                            td { (ui::ago(*at)) }
                        } } }
                    }
                }
            }
            section {
                h2 { "Latest conversations" }
                @if latest.is_empty() { p class="muted" { "None in this period." } }
                @else { (conversations) p { a href=(filter.link(|_| ())) { "All conversations" } } }
            }
            p { a href={ "/people/" (p.id) "/export" } download { "Download everything held about this person" } }
        },
    ))
}

#[derive(FromRow)]
struct Held {
    id: Uuid,
    occurred_at: DateTime<Utc>,
    service: String,
    kind: String,
    topic: Option<String>,
    model: Option<String>,
    files: Json<Vec<FileMeta>>,
    content_ref: Option<String>,
}

/// Everything held about one person, as a file they can be given.
pub async fn export_of(app: &App, person: Uuid) -> Result<Response, Fail> {
    let held: Vec<Held> = sqlx::query_as(
        "SELECT i.id, i.occurred_at, i.service, i.kind, i.topic, i.model, i.files, i.content_ref
         FROM interactions i JOIN people p ON p.pseud = i.pseud WHERE p.id = $1
         ORDER BY i.occurred_at DESC LIMIT 50000",
    )
    .bind(person)
    .fetch_all(&app.db)
    .await?;
    let wanted = held
        .iter()
        .filter_map(|r| Some((r.id, r.content_ref.clone()?)))
        .collect();
    let texts: HashMap<Uuid, Content> = open_many(app, wanted).await.into_iter().collect();
    let list: Vec<Value> = held
        .iter()
        .map(|r| {
            json!({
                "id": r.id, "at": r.occurred_at, "service": r.service, "model": r.model, "kind": r.kind,
                "topic": r.topic, "files": r.files.0, "text": texts.get(&r.id),
            })
        })
        .collect();
    let body =
        serde_json::to_string_pretty(&json!({ "exported_at": Utc::now(), "interactions": list }))?;
    let headers = [
        (header::CONTENT_TYPE, "application/json"),
        (
            header::CONTENT_DISPOSITION,
            "attachment; filename=\"ai-usage.json\"",
        ),
    ];
    Ok((headers, body).into_response())
}

pub async fn export_person(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<Uuid>,
) -> Result<Response, Fail> {
    s.need(Area::Activity)?;
    let p = profile(&app, &id.to_string()).await?;
    if s.access.is_none() {
        return Ok(Redirect::to(&format!("/people/{id}")).into_response());
    }
    log_view(&app, &s, "person.export", &p.pseud, json!({})).await?;
    export_of(&app, p.id).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hit_is_shown_with_the_words_around_it() {
        let text = format!(
            "{}The contract with Orion ends in May.{}",
            "x ".repeat(100),
            " y".repeat(200)
        );
        let shown = passage(&text, "orion").unwrap();
        assert!(
            shown.starts_with("… ") && shown.ends_with(" …") && shown.contains("with Orion ends"),
            "{shown}"
        );
        assert_eq!(passage("short", "short").unwrap(), "short");
        assert!(passage("nothing", "orion").is_none());
        // Lower case can take more bytes than the original.
        assert!(
            passage("İİİİ Договор", "договор")
                .unwrap()
                .contains("Договор")
        );
    }

    #[test]
    fn going_back_stays_inside_the_console() {
        assert_eq!(local("/conversations?q=a"), "/conversations?q=a");
        for elsewhere in [
            "https://evil.example",
            "//evil.example",
            "/\\evil.example",
            "",
        ] {
            assert_eq!(local(elsewhere), "/");
        }
    }
}
