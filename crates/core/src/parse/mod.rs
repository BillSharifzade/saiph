//! Turns captured bodies into one interaction: the new turn, the reassembled
//! answer and what is known about them.

mod chatgpt_web;
mod content;
mod gemini_web;
mod heuristic;
pub mod path;
pub mod sse;

use crate::{
    catalog::{ParserSpec, RequestFormat, RequestSpec, ResponseFormat, ResponseSpec, Turns},
    crypto::sha256_hex,
    model::{FileMeta, Parsed},
};
use content::{file_of, flatten, inline_files, push_line};
use path::{first, first_string, holds, select, sum};
use regex::Regex;
use serde_json::Value;
use std::borrow::Cow;

/// Items without a role that mark a finished turn in the Responses API.
const ANSWER_ITEMS: &[&str] = &["function_call", "custom_tool_call", "reasoning"];

pub struct Exchange<'a> {
    pub path: &'a str,
    pub request: &'a str,
    pub response: &'a str,
    /// The body limit was hit or the client went away.
    pub cut_short: bool,
}

/// `None` means nothing a person wrote was found: the parser has drifted, or
/// this call was not a chat turn.
pub fn parse(spec: &ParserSpec, exchange: &Exchange) -> Option<Parsed> {
    let mut out = read_request(&spec.request, exchange)?;
    read_response(&spec.response, exchange.response, &mut out);
    out.truncated |= exchange.cut_short;
    (!out.prompt.is_empty() || !out.context.is_empty() || !out.files.is_empty()).then_some(out)
}

/// Whether a WebSocket message from the client asks something.
pub fn starts_turn(spec: &ParserSpec, message: &str) -> bool {
    if spec.request.format == RequestFormat::Heuristic {
        return serde_json::from_str(message).is_ok_and(|v| heuristic::asks(&v));
    }
    let exchange = Exchange {
        path: "",
        request: message,
        response: "",
        cut_short: false,
    };
    read_request(&spec.request, &exchange)
        .is_some_and(|p| !p.prompt.is_empty() || !p.files.is_empty())
}

/// Whether a WebSocket message from the service ends its answer.
pub fn ends_answer(spec: &ParserSpec, message: &str) -> bool {
    let done = &spec.response.done;
    done.iter().any(|d| d == message)
        || serde_json::from_str(message).is_ok_and(|v| done.iter().any(|d| holds(&v, d)))
}

fn read_request(spec: &RequestSpec, exchange: &Exchange) -> Option<Parsed> {
    let mut out = Parsed::default();
    let capture = |pattern: &Option<String>| {
        let re = Regex::new(pattern.as_deref()?).ok()?;
        Some(re.captures(exchange.path)?.get(1)?.as_str().to_owned())
    };

    if spec.format == RequestFormat::GeminiWeb {
        let r = gemini_web::request(exchange.request)?;
        out.prompt = r.prompt;
        out.conversation_id = r.conversation;
        out.files = r
            .file_names
            .into_iter()
            .map(|n| FileMeta {
                name: Some(n),
                ..FileMeta::default()
            })
            .collect();
        return Some(out);
    }

    let body = match spec.format {
        RequestFormat::Form => form(exchange.request),
        _ => serde_json::from_str(exchange.request).ok()?,
    };
    if spec.when.as_ref().is_some_and(|w| !holds(&body, w)) {
        return None;
    }
    if spec.format == RequestFormat::Heuristic {
        out.heuristic = true;
        read_turns(&heuristic::common_turns(), &body, &mut out);
        if out.prompt.is_empty() {
            out.prompt = heuristic::prompt(&body)?;
        }
        inline_files(&body, &mut out.files);
        return Some(out);
    }

    out.model = first_string(&body, &spec.model).or_else(|| capture(&spec.model_in_path));
    out.conversation_id =
        first_string(&body, &spec.conversation).or_else(|| capture(&spec.conversation_in_path));
    if let Some(turns) = &spec.turns {
        read_turns(turns, &body, &mut out);
    }
    if out.prompt.is_empty()
        && let Some(text) = first_string(&body, &spec.prompt)
    {
        out.thread_key = Some(sha256_hex(text.as_bytes()));
        out.prompt = text;
    }
    for value in spec.context.iter().flat_map(|p| select(&body, p)) {
        push_line(&mut out.context, &flatten(value).said);
    }
    for value in spec.files.iter().flat_map(|p| select(&body, p)) {
        out.files.extend(file_of(value));
    }
    Some(out)
}

fn form(body: &str) -> Value {
    let field = |(name, text): (Cow<str>, Cow<str>)| {
        let json = text.starts_with(['{', '[']);
        let json = json.then(|| serde_json::from_str(&text).ok()).flatten();
        (name.into_owned(), json.unwrap_or_else(|| text.into()))
    };
    let fields = url::form_urlencoded::parse(body.as_bytes());
    Value::Object(fields.map(field).collect())
}

/// Chat APIs re-send the whole thread every turn. Only what follows the last
/// answer is new; the first message identifies the thread.
fn read_turns(turns: &Turns, body: &Value, out: &mut Parsed) {
    let Some(list) = first(body, &turns.list).and_then(Value::as_array) else {
        return;
    };
    let role = |m: &Value| {
        select(m, &turns.role)
            .first()
            .and_then(|r| r.as_str())
            .unwrap_or("")
            .to_owned()
    };
    let is_answer = |m: &Value| {
        turns.answered_by.contains(&role(m))
            || m.get("type")
                .and_then(Value::as_str)
                .is_some_and(|t| ANSWER_ITEMS.contains(&t))
    };
    let text_of = |m: &Value| {
        let parts = select(m, &turns.content);
        // Items such as tool outputs carry no role or content field.
        flatten(parts.first().copied().unwrap_or(m))
    };

    let start = list.iter().rposition(is_answer).map_or(0, |i| i + 1);
    for message in &list[start..] {
        let role = role(message);
        if turns.ignore.contains(&role) {
            continue;
        }
        let text = text_of(message);
        if matches!(role.as_str(), "tool" | "function") {
            push_line(&mut out.context, &text.said);
        } else {
            push_line(&mut out.prompt, &text.said);
        }
        push_line(&mut out.context, &text.attached);
        inline_files(message, &mut out.files);
    }
    out.thread_key = list
        .iter()
        .find(|m| !turns.ignore.contains(&role(m)) && !is_answer(m))
        .map(|m| sha256_hex(text_of(m).said.as_bytes()));
}

fn read_response(spec: &ResponseSpec, body: &str, out: &mut Parsed) {
    if body.trim().is_empty() {
        out.truncated = true;
        return;
    }
    match spec.format {
        ResponseFormat::ChatgptWeb => {
            let s = chatgpt_web::read(body);
            out.response = s.text;
            out.model = s.model.or(out.model.take());
            out.conversation_id = s.conversation.or(out.conversation_id.take());
            out.truncated = !s.finished;
        }
        ResponseFormat::GeminiWeb => {
            let r = gemini_web::response(body);
            out.response = r.text;
            out.conversation_id = r.conversation.or(out.conversation_id.take());
        }
        ResponseFormat::Heuristic => out.response = heuristic::response(body),
        ResponseFormat::Auto if sse::looks_like(body) => {
            let mut finished = false;
            let mut events = Vec::new();
            for e in sse::events(body) {
                finished |= spec.done.contains(&e.data);
                events.extend(serde_json::from_str::<Value>(&e.data));
            }
            read_events(spec, &events, finished, out);
        }
        ResponseFormat::Auto => match serde_json::from_str::<Value>(body) {
            Ok(Value::Array(chunks)) => read_events(spec, &chunks, false, out),
            Ok(v) => {
                for value in spec.text.iter().flat_map(|p| select(&v, p)) {
                    push_line(&mut out.response, &flatten(value).said);
                }
                read_meta(spec, &v, out);
            }
            Err(_) => {
                let lines = body.lines().map(serde_json::from_str::<Value>);
                read_events(spec, &lines.flatten().collect::<Vec<_>>(), false, out);
            }
        },
    }
}

fn read_events(spec: &ResponseSpec, events: &[Value], mut finished: bool, out: &mut Parsed) {
    let mut snapshot = None;
    for event in events {
        snapshot = first_string(event, &spec.snapshots).or(snapshot);
        for delta in &spec.deltas {
            if delta.when.as_ref().is_some_and(|w| !holds(event, w)) {
                continue;
            }
            for value in select(event, &delta.text) {
                match value {
                    // Fragments are joined untouched: whitespace matters.
                    Value::String(s) => out.response.push_str(s),
                    parts => out.response.extend(raw_parts(parts)),
                }
            }
        }
        finished |= spec.done.iter().any(|d| holds(event, d));
        read_meta(spec, event, out);
    }
    out.response = snapshot.unwrap_or_else(|| std::mem::take(&mut out.response));
    out.truncated = !finished;
}

fn raw_parts(parts: &Value) -> impl Iterator<Item = &str> {
    parts
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| p.get("thought") != Some(&Value::Bool(true)))
        .filter_map(|p| p.get("text")?.as_str())
}

fn read_meta(spec: &ResponseSpec, value: &Value, out: &mut Parsed) {
    if let Some(model) = first_string(value, &spec.model) {
        out.model = Some(model);
    }
    if let Some(id) = first_string(value, &spec.conversation) {
        out.conversation_id = Some(id);
    }
    // Usage may be repeated through a stream; the running totals only grow.
    out.tokens_in = out.tokens_in.max(sum(value, &spec.tokens_in));
    out.tokens_out = out.tokens_out.max(sum(value, &spec.tokens_out));
}
