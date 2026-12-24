//! Best-effort reading of a service nobody has mapped yet: find the largest
//! piece of natural language, streamed or not.

use super::sse;
use crate::catalog::Turns;
use serde_json::Value;
use std::collections::BTreeMap;

/// Keys that usually hold what the person typed, best first.
const PROMPT_KEYS: &[&str] = &[
    "prompt", "query", "question", "message", "input", "text", "content", "q",
];

/// Most chat APIs imitate one of these shapes, so try them before guessing.
pub fn common_turns() -> Turns {
    let owned = |names: &[&str]| names.iter().map(|s| (*s).to_owned()).collect();
    Turns {
        list: owned(&["messages", "contents", "history", "input"]),
        role: "role".into(),
        content: "content".into(),
        answered_by: owned(&["assistant", "model", "bot", "ai"]),
        ignore: owned(&["system", "developer"]),
    }
}

/// Favours running text over ids, tokens and markup.
fn language_score(s: &str) -> usize {
    let (mut letters, mut spaces, mut total) = (0usize, 0usize, 0usize);
    for c in s.chars() {
        total += 1;
        letters += usize::from(c.is_alphabetic());
        spaces += usize::from(c.is_whitespace());
    }
    if total < 2 || letters * 2 < total {
        return 0;
    }
    // A single word can be a prompt, but any sentence beats it.
    if spaces == 0 {
        total.min(20)
    } else {
        20 + total
    }
}

fn strings<'a>(value: &'a Value, key: &'a str, out: &mut Vec<(&'a str, &'a str)>) {
    match value {
        Value::String(s) => out.push((key, s)),
        Value::Array(items) => items.iter().for_each(|v| strings(v, key, out)),
        Value::Object(map) => map.iter().for_each(|(k, v)| strings(v, k, out)),
        _ => {}
    }
}

pub fn prompt(request: &Value) -> Option<String> {
    let mut all = Vec::new();
    strings(request, "", &mut all);
    let named = |(key, _): &&(&str, &str)| PROMPT_KEYS.contains(key);
    let best = |candidates: Vec<&(&str, &str)>| {
        candidates
            .into_iter()
            .map(|(_, s)| (language_score(s), *s))
            .filter(|(score, _)| *score > 0)
            // On a tie the later string wins: threads are sent oldest first.
            .max_by_key(|(score, _)| *score)
            .map(|(_, s)| s.to_owned())
    };
    best(all.iter().filter(named).collect()).or_else(|| best(all.iter().collect()))
}

pub fn response(body: &str) -> String {
    if sse::looks_like(body) {
        return streamed(body);
    }
    match serde_json::from_str::<Value>(body) {
        Ok(v) => {
            let mut all = Vec::new();
            strings(&v, "", &mut all);
            all.into_iter()
                .max_by_key(|(_, s)| language_score(s))
                .filter(|(_, s)| language_score(s) > 0)
                .map(|(_, s)| s.to_owned())
                .unwrap_or_default()
        }
        // Newline-delimited JSON is the other common way to stream.
        Err(_) if body.trim_start().starts_with('{') => {
            let events: String = body.lines().map(|l| format!("data: {l}\n\n")).collect();
            streamed(&events)
        }
        Err(_) => String::new(),
    }
}

/// Joins fragments per JSON location and returns the richest location.
fn streamed(body: &str) -> String {
    let mut by_place: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for event in sse::events(body) {
        if let Ok(v) = serde_json::from_str::<Value>(&event.data) {
            place(&v, &mut String::new(), &mut by_place);
        }
    }
    by_place
        .into_values()
        .map(|parts| join(&parts))
        .max_by_key(|s| language_score(s))
        .filter(|s| language_score(s) > 0)
        .unwrap_or_default()
}

fn place(value: &Value, at: &mut String, out: &mut BTreeMap<String, Vec<String>>) {
    let mut descend = |key: &str, inner: &Value| {
        let len = at.len();
        at.push('/');
        at.push_str(key);
        place(inner, at, out);
        at.truncate(len);
    };
    match value {
        Value::Object(map) => map.iter().for_each(|(k, v)| descend(k, v)),
        Value::Array(items) => items.iter().for_each(|v| descend("*", v)),
        Value::String(s) => out.entry(at.clone()).or_default().push(s.clone()),
        _ => {}
    }
}

/// Some services send deltas, others repeat the answer so far. Labels that
/// are the same in every event, such as `"type"`, collapse to one copy.
fn join(parts: &[String]) -> String {
    let cumulative = parts.len() > 1 && parts.windows(2).all(|w| w[1].starts_with(w[0].as_str()));
    if cumulative {
        parts.last().cloned().unwrap_or_default()
    } else {
        parts.concat()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn finds_the_question_among_ids_and_settings() {
        let req = json!({
            "session": "8f14e45fceea167a5a36dedd4bea2543",
            "options": {"mode": "balanced", "locale": "en-US"},
            "query": "How do I rotate a certificate?"
        });
        assert_eq!(prompt(&req).unwrap(), "How do I rotate a certificate?");
        assert_eq!(prompt(&json!({"id": "123", "n": 4})), None);
    }

    #[test]
    fn joins_deltas_and_collapses_snapshots() {
        let deltas = "data: {\"t\":\"tok\",\"d\":\"Use \"}\n\ndata: {\"t\":\"tok\",\"d\":\"openssl now\"}\n\n";
        assert_eq!(response(deltas), "Use openssl now");
        let snapshots = "data: {\"a\":\"Use\"}\n\ndata: {\"a\":\"Use openssl\"}\n\n";
        assert_eq!(response(snapshots), "Use openssl");
        let ndjson = "{\"response\":\"Hello \"}\n{\"response\":\"there you\"}\n";
        assert_eq!(response(ndjson), "Hello there you");
    }
}
