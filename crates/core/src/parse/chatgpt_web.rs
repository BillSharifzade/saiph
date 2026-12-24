//! The ChatGPT web app streams message objects. Older streams repeat the
//! whole message in every event; newer ones send JSON-patch style deltas in
//! which `p` (path) and `o` (operation) are omitted when unchanged.

use super::{content::push_line, sse};
use serde_json::Value;

#[derive(Default)]
pub struct Stream {
    pub text: String,
    pub model: Option<String>,
    pub conversation: Option<String>,
    pub finished: bool,
}

pub fn read(body: &str) -> Stream {
    let mut out = Stream::default();
    let mut messages: Vec<Value> = Vec::new();
    let mut last_path = String::new();
    let mut last_op = String::from("add");

    for event in sse::events(body) {
        if event.data == "[DONE]" {
            out.finished = true;
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(&event.data) else {
            continue;
        };
        if let Some(id) = v.get("conversation_id").and_then(Value::as_str) {
            out.conversation = Some(id.to_owned());
        }
        if v.get("type").and_then(Value::as_str) == Some("message_stream_complete") {
            out.finished = true;
        }
        if v.get("message").is_some_and(Value::is_object) {
            remember(&mut messages, v);
        } else if let Some(value) = v.get("v") {
            if let Some(p) = v.get("p").and_then(Value::as_str) {
                last_path = p.to_owned();
            }
            if let Some(o) = v.get("o").and_then(Value::as_str) {
                last_op = o.to_owned();
            }
            if last_path.is_empty() && value.get("message").is_some() {
                if let Some(id) = value.get("conversation_id").and_then(Value::as_str) {
                    out.conversation = Some(id.to_owned());
                }
                remember(&mut messages, value.clone());
            } else if let Some(current) = messages.last_mut() {
                apply(current, &last_path, &last_op, value);
            }
        }
    }

    for m in messages.iter().map(|m| &m["message"]) {
        if m["author"]["role"] != "assistant" {
            continue;
        }
        if let Some(slug) = m["metadata"]["model_slug"].as_str() {
            out.model = Some(slug.to_owned());
        }
        if m["content"]["content_type"] == "text" {
            for part in m["content"]["parts"].as_array().into_iter().flatten() {
                push_line(&mut out.text, part.as_str().unwrap_or(""));
            }
        }
    }
    out
}

/// Snapshots of the same message replace each other.
fn remember(messages: &mut Vec<Value>, wrapped: Value) {
    let id = &wrapped["message"]["id"];
    match messages
        .iter_mut()
        .find(|m| !id.is_null() && m["message"]["id"] == *id)
    {
        Some(slot) => *slot = wrapped,
        None => messages.push(wrapped),
    }
}

fn apply(root: &mut Value, path: &str, op: &str, value: &Value) {
    if op == "patch" {
        for step in value.as_array().into_iter().flatten() {
            if let (Some(p), Some(o)) = (step["p"].as_str(), step["o"].as_str()) {
                apply(root, p, o, &step["v"]);
            }
        }
        return;
    }
    let Some(target) = root.pointer_mut(path) else {
        return;
    };
    match (op, target, value) {
        ("append", Value::String(s), Value::String(more)) => s.push_str(more),
        ("append", Value::Array(items), Value::Array(more)) => items.extend(more.iter().cloned()),
        ("replace" | "add", target, value) => *target = value.clone(),
        _ => {}
    }
}
