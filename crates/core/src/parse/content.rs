//! Message content comes as strings, blocks or nested parts. This flattens
//! the shapes the major APIs share and keeps typed text apart from material
//! that was merely attached.

use crate::{model::FileMeta, redact::blob_marker_parts};
use serde_json::Value;

#[derive(Debug, Default)]
pub struct Text {
    /// Written by the person, or by the model in a response.
    pub said: String,
    /// Tool results and attached documents.
    pub attached: String,
}

const ATTACHED_TYPES: &[&str] = &[
    "tool_result",
    "function_call_output",
    "custom_tool_call_output",
    "local_shell_call_output",
    "document",
    "search_result",
];

/// Model-side bookkeeping that is neither prompt nor answer.
const SKIPPED_TYPES: &[&str] = &[
    "tool_use",
    "function_call",
    "custom_tool_call",
    "local_shell_call",
    "reasoning",
    "thinking",
    "redacted_thinking",
];

pub fn push_line(out: &mut String, text: &str) {
    let text = text.trim();
    if text.is_empty() {
        return;
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(text);
}

pub fn flatten(value: &Value) -> Text {
    let mut out = Text::default();
    walk(value, false, &mut out);
    out
}

fn walk(value: &Value, attached: bool, out: &mut Text) {
    match value {
        Value::String(s) if blob_marker_parts(s).is_none() => {
            push_line(
                if attached {
                    &mut out.attached
                } else {
                    &mut out.said
                },
                s,
            );
        }
        Value::Array(items) => items.iter().for_each(|v| walk(v, attached, out)),
        Value::Object(map) => {
            let kind = map.get("type").and_then(Value::as_str).unwrap_or("");
            if SKIPPED_TYPES.contains(&kind) || map.get("thought") == Some(&Value::Bool(true)) {
                return;
            }
            if let Some(result) = map.get("functionResponse") {
                walk(result.get("response").unwrap_or(result), true, out);
                return;
            }
            let attached = attached || ATTACHED_TYPES.contains(&kind);
            for key in ["text", "content", "parts", "output", "result"] {
                if let Some(inner) = map.get(key) {
                    return walk(inner, attached, out);
                }
            }
            // Plain-text documents carry their body in `source.data`.
            if let Some(source) = map.get("source")
                && source.get("type").and_then(Value::as_str) == Some("text")
                && let Some(data) = source.get("data")
            {
                walk(data, true, out);
            }
        }
        _ => {}
    }
}

fn string_of(map: &Value, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|k| map.get(*k)?.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Reads a file description with whichever field names the service uses.
pub fn file_of(value: &Value) -> Option<FileMeta> {
    let meta = FileMeta {
        name: string_of(value, &["file_name", "filename", "name", "title"]),
        media_type: string_of(value, &["file_type", "mime_type", "mimeType", "media_type"]),
        size: ["file_size", "size_bytes", "size"]
            .iter()
            .find_map(|k| value.get(*k)?.as_u64()),
        ..FileMeta::default()
    };
    (meta.name.is_some() || meta.size.is_some()).then_some(meta)
}

/// Finds inline files, whose data the agent already replaced by a marker.
pub fn inline_files(value: &Value, out: &mut Vec<FileMeta>) {
    match value {
        Value::Array(items) => items.iter().for_each(|v| inline_files(v, out)),
        Value::Object(map) => {
            for (key, inner) in map {
                match inner.as_str().and_then(blob_marker_parts) {
                    Some((size, sha256)) => out.push(FileMeta {
                        name: string_of(value, &["filename", "name", "title"]),
                        media_type: string_of(value, &["media_type", "mime_type", "mimeType"]),
                        size: Some(size),
                        sha256: Some(sha256),
                        ..FileMeta::default()
                    }),
                    None if key != "tool_use" => inline_files(inner, out),
                    None => {}
                }
            }
        }
        _ => {}
    }
}
