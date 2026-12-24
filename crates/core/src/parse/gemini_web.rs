//! The Gemini web app wraps JSON inside JSON: a form field on the way out,
//! and length-prefixed `wrb.fr` frames on the way back.

use super::path::select;
use serde_json::Value;
use url::form_urlencoded;

#[derive(Default)]
pub struct Request {
    pub prompt: String,
    pub conversation: Option<String>,
    pub file_names: Vec<String>,
}

pub fn request(body: &str) -> Option<Request> {
    let field = form_urlencoded::parse(body.as_bytes())
        .find(|(k, _)| k == "f.req")?
        .1;
    let outer: Value = serde_json::from_str(&field).ok()?;
    let inner: Value = serde_json::from_str(outer.get(1)?.as_str()?).ok()?;
    let conversation = select(&inner, "[2][0]")
        .first()
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    Some(Request {
        prompt: inner.get(0)?.get(0)?.as_str()?.to_owned(),
        conversation,
        file_names: select(&inner, "[0][3][*][1]")
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
    })
}

#[derive(Default)]
pub struct Response {
    pub text: String,
    pub conversation: Option<String>,
}

/// Each frame repeats the answer so far, so the longest one is the answer.
pub fn response(body: &str) -> Response {
    let mut out = Response::default();
    for line in body.lines().filter(|l| l.starts_with('[')) {
        let Ok(frames) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        for frame in frames.as_array().into_iter().flatten() {
            if frame.get(0).and_then(Value::as_str) != Some("wrb.fr") {
                continue;
            }
            let Some(inner) = frame
                .get(2)
                .and_then(Value::as_str)
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
            else {
                continue;
            };
            if let Some(id) = select(&inner, "[1][0]").first().and_then(|v| v.as_str()) {
                out.conversation = Some(id.to_owned());
            }
            if let Some(text) = select(&inner, "[4][0][1][0]")
                .first()
                .and_then(|v| v.as_str())
                && text.len() >= out.text.len()
            {
                out.text = text.to_owned();
            }
        }
    }
    out
}
