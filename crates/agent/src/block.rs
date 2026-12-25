//! Stops what the policy forbids: whole services, and messages with a
//! password or key in them. Whatever cannot be checked in time passes, so
//! that only what was forbidden ever fails.

use crate::{
    capture::{Head, decode},
    state::Active,
    upload,
    upstream::ProxyBody,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{
    HeaderMap, Response, StatusCode,
    body::{Body, Frame, Incoming, SizeHint},
    header::{self, HeaderValue},
};
use saiph_core::{
    catalog::{MatchKind, ParserSpec, Status},
    model::Finding,
    parse::{Exchange, parse},
    redact, webchannel,
};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    convert::Infallible,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

/// How long a message may take to arrive before it passes unchecked.
const HOLD: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    Service,
    Secret,
}

/// A request body whose beginning was read already.
pub struct Held {
    first: VecDeque<Frame<Bytes>>,
    rest: Option<Incoming>,
    failed: Option<hyper::Error>,
}

impl From<Incoming> for Held {
    fn from(body: Incoming) -> Self {
        Self {
            first: VecDeque::new(),
            rest: Some(body),
            failed: None,
        }
    }
}

impl Held {
    /// Waits for a whole message. The second value is false if it was too
    /// long or too slow; what is missing then follows as it arrives.
    pub async fn read(body: Incoming, limit: usize) -> (Self, bool) {
        let mut held = Self::from(body);
        let mut size = 0;
        let whole = tokio::time::timeout(HOLD, async {
            while let Some(body) = &mut held.rest {
                match body.frame().await {
                    Some(Ok(frame)) => {
                        size += frame.data_ref().map_or(0, Bytes::len);
                        held.first.push_back(frame);
                        if size > limit {
                            return false;
                        }
                    }
                    Some(Err(e)) => {
                        held.failed = Some(e);
                        held.rest = None;
                        return false;
                    }
                    None => held.rest = None,
                }
            }
            true
        })
        .await;
        (held, whole.unwrap_or(false))
    }

    pub fn data(&self) -> Vec<u8> {
        let pieces = self.first.iter().filter_map(Frame::data_ref);
        pieces.flat_map(|d| d.iter().copied()).collect()
    }
}

impl Body for Held {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        if let Some(frame) = self.first.pop_front() {
            return Poll::Ready(Some(Ok(frame)));
        }
        if let Some(e) = self.failed.take() {
            return Poll::Ready(Some(Err(e)));
        }
        match &mut self.rest {
            Some(rest) => Pin::new(rest).poll_frame(cx),
            None => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.first.is_empty()
            && self.failed.is_none()
            && self.rest.as_ref().is_none_or(Body::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        let first = self.first.iter().filter_map(Frame::data_ref);
        let first: u64 = first.map(|d| d.len() as u64).sum();
        let rest = self.rest.as_ref().map(Body::size_hint).unwrap_or_default();
        let mut hint = SizeHint::new();
        hint.set_lower(first + rest.lower());
        let most = match (&self.rest, &self.failed) {
            (_, Some(_)) => None,
            (None, None) => Some(first),
            (Some(_), None) => rest.upper().map(|n| first + n),
        };
        if let Some(most) = most {
            hint.set_upper(most);
        }
        hint
    }
}

/// Whether messages to this service have to be looked at before they leave.
pub fn checks(head: &Head) -> bool {
    head.active.policy.settings.block_secrets
}

/// The questions in a request to a service that talks over a WebChannel, or
/// the request itself.
pub fn messages(head: &Head, request: &[u8]) -> Vec<Vec<u8>> {
    let parsers = &head.active.catalog.catalog().parsers;
    match parsers.get(&head.parser).and_then(|p| p.channel.as_ref()) {
        Some(channel) => webchannel::sent(request, &channel.sent)
            .into_iter()
            .map(|m| Value::Object(m).to_string().into_bytes())
            .collect(),
        None => vec![request.to_vec()],
    }
}

/// Passwords and keys in what a person is about to send. Earlier turns, which
/// chat services repeat every time, do not count: they have left already.
/// Neither do requests without a question, such as those that sign in.
pub fn secrets(head: &Head, request: &[u8]) -> Vec<Finding> {
    let limit = head.active.policy.settings.max_body_bytes;
    let mut found = if head.kind == MatchKind::Upload {
        let body = decode(&head.request_encoding, request, limit.saturating_mul(4));
        let files = upload::describe(&head.request_type, &body, true);
        files.into_iter().flat_map(|f| f.findings).collect()
    } else {
        let parsers = &head.active.catalog.catalog().parsers;
        let Some(spec) = parsers.get(&head.parser) else {
            return vec![];
        };
        let body = decode(&head.request_encoding, request, limit.saturating_mul(4));
        let messages = messages(head, &body);
        let texts = messages.iter().filter_map(|m| asked(spec, &head.path, m));
        let texts: Vec<String> = texts.map(|t| redact::text(&t)).collect();
        redact::findings(texts.iter().map(String::as_str))
    };
    found.retain(redact::is_secret);
    found
}

fn asked(spec: &ParserSpec, path: &str, message: &[u8]) -> Option<String> {
    let exchange = Exchange {
        path,
        request: std::str::from_utf8(message).ok()?,
        response: "",
        cut_short: false,
    };
    let parsed = parse(spec, &exchange)?;
    Some(format!("{}\n{}", parsed.prompt, parsed.context))
}

fn policy_name(active: &Active) -> String {
    let notice = active.policy.settings.disclosure.as_ref();
    match notice.map(|n| (&n.notice_reference, &n.notice_url)) {
        Some((name, Some(url))) => format!("the company policy {name} ({url})"),
        Some((name, None)) => format!("the company policy {name}"),
        None => "a company policy".into(),
    }
}

pub fn secret_message(active: &Active, found: &[Finding]) -> String {
    let mut names: Vec<String> = found.iter().map(|f| redact::name(&f.rule)).collect();
    names.dedup();
    format!(
        "Not sent. This message contains what looks like a password or key ({}), and {} does not allow sending those to AI services. Remove it and send the message again.",
        names.join(", "),
        policy_name(active),
    )
}

/// In the shapes that the services' own programs show to people.
pub fn error_body(message: &str) -> String {
    json!({
        "type": "error",
        "error": {
            "type": "invalid_request_error",
            "code": "stopped_by_company_policy",
            "message": message,
        },
        "detail": message,
        "message": message,
    })
    .to_string()
}

/// Readable for the page that asked, wherever it came from: there is nothing
/// in it that the page does not know.
fn answer(
    status: StatusCode,
    kind: &'static str,
    body: String,
    asked: &HeaderMap,
) -> Response<ProxyBody> {
    let body = Full::from(body).map_err(|e: Infallible| match e {});
    let mut response = Response::new(body.boxed());
    *response.status_mut() = status;
    let headers = response.headers_mut();
    for (name, value) in [
        (header::CONTENT_TYPE, kind),
        (header::CACHE_CONTROL, "no-store"),
        (header::ACCESS_CONTROL_ALLOW_CREDENTIALS, "true"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    if let Some(origin) = asked.get(header::ORIGIN) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
    }
    response
}

pub fn refuse_message(message: &str, asked: &HeaderMap) -> Response<ProxyBody> {
    // Programs do not repeat a request that was answered like this.
    let kind = "application/json";
    answer(StatusCode::BAD_REQUEST, kind, error_body(message), asked)
}

/// Names what may be used instead, so that people are not left without.
pub fn refuse_service(active: &Active, name: &str, asked: &HeaderMap) -> Response<ProxyBody> {
    let services = &active.catalog.catalog().services;
    let approved: Vec<&str> = services
        .iter()
        .filter(|s| s.sanctioned && !s.blocked && s.status != Status::Disabled)
        .map(|s| s.name.as_str())
        .collect();
    let why = format!(
        "{name} is not allowed on this computer, under {}.",
        policy_name(active)
    );
    let instead = match approved.split_last() {
        None => String::new(),
        Some((one, [])) => format!("You can use {one}."),
        Some((last, others)) => format!("You can use {} or {last}.", others.join(", ")),
    };
    let page = asked
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("text/html"));
    if !page {
        let message = format!("{why} {instead}");
        let body = error_body(message.trim_end());
        return answer(StatusCode::FORBIDDEN, "application/json", body, asked);
    }
    let html = format!(
        "<!DOCTYPE html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><meta name=\"color-scheme\" content=\"light dark\"><title>Not allowed here</title>\
         <style>body{{font:16px/1.5 system-ui,sans-serif;max-width:34rem;margin:15vh auto;padding:0 1.5rem}}h1{{font-size:1.5rem;line-height:1.25}}</style>\
         <h1>{} is not allowed here</h1><p>{}</p><p>{}</p><p>If you need it for your work, ask your IT department.</p></html>\n",
        escape(name),
        escape(&why),
        escape(&instead),
    );
    let kind = "text/html; charset=utf-8";
    answer(StatusCode::FORBIDDEN, kind, html, asked)
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
