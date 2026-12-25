//! Copies bodies as they stream past, then turns each finished exchange into
//! a redacted envelope. Traffic never waits for any of this.

use crate::{
    block::{Held, Why},
    buffer::{Buffer, Pushed},
    state::Active,
    upload,
};
use bytes::Bytes;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use saiph_core::{
    catalog::MatchKind,
    model::{Channel, Envelope, Payload},
    parse::{Exchange, ends_answer, parse},
    policy::ParseAt,
    redact,
};
use std::{
    io::Read,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
    },
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};
use tokio::sync::{Notify, mpsc};

/// Upper bound on memory held by all copies together.
const MEMORY_BUDGET: usize = 64 * 1024 * 1024;
const QUEUE: usize = 256;

#[derive(Default)]
pub struct Counters {
    pub captured: AtomicU64,
    pub dropped: AtomicU64,
    memory: AtomicUsize,
}

/// A bounded copy of one body.
struct Copied {
    data: Vec<u8>,
    limit: usize,
    cut: bool,
    counters: Arc<Counters>,
}

impl Copied {
    fn push(&mut self, chunk: &[u8]) {
        if self.cut {
            return;
        }
        let used = self.counters.memory.fetch_add(chunk.len(), Relaxed);
        if self.data.len() + chunk.len() > self.limit || used + chunk.len() > MEMORY_BUDGET {
            self.counters.memory.fetch_sub(chunk.len(), Relaxed);
            self.cut = true;
            return;
        }
        self.data.extend_from_slice(chunk);
    }
}

impl Drop for Copied {
    fn drop(&mut self) {
        self.counters.memory.fetch_sub(self.data.len(), Relaxed);
    }
}

/// What is known when the request head arrives.
#[derive(Clone)]
pub struct Head {
    pub active: Arc<Active>,
    pub service: String,
    pub parser: String,
    pub kind: MatchKind,
    pub personal: bool,
    pub os_user: String,
    pub channel: Channel,
    pub app: Option<String>,
    pub host: String,
    pub method: String,
    pub path: String,
    pub request_type: String,
    pub request_encoding: String,
}

impl Head {
    /// Whether one request and its answer are a turn by themselves.
    pub fn is_whole_exchange(&self) -> bool {
        let parser = self.active.catalog.catalog().parsers.get(&self.parser);
        parser.is_none_or(|p| p.channel.is_none())
    }
}

/// Follows one exchange. Dropping it, for whatever reason, submits it.
pub struct Pending {
    head: Option<Head>,
    started: Instant,
    captured_at: chrono::DateTime<chrono::Utc>,
    request: Arc<Mutex<Copied>>,
    response: Copied,
    pub status: u16,
    pub response_type: String,
    pub response_encoding: String,
    finished: bool,
    blocked: Option<Why>,
    recorder: Recorder,
}

pub struct Finished {
    head: Head,
    captured_at: chrono::DateTime<chrono::Utc>,
    duration_ms: u64,
    request: Arc<Mutex<Copied>>,
    response: Copied,
    status: u16,
    response_type: String,
    response_encoding: String,
    finished: bool,
    blocked: Option<Why>,
}

#[derive(Clone)]
pub struct Recorder {
    queue: mpsc::Sender<Finished>,
    pub counters: Arc<Counters>,
}

impl Recorder {
    pub fn new() -> (Self, mpsc::Receiver<Finished>) {
        let (queue, rx) = mpsc::channel(QUEUE);
        let counters = Arc::default();
        (Self { queue, counters }, rx)
    }

    pub fn follow(&self, head: Head) -> Pending {
        let limit = head.active.policy.settings.max_body_bytes;
        let copied = || Copied {
            data: Vec::new(),
            limit,
            cut: false,
            counters: self.counters.clone(),
        };
        Pending {
            head: Some(head),
            started: Instant::now(),
            captured_at: chrono::Utc::now(),
            request: Arc::new(Mutex::new(copied())),
            response: copied(),
            status: 0,
            response_type: String::new(),
            response_encoding: String::new(),
            finished: false,
            blocked: None,
            recorder: self.clone(),
        }
    }

    /// Something the agent did not let through.
    pub fn stopped(&self, head: Head, why: Why, request: &[u8]) {
        let mut pending = self.follow(head);
        pending.sent(request);
        pending.status = match why {
            Why::Service => 403,
            Why::Secret => 400,
        };
        pending.blocked = Some(why);
        pending.finished = true;
    }
}

/// For conversations that arrive as messages rather than as two bodies.
impl Pending {
    /// For what is only heard of afterwards.
    pub fn began(&mut self, ago: Duration) {
        self.started = self.started.checked_sub(ago).unwrap_or(self.started);
        self.captured_at -= ago;
    }

    pub fn sent(&mut self, data: &[u8]) {
        self.request
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(data);
    }

    pub fn received(&mut self, data: &[u8]) {
        self.response.push(data);
    }

    pub fn ends_answer(&self, parser: &str, message: &str) -> bool {
        let head = self.head.as_ref();
        let parsers = head.map(|h| &h.active.catalog.catalog().parsers);
        parsers
            .and_then(|p| p.get(parser))
            .is_some_and(|p| ends_answer(p, message))
    }

    pub fn finished(&mut self) {
        self.finished = true;
    }
}

impl Pending {
    pub fn request_body(&self, inner: Held) -> RequestTee {
        RequestTee {
            inner,
            copy: self.request.clone(),
        }
    }

    /// Nothing was asked or answered after all.
    pub fn forget(mut self) {
        self.head = None;
    }

    pub fn response_body(self, inner: Incoming) -> ResponseTee {
        ResponseTee {
            inner,
            pending: self,
        }
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        let Some(head) = self.head.take() else { return };
        let empty = |counters| Copied {
            data: Vec::new(),
            limit: 0,
            cut: true,
            counters,
        };
        let done = Finished {
            head,
            captured_at: self.captured_at,
            duration_ms: self.started.elapsed().as_millis() as u64,
            request: self.request.clone(),
            response: std::mem::replace(&mut self.response, empty(self.recorder.counters.clone())),
            status: self.status,
            response_type: std::mem::take(&mut self.response_type),
            response_encoding: std::mem::take(&mut self.response_encoding),
            finished: self.finished,
            blocked: self.blocked,
        };
        if self.recorder.queue.try_send(done).is_err() {
            self.recorder.counters.dropped.fetch_add(1, Relaxed);
        }
    }
}

pub struct RequestTee {
    inner: Held,
    copy: Arc<Mutex<Copied>>,
}

impl Body for RequestTee {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let frame = ready!(Pin::new(&mut self.inner).poll_frame(cx));
        if let Some(Ok(f)) = &frame
            && let Some(data) = f.data_ref()
        {
            self.copy
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(data);
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

pub struct ResponseTee {
    inner: Incoming,
    pending: Pending,
}

impl Body for ResponseTee {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let frame = ready!(Pin::new(&mut self.inner).poll_frame(cx));
        match &frame {
            Some(Ok(f)) => {
                if let Some(data) = f.data_ref() {
                    self.pending.response.push(data);
                }
                // hyper stops polling once a known length is reached.
                self.pending.finished = self.inner.is_end_stream();
            }
            None => self.pending.finished = true,
            Some(Err(_)) => {}
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Drains the queue into the buffer. One at a time keeps CPU use bounded.
pub async fn run(
    mut queue: mpsc::Receiver<Finished>,
    buffer: Arc<Buffer>,
    counters: Arc<Counters>,
    wake_sender: Arc<Notify>,
) {
    while let Some(done) = queue.recv().await {
        let (buffer, counters) = (buffer.clone(), counters.clone());
        let stored = tokio::task::spawn_blocking(move || {
            let settings = done.head.active.policy.settings.clone();
            let Some(event) = envelope(done) else {
                return anyhow::Ok(false);
            };
            counters.captured.fetch_add(1, Relaxed);
            let lost = match buffer.push(&event, settings.buffer_max_bytes, settings.when_full)? {
                Pushed::Stored { evicted } => evicted as u64,
                Pushed::Full => 1,
            };
            counters.dropped.fetch_add(lost, Relaxed);
            Ok(true)
        });
        match stored.await {
            Ok(Ok(true)) => wake_sender.notify_one(),
            Ok(Ok(false)) => {}
            Ok(Err(e)) => tracing::error!("buffering an event: {e:#}"),
            // Nothing about the content is logged: a panic message could quote it.
            Err(_) => tracing::error!("processing an event failed"),
        }
    }
}

fn envelope(done: Finished) -> Option<Envelope> {
    let Finished { head, .. } = done;
    let settings = &head.active.policy.settings;
    let request = done.request.lock().unwrap_or_else(|e| e.into_inner());
    let whole_service = done.blocked == Some(Why::Service);
    // Nothing left the device, for example because the host was unreachable.
    if request.data.is_empty() && !whole_service {
        return None;
    }
    let truncated = request.cut || done.response.cut || !done.finished;

    let payload = if head.personal || whole_service {
        let reason = match whole_service {
            true => "blocked_service",
            false => "personal_account",
        };
        Payload::MetadataOnly {
            reason: reason.into(),
        }
    } else if head.kind == MatchKind::Upload {
        let body = decode(&head.request_encoding, &request.data, usize::MAX);
        let files = upload::describe(&head.request_type, &body, !request.cut);
        if files.is_empty() {
            return None;
        }
        Payload::Upload { files }
    } else {
        // A small compressed body can expand enormously.
        let limit = settings.max_body_bytes.saturating_mul(4);
        let text = |encoding: &str, data: &[u8]| {
            String::from_utf8(decode(encoding, data, limit))
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
        };
        let sent = text(&head.request_encoding, &request.data);
        let answered = text(&done.response_encoding, &done.response.data);
        chat(&head, sent, &done.response_type, answered, truncated)
    };
    Some(Envelope {
        id: uuid::Uuid::now_v7(),
        captured_at: done.captured_at,
        os_user: head.os_user,
        channel: head.channel,
        app: head.app,
        service: head.service,
        parser: head.parser,
        host: head.host,
        method: head.method,
        // A conversation id in the path would still be personal content.
        path: if head.personal {
            String::new()
        } else {
            redact::text(&head.path)
        },
        status: done.status,
        duration_ms: done.duration_ms,
        truncated,
        policy_version: head.active.policy.version,
        agent_version: crate::VERSION.into(),
        blocked: done.blocked.is_some(),
        payload,
    })
}

fn chat(head: &Head, sent: String, response_type: &str, answered: String, cut: bool) -> Payload {
    let request = redact::body(&head.request_type, &sent);
    let response = redact::body(response_type, &answered);
    if head.active.policy.settings.parse_at == ParseAt::Edge
        && let Some(spec) = head.active.catalog.catalog().parsers.get(&head.parser)
        && let Some(mut parsed) = parse(
            spec,
            &Exchange {
                path: &head.path,
                request: &request,
                response: &response,
                cut_short: cut,
            },
        )
    {
        // Again, now that a secret split across stream events is whole.
        for text in [
            &mut parsed.prompt,
            &mut parsed.context,
            &mut parsed.response,
        ] {
            *text = redact::text(text);
        }
        return Payload::Parsed(parsed);
    }
    Payload::Raw {
        request_type: head.request_type.clone(),
        request,
        response_type: response_type.to_owned(),
        response,
    }
}

/// Undoes `Content-Encoding`. A cut-off stream yields what it held so far.
pub fn decode(encoding: &str, data: &[u8], limit: usize) -> Vec<u8> {
    let mut out = data.to_vec();
    // Encodings are listed in the order they were applied.
    for name in encoding.rsplit(',').map(str::trim) {
        let input = std::io::Cursor::new(std::mem::take(&mut out));
        let reader: Box<dyn Read> = match name.to_ascii_lowercase().as_str() {
            "gzip" | "x-gzip" => Box::new(flate2::read::MultiGzDecoder::new(input)),
            "deflate" => Box::new(flate2::read::ZlibDecoder::new(input)),
            "br" => Box::new(brotli::Decompressor::new(input, 4096)),
            "zstd" => match zstd::Decoder::new(input) {
                Ok(d) => Box::new(d),
                Err(_) => return vec![],
            },
            _ => Box::new(input),
        };
        let mut reader = reader.take(limit as u64);
        let mut chunk = [0u8; 16 * 1024];
        while let Ok(n @ 1..) = reader.read(&mut chunk) {
            out.extend_from_slice(&chunk[..n]);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn compressed_bodies_are_decoded_even_when_cut() {
        let text = "data: {\"t\":\"hello\"}\n\n".repeat(500);
        let mut gz = flate2::write::GzEncoder::new(vec![], flate2::Compression::fast());
        gz.write_all(text.as_bytes()).unwrap();
        let gz = gz.finish().unwrap();
        assert_eq!(decode("gzip", &gz, usize::MAX), text.as_bytes());
        let partial = decode("gzip", &gz[..gz.len() / 2], usize::MAX);
        assert!(!partial.is_empty() && text.as_bytes().starts_with(&partial));

        let zst = zstd::encode_all(text.as_bytes(), 3).unwrap();
        assert_eq!(decode("zstd", &zst, usize::MAX), text.as_bytes());
        assert_eq!(decode("zstd", &zst, 100).len(), 100, "expansion is bounded");
        let mut br = vec![];
        brotli::CompressorWriter::new(&mut br, 4096, 5, 20)
            .write_all(text.as_bytes())
            .unwrap();
        assert_eq!(decode("br", &br, usize::MAX), text.as_bytes());
        assert_eq!(decode("", b"plain", usize::MAX), b"plain");
    }
}
