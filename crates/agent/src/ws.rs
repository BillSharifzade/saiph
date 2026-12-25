//! Reads WebSocket conversations as they pass. Frames are forwarded before
//! they are looked at, so a mistake here cannot delay or change a message.
//! Only when the policy blocks secrets do questions wait until they are whole.

use crate::{
    block::{self, Why},
    capture::{Head, Pending, Recorder},
};
use saiph_core::parse;
use std::{
    io,
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};

/// An answer without an end marker counts as finished after this silence.
pub const SILENCE: Duration = Duration::from_secs(60);
/// SignalR, a protocol on top of WebSocket, ends each record with this.
pub const RECORD_END: char = '\u{1e}';

/// Collects the text messages in one direction of a connection.
struct Frames {
    limit: usize,
    head: Vec<u8>,
    /// Payload bytes still to come in the current frame.
    left: u64,
    mask: Option<[u8; 4]>,
    at: usize,
    last: bool,
    control: bool,
    message: Vec<u8>,
    readable: bool,
}

impl Frames {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            head: Vec::with_capacity(14),
            left: 0,
            mask: None,
            at: 0,
            last: true,
            control: false,
            message: Vec::new(),
            readable: false,
        }
    }

    fn feed(&mut self, mut data: &[u8], mut each: impl FnMut(&str)) {
        while !data.is_empty() {
            if self.left == 0 {
                self.head.push(data[0]);
                data = &data[1..];
                if !self.start_frame() {
                    continue;
                }
            } else {
                let n = usize::try_from(self.left).map_or(data.len(), |l| l.min(data.len()));
                self.take(&data[..n]);
                data = &data[n..];
                self.left -= n as u64;
            }
            if self.left == 0 && self.last && !self.control {
                if self.readable
                    && let Ok(text) = std::str::from_utf8(&self.message)
                {
                    text.split(RECORD_END)
                        .filter(|r| !r.is_empty())
                        .for_each(&mut each);
                }
                self.message = Vec::new();
            }
        }
    }

    /// Whether no message is under way.
    fn between(&self) -> bool {
        self.left == 0 && self.last && self.head.is_empty()
    }

    /// Returns whether the frame's head is complete.
    fn start_frame(&mut self) -> bool {
        let h = &self.head;
        if h.len() < 2 {
            return false;
        }
        let wide = match h[1] & 0x7f {
            126 => 2,
            127 => 8,
            _ => 0,
        };
        let masked = h[1] & 0x80 != 0;
        if h.len() < 2 + wide + if masked { 4 } else { 0 } {
            return false;
        }
        self.left = match wide {
            0 => u64::from(h[1] & 0x7f),
            _ => h[2..2 + wide]
                .iter()
                .fold(0, |n, b| (n << 8) | u64::from(*b)),
        };
        self.mask = masked.then(|| [h[2 + wide], h[3 + wide], h[4 + wide], h[5 + wide]]);
        self.at = 0;
        self.control = h[0] & 0x08 != 0;
        if !self.control {
            self.last = h[0] & 0x80 != 0;
            // Continuations keep the kind of the first frame. A set reserved
            // bit means an extension such as compression.
            if h[0] & 0x0f != 0 {
                self.readable = h[0] & 0x7f == 1;
                self.message.clear();
            }
        }
        self.head.clear();
        true
    }

    fn take(&mut self, data: &[u8]) {
        let start = self.at;
        self.at = (self.at + data.len()) % 4;
        if self.control || !self.readable {
            return;
        }
        if self.message.len() + data.len() > self.limit {
            self.readable = false;
            self.message = Vec::new();
            return;
        }
        match self.mask {
            Some(mask) => self.message.extend(
                data.iter()
                    .enumerate()
                    .map(|(i, b)| b ^ mask[(start + i) % 4]),
            ),
            None => self.message.extend_from_slice(data),
        }
    }
}

/// Cuts a connection into turns: each question a person sends starts one.
pub struct Turns<F> {
    /// Describes the next turn, or `None` while nothing may be recorded.
    head: F,
    recorder: Recorder,
    current: Option<(Pending, String)>,
    heard: Instant,
}

impl<F: Fn() -> Option<Head>> Turns<F> {
    pub fn new(recorder: Recorder, head: F) -> Self {
        Self {
            head,
            recorder,
            current: None,
            heard: Instant::now(),
        }
    }

    /// Whether this message must not leave. It is recorded as stopped.
    fn stops(&self, message: &str) -> bool {
        let Some(head) = (self.head)().filter(block::checks) else {
            return false;
        };
        let stops = !block::secrets(&head, message.as_bytes()).is_empty();
        if stops {
            self.recorder.stopped(head, Why::Secret, message.as_bytes());
        }
        stops
    }

    fn checks(&self) -> bool {
        (self.head)().is_some_and(|h| block::checks(&h))
    }

    pub fn asked(&mut self, message: &str) {
        let Some(head) = (self.head)() else {
            self.current = None;
            return;
        };
        let parser = head.parser.clone();
        let parsers = &head.active.catalog.catalog().parsers;
        if !parsers
            .get(&parser)
            .is_some_and(|p| parse::starts_turn(p, message))
        {
            return;
        }
        self.finish();
        let mut pending = self.recorder.follow(head);
        pending.sent(message.as_bytes());
        pending.status = 200;
        // Kept as server-sent events, which every parser already reads.
        pending.response_type = "text/event-stream".into();
        self.current = Some((pending, parser));
        self.heard = Instant::now();
    }

    pub fn answered(&mut self, message: &str) {
        let Some((pending, parser)) = &mut self.current else {
            return;
        };
        self.heard = Instant::now();
        let event = format!("data: {}\n\n", message.replace('\n', "\ndata: "));
        pending.received(event.as_bytes());
        if pending.ends_answer(parser, message) {
            self.finish();
        }
    }

    pub fn ends(&self, message: &serde_json::Value) -> bool {
        let current = self.current.as_ref();
        current.is_some_and(|(p, parser)| p.ends_answer(parser, &message.to_string()))
    }

    pub fn finish(&mut self) {
        if let Some((mut pending, _)) = self.current.take() {
            pending.finished();
        }
    }

    pub fn finish_if_silent(&mut self) {
        if self.heard.elapsed() > SILENCE {
            self.finish();
        }
    }
}

/// Like [`pump`], but nothing leaves before the messages in it are whole and
/// were looked at. One that may not leave ends the connection, which is the
/// only answer this protocol has.
async fn pump_checked<R: AsyncRead, W: AsyncWrite>(
    mut from: ReadHalf<R>,
    mut to: WriteHalf<W>,
    limit: usize,
    mut check: impl FnMut(&[u8]) -> Checked,
) -> io::Result<()> {
    let mut chunk = vec![0; 16 * 1024];
    let mut held = Vec::new();
    loop {
        let n = from.read(&mut chunk).await?;
        if n == 0 {
            to.write_all(&held).await?;
            return to.shutdown().await;
        }
        held.extend_from_slice(&chunk[..n]);
        match check(&chunk[..n]) {
            Checked::Stop => return Err(io::ErrorKind::PermissionDenied.into()),
            Checked::Wait if held.len() <= limit => continue,
            Checked::Wait | Checked::Pass => {}
        }
        to.write_all(&held).await?;
        to.flush().await?;
        held.clear();
    }
}

enum Checked {
    Pass,
    Wait,
    Stop,
}

async fn pump<R: AsyncRead, W: AsyncWrite>(
    mut from: ReadHalf<R>,
    mut to: WriteHalf<W>,
    mut seen: impl FnMut(&[u8]),
) -> io::Result<()> {
    let mut chunk = vec![0; 16 * 1024];
    loop {
        let n = from.read(&mut chunk).await?;
        if n == 0 {
            return to.shutdown().await;
        }
        to.write_all(&chunk[..n]).await?;
        to.flush().await?;
        seen(&chunk[..n]);
    }
}

/// Relays until both sides are done, recording turns along the way.
pub async fn relay<C, S>(
    client: C,
    server: S,
    limit: usize,
    recorder: Recorder,
    head: impl Fn() -> Option<Head>,
) where
    C: AsyncRead + AsyncWrite,
    S: AsyncRead + AsyncWrite,
{
    let turns = Mutex::new(Turns::new(recorder, head));
    let lock = || turns.lock().unwrap_or_else(|e| e.into_inner());
    let (from_client, to_client) = tokio::io::split(client);
    let (from_server, to_server) = tokio::io::split(server);
    let (mut questions, mut answers) = (Frames::new(limit), Frames::new(limit));
    let checked = lock().checks();
    let up = async {
        if !checked {
            return pump(from_client, to_server, |data| {
                questions.feed(data, |m| lock().asked(m));
            })
            .await;
        }
        pump_checked(from_client, to_server, limit, |data| {
            let mut stop = false;
            questions.feed(data, |m| {
                let mut turns = lock();
                stop |= turns.stops(m);
                if !stop {
                    turns.asked(m);
                }
            });
            match (stop, questions.between()) {
                (true, _) => Checked::Stop,
                (false, true) => Checked::Pass,
                (false, false) => Checked::Wait,
            }
        })
        .await
    };
    let down = pump(from_server, to_client, |data| {
        answers.feed(data, |m| lock().answered(m));
    });
    let silence = async {
        loop {
            tokio::time::sleep(SILENCE / 4).await;
            lock().finish_if_silent();
        }
    };
    tokio::select! {
        _ = async { tokio::try_join!(up, down) } => {}
        () = silence => {}
    }
    lock().finish();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(first: u8, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
        let bit = if mask.is_some() { 0x80 } else { 0 };
        let mut out = vec![first];
        match payload.len() {
            n @ 0..126 => out.push(bit | n as u8),
            n @ 126..65536 => {
                out.push(bit | 126);
                out.extend((n as u16).to_be_bytes());
            }
            n => {
                out.push(bit | 127);
                out.extend((n as u64).to_be_bytes());
            }
        }
        let mask = mask.inspect(|m| out.extend(m)).unwrap_or_default();
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        out
    }

    #[test]
    fn messages_survive_any_split_of_the_bytes() {
        let mask = Some([1, 2, 3, 250]);
        let long = "длинный текст ".repeat(9000);
        let mut wire = frame(0x81, "привет".as_bytes(), mask);
        wire.extend(frame(0x01, b"one, ", mask));
        wire.extend(frame(0x89, b"ping", mask));
        wire.extend(frame(0x80, b"two", mask));
        wire.extend(frame(0x82, b"binary", mask));
        wire.extend(frame(0xc1, b"compressed", mask));
        wire.extend(frame(0x81, b"", mask));
        wire.extend(frame(0x81, long.as_bytes(), None));
        wire.extend(frame(0x81, b"{\"type\":6}\x1e{\"type\":1}\x1e", mask));
        for step in [1, 3, 1000, wire.len()] {
            let mut frames = Frames::new(1 << 20);
            let mut got = Vec::new();
            for part in wire.chunks(step) {
                frames.feed(part, |m| got.push(m.to_owned()));
            }
            assert_eq!(
                got,
                [
                    "привет",
                    "one, two",
                    long.as_str(),
                    "{\"type\":6}",
                    "{\"type\":1}"
                ],
                "in steps of {step}"
            );
        }
    }

    #[test]
    fn a_message_over_the_limit_is_skipped_and_reading_goes_on() {
        let mut wire = frame(0x81, &[b'x'; 500], None);
        wire.extend(frame(0x81, b"next", None));
        let mut frames = Frames::new(100);
        let mut got = Vec::new();
        frames.feed(&wire, |m| got.push(m.to_owned()));
        assert_eq!(got, ["next"]);
    }
}
