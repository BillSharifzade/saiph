//! Follows questions and answers that travel in separate requests, over
//! Google's WebChannel. The decoding is in [`saiph_core::webchannel`].

use crate::{
    capture::{Head, Recorder},
    ws::{SILENCE, Turns},
};
use bytes::Bytes;
use hyper::body::{Body, Frame, SizeHint};
use saiph_core::{
    catalog::ChannelSpec,
    webchannel::{self, Reader},
};
use serde_json::{Map, Value};
use std::{
    collections::HashMap,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll, ready},
    time::Instant,
};

const MOST: usize = 1024;

pub type Describe = Box<dyn Fn() -> Option<Head> + Send + Sync>;

struct Session {
    turns: Turns<Describe>,
    /// The answer so far. Each message repeats what came before.
    latest: Map<String, Value>,
    heard: Instant,
}

impl Session {
    fn finish(&mut self) {
        if !self.latest.is_empty() {
            let latest = Value::Object(std::mem::take(&mut self.latest));
            self.turns.answered(&latest.to_string());
        }
        self.turns.finish();
    }
}

#[derive(Default)]
pub struct Channels(Mutex<HashMap<String, Session>>);

impl Channels {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Session>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// An answer that breaks off is finished by silence.
    async fn watch(self: Arc<Self>, id: String) {
        loop {
            tokio::time::sleep(SILENCE / 4).await;
            let mut sessions = self.lock();
            let Some(session) = sessions.get_mut(&id) else {
                return;
            };
            if session.heard.elapsed() > SILENCE {
                session.finish();
                sessions.remove(&id);
                return;
            }
        }
    }
}

/// One request's place in its session.
pub struct Line {
    channels: Arc<Channels>,
    recorder: Recorder,
    id: String,
    spec: ChannelSpec,
    limit: usize,
    /// Taken by the first question of a session.
    describe: Option<Describe>,
    form: Vec<u8>,
    reader: Reader,
}

impl Line {
    /// `None` if this service does not talk over a channel, or if the request
    /// belongs to no session.
    pub fn new(
        channels: &Arc<Channels>,
        recorder: &Recorder,
        head: &Head,
        query: &str,
        describe: Describe,
    ) -> Option<Self> {
        let parser = head.active.catalog.catalog().parsers.get(&head.parser)?;
        let spec = parser.channel.clone()?;
        let mut query = url::form_urlencoded::parse(query.as_bytes());
        let (_, session) = query.find(|(name, _)| *name == spec.session)?;
        Some(Self {
            channels: channels.clone(),
            recorder: recorder.clone(),
            id: format!("{} {} {session}", head.os_user, head.host),
            spec,
            limit: head.active.policy.settings.max_body_bytes,
            describe: Some(describe),
            form: Vec::new(),
            reader: Reader::default(),
        })
    }

    pub fn sent(&mut self, piece: &[u8], ended: bool) {
        if self.form.len() + piece.len() <= self.limit {
            self.form.extend_from_slice(piece);
        }
        if !ended {
            return;
        }
        for message in webchannel::sent(&std::mem::take(&mut self.form), &self.spec.sent) {
            let mut sessions = self.channels.lock();
            if sessions.len() >= MOST {
                sessions.clear();
            }
            if !sessions.contains_key(&self.id) {
                let Some(describe) = self.describe.take() else {
                    return;
                };
                let session = Session {
                    turns: Turns::new(self.recorder.clone(), describe),
                    latest: Map::new(),
                    heard: Instant::now(),
                };
                sessions.insert(self.id.clone(), session);
                tokio::spawn(self.channels.clone().watch(self.id.clone()));
            }
            if let Some(session) = sessions.get_mut(&self.id) {
                session.finish();
                session.heard = Instant::now();
                session.turns.asked(&Value::Object(message).to_string());
            }
        }
    }

    pub fn received(&mut self, piece: &[u8]) {
        let messages = self.reader.feed(piece, &self.spec.received, self.limit);
        for message in messages {
            let mut sessions = self.channels.lock();
            let Some(session) = sessions.get_mut(&self.id) else {
                return;
            };
            session.heard = Instant::now();
            let last = session.turns.ends(&Value::Object(message.clone()));
            session.latest.extend(message);
            if last {
                session.finish();
            }
        }
    }
}

/// Passes a body on and shows each piece, and whether it was the last.
pub struct Tap<B, F> {
    inner: B,
    see: F,
}

impl<B, F: FnMut(&[u8], bool) + Unpin> Tap<B, F> {
    pub fn new(inner: B, see: F) -> Self {
        Self { inner, see }
    }
}

impl<B, F> Body for Tap<B, F>
where
    B: Body<Data = Bytes> + Unpin,
    F: FnMut(&[u8], bool) + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        let frame = ready!(Pin::new(&mut self.inner).poll_frame(cx));
        let ended = self.inner.is_end_stream();
        match &frame {
            Some(Ok(f)) => {
                let data = f.data_ref().map_or(&[][..], |d| d);
                (self.see)(data, ended);
            }
            None => (self.see)(&[], true),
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
