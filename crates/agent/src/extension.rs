//! The browser extension: packed and signed here, installed by browser policy.
//!
//! Some sites turn away anything between them and the browser. The agent lets
//! those connections through unread, and records them from inside the page
//! instead. Reports go through the same rules as intercepted traffic.

use crate::{
    capture::{Head, Recorder},
    channel::Describe,
    config::write_private,
    state::Active,
    ws::{RECORD_END, SILENCE, Turns},
};
use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use hyper::{
    HeaderMap,
    header::{HeaderName, HeaderValue, USER_AGENT},
};
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, PublicKeyData, SigningKey};
use saiph_core::{catalog::WEBSOCKET, crypto::sha256};
use serde::{Deserialize, Deserializer};
use serde_json::json;
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    fs,
    io::{Cursor, Write},
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use zip::{ZipWriter, write::SimpleFileOptions};

pub const UPDATES: &str = "/extension/updates.xml";
pub const PACKAGE: &str = "/extension/saiph.crx";
pub const REPORTS: &str = "/extension/reports";
pub const QUESTIONS: &str = "/extension/questions";

pub struct Extension {
    key: KeyPair,
    /// How browsers name it: letters derived from the key.
    pub id: String,
    address: String,
}

impl Extension {
    /// The key is made on first use. It only has to be the same every time.
    pub fn load(dir: &Path, listen: SocketAddr) -> Result<Self> {
        let file = dir.join("extension.key");
        let key = match fs::read_to_string(&file) {
            Ok(pem) => KeyPair::from_pem(&pem).context("reading extension.key")?,
            Err(_) => {
                // The only kind of elliptic key that the package format knows.
                let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
                write_private(&file, key.serialize_pem().as_bytes())?;
                key
            }
        };
        let id = Self::raw_id(&key)
            .iter()
            .flat_map(|b| [b >> 4, b & 15])
            .map(|n| char::from(b'a' + n))
            .collect();
        Ok(Self {
            key,
            id,
            address: format!("http://{listen}"),
        })
    }

    fn raw_id(key: &KeyPair) -> [u8; 16] {
        let hash = sha256(&key.subject_public_key_info());
        std::array::from_fn(|i| hash[i])
    }

    /// The entry for the browser policy `ExtensionInstallForcelist`.
    pub fn policy_entry(&self) -> String {
        format!("{};{}{UPDATES}", self.id, self.address)
    }

    /// Only the extension itself may report. Pages cannot forge this header.
    pub fn is_origin(&self, origin: &[u8]) -> bool {
        origin.strip_prefix(b"chrome-extension://") == Some(self.id.as_bytes())
    }

    /// Goes up with every policy, because the pages it runs on follow the
    /// catalog, with every agent, and when a device moves to a group in which
    /// messages are checked.
    fn version(active: Option<&Active>) -> String {
        let number = |text: &str| text.parse::<u64>().unwrap_or_default();
        let mut parts = crate::VERSION.split(['.', '-']).map(number);
        let mut next = || parts.next().unwrap_or_default();
        let agent = next() * 10_000 + next() * 100 + next();
        let policy = active.map_or(0, |a| a.policy.version);
        let asks = active.is_some_and(|a| a.policy.settings.block_secrets);
        format!(
            "{agent}.{}.{}.{}",
            policy >> 16,
            policy & 0xffff,
            u8::from(asks)
        )
    }

    pub fn updates(&self, active: Option<&Active>) -> String {
        format!(
            "<?xml version='1.0' encoding='UTF-8'?>\n<gupdate xmlns='http://www.google.com/update2/response' protocol='2.0'>\n  <app appid='{}'>\n    <updatecheck codebase='{}{PACKAGE}' version='{}' />\n  </app>\n</gupdate>\n",
            self.id,
            self.address,
            Self::version(active),
        )
    }

    /// The signed package. Without a policy it runs nowhere.
    pub fn package(&self, active: Option<&Active>) -> Result<Vec<u8>> {
        let services = active.map_or(&[][..], |a| &a.catalog.catalog().services);
        let matchers: Vec<_> = services.iter().flat_map(|s| &s.matchers).collect();
        let mut pages: Vec<String> = matchers
            .iter()
            .flat_map(|m| &m.hosts)
            .map(|h| format!("https://{h}/*"))
            .collect();
        pages.sort();
        pages.dedup();
        let watch: Vec<_> = matchers
            .iter()
            .map(|m| json!({"hosts": m.hosts, "methods": m.methods, "paths": m.paths}))
            .collect();
        let limit = active.map_or(0, |a| a.policy.settings.max_body_bytes);
        let ask = active.is_some_and(|a| a.policy.settings.block_secrets);
        let settings = json!({"limit": limit, "watch": watch, "ask": ask}).to_string();

        let script = |file: &str, world: &str| {
            json!({
                "js": [file], "matches": pages, "world": world,
                "run_at": "document_start", "all_frames": true,
                "match_origin_as_fallback": true,
            })
        };
        let scripts = match pages.is_empty() {
            true => vec![],
            false => vec![script("page.js", "MAIN"), script("bridge.js", "ISOLATED")],
        };
        let manifest = json!({
            "manifest_version": 3,
            "name": "Saiph",
            "description": "Records use of AI services under the company monitoring policy.",
            "version": Self::version(active),
            "minimum_chrome_version": "119",
            "update_url": format!("{}{UPDATES}", self.address),
            "host_permissions": [format!("{}/*", self.address)],
            "background": {"service_worker": "relay.js"},
            "content_scripts": scripts,
        });
        let agent = json!({
            "reports": format!("{}{REPORTS}", self.address),
            "questions": format!("{}{QUESTIONS}", self.address),
        })
        .to_string();
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        for (name, text) in [
            ("manifest.json", manifest.to_string()),
            (
                "page.js",
                include_str!("../extension/page.js").replace("SETTINGS", &settings),
            ),
            ("bridge.js", include_str!("../extension/bridge.js").into()),
            (
                "relay.js",
                include_str!("../extension/relay.js").replace("AGENT", &agent),
            ),
        ] {
            zip.start_file(name, SimpleFileOptions::default())?;
            zip.write_all(text.as_bytes())?;
        }
        self.sign(zip.finish()?.into_inner())
    }

    /// Wraps an archive in the CRX3 format: a protobuf header with the public
    /// key and a signature over its id and the archive.
    fn sign(&self, archive: Vec<u8>) -> Result<Vec<u8>> {
        fn field(number: u32, value: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            for mut n in [(number << 3 | 2) as usize, value.len()] {
                while n > 0x7f {
                    out.push(n as u8 | 0x80);
                    n >>= 7;
                }
                out.push(n as u8);
            }
            out.extend(value);
            out
        }
        let signed_data = field(1, &Self::raw_id(&self.key));
        let mut message = b"CRX3 SignedData\0".to_vec();
        message.extend((signed_data.len() as u32).to_le_bytes());
        message.extend(&signed_data);
        message.extend(&archive);
        let proof = [
            field(1, &self.key.subject_public_key_info()),
            field(2, &self.key.sign(&message)?),
        ]
        .concat();
        let header = [field(3, &proof), field(10_000, &signed_data)].concat();
        let mut out = b"Cr24".to_vec();
        out.extend(3u32.to_le_bytes());
        out.extend((header.len() as u32).to_le_bytes());
        out.extend(header);
        out.extend(archive);
        Ok(out)
    }
}

fn from_base64<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    let text = std::borrow::Cow::<str>::deserialize(d)?;
    BASE64
        .decode(text.as_ref())
        .map_err(serde::de::Error::custom)
}

/// Where a request went: its host, and its path with the query.
pub fn place(url: &url::Url) -> (String, String) {
    let host = url.host_str().unwrap_or_default().to_owned();
    let target = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_owned(),
    };
    (host, target)
}

pub fn headers(given: &BTreeMap<String, String>, browser: Option<HeaderValue>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in given {
        if let (Ok(name), Ok(value)) = (name.parse::<HeaderName>(), value.parse()) {
            headers.insert(name, value);
        }
    }
    if let Some(browser) = browser {
        headers.insert(USER_AGENT, browser);
    }
    headers
}

/// A message that a page is about to send.
#[derive(Deserialize)]
pub struct Question {
    pub url: url::Url,
    pub method: String,
    pub headers: BTreeMap<String, String>,
    #[serde(deserialize_with = "from_base64")]
    pub request: Vec<u8>,
}

/// What the page saw.
#[derive(Deserialize)]
pub struct Report {
    pub url: url::Url,
    /// Milliseconds since the request was made or the socket was opened.
    ago: u64,
    #[serde(flatten)]
    pub what: What,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub enum What {
    Exchange(Exchange),
    Messages(Messages),
}

#[derive(Deserialize)]
pub struct Exchange {
    pub method: String,
    pub headers: BTreeMap<String, String>,
    #[serde(deserialize_with = "from_base64")]
    pub request: Vec<u8>,
    request_whole: bool,
    status: u16,
    response_type: String,
    #[serde(deserialize_with = "from_base64")]
    pub response: Vec<u8>,
    response_whole: bool,
}

#[derive(Deserialize)]
pub struct Messages {
    socket: String,
    messages: Vec<Message>,
    closed: bool,
}

#[derive(Deserialize)]
struct Message {
    sent: bool,
    text: String,
}

impl Report {
    pub fn ago(&self) -> Duration {
        Duration::from_millis(self.ago)
    }
}

pub fn record(recorder: &Recorder, head: Head, ago: Duration, it: &Exchange) {
    let mut pending = recorder.follow(head);
    pending.began(ago);
    pending.sent(&it.request);
    pending.status = it.status;
    pending.response_type.clone_from(&it.response_type);
    pending.received(&it.response);
    if it.request_whole && it.response_whole {
        pending.finished();
    }
}

/// Requests the proxy has read already, so that the extension's report of the
/// same request is not recorded a second time.
#[derive(Default)]
pub struct Seen(Mutex<VecDeque<(Instant, [String; 3])>>);

impl Seen {
    const MOST: usize = 4096;

    pub fn add(&self, user: &str, host: &str, path: &str) {
        let mut seen = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if seen.len() >= Self::MOST {
            seen.pop_front();
        }
        seen.push_back((Instant::now(), [user, host, path].map(str::to_owned)));
    }

    /// Whether the proxy read a request that was made that long ago. Each one
    /// answers for a single report.
    pub fn take(&self, user: &str, host: &str, path: &str, ago: Duration) -> bool {
        let mut seen = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let found = seen.iter().position(|(at, what)| {
            // It leaves the page first, and may wait for a connection.
            let early = at.elapsed().saturating_sub(ago);
            let late = ago.saturating_sub(at.elapsed());
            *what == [user, host, path]
                && early < Duration::from_secs(1)
                && late < Duration::from_secs(20)
        });
        found.and_then(|i| seen.remove(i)).is_some()
    }
}

/// WebSockets open in browsers. `None` for those the proxy reads.
#[derive(Default)]
pub struct Sockets(Mutex<HashMap<String, Option<Turns<Describe>>>>);

impl Sockets {
    const MOST: usize = 1024;

    /// `open` is called for the first report of a socket.
    pub fn report(self: &Arc<Self>, it: Messages, open: impl FnOnce() -> Option<Turns<Describe>>) {
        let mut sockets = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if sockets.len() >= Self::MOST {
            sockets.clear();
        }
        let turns = sockets.entry(it.socket.clone()).or_insert_with(open);
        if let Some(turns) = turns {
            for m in &it.messages {
                for record in m.text.split(RECORD_END).filter(|r| !r.is_empty()) {
                    match m.sent {
                        true => turns.asked(record),
                        false => turns.answered(record),
                    }
                }
            }
        }
        if it.closed {
            if let Some(Some(mut turns)) = sockets.remove(&it.socket) {
                turns.finish();
            }
            return;
        }
        // An answer without an end marker is finished by silence.
        let all = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(SILENCE + Duration::from_secs(1)).await;
            let mut sockets = all.0.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(Some(turns)) = sockets.get_mut(&it.socket) {
                turns.finish_if_silent();
            }
        });
    }
}

pub fn method(what: &What) -> &str {
    match what {
        What::Exchange(e) => &e.method,
        What::Messages(_) => WEBSOCKET,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_the_proxy_read_answers_for_one_report() {
        let seen = Seen::default();
        seen.add("aziz", "claude.ai", "/chat");
        let just = Duration::from_millis(300);
        assert!(!seen.take("lola", "claude.ai", "/chat", just));
        assert!(!seen.take("aziz", "claude.ai", "/chat", Duration::from_secs(60)));
        assert!(seen.take("aziz", "claude.ai", "/chat", just));
        assert!(!seen.take("aziz", "claude.ai", "/chat", just));
    }
}
