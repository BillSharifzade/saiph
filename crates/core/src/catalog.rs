//! The service catalog: which traffic is in scope, and how to read it.
//!
//! The catalog is data. It is versioned in the backend and pushed inside the
//! signed policy, so fixing a parser never needs an agent release.

use crate::model::Channel;
use anyhow::{Context, Result, anyhow, bail};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use url::Url;

const BUILTIN: &str = include_str!("../config/catalog.toml");

/// Name of the parser used until a service has its own mapping.
pub const GENERIC_PARSER: &str = "generic";

/// Stands for the method of a matcher that reads WebSocket messages.
pub const WEBSOCKET: &str = "WEBSOCKET";

/// Personal channels that must never be decrypted, whatever an admin adds to
/// the catalog. Compiled into both the backend and the agent.
const NEVER_INTERCEPT: &[&str] = &[
    "mail.google.com",
    "accounts.google.com",
    "outlook.live.com",
    "login.microsoftonline.com",
    "login.live.com",
    "mail.yahoo.com",
    "mail.yandex.ru",
    "mail.ru",
    "proton.me",
    "icloud.com",
    "facebook.com",
    "messenger.com",
    "instagram.com",
    "vk.com",
    "ok.ru",
    "telegram.org",
    "whatsapp.com",
    "signal.org",
    "paypal.com",
];

/// Suffixes too broad to be one service.
const SHARED_SUFFIXES: &[&str] = &[
    "google.com",
    "googleapis.com",
    "microsoft.com",
    "office.com",
    "live.com",
    "apple.com",
    "amazonaws.com",
    "cloudfront.net",
    "azure.com",
    "windows.net",
    "cloudflare.com",
    "github.com",
    "yandex.ru",
    "co.uk",
    "com.tj",
    "com.ru",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// A confirmed parser mapping exists.
    Validated,
    /// Captured with the generic heuristic until someone confirms a mapping.
    Provisional,
    /// Not intercepted.
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MatchKind {
    #[default]
    Chat,
    /// A file upload: only name, size, hash and classification are kept.
    Upload,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Matcher {
    /// Exact host names, or `*.example.com` for its subdomains.
    pub hosts: Vec<String>,
    /// HTTP methods, or [`WEBSOCKET`].
    #[serde(default = "post_only")]
    pub methods: Vec<String>,
    /// Regular expressions over the path. Empty matches every path.
    #[serde(default)]
    pub paths: Vec<String>,
    pub parser: String,
    #[serde(default)]
    pub kind: MatchKind,
    /// Overrides the channel guessed from the client.
    #[serde(default)]
    pub channel: Option<Channel>,
}

fn post_only() -> Vec<String> {
    vec!["POST".into()]
}

/// Recognises a personal account from a request header.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersonalRule {
    /// `:path` stands for the requested path with its query.
    pub header: String,
    /// Look inside a JWT carried by the header, at this path in its claims.
    #[serde(default)]
    pub jwt_claim: Vec<String>,
    pub pattern: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Service {
    pub id: String,
    pub name: String,
    pub vendor: String,
    pub status: Status,
    /// Approved by the company. Everything else is shadow AI.
    #[serde(default)]
    pub sanctioned: bool,
    /// Refused on the device, with an explanation.
    #[serde(default)]
    pub blocked: bool,
    /// Its mapping was changed here, so newer built-in ones do not replace it.
    #[serde(default)]
    pub edited: bool,
    pub matchers: Vec<Matcher>,
    #[serde(default)]
    pub personal_when: Vec<PersonalRule>,
}

/// How one service is recognised and read, as an administrator edits it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Mapping {
    pub matchers: Vec<Matcher>,
    #[serde(default)]
    pub personal_when: Vec<PersonalRule>,
    pub parsers: BTreeMap<String, ParserSpec>,
}

impl Mapping {
    pub fn to_toml(&self) -> Result<String> {
        Ok(toml::to_string_pretty(self)?)
    }

    /// Points out misspelt names, which would otherwise do nothing silently.
    pub fn from_toml(text: &str) -> Result<Self> {
        let given: toml::Table = text.parse()?;
        let mapping: Self = given.clone().try_into()?;
        let understood = toml::Table::try_from(&mapping)?;
        check_understood(
            &toml::Value::Table(given),
            &toml::Value::Table(understood),
            "",
        )?;
        Ok(mapping)
    }
}

fn check_understood(given: &toml::Value, understood: &toml::Value, at: &str) -> Result<()> {
    use toml::Value::{Array, Table};
    match (given, understood) {
        (Table(given), Table(understood)) => {
            for (key, value) in given {
                let at = if at.is_empty() {
                    key.clone()
                } else {
                    format!("{at}.{key}")
                };
                match understood.get(key) {
                    Some(known) => check_understood(value, known, &at)?,
                    None => bail!("`{at}` is not a setting this version knows"),
                }
            }
            Ok(())
        }
        (Array(given), Array(understood)) => given
            .iter()
            .zip(understood)
            .enumerate()
            .try_for_each(|(i, (a, b))| check_understood(a, b, &format!("{at}[{i}]"))),
        (a, b) if a == b => Ok(()),
        (a, _) => bail!("`{at}`: {a} is not a value this version knows"),
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ParserSpec {
    /// Only for services that talk over a WebChannel. The requests and answers
    /// below are then objects with the names given here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel: Option<ChannelSpec>,
    pub request: RequestSpec,
    pub response: ResponseSpec,
}

/// See [`crate::webchannel`]. Names stand for paths into the messages, or for
/// protobuf fields as numbers from the outside in, such as `2.9.1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChannelSpec {
    /// Query parameter that ties the requests of one question together.
    pub session: String,
    pub sent: BTreeMap<String, String>,
    /// Each message holds the whole answer so far.
    pub received: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestFormat {
    #[default]
    Json,
    /// An HTML form, read as an object. Fields may hold JSON themselves.
    Form,
    /// The form-encoded RPC envelope of the Gemini web app.
    GeminiWeb,
    /// Also stands for a format that only newer versions know. An agent must
    /// not refuse a whole policy, which may tell it to stop, over one parser.
    #[serde(other)]
    Heuristic,
}

/// Paths use the small language in [`crate::parse::path`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RequestSpec {
    pub format: RequestFormat,
    /// `path=value`; a body without it is not a question. For WebSockets,
    /// where settings and questions share one connection.
    pub when: Option<String>,
    /// First path that yields text wins.
    pub prompt: Vec<String>,
    /// For services that re-send the thread on every turn.
    pub turns: Option<Turns>,
    pub context: Vec<String>,
    pub model: Vec<String>,
    pub conversation: Vec<String>,
    /// Regex whose first group is the conversation id.
    pub conversation_in_path: Option<String>,
    pub model_in_path: Option<String>,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Turns {
    /// First path that exists wins.
    pub list: Vec<String>,
    pub role: String,
    pub content: String,
    /// Roles that mark a finished turn; what follows the last one is new.
    pub answered_by: Vec<String>,
    /// Roles ignored entirely, such as system prompts.
    #[serde(default)]
    pub ignore: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseFormat {
    /// Decide between SSE, JSON lines, a JSON object and a JSON array by
    /// content.
    #[default]
    Auto,
    /// ChatGPT web: message snapshots, or JSON-patch style deltas.
    ChatgptWeb,
    GeminiWeb,
    /// Also stands for a format that only newer versions know. An agent must
    /// not refuse a whole policy, which may tell it to stop, over one parser.
    #[serde(other)]
    Heuristic,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ResponseSpec {
    pub format: ResponseFormat,
    /// Text in a non-streamed answer.
    pub text: Vec<String>,
    pub deltas: Vec<Delta>,
    /// Text that repeats the whole answer so far in each event. The last one
    /// wins over `deltas`.
    pub snapshots: Vec<String>,
    /// `[DONE]`, or `path=value` conditions that end a stream.
    pub done: Vec<String>,
    pub model: Vec<String>,
    pub conversation: Vec<String>,
    /// Added together: some services report cached input separately.
    pub tokens_in: Vec<String>,
    pub tokens_out: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Delta {
    /// `path=value`; absent means every event.
    #[serde(default)]
    pub when: Option<String>,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Catalog {
    pub services: Vec<Service>,
    pub parsers: BTreeMap<String, ParserSpec>,
}

impl Catalog {
    pub fn builtin() -> Self {
        toml::from_str(BUILTIN).expect("the embedded catalog is covered by a test")
    }

    pub fn service(&self, id: &str) -> Option<&Service> {
        self.services.iter().find(|s| s.id == id)
    }

    /// Takes over what a newer catalog knows about its services, and returns
    /// the names of those that changed. Whether a service is approved or
    /// recorded was decided here, and stays. So do services added here, and
    /// mappings that were changed here.
    pub fn update_from(&mut self, newer: &Self) -> Vec<String> {
        let mut changed = Vec::new();
        for (name, parser) in &newer.parsers {
            let old = self.parsers.insert(name.clone(), parser.clone());
            if old.as_ref() == Some(parser) {
                continue;
            }
            let uses = |s: &&Service| s.matchers.iter().any(|m| m.parser == *name);
            changed.extend(newer.services.iter().filter(uses).map(|s| s.name.clone()));
        }
        // Ahead of services added by hand, which only guess at the format.
        let mut own = std::mem::take(&mut self.services);
        for service in &newer.services {
            let mut service = service.clone();
            let old = own.iter().position(|s| s.id == service.id);
            let old = old.map(|i| own.remove(i));
            if let Some(old) = old.as_ref().filter(|s| s.edited) {
                self.services.push(old.clone());
                continue;
            }
            if let Some(old) = &old {
                service.sanctioned = old.sanctioned;
                service.blocked = old.blocked;
                if old.status == Status::Disabled {
                    service.status = Status::Disabled;
                }
            }
            if old.as_ref() != Some(&service) {
                changed.push(service.name.clone());
            }
            self.services.push(service);
        }
        self.services.extend(own);
        changed.sort();
        changed.dedup();
        changed
    }

    pub fn mapping(&self, id: &str) -> Option<Mapping> {
        let service = self.service(id)?;
        let own = format!("{id}/");
        let short = |name: &str| name.strip_prefix(&own).unwrap_or(name).to_owned();
        let mut matchers = service.matchers.clone();
        for m in &mut matchers {
            m.parser = short(&m.parser);
        }
        Some(Mapping {
            matchers,
            personal_when: service.personal_when.clone(),
            parsers: service
                .parsers()
                .filter_map(|name| Some((short(name), self.parsers.get(name)?.clone())))
                .collect(),
        })
    }

    /// Changes how one service is read. It gets parsers of its own, so other
    /// services that shared them stay as they are.
    pub fn set_mapping(&mut self, id: &str, mapping: Mapping) -> Result<()> {
        for (name, parser) in mapping.parsers {
            self.parsers.insert(format!("{id}/{name}"), parser);
        }
        let known = |name: &str| self.parsers.contains_key(name);
        let mut matchers = mapping.matchers;
        for m in &mut matchers {
            let own = format!("{id}/{}", m.parser);
            if !known(&own) {
                bail!("`{}` is not among the parsers", m.parser);
            }
            m.parser = own;
        }
        let service = self.services.iter_mut().find(|s| s.id == id);
        let service = service.context("that service was removed")?;
        service.matchers = matchers;
        service.personal_when = mapping.personal_when;
        service.edited = true;
        if service.status == Status::Provisional {
            service.status = Status::Validated;
        }
        self.drop_unused(id);
        Ok(())
    }

    /// Back to the mapping in `newer`, which has to know the service.
    pub fn reset_mapping(&mut self, id: &str, newer: &Self) -> Result<()> {
        let known = newer
            .service(id)
            .context("there is no built-in mapping for this service")?;
        let service = self.services.iter_mut().find(|s| s.id == id);
        let service = service.context("that service was removed")?;
        service.matchers = known.matchers.clone();
        service.personal_when = known.personal_when.clone();
        service.edited = false;
        if service.status != Status::Disabled {
            service.status = known.status;
        }
        for name in known.parsers() {
            let parser = newer.parsers[name].clone();
            self.parsers.insert(name.to_owned(), parser);
        }
        self.drop_unused(id);
        Ok(())
    }

    /// Removes a service's own parsers that nothing names any more.
    fn drop_unused(&mut self, id: &str) {
        let own = format!("{id}/");
        let matchers = self.services.iter().flat_map(|s| &s.matchers);
        let used: BTreeSet<&str> = matchers.map(|m| m.parser.as_str()).collect();
        self.parsers
            .retain(|name, _| !name.starts_with(&own) || used.contains(name.as_str()));
    }

    pub fn validate(&self) -> Result<()> {
        let mut ids = BTreeSet::new();
        for service in &self.services {
            let id = &service.id;
            if !ids.insert(id) {
                bail!("service id `{id}` is used twice");
            }
            if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                bail!("service id `{id}` may only use letters, digits and dashes");
            }
            for m in &service.matchers {
                if m.hosts.is_empty() {
                    bail!("a matcher of `{id}` has no hosts");
                }
                for host in &m.hosts {
                    check_host(host).with_context(|| format!("service `{id}`"))?;
                }
                for path in &m.paths {
                    Regex::new(path).with_context(|| format!("path pattern of `{id}`"))?;
                }
                if !self.parsers.contains_key(&m.parser) {
                    bail!("service `{id}` names an unknown parser `{}`", m.parser);
                }
            }
            for rule in &service.personal_when {
                Regex::new(&rule.pattern).with_context(|| format!("account rule of `{id}`"))?;
            }
        }
        for (name, parser) in &self.parsers {
            let fields = parser.channel.iter();
            for path in fields.flat_map(|c| c.sent.values().chain(c.received.values())) {
                if path.split(['.', '|']).any(str::is_empty) {
                    bail!("parser `{name}`: `{path}` is not a path");
                }
            }
            for re in [
                &parser.request.conversation_in_path,
                &parser.request.model_in_path,
            ]
            .into_iter()
            .flatten()
            {
                Regex::new(re).with_context(|| format!("parser `{name}`"))?;
            }
        }
        Ok(())
    }

    /// Adds a service from a pasted link. It starts provisional, read by the
    /// generic parser, until an admin confirms a mapping.
    pub fn add_from_url(&mut self, link: &str) -> Result<&Service> {
        let link = link.trim();
        let url = if link.contains("://") {
            Url::parse(link)
        } else {
            Url::parse(&format!("https://{link}"))
        }
        .map_err(|e| anyhow!("that is not a valid address: {e}"))?;
        if url.scheme() != "https" {
            bail!("only https addresses can be added");
        }
        let host = match url.host() {
            Some(url::Host::Domain(d)) => d.to_ascii_lowercase(),
            _ => bail!("the address needs a domain name, not an IP address"),
        };
        if let Some(existing) = self.services.iter().find(|s| s.covers_host(&host)) {
            bail!("{host} already belongs to {}", existing.name);
        }

        // Web apps usually call an API on a sibling host, so take the
        // subdomains too when the parent is not shared by unrelated services.
        let brand = host
            .strip_prefix("www.")
            .or_else(|| host.strip_prefix("chat."))
            .or_else(|| host.strip_prefix("app."))
            .unwrap_or(&host);
        let mut hosts = vec![host.clone()];
        if brand != host && check_host(brand).is_ok() {
            hosts.push(brand.to_owned());
        }
        let wildcard = format!("*.{brand}");
        if check_host(&wildcard).is_ok() {
            hosts.push(wildcard);
        }
        for h in &hosts {
            check_host(h)?;
        }

        let base: String = brand
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let id = (1..)
            .map(|n| {
                if n == 1 {
                    base.clone()
                } else {
                    format!("{base}-{n}")
                }
            })
            .find(|id| self.service(id).is_none())
            .expect("the range is unbounded");
        self.parsers.entry(GENERIC_PARSER.into()).or_default();
        self.services.push(Service {
            id,
            name: brand.to_owned(),
            vendor: brand.to_owned(),
            status: Status::Provisional,
            sanctioned: false,
            blocked: false,
            edited: false,
            matchers: vec![Matcher {
                hosts,
                methods: vec!["POST".into(), WEBSOCKET.into()],
                paths: vec![],
                parser: GENERIC_PARSER.into(),
                kind: MatchKind::Chat,
                channel: None,
            }],
            personal_when: vec![],
        });
        Ok(self.services.last().expect("just pushed"))
    }
}

impl Service {
    fn parsers(&self) -> impl Iterator<Item = &str> {
        self.matchers.iter().map(|m| m.parser.as_str())
    }

    /// Whether its connections have to be opened at all.
    fn watched(&self) -> bool {
        self.status != Status::Disabled || self.blocked
    }

    fn covers_host(&self, host: &str) -> bool {
        self.matchers
            .iter()
            .flat_map(|m| &m.hosts)
            .any(|p| host_matches(p, host))
    }
}

fn within(host: &str, suffix: &str) -> bool {
    host == suffix
        || host
            .strip_suffix(suffix)
            .is_some_and(|rest| rest.ends_with('.'))
}

fn host_matches(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(suffix) => host != suffix && within(host, suffix),
        None => pattern == host,
    }
}

/// Refuses host patterns that would widen capture beyond one AI service.
pub fn check_host(pattern: &str) -> Result<()> {
    let bare = pattern.strip_prefix("*.").unwrap_or(pattern);
    let wildcard = bare.len() != pattern.len();
    let labels: Vec<&str> = bare.split('.').collect();
    let well_formed = labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        });
    if !well_formed {
        bail!("`{pattern}` is not a usable host name");
    }
    if wildcard && SHARED_SUFFIXES.contains(&bare) {
        bail!("`{pattern}` is shared by unrelated services and is too broad");
    }
    for never in NEVER_INTERCEPT {
        if within(bare, never) || (wildcard && within(never, bare)) {
            bail!("`{pattern}` would reach {never}, a personal service that is never intercepted");
        }
    }
    Ok(())
}

pub struct Matched<'a> {
    pub service: &'a Service,
    pub matcher: &'a Matcher,
}

struct Compiled {
    service: usize,
    matcher: usize,
    paths: Vec<Regex>,
}

/// A catalog with its patterns compiled, for use on every request.
pub struct CompiledCatalog {
    catalog: Catalog,
    matchers: Vec<Compiled>,
    personal: Vec<Vec<Regex>>,
}

impl CompiledCatalog {
    pub fn new(catalog: Catalog) -> Result<Self> {
        catalog.validate()?;
        let mut matchers = Vec::new();
        let mut personal = Vec::new();
        for (si, service) in catalog.services.iter().enumerate() {
            personal.push(
                service
                    .personal_when
                    .iter()
                    .map(|r| Regex::new(&r.pattern))
                    .collect::<Result<_, _>>()?,
            );
            if !service.watched() {
                continue;
            }
            for (mi, m) in service.matchers.iter().enumerate() {
                matchers.push(Compiled {
                    service: si,
                    matcher: mi,
                    paths: m
                        .paths
                        .iter()
                        .map(|p| Regex::new(p))
                        .collect::<Result<_, _>>()?,
                });
            }
        }
        Ok(Self {
            catalog,
            matchers,
            personal,
        })
    }

    pub fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    /// Whether to decrypt connections to this host at all.
    pub fn intercepts(&self, host: &str) -> bool {
        self.host_patterns().any(|p| host_matches(p, host))
    }

    pub fn host_patterns(&self) -> impl Iterator<Item = &str> {
        self.matchers
            .iter()
            .flat_map(|c| &self.matcher(c).hosts)
            .map(String::as_str)
    }

    /// The service behind this host, if it is blocked. A host that an allowed
    /// service uses as well stays open.
    pub fn blocked(&self, host: &str) -> Option<&Service> {
        let mut here = self
            .catalog
            .services
            .iter()
            .filter(|s| s.watched() && s.covers_host(host));
        let first = here.next()?;
        (first.blocked && here.all(|s| s.blocked)).then_some(first)
    }

    pub fn find(&self, host: &str, method: &str, path: &str) -> Option<Matched<'_>> {
        self.matchers.iter().find_map(|c| {
            let m = self.matcher(c);
            // Blocked, but otherwise not recorded.
            if self.catalog.services[c.service].status == Status::Disabled {
                return None;
            }
            let hit = m.hosts.iter().any(|p| host_matches(p, host))
                && m.methods.iter().any(|x| x == method)
                && (c.paths.is_empty() || c.paths.iter().any(|r| r.is_match(path)));
            hit.then(|| Matched {
                service: &self.catalog.services[c.service],
                matcher: m,
            })
        })
    }

    /// `header` looks a request header up by lower-case name.
    pub fn is_personal<'h>(&self, service: &str, header: impl Fn(&str) -> Option<&'h str>) -> bool {
        let Some(i) = self.catalog.services.iter().position(|s| s.id == service) else {
            return false;
        };
        let rules = self.catalog.services[i].personal_when.iter();
        rules.zip(&self.personal[i]).any(|(rule, re)| {
            let Some(value) = header(&rule.header) else {
                return false;
            };
            if rule.jwt_claim.is_empty() {
                return re.is_match(value);
            }
            jwt_claim(value, &rule.jwt_claim).is_some_and(|v| re.is_match(&v))
        })
    }

    fn matcher(&self, c: &Compiled) -> &Matcher {
        &self.catalog.services[c.service].matchers[c.matcher]
    }
}

/// Reads one string claim. The signature is irrelevant: nothing is trusted
/// because of it, it only decides that *less* is collected.
fn jwt_claim(header: &str, path: &[String]) -> Option<String> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let token = header.strip_prefix("Bearer ").unwrap_or(header);
    let claims = URL_SAFE_NO_PAD.decode(token.split('.').nth(1)?).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&claims).ok()?;
    let mut at = &claims;
    for key in path {
        at = at.get(key)?;
    }
    at.as_str().map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_from_the_future_are_guessed() {
        let mut newer = serde_json::to_value(Catalog::builtin()).unwrap();
        for side in ["request", "response"] {
            newer["parsers"]["openai-chat"][side]["format"] = "telepathy".into();
        }
        let read: Catalog = serde_json::from_value(newer).unwrap();
        let parser = &read.parsers["openai-chat"];
        assert_eq!(parser.request.format, RequestFormat::Heuristic);
        assert_eq!(parser.response.format, ResponseFormat::Heuristic);
        read.validate().unwrap();
    }

    #[test]
    fn an_update_keeps_what_was_decided_here() {
        let mut ours = Catalog::builtin();
        assert!(ours.update_from(&Catalog::builtin()).is_empty());
        ours.services.retain(|s| s.id != "gemini");
        ours.parsers.remove("gemini-channel");
        ours.parsers.get_mut("claude-web").unwrap().request.prompt = vec!["old".into()];
        for service in &mut ours.services {
            service.sanctioned = service.id == "claude";
            if service.id == "grok" {
                service.status = Status::Disabled;
                service.matchers.clear();
            }
        }
        ours.add_from_url("https://chat.example-ai.com").unwrap();
        let changed = ours.update_from(&Catalog::builtin());
        assert_eq!(changed, ["Claude", "Gemini", "Grok"]);
        ours.validate().unwrap();
        assert!(ours.service("claude").unwrap().sanctioned);
        let grok = ours.service("grok").unwrap();
        assert_eq!(
            (grok.status, grok.matchers.is_empty()),
            (Status::Disabled, false)
        );
        assert_eq!(ours.services.last().unwrap().name, "example-ai.com");
        assert!(ours.update_from(&Catalog::builtin()).is_empty());
    }

    #[test]
    fn builtin_catalog_is_valid_and_routes_the_major_services() {
        let c = CompiledCatalog::new(Catalog::builtin()).unwrap();
        for (host, path, service) in [
            (
                "claude.ai",
                "/api/organizations/0a/chat_conversations/9f/completion",
                "claude",
            ),
            ("api.anthropic.com", "/v1/messages", "claude"),
            ("chatgpt.com", "/backend-api/conversation", "chatgpt"),
            ("chatgpt.com", "/backend-api/f/conversation", "chatgpt"),
            ("api.openai.com", "/v1/chat/completions", "chatgpt"),
            ("api.openai.com", "/v1/responses", "chatgpt"),
            (
                "generativelanguage.googleapis.com",
                "/v1beta/models/gemini-2.5-pro:streamGenerateContent",
                "gemini",
            ),
            (
                "api.githubcopilot.com",
                "/chat/completions",
                "github-copilot",
            ),
        ] {
            let m = c.find(host, "POST", path);
            assert_eq!(
                m.map(|m| m.service.id.as_str()),
                Some(service),
                "{host}{path}"
            );
        }
        assert!(c.find("claude.ai", "POST", "/api/account").is_none());
        assert!(!c.intercepts("example.com"));
        assert!(!c.intercepts("notclaude.ai"));
        assert!(!c.intercepts("maps.googleapis.com"));
    }

    #[test]
    fn a_blocked_service_is_watched_even_if_it_is_not_recorded() {
        let mut c = Catalog::builtin();
        for s in &mut c.services {
            if s.id == "deepseek" {
                (s.blocked, s.status) = (true, Status::Disabled);
            }
        }
        let c = CompiledCatalog::new(c).unwrap();
        assert!(c.intercepts("chat.deepseek.com"));
        assert_eq!(c.blocked("chat.deepseek.com").unwrap().name, "DeepSeek");
        assert!(c.blocked("claude.ai").is_none());
        assert!(c.blocked("example.com").is_none());
    }

    #[test]
    fn every_built_in_mapping_survives_the_editor() {
        let builtin = Catalog::builtin();
        for service in &builtin.services {
            let mapping = builtin.mapping(&service.id).unwrap();
            let text = mapping.to_toml().unwrap();
            assert_eq!(
                Mapping::from_toml(&text).unwrap(),
                mapping,
                "{}",
                service.id
            );
            let mut edited = builtin.clone();
            edited.set_mapping(&service.id, mapping.clone()).unwrap();
            edited.validate().unwrap();
            assert_eq!(edited.mapping(&service.id).unwrap(), mapping);
        }
    }

    #[test]
    fn a_changed_mapping_is_its_own_and_stays_until_it_is_taken_back() {
        let builtin = Catalog::builtin();
        let mut c = builtin.clone();
        let mut mapping = c.mapping("chatgpt").unwrap();
        mapping
            .parsers
            .get_mut("openai-chat")
            .unwrap()
            .request
            .prompt = vec!["other".into()];
        c.set_mapping("chatgpt", mapping).unwrap();
        c.validate().unwrap();
        // Shared with GitHub Copilot, which keeps the original.
        assert_eq!(c.parsers["openai-chat"], builtin.parsers["openai-chat"]);
        assert_eq!(
            c.parsers["chatgpt/openai-chat"].request.prompt,
            ["other".to_owned()]
        );
        let edited = c.clone();
        assert!(c.update_from(&builtin).is_empty());
        assert_eq!(c, edited);
        c.reset_mapping("chatgpt", &builtin).unwrap();
        assert_eq!(c, builtin);
    }

    #[test]
    fn misspelt_names_in_a_mapping_are_pointed_out() {
        let text = Catalog::builtin().mapping("claude").unwrap().to_toml();
        let text = text.unwrap();
        let wrong = text.replacen("prompt =", "promt =", 1);
        let e = Mapping::from_toml(&wrong).unwrap_err().to_string();
        assert!(e.contains("promt"), "{e}");
        let wrong = text.replacen("format = \"json\"", "format = \"jason\"", 1);
        let e = Mapping::from_toml(&wrong).unwrap_err().to_string();
        assert!(e.contains("jason"), "{e}");
    }

    #[test]
    fn pasted_links_become_provisional_services() {
        let mut c = Catalog::builtin();
        let s = c
            .add_from_url("https://chat.newvendor.com/c/123?x=1")
            .unwrap();
        assert_eq!(s.status, Status::Provisional);
        assert!(!s.sanctioned);
        c.validate().unwrap();
        let c2 = CompiledCatalog::new(c.clone()).unwrap();
        assert!(c2.intercepts("chat.newvendor.com"));
        assert!(c2.intercepts("api.newvendor.com"));
        assert!(!c2.intercepts("othervendor.com"));
        assert!(c.add_from_url("newvendor.com").is_err(), "already covered");
    }

    #[test]
    fn scope_cannot_be_widened_to_personal_or_shared_hosts() {
        let mut c = Catalog::builtin();
        for link in [
            "https://mail.google.com",
            "https://web.whatsapp.com",
            "web.telegram.org",
            "https://127.0.0.1",
            "http://plain.example.com",
            "https://localhost",
        ] {
            assert!(c.add_from_url(link).is_err(), "{link}");
        }
        for pattern in ["*.com", "*.google.com", "*.live.com", "", "*", "*.mail.ru"] {
            assert!(check_host(pattern).is_err(), "{pattern}");
        }
        let s = c.add_from_url("https://notebooklm.google.com").unwrap();
        assert_eq!(s.matchers[0].hosts[0], "notebooklm.google.com");
        assert!(!s.matchers[0].hosts.iter().any(|h| h == "*.google.com"));
    }

    #[test]
    fn personal_plan_is_read_from_the_token() {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        let c = CompiledCatalog::new(Catalog::builtin()).unwrap();
        let token = |plan: &str| {
            let claims =
                format!(r#"{{"https://api.openai.com/auth":{{"chatgpt_plan_type":"{plan}"}}}}"#);
            format!("Bearer x.{}.y", URL_SAFE_NO_PAD.encode(claims))
        };
        let plus = token("plus");
        let team = token("team");
        let with = |v: &str| {
            let v = v.to_owned();
            c.is_personal("chatgpt", |h| (h == "authorization").then_some(v.as_str()))
        };
        assert!(with(&plus));
        assert!(!with(&team));
        assert!(!with("Bearer sk-opaque"));
    }
}
