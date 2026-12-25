//! Removes secrets and personal identifiers, leaving typed placeholders.
//!
//! The same detectors run twice: on the device before anything is sent, and
//! again in the backend. Secrets are tuned to miss nothing and tolerate false
//! alarms; ordinary personal data is tuned the other way.

use crate::{
    crypto::sha256_hex,
    model::{Finding, Severity},
    parse::sse,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use regex::{Captures, Regex, RegexSet};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, sync::LazyLock};
use url::form_urlencoded;

/// Strings at least this long that are pure base64 are files, not text.
const BLOB_MIN: usize = 1024;

struct Detector {
    rule: &'static str,
    severity: Severity,
    pattern: &'static str,
    /// Receives the whole match and the value about to be replaced.
    accept: fn(&str, &str) -> bool,
}

fn always(_: &str, _: &str) -> bool {
    true
}

/// `password = value`, in code, settings and sentences.
const ASSIGNED: &str = r#"(?i)[\w.-]*(?:passw(?:or)?d|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|пароль|парол|рамз)[\w.-]*\\?["']?\s*(?:=>|:=|==|=|:)\s*\\?["']?([^\s"'\\,;〈〉]{6,})"#;

/// Order matters: specific rules run before the catch-all ones.
/// A capture group narrows what is replaced; otherwise the whole match is.
const DETECTORS: &[Detector] = &[
    Detector {
        rule: "SECRET:private_key",
        severity: Severity::Critical,
        // The END line is optional so that a cut-off paste is still caught.
        pattern: r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----(?:[A-Za-z0-9+/=\s:,.()]|-[A-Za-z0-9]|\\[nr])*(?:-----END[A-Z0-9 ]*-----)?",
        accept: always,
    },
    Detector {
        rule: "SECRET:connection_string",
        severity: Severity::Critical,
        pattern: r#"\b[A-Za-z][A-Za-z0-9+.-]{1,20}://[^\s:/@"'\\〈]*:([^\s"'\\〈〉]+)@"#,
        accept: always,
    },
    Detector {
        rule: "SECRET:aws_key",
        severity: Severity::Critical,
        pattern: r"\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b",
        accept: always,
    },
    Detector {
        rule: "SECRET:aws_secret",
        severity: Severity::Critical,
        pattern: r"(?i)aws.{0,30}?(?:secret|key).{0,20}?[^A-Za-z0-9/+]([A-Za-z0-9/+]{40})(?:[^A-Za-z0-9/+=]|$)",
        accept: always,
    },
    Detector {
        rule: "SECRET:github_token",
        severity: Severity::Critical,
        pattern: r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})",
        accept: always,
    },
    Detector {
        rule: "SECRET:gitlab_token",
        severity: Severity::Critical,
        pattern: r"\bgl(?:pat|ptt|dt|rt)-[A-Za-z0-9_-]{20,}",
        accept: always,
    },
    Detector {
        rule: "SECRET:slack_token",
        severity: Severity::Critical,
        pattern: r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}|https://hooks\.slack\.com/services/[A-Za-z0-9/]+",
        accept: always,
    },
    Detector {
        rule: "SECRET:stripe_key",
        severity: Severity::Critical,
        pattern: r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}",
        accept: always,
    },
    Detector {
        rule: "SECRET:google_key",
        severity: Severity::Critical,
        pattern: r"\bAIza[A-Za-z0-9_-]{35}",
        accept: always,
    },
    Detector {
        rule: "SECRET:ai_api_key",
        severity: Severity::Critical,
        pattern: r"\bsk-[A-Za-z0-9_-]{20,}",
        accept: always,
    },
    Detector {
        rule: "SECRET:telegram_token",
        severity: Severity::Critical,
        pattern: r"\b\d{8,10}:AA[A-Za-z0-9_-]{32,}",
        accept: always,
    },
    Detector {
        rule: "SECRET:jwt",
        severity: Severity::High,
        pattern: r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?",
        accept: always,
    },
    Detector {
        rule: "SECRET:bearer",
        severity: Severity::High,
        pattern: r"(?i)\b(?:bearer|basic)\s+([A-Za-z0-9._~+/=-]{16,})",
        accept: |_, v| v.bytes().any(|b| b.is_ascii_digit()) || v.ends_with('='),
    },
    Detector {
        rule: "SECRET:credential",
        severity: Severity::High,
        pattern: ASSIGNED,
        accept: |w, v| is_literal_credential(w, v) && !is_prose(w, v),
    },
    Detector {
        rule: "SECRET:maybe_password",
        severity: Severity::Low,
        pattern: ASSIGNED,
        accept: is_literal_credential,
    },
    Detector {
        rule: "SECRET:credential",
        severity: Severity::High,
        pattern: r#"(?i)\b(?:password|passwd|пароль|парол|рамз)\s*(?:is|это|—|–|-)\s*["'«]?([^\s"'\\,;〈〉»]{6,})"#,
        accept: |_, v| {
            v.chars().any(char::is_alphabetic) && v.chars().any(|c| !c.is_alphabetic() && c != '.')
        },
    },
    Detector {
        rule: "SECRET:high_entropy",
        severity: Severity::Low,
        pattern: r"[A-Za-z0-9+/_-]{32,}={0,2}",
        accept: |_, v| looks_random(v),
    },
    Detector {
        rule: "PII:email",
        severity: Severity::Medium,
        pattern: r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b",
        accept: always,
    },
    Detector {
        rule: "PII:iban",
        severity: Severity::High,
        pattern: r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b",
        accept: |_, v| iban_valid(v),
    },
    Detector {
        rule: "PII:card_number",
        severity: Severity::High,
        pattern: r"\b[2-6]\d{3}(?:[ -]?\d){9,15}\b",
        accept: |_, v| luhn_valid(v),
    },
    Detector {
        rule: "PII:national_id",
        severity: Severity::High,
        pattern: r"(?i)(?:\bинн\b|\binn\b|\bрма\b|\bснилс\b|\bssn\b|паспорт\w*|passport|шиноснома\w*)[^\d\n]{0,15}?([A-ZА-Я]{0,2} ?\d(?:[ -]?\d){6,12})\b",
        accept: always,
    },
    Detector {
        rule: "PII:national_id",
        severity: Severity::High,
        pattern: r"\b(?:\d{3}-\d{2}-\d{4}|\d{3}-\d{3}-\d{3}[ -]\d{2})\b",
        accept: always,
    },
    Detector {
        rule: "PII:phone",
        severity: Severity::Medium,
        pattern: r"\+\d[\d ().-]{7,17}\d\b|\b8[ (-]{0,2}9\d{2}[) -]{0,2}\d{3}[ -]?\d{2}[ -]?\d{2}\b",
        accept: |_, v| (9..=15).contains(&v.bytes().filter(u8::is_ascii_digit).count()),
    },
];

/// Tells `password = "hunter2"` from `password = get_password()`.
fn is_literal_credential(whole: &str, value: &str) -> bool {
    static CODE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?i)^(?:[a-z_][\w.:]*[(\[<]|[$<{]|process\.env|os\.environ|env\.|self\.|this\.|(?:string|str|text|varchar|none|null|nil|true|false|undefined|required|optional|boolean|number|integer)\b)",
        )
        .expect("static pattern")
    });
    // `max_tokens: 128000` is a setting, not a secret.
    let counts_tokens = whole.to_ascii_lowercase().contains("tokens")
        && value
            .trim_end_matches(['}', ')', ']'])
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'_');
    !counts_tokens && !CODE.is_match(value)
}

/// "I forgot my password: please help" names a password without giving one. An
/// ordinary word there is removed all the same, in case it is one, but that is
/// too little to stop a message for.
fn is_prose(whole: &str, value: &str) -> bool {
    let before = &whole[..whole.len() - value.len()];
    let word = value.trim_end_matches(['.', '?', '!', ')']);
    before.trim_end().ends_with(':')
        && before.ends_with(char::is_whitespace)
        && word.chars().all(char::is_alphabetic)
        && word.chars().skip(1).all(char::is_lowercase)
}

fn entropy(s: &str) -> f64 {
    let mut counts = [0u32; 256];
    s.bytes().for_each(|b| counts[usize::from(b)] += 1);
    let n = s.len() as f64;
    counts
        .iter()
        .filter(|c| **c > 0)
        .map(|c| {
            let p = f64::from(*c) / n;
            -p * p.log2()
        })
        .sum()
}

fn looks_random(s: &str) -> bool {
    let body = s.trim_end_matches('=');
    let is_uuid = body.len() == 36 && body.split('-').map(str::len).eq([8, 4, 4, 4, 12]);
    if is_uuid {
        return false;
    }
    if body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return entropy(body) >= 3.0;
    }
    // File paths and long identifiers are made of short words.
    let longest = body.split(['/', '-', '_']).map(str::len).max().unwrap_or(0);
    let count = |f: fn(&u8) -> bool| body.bytes().filter(f).count();
    longest >= 16
        && count(u8::is_ascii_digit) >= 3
        && count(u8::is_ascii_uppercase) >= 2
        && count(u8::is_ascii_lowercase) >= 2
        && entropy(body) >= 3.8
}

fn luhn_valid(s: &str) -> bool {
    let digits: Vec<u32> = s.chars().filter_map(|c| c.to_digit(10)).collect();
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, d)| match i % 2 {
            0 => *d,
            _ => (d * 2) / 10 + (d * 2) % 10,
        })
        .sum();
    (13..=19).contains(&digits.len()) && sum.is_multiple_of(10)
}

fn iban_valid(s: &str) -> bool {
    let compact: Vec<u32> = s.chars().filter_map(|c| c.to_digit(36)).collect();
    if !(15..=34).contains(&compact.len()) {
        return false;
    }
    let rotated = compact[4..].iter().chain(&compact[..4]);
    rotated.fold(0u32, |acc, d| {
        (acc * if *d > 9 { 100 } else { 10 } + d) % 97
    }) == 1
}

struct Engines {
    all: RegexSet,
    each: Vec<Regex>,
}

static ENGINES: LazyLock<Engines> = LazyLock::new(|| Engines {
    all: RegexSet::new(DETECTORS.iter().map(|d| d.pattern)).expect("static patterns"),
    each: DETECTORS
        .iter()
        .map(|d| Regex::new(d.pattern).expect("static pattern"))
        .collect(),
});

static PLACEHOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"〈((?:SECRET|PII):[a-z_]+)〉").expect("static pattern"));

static SENSITIVE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:passw(?:or)?d|passphrase|^pwd$|secret|api[_-]?key|access[_-]?key|private[_-]?key|(?:^|[_-])token$|[a-z]Token$)",
    )
    .expect("static pattern")
});

pub fn text(input: &str) -> String {
    redact(input, false)
}

fn redact(input: &str, is_identifier: bool) -> String {
    let mut out = input.to_owned();
    for i in ENGINES.all.matches(input) {
        let d = &DETECTORS[i];
        if is_identifier && d.rule == "SECRET:high_entropy" {
            continue;
        }
        let replaced = ENGINES.each[i].replace_all(&out, |c: &Captures| {
            let whole = c.get(0).expect("group 0 always exists");
            let value = c.get(1).unwrap_or(whole);
            // `SECRET:x` inside an existing placeholder is not a credential.
            let in_placeholder = out[..whole.start()].ends_with('〈');
            if in_placeholder || !(d.accept)(whole.as_str(), value.as_str()) {
                return whole.as_str().to_owned();
            }
            let at = value.start() - whole.start()..value.end() - whole.start();
            let mut s = whole.as_str().to_owned();
            s.replace_range(at, &format!("〈{}〉", d.rule));
            s
        });
        if let std::borrow::Cow::Owned(s) = replaced {
            out = s;
        }
    }
    out
}

/// Redacts every string in place and swaps embedded files for a marker.
pub fn json(value: &mut Value) {
    json_under("", value);
}

fn json_under(key: &str, value: &mut Value) {
    match value {
        Value::String(s) => {
            if let Some(marker) = blob_marker(s) {
                *s = marker;
            } else if s.len() >= 6
                && !s.starts_with('〈')
                && SENSITIVE_KEY.is_match(key)
                && is_literal_credential(key, s)
                && !s.contains(char::is_whitespace)
            {
                *s = "〈SECRET:credential〉".into();
            } else {
                let lower = key.to_ascii_lowercase();
                *s = redact(s, lower.ends_with("id") || lower.ends_with("ids"));
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|v| json_under(key, v)),
        Value::Object(map) => map.iter_mut().for_each(|(k, v)| json_under(k, v)),
        _ => {}
    }
}

/// Redacts a captured body while keeping its structure parseable.
pub fn body(content_type: &str, input: &str) -> String {
    if content_type.contains("x-www-form-urlencoded") {
        let mut out = form_urlencoded::Serializer::new(String::new());
        for (key, value) in form_urlencoded::parse(input.as_bytes()) {
            out.append_pair(&key, &json_or_text(&value));
        }
        return out.finish();
    }
    let start = input.trim_start();
    if sse::looks_like(start) || start.starts_with(")]}'") {
        return input
            .split_inclusive('\n')
            .map(|line| match line.strip_prefix("data:") {
                Some(rest) => format!("data: {}\n", json_or_text(rest.trim())),
                None => format!("{}\n", json_or_text(line.trim_end())),
            })
            .collect();
    }
    match serde_json::from_str::<Value>(input) {
        Ok(_) => json_or_text(input),
        // Newline-delimited JSON, or something that is not JSON at all.
        Err(_)
            if start.starts_with('{')
                && start.lines().nth(1).is_some_and(|l| l.starts_with('{')) =>
        {
            input.lines().map(|l| json_or_text(l) + "\n").collect()
        }
        Err(_) => text(input),
    }
}

fn json_or_text(input: &str) -> String {
    match serde_json::from_str::<Value>(input) {
        Ok(mut v @ (Value::Object(_) | Value::Array(_))) => {
            json(&mut v);
            v.to_string()
        }
        _ => text(input),
    }
}

fn blob_marker(s: &str) -> Option<String> {
    if s.len() < BLOB_MIN {
        return None;
    }
    let data = match s.strip_prefix("data:") {
        Some(uri) => uri.split_once(";base64,")?.1,
        None => s,
    };
    let is_base64 = data
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'));
    if !is_base64 {
        return None;
    }
    let (size, hash) = match STANDARD.decode(data) {
        Ok(bytes) => (bytes.len(), sha256_hex(&bytes)),
        Err(_) => (data.len() / 4 * 3, sha256_hex(data.as_bytes())),
    };
    Some(format!("〈BLOB:{size}:{hash}〉"))
}

/// Size and SHA-256 of a file that was replaced by a marker.
pub fn blob_marker_parts(s: &str) -> Option<(u64, String)> {
    let inner = s.strip_prefix("〈BLOB:")?.strip_suffix('〉')?;
    let (size, hash) = inner.split_once(':')?;
    Some((size.parse().ok()?, hash.to_owned()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Removed {
    #[serde(rename = "type")]
    pub rule: String,
    /// Byte offset of the placeholder in the stored text.
    pub offset: usize,
}

/// Where placeholders sit in already redacted text.
pub fn removed(text: &str) -> Vec<Removed> {
    PLACEHOLDER
        .captures_iter(text)
        .map(|c| Removed {
            rule: c[1].to_owned(),
            offset: c.get(0).map_or(0, |m| m.start()),
        })
        .collect()
}

/// Counts placeholders, whichever layer left them there.
pub fn findings<'a>(texts: impl IntoIterator<Item = &'a str>) -> Vec<Finding> {
    let mut counts = BTreeMap::<String, u32>::new();
    for text in texts {
        for c in PLACEHOLDER.captures_iter(text) {
            *counts.entry(c[1].to_owned()).or_default() += 1;
        }
    }
    counts
        .into_iter()
        .map(|(rule, count)| Finding {
            severity: severity_of(&rule),
            rule,
            count,
        })
        .collect()
}

/// Whether a finding is reason enough to stop a message. Random-looking
/// strings and words that may be passwords are not: they are often harmless.
pub fn is_secret(finding: &Finding) -> bool {
    finding.rule.starts_with("SECRET:") && finding.severity >= Severity::High
}

/// What a rule finds, in words.
pub fn name(rule: &str) -> String {
    let name = rule.split_once(':').map_or(rule, |(_, n)| n);
    match name {
        "aws_key" | "aws_secret" => name.replacen("aws", "AWS", 1).replace('_', " "),
        "ai_api_key" => "AI API key".into(),
        "jwt" => "JWT".into(),
        "iban" => "IBAN".into(),
        "github_token" => "GitHub token".into(),
        "gitlab_token" => "GitLab token".into(),
        "national_id" => "National ID".into(),
        "high_entropy" => "Random string".into(),
        "bearer" => "Access token".into(),
        "credential" => "Password".into(),
        "maybe_password" => "Possible password".into(),
        other => {
            let mut chars = other.chars();
            let first = chars.next().into_iter().flat_map(char::to_uppercase);
            first.chain(chars).collect::<String>().replace('_', " ")
        }
    }
}

/// The rules this version knows, for showing to administrators.
pub fn rules() -> Vec<(&'static str, Severity)> {
    let mut all: Vec<(&str, Severity)> = Vec::new();
    for d in DETECTORS {
        if !all.iter().any(|a| a.0 == d.rule) {
            all.push((d.rule, d.severity));
        }
    }
    all
}

fn severity_of(rule: &str) -> Severity {
    DETECTORS
        .iter()
        .find(|d| d.rule == rule)
        .map_or(Severity::High, |d| d.severity)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // Assembled at run time so that no scanner mistakes this file for a leak.
    fn fake(prefix: &str, body: &str) -> String {
        format!("{prefix}{body}")
    }

    #[test]
    fn every_secret_format_is_removed() {
        let key_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\nBKcwggSjAgEAAoIBAQC7\n";
        let cases = [
            (fake("AKIA", "IOSFODNN7EXAMPLE"), "aws_key"),
            (
                fake(
                    "aws_secret_access_key = ",
                    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                ),
                "aws_secret",
            ),
            (
                fake("ghp_", "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"),
                "github_token",
            ),
            (fake("glpat-", "aB3dE5fG7hI9jK1lM3nO"), "gitlab_token"),
            (fake("xoxb-", "123456789012-abcdefGHIJKL"), "slack_token"),
            (fake("sk_live_", "4eC39HqLyjWDarjtT1zdp7dc"), "stripe_key"),
            (
                fake("AIza", "SyA1234567890abcdefghijklmnopqrstuv"),
                "google_key",
            ),
            (
                fake("sk-ant-api03-", "abcdefghijklmnopqrstuvwxyz"),
                "ai_api_key",
            ),
            (
                fake("123456789:AA", "Fz3kLm9Qw2Er5Ty8Ui1Op4As7Df0Gh3JkL"),
                "telegram_token",
            ),
            (
                format!("-----BEGIN RSA PRIVATE KEY-----\n{key_body}-----END RSA PRIVATE KEY-----"),
                "private_key",
            ),
            (
                format!("-----BEGIN PRIVATE KEY-----\n{key_body}"),
                "private_key",
            ),
            (
                "postgres://app:s3cr3t@db.internal/prod".into(),
                "connection_string",
            ),
            ("redis://:p4ss@cache:6379".into(), "connection_string"),
            ("DB_PASSWORD=correcthorse".into(), "credential"),
            (r#""client_secret": "abcdef123""#.into(), "credential"),
            ("пароль: Qwerty12".into(), "credential"),
            ("the password is hunter2!".into(), "credential"),
            ("password: change it".into(), "maybe_password"),
            (
                "Authorization: Bearer abcdef0123456789abcdef".into(),
                "bearer",
            ),
            (
                "x 7Hq2LmZ9pR4sT6vW8yB1cD3fG5jK0nQe y".into(),
                "high_entropy",
            ),
        ];
        for (input, rule) in &cases {
            let out = text(input);
            assert!(
                out.contains(&format!("〈SECRET:{rule}〉")),
                "{input} -> {out}"
            );
        }
        assert!(!text(&cases[9].0).contains("MIIE"));
        assert!(!text(&cases[10].0).contains("BKcw"));
        assert!(!text(&cases[11].0).contains("s3cr3t"));
    }

    #[test]
    fn personal_identifiers_are_validated_before_removal() {
        assert_eq!(
            text("write to a.karimov@corp.tj today"),
            "write to 〈PII:email〉 today"
        );
        assert_eq!(
            text("card 4111 1111 1111 1111."),
            "card 〈PII:card_number〉."
        );
        assert_eq!(
            text("order 4111 1111 1111 1112."),
            "order 4111 1111 1111 1112."
        );
        assert_eq!(text("DE89 3704 0044 0532 0130 00"), "〈PII:iban〉");
        assert_eq!(text("call +992 90 123-45-67"), "call 〈PII:phone〉");
        assert!(text("ИНН 123456789").ends_with("〈PII:national_id〉"));
        assert!(text("паспорт A 12345678").ends_with("〈PII:national_id〉"));
    }

    #[test]
    fn ordinary_text_and_code_survive() {
        for input in [
            "Summarise the Q4 roadmap in 3 bullets, please.",
            "let password = read_password()?;",
            "password: string",
            "token = os.environ[\"TOKEN\"]",
            "{\"max_tokens\": 128000}",
            "see src/components/settings/BillingAddressForm2.tsx",
            "id 550e8400-e29b-41d4-a716-446655440000",
            "released 2026-12-24 at 10:15, build 10.4.2",
            "https://example.com:8443/path",
        ] {
            assert_eq!(text(input), input);
        }
    }

    #[test]
    fn only_a_real_password_stops_a_message() {
        let stops = |input: &str| findings([text(input).as_str()]).iter().any(is_secret);
        for input in [
            "You pasted a password: change it, since it is known now.",
            "I forgot my password: please help",
            "Забыл пароль: помогите восстановить",
            "What does this token: Invalid mean?",
            "commit 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b",
        ] {
            assert!(!stops(input), "{input} -> {}", text(input));
        }
        for input in [
            "password: Winter2026",
            "password: hunterTwo",
            "password=correcthorse",
            "password: \"correcthorse\"",
            "пароль: Qwerty12",
            "DB_PASSWORD=correcthorse",
        ] {
            assert!(stops(input), "{input} -> {}", text(input));
        }
    }

    #[test]
    fn a_second_pass_changes_nothing() {
        let once = text(
            "DB_PASSWORD=correcthorse mail a@b.com postgres://u:pw@h/x Bearer abcdef0123456789abcdef",
        );
        assert_eq!(text(&once), once);
        let rules: Vec<_> = findings([once.as_str()])
            .into_iter()
            .map(|f| f.rule)
            .collect();
        assert_eq!(
            rules,
            [
                "PII:email",
                "SECRET:bearer",
                "SECRET:connection_string",
                "SECRET:credential"
            ]
        );
        assert_eq!(removed(&once)[0].offset, "DB_PASSWORD=".len());
    }

    #[test]
    fn json_keeps_ids_and_structure_but_not_secrets_or_files() {
        let id = "resp_68af4030592c81a0b3f1e2d3c4b5a6978812345678901234";
        let image = STANDARD.encode([7u8; 3000]);
        let mut v = json!({
            "conversation_id": id,
            "password": "hunter22",
            "messages": [{"content": "mail a@b.com", "image": {"data": image}}]
        });
        json(&mut v);
        assert_eq!(v["conversation_id"], id);
        assert_eq!(v["password"], "〈SECRET:credential〉");
        assert_eq!(v["messages"][0]["content"], "mail 〈PII:email〉");
        let marker = v["messages"][0]["image"]["data"].as_str().unwrap();
        assert_eq!(
            blob_marker_parts(marker),
            Some((3000, sha256_hex(&[7u8; 3000])))
        );
    }

    #[test]
    fn bodies_stay_parseable_in_every_wire_format() {
        let sse = "event: x\ndata: {\"t\":\"a@b.com\"}\n\ndata: [DONE]\n\n";
        assert_eq!(
            body("text/event-stream", sse),
            "event: x\ndata: {\"t\":\"〈PII:email〉\"}\n\ndata: [DONE]\n\n"
        );
        let form = body(
            "application/x-www-form-urlencoded",
            "f.req=%5B%22a%40b.com%22%5D&at=1",
        );
        let first = form_urlencoded::parse(form.as_bytes()).next().unwrap();
        assert_eq!(first.1, "[\"〈PII:email〉\"]");
        let ndjson = body(
            "application/x-ndjson",
            "{\"a\":\"a@b.com\"}\n{\"a\":\"ok\"}\n",
        );
        assert_eq!(ndjson, "{\"a\":\"〈PII:email〉\"}\n{\"a\":\"ok\"}\n");
        assert_eq!(
            body("application/json", "{\"a\": \"a@b.com"),
            "{\"a\": \"〈PII:email〉"
        );
    }
}
