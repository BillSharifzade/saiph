//! Page frame, form pieces and charts shared by every page.

use crate::auth::{ACCESS_MINUTES, Area, Role, Session};
use chrono::{DateTime, NaiveDate, Utc};
use maud::{DOCTYPE, Markup, html};
use regex::Regex;
use saiph_core::model::Finding;
use std::sync::LazyLock;

fn head(title: &str) -> Markup {
    html! {
        head {
            meta charset="utf-8";
            meta name="viewport" content="width=device-width, initial-scale=1";
            meta name="color-scheme" content="light dark";
            title { (title) " · Saiph" }
            link rel="stylesheet" href="/assets/console.css";
            script src="/assets/console.js" defer {}
        }
    }
}

/// A page without navigation, for signing in and for errors.
pub fn bare(title: &str, body: Markup) -> Markup {
    html! {
        (DOCTYPE)
        html lang="en" { (head(title)) body class="bare" { main { (body) } } }
    }
}

/// `visibility` says who can be recognised on this page. It is printed on
/// every one, so nobody has to guess what they are looking at.
pub fn page(session: &Session, path: &str, title: &str, visibility: &str, body: Markup) -> Markup {
    let role = session.role;
    type Links = Vec<(&'static str, &'static str, bool)>;
    let groups: [(&str, Links); 3] = [
        (
            "Usage",
            vec![
                ("/overview", "Overview", role.may(Area::Overview)),
                ("/conversations", "Conversations", role.may(Area::Activity)),
                (
                    "/teams",
                    if role == Role::Lead {
                        "My team"
                    } else {
                        "Teams"
                    },
                    role.may(Area::Teams),
                ),
                ("/services", "AI services", role.may(Area::Services)),
                ("/reports", "Reports", role.may(Area::Overview)),
            ],
        ),
        (
            "Protection",
            vec![
                ("/alerts", "Alerts", role.may(Area::Activity)),
                ("/exposure", "Data exposure", role.may(Area::Activity)),
                (
                    "/rules",
                    "Detection rules",
                    role.may(Area::Activity) || role.may(Area::Policy),
                ),
                ("/audit", "Audit log", role.may(Area::Audit)),
            ],
        ),
        (
            "Administration",
            vec![
                ("/devices", "Devices", role.may(Area::Devices)),
                ("/people", "People", role.may(Area::People)),
                ("/users", "Console access", role.may(Area::People)),
                ("/policy", "Collection policy", role.may(Area::Policy)),
            ],
        ),
    ];
    html! {
        (DOCTYPE)
        html lang="en" {
            (head(title))
            body {
                a class="skip" href="#main" { "Skip to content" }
                nav class="rail" aria-label="Main" {
                    a class="brand" href="/" { "Saiph" }
                    button type="button" class="menu" { "Menu" }
                    @for (name, links) in &groups {
                        @if links.iter().any(|l| l.2) {
                            section {
                                h2 { (name) }
                                @for (href, label, _) in links.iter().filter(|l| l.2) {
                                    a href=(href) aria-current=[(path == *href).then_some("page")] { (label) }
                                }
                            }
                        }
                    }
                    section class="account" {
                        a href="/me" aria-current=[(path == "/me").then_some("page")] { "My data" }
                        a href="/account" aria-current=[(path == "/account").then_some("page")] { "Password" }
                        p {
                            @if let Some((name, domain)) = session.email.split_once('@') { (name) wbr; "@" (domain) }
                            br; (role.label())
                        }
                        form method="post" action="/logout" { button class="link" { "Sign out" } }
                    }
                }
                main id="main" {
                    @if let Some(access) = &session.access {
                        form method="post" action="/access/close" class="access" {
                            p { strong { "Names and text are open until " (clock_only(access.until)) "." } " Every view is logged with your reason: " q { (access.reason) } }
                            button { "Close now" }
                        }
                    }
                    header {
                        h1 { (title) }
                        p class="visibility" { (visibility) }
                    }
                    (body)
                }
            }
        }
    }
}

/// Asks for a reason before names and text are shown, then returns `here`.
pub fn gate(here: &str, text: &str) -> Markup {
    html! {
        form method="post" action="/access" class="access closed" {
            input type="hidden" name="next" value=(here);
            p { (text) " Names and text then stay open for " (ACCESS_MINUTES) " minutes, and everything you view is logged." }
            div class="inline" {
                (field("Reason", html! { input name="reason" required minlength="10" maxlength="300" autocomplete="off" placeholder="Case number, or a sentence"; }))
                button { "Open names and text" }
            }
        }
    }
}

pub fn select(
    label: &str,
    name: &str,
    value: &str,
    default: &str,
    options: &[(&str, &str)],
) -> Markup {
    let value = if value.is_empty() { default } else { value };
    html! {
        label class="field" { span { (label) }
            select name=(name) { @for (code, text) in options { option value=(code) selected[*code == value] { (text) } } }
        }
    }
}

pub fn field(label: &str, control: Markup) -> Markup {
    html! { label class="field" { span { (label) } (control) } }
}

pub fn field_with_help(label: &str, help: &str, control: Markup) -> Markup {
    html! { label class="field" { span { (label) } (control) small { (help) } } }
}

pub fn empty(title: &str, text: &str) -> Markup {
    html! { div class="empty" { p { strong { (title) } } p { (text) } } }
}

/// Short confirmation after a redirect. Unknown codes show nothing.
pub fn notice(code: Option<&str>) -> Markup {
    let text = match code {
        Some("policy") => "Policy published. Devices pick it up at their next heartbeat.",
        Some("service") => "Catalog updated and published to devices.",
        Some("revoked") => "Device revoked. It stops recording at its next heartbeat.",
        Some("matched") => "Account matched, and its earlier activity moved with it.",
        Some("erased") => "All data about that person was deleted.",
        Some("disabled") => "Account disabled and signed out.",
        Some("status") => "Alert updated.",
        Some("password") => "Password changed. Your other sessions were signed out.",
        Some("enabled") => "Account enabled.",
        Some("role") => "Role changed.",
        Some("rule") => "Detection rules saved. They apply to what arrives from now on.",
        Some("notify") => "Delivery settings saved.",
        Some("test") => {
            "Test message queued. If it does not arrive within a minute, the reason is shown below."
        }
        _ => return html! {},
    };
    html! { p class="notice" role="status" { (text) } }
}

pub fn number(n: i64) -> String {
    let digits = n.unsigned_abs().to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    if n < 0 { format!("−{out}") } else { out }
}

pub fn plural(n: i64, one: &str, many: &str) -> String {
    format!("{} {}", number(n), if n == 1 { one } else { many })
}

pub fn percent(part: i64, whole: i64) -> String {
    match (part, whole) {
        (_, 0) => "–".into(),
        (0, _) => "0%".into(),
        (p, w) if p * 100 < w => "<1%".into(),
        (p, w) => format!("{}%", (p * 100 + w / 2) / w),
    }
}

pub fn ago(at: DateTime<Utc>) -> Markup {
    let minutes = (Utc::now() - at).num_minutes();
    let text = match minutes {
        ..1 => "just now".to_owned(),
        1..60 => format!("{minutes} min ago"),
        60..1440 => format!("{} h ago", minutes / 60),
        1440..10080 => plural(minutes / 1440, "day ago", "days ago"),
        _ => {
            return html! { time datetime=(at.to_rfc3339()) data-local="date" { (at.format("%-d %b %Y")) } };
        }
    };
    html! { time datetime=(at.to_rfc3339()) title=(at.format("%Y-%m-%d %H:%M UTC")) { (text) } }
}

/// A date and time. The page's script turns it into the reader's own zone.
pub fn clock(at: DateTime<Utc>) -> Markup {
    html! { time datetime=(at.to_rfc3339()) data-local="datetime" { (at.format("%-d %b %Y, %H:%M UTC")) } }
}

fn clock_only(at: DateTime<Utc>) -> Markup {
    html! { time datetime=(at.to_rfc3339()) data-local="time" { (at.format("%H:%M UTC")) } }
}

pub fn bytes(n: u64) -> String {
    match n {
        ..1000 => plural(n as i64, "byte", "bytes"),
        1000..1_000_000 => format!("{} KB", (n as f64 / 1000.0).round()),
        _ => format!("{:.1} MB", n as f64 / 1_000_000.0),
    }
}

pub fn language(code: &str) -> &str {
    match code {
        "en" => "English",
        "ru" => "Russian",
        "tg" => "Tajik",
        "uz" => "Uzbek",
        "de" => "German",
        "fr" => "French",
        "es" => "Spanish",
        "tr" => "Turkish",
        "fa" => "Persian",
        "ar" => "Arabic",
        "zh" => "Chinese",
        "uk" => "Ukrainian",
        "und" | "unknown" => "Not recognised",
        other => other,
    }
}

/// Findings as "AWS key, 3 emails". The company's own words are kept in the
/// text, so `own` tells them apart from what was removed.
pub fn found(findings: &[Finding], own: bool) -> String {
    findings
        .iter()
        .filter(|f| f.rule.starts_with("TERM:") == own)
        .map(|f| match f.count {
            1 => rule(&f.rule),
            n => format!("{} ({n})", rule(&f.rule)),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

const SEVERITIES: [&str; 4] = ["Low", "Medium", "High", "Critical"];

/// Each level has its own shape, so colour is never the only signal.
pub fn severity(level: i16) -> Markup {
    let level = level.clamp(0, 3) as usize;
    html! {
        span class={ "severity s" (level) } {
            svg viewBox="0 0 12 12" aria-hidden="true" {
                @match level {
                    3 => { path d="M6 0.5 11.5 6 6 11.5 0.5 6z" {} }
                    2 => { path d="M6 1 11.5 11H0.5z" {} }
                    1 => { circle cx="6" cy="6" r="4.5" {} }
                    _ => { circle cx="6" cy="6" r="3.75" class="hollow" {} }
                }
            }
            (SEVERITIES[level])
        }
    }
}

pub fn category(code: &str) -> &str {
    match code {
        "credentials" => "Credentials",
        "customer_pii" => "Personal data",
        "source_code" => "Source code",
        "financial" => "Financial data",
        "contract" => "Contracts",
        "internal_strategy" => "Internal plans",
        other => other,
    }
}

pub fn categories(codes: &[String]) -> String {
    codes
        .iter()
        .map(|c| category(c))
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn channel(code: &str) -> &'static str {
    match code {
        "web" => "Browser",
        "desktop" => "Desktop app",
        _ => "Command line",
    }
}

pub fn topic(code: &str) -> String {
    match code {
        "hr" => "HR".into(),
        "none" => "Not classified".into(),
        other => sentence(&other.replace('-', " ")),
    }
}

pub fn sentence(s: &str) -> String {
    let mut chars = s.chars();
    chars
        .next()
        .map(|c| c.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

pub fn rule(code: &str) -> String {
    if let Some(name) = code.strip_prefix("TERM:") {
        return name.to_owned();
    }
    let name = code.split_once(':').map_or(code, |(_, n)| n);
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
        other => sentence(&other.replace('_', " ")),
    }
}

/// Captured text, with every removal drawn as a labelled bar.
pub fn marked(text: &str) -> Markup {
    static MARK: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"〈((?:SECRET|PII):[a-z_]+|BLOB:\d+:[0-9a-f]+)〉").expect("static pattern")
    });
    let mut last = 0;
    let parts: Vec<(&str, Option<String>)> = MARK
        .captures_iter(text)
        .map(|c| {
            let whole = c.get(0).expect("group 0 always exists");
            let before = &text[last..whole.start()];
            last = whole.end();
            let label = if c[1].starts_with("BLOB") {
                "Embedded file".into()
            } else {
                rule(&c[1])
            };
            (before, Some(label))
        })
        .collect();
    html! {
        @for (before, label) in parts {
            (before)
            @if let Some(label) = label { span class="bar" title="Removed before storage" { (label) } }
        }
        (&text[last..])
    }
}

pub struct Bar {
    pub label: Markup,
    pub value: i64,
    pub note: String,
}

/// Ranked horizontal bars. It is a real table, so it needs no other version.
pub fn ranked(caption: &str, unit: &str, bars: &[Bar]) -> Markup {
    if bars.is_empty() {
        return html! {};
    }
    let max = bars.iter().map(|b| b.value).max().unwrap_or(0).max(1);
    html! {
        table class="ranked" {
            caption { (caption) }
            thead class="sr" { tr { th { "Name" } th { "Share" } th { (unit) } } }
            tbody {
                @for b in bars {
                    tr data-tip=(b.note) {
                        th scope="row" { (b.label) }
                        td class="track" {
                            svg aria-hidden="true" height="12" width="100%" {
                                rect class="mark" width={ (b.value as f64 * 100.0 / max as f64) "%" } height="12" rx="4" {}
                                @if b.value > 0 { rect class="mark" width="4" height="12" {} }
                            }
                        }
                        td class="num" { (number(b.value)) }
                    }
                }
            }
        }
    }
}

/// A round number at or above the largest value, for the top gridline.
fn ceiling(max: i64) -> i64 {
    let step = 10i64.pow(max.max(1).ilog10());
    [1, 2, 3, 4, 5, 6, 8, 10]
        .iter()
        .map(|m| m * step)
        // The middle gridline has to be a whole number too.
        .find(|c| *c >= max && c % 2 == 0)
        .unwrap_or(max)
        .max(4)
}

/// Columns over time, one per date, with the same data as a table below.
pub fn columns(
    caption: &str,
    unit: (&str, &str),
    format: &str,
    data: &[(NaiveDate, i64)],
) -> Markup {
    let top = ceiling(data.iter().map(|d| d.1).max().unwrap_or(0));
    let slot = 100.0 / data.len().max(1) as f64;
    // Leaves air between columns without letting a few of them grow fat.
    let width = (slot * 0.72).min(3.0);
    let date = |d: &NaiveDate| d.format(format).to_string();
    html! {
        figure class="columns" {
            figcaption { (caption) }
            div class="plot" {
                div class="axis" aria-hidden="true" { span { (number(top)) } span { (number(top / 2)) } span { "0" } }
                svg role="img" aria-label={ (caption) ". The values are in the table below." } width="100%" height="180" {
                    line class="grid" x1="0" x2="100%" y1="0.5" y2="0.5" {}
                    line class="grid" x1="0" x2="100%" y1="90" y2="90" {}
                    @for (i, (day, n)) in data.iter().enumerate() {
                        @let h = *n as f64 * 178.0 / top as f64;
                        @let x = i as f64 * slot + (slot - width) / 2.0;
                        g data-tip={ (date(day)) ": " (plural(*n, unit.0, unit.1)) } {
                            rect class="hit" x={ (i as f64 * slot) "%" } width={ (slot) "%" } height="180" {}
                            @if *n > 0 {
                                rect class="mark" x={ (x) "%" } width={ (width) "%" } y=(180.0 - h) height=(h) rx="3" {}
                                rect class="mark" x={ (x) "%" } width={ (width) "%" } y=(180.0 - h.min(3.0)) height=(h.min(3.0)) {}
                            }
                        }
                    }
                    line class="base" x1="0" x2="100%" y1="179.5" y2="179.5" {}
                }
                div class="dates" aria-hidden="true" {
                    @if let (Some(first), Some(last)) = (data.first(), data.last()) {
                        span { (date(&first.0)) } span { (date(&last.0)) }
                    }
                }
            }
            details {
                summary { "Show as a table" }
                table {
                    thead { tr { th { "Date" } th class="num" { (sentence(unit.1)) } } }
                    tbody { @for (day, n) in data { tr { td { (date(day)) } td class="num" { (number(*n)) } } } }
                }
            }
        }
    }
}

/// `days` choices for usage pages.
pub fn period(path: &str, current: i32) -> Markup {
    html! {
        nav class="chips" aria-label="Period" {
            @for days in [7, 30, 90] {
                a href={ (path) "?days=" (days) } aria-current=[(days == current).then_some("true")] { (days) " days" }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn figures_read_naturally() {
        assert_eq!(number(1_234_567), "1,234,567");
        assert_eq!(number(-950), "−950");
        assert_eq!(percent(1, 1000), "<1%");
        assert_eq!(percent(2, 3), "67%");
        assert_eq!(percent(0, 0), "–");
        assert_eq!(
            (ceiling(0), ceiling(7), ceiling(43), ceiling(100)),
            (4, 8, 50, 100)
        );
    }

    #[test]
    fn captured_text_is_escaped_and_removals_are_labelled() {
        let out = marked("<script>x</script> key 〈SECRET:aws_key〉 end").into_string();
        assert!(out.contains("&lt;script&gt;"));
        assert!(out.contains(">AWS key</span> end"));
        assert!(!out.contains('〈'));
    }
}
