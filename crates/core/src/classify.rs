//! Topic, intent, language and sensitivity of one interaction.
//!
//! This is the keyword baseline: free, local, and good enough to run on all
//! traffic. A model can replace it behind the backend's `Classifier` trait.

use crate::model::{FileMeta, Finding, Severity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Classification {
    pub topic: String,
    pub intent: String,
    /// ISO 639-1, or `und` when the text is too short to tell.
    pub language: String,
    pub sensitivity: Severity,
    pub data_categories: Vec<String>,
}

/// Lower-case stems in English, Russian and Tajik.
const TOPICS: &[(&str, &[&str])] = &[
    (
        "code",
        &[
            "function",
            "compile",
            "refactor",
            "bug",
            "stack trace",
            "regex",
            "python",
            "javascript",
            "typescript",
            "rust",
            "java",
            "sql",
            "docker",
            "kubernetes",
            "git ",
            "unit test",
            "endpoint",
            "exception",
            "функци",
            "компил",
            "ошибк в код",
            "скрипт",
            "запрос sql",
            "рамзи барнома",
        ],
    ),
    (
        "data-analysis",
        &[
            "dataset",
            "csv",
            "spreadsheet",
            "excel",
            "pivot",
            "regression",
            "correlation",
            "chart",
            "dashboard",
            "statistic",
            "таблиц",
            "данны",
            "график",
            "статистик",
            "ҷадвал",
        ],
    ),
    (
        "finance",
        &[
            "budget",
            "forecast",
            "revenue",
            "invoice",
            "balance sheet",
            "cash flow",
            "profit",
            "tax",
            "accounting",
            "бюджет",
            "выручк",
            "прибыл",
            "налог",
            "бухгалтер",
            "счет-фактур",
            "буҷет",
            "андоз",
        ],
    ),
    (
        "legal",
        &[
            "contract",
            "agreement",
            "clause",
            "liability",
            "gdpr",
            "compliance",
            "nda",
            "lawsuit",
            "договор",
            "соглашени",
            "ответственност",
            "юридическ",
            "шартнома",
            "қонун",
        ],
    ),
    (
        "hr",
        &[
            "candidate",
            "interview question",
            "job description",
            "onboarding",
            "salary",
            "performance review",
            "vacancy",
            "ваканси",
            "собеседован",
            "зарплат",
            "сотрудник",
            "маош",
            "корманд",
        ],
    ),
    (
        "marketing",
        &[
            "campaign",
            "slogan",
            "landing page",
            "seo",
            "social media",
            "advert",
            "brand",
            "реклам",
            "маркетинг",
            "бренд",
            "таргет",
        ],
    ),
    (
        "translation",
        &["translate", "translation", "переведи", "перевод", "тарҷума"],
    ),
    (
        "writing",
        &[
            "email",
            "rewrite",
            "proofread",
            "article",
            "blog post",
            "summarize",
            "summarise",
            "letter",
            "essay",
            "письмо",
            "напиши текст",
            "статья",
            "перепиши",
            "мактуб",
            "мақола",
        ],
    ),
    (
        "support",
        &[
            "customer complaint",
            "support ticket",
            "reply to the customer",
            "refund",
            "жалоб",
            "обращени клиент",
            "возврат средств",
            "шикоят",
        ],
    ),
    (
        "research",
        &[
            "compare",
            "literature",
            "market size",
            "competitor",
            "pros and cons",
            "overview of",
            "сравни",
            "исследован",
            "конкурент",
            "обзор",
            "муқоиса",
        ],
    ),
    (
        "learning",
        &[
            "explain",
            "what is",
            "how does",
            "teach me",
            "tutorial",
            "объясни",
            "что такое",
            "как работает",
            "научи",
            "фаҳмон",
            "чист",
        ],
    ),
];

const INTENTS: &[(&str, &[&str])] = &[
    (
        "fix",
        &[
            "fix",
            "debug",
            "error",
            "doesn't work",
            "not working",
            "failing",
            "исправ",
            "ошибк",
            "не работает",
            "ислоҳ",
        ],
    ),
    (
        "translate",
        &["translate", "переведи", "перевод", "тарҷума"],
    ),
    (
        "summarize",
        &["summar", "tl;dr", "key points", "кратко", "резюм", "хулоса"],
    ),
    (
        "review",
        &[
            "review",
            "check my",
            "proofread",
            "feedback on",
            "проверь",
            "отзыв",
            "санҷ",
        ],
    ),
    (
        "analyze",
        &[
            "analy",
            "compare",
            "forecast",
            "trend",
            "проанализ",
            "сравни",
            "прогноз",
            "таҳлил",
        ],
    ),
    (
        "generate",
        &[
            "write",
            "create",
            "generate",
            "draft",
            "build",
            "implement",
            "напиши",
            "создай",
            "сгенерир",
            "составь",
            "навис",
        ],
    ),
    (
        "explain",
        &[
            "explain",
            "what is",
            "how do",
            "how does",
            "why",
            "объясни",
            "что такое",
            "почему",
            "как ",
            "чаро",
            "чист",
        ],
    ),
];

/// Phrases that mark business material. Two different hits are needed.
const BUSINESS: &[(&str, &[&str])] = &[
    (
        "financial",
        &[
            "revenue",
            "forecast",
            "ebitda",
            "margin",
            "balance sheet",
            "cash flow",
            "invoice",
            "payroll",
            "выручк",
            "прибыл",
            "маржа",
            "бюджет",
            "зарплатн ведомост",
            "буҷет",
        ],
    ),
    (
        "contract",
        &[
            "agreement",
            "hereinafter",
            "party shall",
            "termination",
            "indemnif",
            "governing law",
            "confidentiality",
            "договор",
            "сторон",
            "исполнител",
            "заказчик",
            "расторжени",
            "шартнома",
        ],
    ),
    (
        "internal_strategy",
        &[
            "confidential",
            "internal only",
            "do not distribute",
            "roadmap",
            "acquisition",
            "board meeting",
            "strategy 20",
            "конфиденциальн",
            "для служебного пользования",
            "коммерческая тайна",
            "стратеги",
            "маҳрамона",
        ],
    ),
];

const CODE_SIGNS: &[&str] = &[
    "fn ",
    "def ",
    "class ",
    "import ",
    "#include",
    "public static",
    "=> {",
    "();",
    "return ",
    "const ",
    "let ",
    "SELECT ",
    " FROM ",
    "</",
    "self.",
    "this.",
    "async ",
    "package ",
    "func ",
    "```",
];

/// Every topic a classifier may choose.
pub fn topics() -> Vec<&'static str> {
    let mut all: Vec<_> = TOPICS.iter().map(|t| t.0).collect();
    all.push("other");
    all
}

pub fn intents() -> Vec<&'static str> {
    let mut all: Vec<_> = INTENTS.iter().map(|t| t.0).collect();
    all.push("other");
    all
}

const CODE_EXTENSIONS: &[&str] = &[
    "rs", "py", "js", "ts", "tsx", "jsx", "java", "kt", "go", "c", "h", "cpp", "cs", "rb", "php",
    "swift", "sql", "sh", "ps1", "ipynb", "tf", "yaml", "yml",
];

fn hits(text: &str, words: &[&str]) -> usize {
    words.iter().filter(|w| text.contains(*w)).count()
}

/// The entry with the most hits; the earlier one on a tie.
fn best<'a>(text: &str, table: &[(&'a str, &[&str])]) -> Option<&'a str> {
    table
        .iter()
        .rev()
        .map(|(name, words)| (hits(text, words), *name))
        .filter(|(n, _)| *n > 0)
        .max_by_key(|(n, _)| *n)
        .map(|(_, name)| name)
}

pub fn has_code(text: &str) -> bool {
    hits(text, CODE_SIGNS) >= 3
}

pub fn language(text: &str) -> String {
    // whatlang does not know Tajik, but its alphabet has unique letters.
    let tajik = text.chars().filter(|c| "ӣӯҳҷӢӮҲҶ".contains(*c)).count();
    if tajik >= 2 {
        return "tg".into();
    }
    match whatlang::detect(text) {
        Some(info) if info.is_reliable() || text.chars().count() > 60 => match info.lang().code() {
            "eng" => "en",
            "rus" => "ru",
            "deu" => "de",
            "fra" => "fr",
            "spa" => "es",
            "tur" => "tr",
            "uzb" => "uz",
            "pes" => "fa",
            "cmn" => "zh",
            "ukr" => "uk",
            other => other,
        }
        .into(),
        _ if text.chars().any(|c| ('а'..='я').contains(&c)) => "ru".into(),
        _ if text.split_whitespace().count() >= 2 && text.is_ascii() => "en".into(),
        _ => "und".into(),
    }
}

/// What kind of file this is, from its name and, for text, its content.
pub fn file_kind(name: Option<&str>, text: Option<&str>) -> &'static str {
    let ext = name
        .and_then(|n| n.rsplit_once('.'))
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    if CODE_EXTENSIONS.contains(&ext.as_str()) || text.is_some_and(has_code) {
        return "source_code";
    }
    match ext.as_str() {
        "pem" | "key" | "p12" | "pfx" | "env" | "kdbx" => "credentials",
        "xlsx" | "xls" | "csv" | "ods" | "tsv" => "spreadsheet",
        "docx" | "doc" | "pdf" | "odt" | "rtf" | "txt" | "md" => "document",
        "pptx" | "ppt" | "odp" => "presentation",
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "heic" => "image",
        "zip" | "tar" | "gz" | "7z" | "rar" => "archive",
        "" => "unknown",
        _ => "other",
    }
}

/// `prompt` decides topic and intent; everything sent decides sensitivity.
pub fn classify(
    prompt: &str,
    context: &str,
    findings: &[Finding],
    files: &[FileMeta],
) -> Classification {
    let asked = prompt.to_lowercase();
    let sent = format!("{asked}\n{}", context.to_lowercase());
    let code = has_code(prompt) || has_code(context);

    let mut categories = BTreeSet::new();
    let all = || {
        findings
            .iter()
            .chain(files.iter().flat_map(|f| &f.findings))
    };
    if all().any(|f| f.rule.starts_with("SECRET:") && f.severity >= Severity::High) {
        categories.insert("credentials");
    }
    let personal: u32 = all()
        .filter(|f| f.rule.starts_with("PII:"))
        .map(|f| f.count)
        .sum();
    if personal > 0 {
        categories.insert("customer_pii");
    }
    if code {
        categories.insert("source_code");
    }
    for (name, words) in BUSINESS {
        if hits(&sent, words) >= 2 {
            categories.insert(name);
        }
    }
    for kind in files.iter().filter_map(|f| f.classification.as_deref()) {
        match kind {
            "source_code" => categories.insert("source_code"),
            "credentials" => categories.insert("credentials"),
            _ => false,
        };
    }

    let strong_pii = all().any(|f| f.rule.starts_with("PII:") && f.severity >= Severity::High);
    let business = BUSINESS.iter().any(|(name, _)| categories.contains(name));
    let sensitivity = if categories.contains("credentials") {
        Severity::Critical
    } else if strong_pii || personal >= 10 || business {
        Severity::High
    } else if !categories.is_empty() || !files.is_empty() {
        Severity::Medium
    } else {
        Severity::Low
    };

    let topic = best(&asked, TOPICS).unwrap_or(if code { "code" } else { "other" });
    Classification {
        topic: topic.into(),
        intent: best(&asked, INTENTS).unwrap_or("other").into(),
        language: language(prompt),
        sensitivity,
        data_categories: categories.into_iter().map(str::to_owned).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redact;

    fn run(prompt: &str) -> Classification {
        let text = redact::text(prompt);
        classify(&text, "", &redact::findings([text.as_str()]), &[])
    }

    #[test]
    fn topics_and_intents() {
        let c = run("Please fix this Python function, it raises an exception");
        assert_eq!((c.topic.as_str(), c.intent.as_str()), ("code", "fix"));
        let c = run("Переведи этот договор на английский язык, пожалуйста");
        assert_eq!(
            (c.intent.as_str(), c.language.as_str()),
            ("translate", "ru")
        );
        assert_eq!(
            run("Ҳисоботи моҳонаро ба ман фаҳмон, ҷадвал чист?").language,
            "tg"
        );
        assert_eq!(run("hi").topic, "other");
    }

    #[test]
    fn sensitivity_follows_what_was_sent() {
        assert_eq!(
            run("What is the capital of France?").sensitivity,
            Severity::Low
        );
        assert_eq!(
            run("Reply to a.karimov@corp.tj").sensitivity,
            Severity::Medium
        );
        let c = run("Our revenue forecast shows a lower EBITDA margin");
        assert_eq!(c.sensitivity, Severity::High);
        assert_eq!(c.data_categories, ["financial"]);
        let c = run("why does DB_PASSWORD=correcthorse fail");
        assert_eq!(c.sensitivity, Severity::Critical);
    }

    #[test]
    fn a_random_looking_hash_is_not_a_leak() {
        let c = run("what is 9e107d9d372bb6826bd81d3542a419d6 used for");
        assert_eq!(c.sensitivity, Severity::Low);
    }
}
