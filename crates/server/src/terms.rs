//! The company's own words: project names, customers, anything the built-in
//! detectors cannot know. Found on arrival, in text that is already redacted.

use anyhow::{Context, Result, ensure};
use regex::Regex;
use saiph_core::model::{Finding, Severity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const CATEGORIES: [&str; 5] = [
    "internal_strategy",
    "customer_pii",
    "contract",
    "financial",
    "source_code",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Term {
    pub name: String,
    pub words: Vec<String>,
    pub severity: Severity,
    pub category: String,
}

/// The rules with their words compiled, for use on every event.
#[derive(Default)]
pub struct Terms(Vec<(Term, Regex)>);

impl Terms {
    pub fn new(terms: &[Term]) -> Result<Self> {
        ensure!(terms.len() <= 200, "there can be at most 200 rules");
        let mut names = BTreeSet::new();
        let compiled = terms.iter().map(|t| {
            let name = t.name.trim();
            ensure!(
                (2..=60).contains(&name.chars().count()),
                "a rule needs a name of 2 to 60 characters"
            );
            ensure!(
                names.insert(name.to_lowercase()),
                "there is already a rule named {name}"
            );
            ensure!(
                CATEGORIES.contains(&t.category.as_str()),
                "choose what kind of data the rule finds"
            );
            ensure!(
                (1..=500).contains(&t.words.len()),
                "a rule needs 1 to 500 words or phrases"
            );
            for word in &t.words {
                ensure!(
                    (3..=100).contains(&word.chars().count()),
                    "“{word}” is too short or too long: use 3 to 100 characters"
                );
            }
            // Only the start is anchored: Russian and Tajik change endings.
            let words: Vec<String> = t.words.iter().map(|w| regex::escape(w)).collect();
            let pattern = format!(r"(?i)(?:^|\W)(?:{})", words.join("|"));
            Ok((t.clone(), Regex::new(&pattern).context("too many words")?))
        });
        Ok(Self(compiled.collect::<Result<_>>()?))
    }

    /// What the texts mention, with the kind of data each rule stands for.
    pub fn find<'a>(&self, texts: impl IntoIterator<Item = &'a str>) -> Vec<(Finding, String)> {
        let texts: Vec<&str> = texts.into_iter().collect();
        self.0
            .iter()
            .filter_map(|(term, pattern)| {
                let count: usize = texts.iter().map(|t| pattern.find_iter(t).count()).sum();
                (count > 0).then(|| {
                    let finding = Finding {
                        rule: format!("TERM:{}", term.name),
                        severity: term.severity,
                        count: count as u32,
                    };
                    (finding, term.category.clone())
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn term(name: &str, words: &[&str]) -> Term {
        Term {
            name: name.into(),
            words: words.iter().map(|w| (*w).to_owned()).collect(),
            severity: Severity::High,
            category: "internal_strategy".into(),
        }
    }

    #[test]
    fn words_are_found_in_any_case_and_with_any_ending() {
        let terms = Terms::new(&[term("Orion", &["project orion", "проект орион"])]).unwrap();
        let count = |t: &str| terms.find([t]).first().map_or(0, |f| f.0.count);
        assert_eq!(count("Project ORION starts; project orion ends"), 2);
        assert_eq!(count("О Проекте ничего"), 0);
        assert_eq!(count("проект Ориона задержан"), 1);
        assert_eq!(count("subproject orion"), 0);
    }

    #[test]
    fn rules_that_would_match_everything_are_refused() {
        assert!(Terms::new(&[term("Short", &["a"])]).is_err());
        assert!(Terms::new(&[term("None", &[])]).is_err());
        assert!(Terms::new(&[term("Twice", &["abc"]), term("twice", &["def"])]).is_err());
    }
}
