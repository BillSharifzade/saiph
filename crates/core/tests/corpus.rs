//! Runs every sample in `corpus/` through matching, redaction and parsing, in
//! the order used in production. Add a directory there to cover a change in a
//! service's API.

use saiph_core::{
    catalog::{Catalog, CompiledCatalog},
    parse::{Exchange, parse},
    redact,
};
use serde_json::{Value, json};
use std::{fs, path::Path};

#[test]
fn every_sample_parses_as_expected() {
    let catalog = CompiledCatalog::new(Catalog::builtin()).unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus");
    let mut seen = 0;
    for entry in fs::read_dir(root).unwrap() {
        let dir = entry.unwrap().path();
        let name = dir.file_name().unwrap().to_string_lossy().into_owned();
        let read = |f: &str| fs::read_to_string(dir.join(f)).unwrap();
        let case: Value = serde_json::from_str(&read("case.json")).unwrap();
        let field = |k: &str| case[k].as_str().unwrap();

        let hit = catalog
            .find(field("host"), field("method"), field("path"))
            .unwrap_or_else(|| panic!("{name}: no matcher"));
        assert_eq!(hit.service.id, field("service"), "{name}");
        let parsed = parse(
            &catalog.catalog().parsers[&hit.matcher.parser],
            &Exchange {
                path: field("path"),
                request: &redact::body(field("request_type"), &read("request.txt")),
                response: &redact::body(field("response_type"), &read("response.txt")),
                cut_short: false,
            },
        )
        .unwrap_or_else(|| panic!("{name}: nothing extracted"));

        let mut got = serde_json::to_value(&parsed).unwrap();
        got["files"] = json!(parsed.files.iter().map(|f| &f.name).collect::<Vec<_>>());
        for (key, want) in case["expect"].as_object().unwrap() {
            assert_eq!(&got[key], want, "{name}: {key}");
        }
        seen += 1;
    }
    assert!(seen >= 10, "the corpus went missing");
}

/// All turns of a thread share a key even though only the last one is kept.
#[test]
fn threads_without_an_id_are_recognised_by_their_first_message() {
    let spec = &Catalog::builtin().parsers["openai-chat"];
    let turn = |messages: Value| {
        parse(
            spec,
            &Exchange {
                path: "",
                request: &json!({ "messages": messages }).to_string(),
                response: "",
                cut_short: false,
            },
        )
        .unwrap()
    };
    let user = |t: &str| json!({"role": "user", "content": t});
    let bot = json!({"role": "assistant", "content": "ok"});
    let one = turn(json!([user("first")]));
    let two = turn(json!([user("first"), bot, user("second")]));
    let other = turn(json!([user("another thread")]));
    assert_eq!(two.prompt, "second");
    assert_eq!(one.thread_key, two.thread_key);
    assert_ne!(one.thread_key, other.thread_key);
}

#[test]
fn drifted_payloads_are_reported_not_invented() {
    let catalog = Catalog::builtin();
    let gone = Exchange {
        path: "/v1/messages",
        request: r#"{"renamed":[{"who":"user","what":"hi"}]}"#,
        response: "",
        cut_short: false,
    };
    assert!(parse(&catalog.parsers["anthropic-api"], &gone).is_none());
}
