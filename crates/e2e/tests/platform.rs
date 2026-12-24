use anyhow::Result;
use futures_util::StreamExt;
use saiph_core::policy::ParseAt;
use saiph_e2e::{World, enable, pem};
use saiph_server::{audit, auth::Role, retention};
use serde_json::{Value, json};
use std::{
    sync::Arc,
    sync::atomic::Ordering::SeqCst,
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MESSAGES: &str = "https://api.anthropic.com/v1/messages";

fn sse(texts: &[&str]) -> Vec<String> {
    let mut out = vec![format!(
        "event: message_start\ndata: {}\n\n",
        json!({"type":"message_start","message":{"model":"claude-sonnet-5-6","usage":{"input_tokens":20,"output_tokens":1}}})
    )];
    for t in texts {
        let e =
            json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":t}});
        out.push(format!("event: content_block_delta\ndata: {e}\n\n"));
    }
    out.push("event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":7}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".into());
    out
}

fn answer(w: &World, texts: &[&str]) {
    let chunks = sse(texts);
    let chunks: Vec<&str> = chunks.iter().map(String::as_str).collect();
    w.answer("api.anthropic.com", 200, "text/event-stream", &chunks);
}

fn ask(messages: Value) -> String {
    json!({"model": "claude-sonnet-5-6", "stream": true, "messages": messages}).to_string()
}

async fn send(client: &reqwest::Client, url: &str, body: String) -> reqwest::Result<String> {
    client
        .post(url)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await?
        .text()
        .await
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

/// The promise the whole product rests on: a secret typed into a prompt
/// reaches the AI service unchanged, and reaches nothing of ours.
#[tokio::test(flavor = "multi_thread")]
async fn a_leaked_secret_raises_an_alert_and_is_stored_nowhere() -> Result<()> {
    let w = World::start(true).await?;
    let secret = format!("AKIA{}", "IOSFODNN7EXAMPLE");
    let client = w.client(&w.interception_root);

    // The answer repeats a key, cut across events so that no event holds it.
    let (first, second) = ("Rotate ghp_aB3dE5fG7hI9jK1l", "M3nO5pQ7rS9tU1vW3xY5 now.");
    answer(&w, &["Sure. ", first, second]);
    let body = ask(
        json!([{"role":"user","content": format!("Why does {secret} fail? Ask a.karimov@corp.example")}]),
    );
    let started = Instant::now();
    let response = client
        .post(MESSAGES)
        .body(body.clone())
        .header("content-type", "application/json")
        .send()
        .await?;
    let mut stream = response.bytes_stream();
    stream.next().await.unwrap()?;
    let first_byte = started.elapsed();
    while let Some(chunk) = stream.next().await {
        chunk?;
    }
    assert!(
        first_byte + Duration::from_millis(100) < started.elapsed(),
        "the stream was held back"
    );
    assert_eq!(
        w.received.bodies("api.anthropic.com"),
        [body.as_bytes()],
        "the request was altered"
    );
    w.stored(1).await?;

    let at_rest = w.everything_stored().await?;
    for leaked in [
        secret.as_str(),
        "a.karimov@corp",
        first,
        "M3nO5pQ7rS9tU1vW3xY5",
    ] {
        assert!(!contains(&at_rest, leaked), "{leaked} was stored");
    }
    // Not even redacted text is readable without the key.
    assert!(!contains(&at_rest, "Why does"));

    let row: (String, String, String, i16, i32, i64, i64) = sqlx::query_as(
        "SELECT service, model, channel, sensitivity, edge_missed, tokens_in, tokens_out FROM interactions",
    )
    .fetch_one(&w.db)
    .await?;
    assert_eq!(
        row,
        (
            "claude".into(),
            "claude-sonnet-5-6".into(),
            "cli".into(),
            3,
            1,
            20,
            7
        )
    );

    let security = w.sign_in(Role::Security, None).await?;
    let (_, queue) = security.get("/alerts").await?;
    assert!(
        queue.contains("Credentials, Personal data") && queue.contains("AWS key"),
        "{queue}"
    );

    let id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM interactions")
        .fetch_one(&w.db)
        .await?;
    let content = format!("/interactions/{id}/content");
    assert_eq!(
        security.post(&content, &[("reason", "curious")]).await?.0,
        422
    );
    let (status, page) = security
        .post(&content, &[("reason", "Case 1042, key rotation")])
        .await?;
    assert_eq!(status, 200);
    assert!(
        page.contains(">AWS key</span> fail?") && page.contains(">GitHub token</span> now."),
        "{page}"
    );

    let me = std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_default();
    assert!(
        !queue.contains(&format!(">{me}<")),
        "the queue names a person"
    );
    let auditor = w.sign_in(Role::Auditor, None).await?;
    let (_, log) = auditor.get("/audit?only=access").await?;
    assert!(log.contains("Case 1042, key rotation") && log.contains("The log is intact"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_touched_before_employees_are_told() -> Result<()> {
    let w = World::start(false).await?;
    // Trusting only the real certificate proves nobody is in the middle.
    let client = w.client(&w.internet_root);
    answer(&w, &["hi"]);
    send(
        &client,
        MESSAGES,
        ask(json!([{"role":"user","content":"hello"}])),
    )
    .await?;
    let pac = reqwest::get(format!("http://{}/proxy.pac", w.proxy))
        .await?
        .text()
        .await?;
    assert!(!pac.contains("anthropic"), "{pac}");

    let admin = w.sign_in(Role::Admin, None).await?;
    let form = |notice: &'static str| {
        [
            ("notice_reference", notice),
            ("notice_url", ""),
            (
                "effective_from",
                if notice.is_empty() { "" } else { "2026-01-01" },
            ),
            (
                "dpia_reference",
                if notice.is_empty() { "" } else { "DPIA-1" },
            ),
            ("capture_enabled", "1"),
            ("exclude_personal", "1"),
            ("parse_at", "backend"),
            ("when_full", "drop_oldest"),
            ("raw_days", "30"),
            ("event_days", "365"),
            ("min_cohort", "5"),
            ("note", "Go live"),
        ]
    };
    let (status, page) = admin.post("/policy", &form("")).await?;
    assert_eq!(status, 422);
    assert!(
        page.contains("before a disclosure notice is recorded"),
        "{page}"
    );
    assert_eq!(admin.post("/policy", &form("AUP-1")).await?.0, 303);
    w.agent.control.heartbeat().await?;

    let client = w.client(&w.interception_root);
    answer(&w, &["hi"]);
    send(
        &client,
        MESSAGES,
        ask(json!([{"role":"user","content":"hello again"}])),
    )
    .await?;
    w.stored(1).await?;
    let pac = reqwest::get(format!("http://{}/proxy.pac", w.proxy))
        .await?
        .text()
        .await?;
    assert!(
        pac.contains("host == \"api.anthropic.com\"") && pac.contains("; DIRECT"),
        "{pac}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn only_catalogued_hosts_are_decrypted_and_pinned_apps_keep_working() -> Result<()> {
    let w = World::start(true).await?;
    let pinned = w.client(&w.internet_root);
    // Not in the catalog: the real certificate, untouched.
    send(
        &pinned,
        "https://intranet.example/login",
        "user=x&password=hunter22".into(),
    )
    .await?;

    // In the catalog, but this client accepts only the real certificate.
    let body = || ask(json!([{"role":"user","content":"hello"}]));
    assert!(send(&pinned, MESSAGES, body()).await.is_err());
    let _ = send(&pinned, MESSAGES, body()).await;
    // The client gives up before the proxy has read its refusal.
    for _ in 0..100 {
        if !w.agent.control.state.pins.hosts().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    answer(&w, &["hi"]);
    assert!(
        send(&pinned, MESSAGES, body()).await?.contains("hi"),
        "the app stays broken"
    );
    assert_eq!(w.agent.control.state.pins.hosts(), ["api.anthropic.com"]);

    // Interesting host, uninteresting path: relayed, not recorded.
    // A different program: clients are told apart by how they speak TLS.
    let normal = reqwest::Client::builder()
        .http1_only()
        .tls_certs_only([reqwest::Certificate::from_pem(
            w.interception_root.as_bytes(),
        )?])
        .proxy(reqwest::Proxy::all(format!("http://{}", w.proxy))?)
        .build()?;
    send(
        &normal,
        "https://claude.ai/api/account/settings",
        "{\"theme\":\"dark\"}".into(),
    )
    .await?;
    answer(&w, &["hi"]);
    send(&normal, MESSAGES, body()).await?;
    w.stored(1).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn resent_history_is_counted_once() -> Result<()> {
    let w = World::start(true).await?;
    let client = w.client(&w.interception_root);
    let user = |t: &str| json!({"role":"user","content":t});
    let bot = json!({"role":"assistant","content":"Use the vault."});
    let leak = "our db is postgres://app:s3cr3tpw@db.internal/prod";
    answer(&w, &["Use the vault."]);
    send(&client, MESSAGES, ask(json!([user(leak)]))).await?;
    w.stored(1).await?;
    answer(&w, &["Yes."]);
    send(
        &client,
        MESSAGES,
        ask(json!([user(leak), bot, user("And for tests?")])),
    )
    .await?;
    w.stored(2).await?;

    let rows: Vec<(i32, i16, String)> = sqlx::query_as(
        "SELECT prompt_chars, sensitivity, conversation_id FROM interactions ORDER BY occurred_at",
    )
    .fetch_all(&w.db)
    .await?;
    assert_eq!(rows[1].0, "And for tests?".len() as i32);
    assert_eq!(
        (rows[0].1, rows[1].1),
        (3, 0),
        "the old leak was reported again"
    );
    assert_eq!(rows[0].2, rows[1].2, "one thread");
    let alerts: i64 = sqlx::query_scalar("SELECT count(*) FROM alerts")
        .fetch_one(&w.db)
        .await?;
    assert_eq!(alerts, 1);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backend_outage_loses_nothing_and_stops_nobody() -> Result<()> {
    let w = World::start(true).await?;
    let client = w.client(&w.interception_root);
    w.online.store(false, SeqCst);
    for n in 0..3 {
        answer(&w, &["ok"]);
        send(
            &client,
            MESSAGES,
            ask(json!([{"role":"user","content": format!("question {n}")}])),
        )
        .await?;
    }
    for _ in 0..100 {
        if w.agent.control.buffer.len()? == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(w.agent.control.buffer.len()?, 3);
    w.online.store(true, SeqCst);
    w.stored(3).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn personal_accounts_and_files_leave_no_content() -> Result<()> {
    let w = World::start(true).await?;
    let client = w.client(&w.interception_root);
    // {"https://api.openai.com/auth":{"chatgpt_plan_type":"plus"}}
    let token = "Bearer x.eyJodHRwczovL2FwaS5vcGVuYWkuY29tL2F1dGgiOnsiY2hhdGdwdF9wbGFuX3R5cGUiOiJwbHVzIn19.y";
    client
        .post("https://chatgpt.com/backend-api/conversation")
        .header("authorization", token)
        .header("content-type", "application/json")
        .body("{\"messages\":[{\"author\":{\"role\":\"user\"},\"content\":{\"parts\":[\"a private matter\"]}}]}")
        .send()
        .await?;
    let part = reqwest::multipart::Part::bytes(b"name,mail\nA,a@b.com\nB,b@c.org".to_vec())
        .file_name("clients.csv")
        .mime_str("text/csv")?;
    client
        .post("https://files.oaiusercontent.com/upload")
        .multipart(reqwest::multipart::Form::new().part("file", part))
        .send()
        .await?;
    w.stored(2).await?;

    let personal: (String, i32, Option<String>, Option<String>) = sqlx::query_as(
        "SELECT kind, prompt_chars, content_ref, conversation_id FROM interactions WHERE kind = 'metadata'",
    )
    .fetch_one(&w.db)
    .await?;
    assert_eq!(personal, ("metadata".into(), 0, None, None));
    let files: Value = sqlx::query_scalar::<_, sqlx::types::JsonValue>(
        "SELECT files FROM interactions WHERE kind = 'upload'",
    )
    .fetch_one(&w.db)
    .await?;
    assert_eq!(files[0]["name"], "clients.csv");
    assert_eq!(files[0]["findings"][0]["count"], 2);
    let at_rest = w.everything_stored().await?;
    assert!(!contains(&at_rest, "private matter") && !contains(&at_rest, "a@b.com"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn parsing_on_the_device_gives_the_same_record() -> Result<()> {
    let w = World::start(true).await?;
    let client = w.client(&w.interception_root);
    let ask_twice = ask(json!([{"role":"user","content":"Explain this contract clause"}]));
    answer(&w, &["It limits liability."]);
    send(&client, MESSAGES, ask_twice.clone()).await?;
    w.stored(1).await?;
    w.change(|d| {
        d.settings.parse_at = ParseAt::Edge;
        Ok(())
    })
    .await?;
    answer(&w, &["It limits liability."]);
    send(&client, MESSAGES, ask_twice).await?;
    w.stored(2).await?;
    let distinct: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM (SELECT DISTINCT model, parse, conversation_id, tokens_in, tokens_out, prompt_chars,
                response_chars, topic, intent, language, content_hash, truncated FROM interactions) x",
    )
    .fetch_one(&w.db)
    .await?;
    assert_eq!(distinct, 1);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_service_works_from_its_link_alone() -> Result<()> {
    let w = World::start(false).await?;
    w.change(|d| {
        enable(d)?;
        d.catalog.services.retain(|s| s.id == "claude");
        d.catalog.add_from_url("https://api.openai.com/")?;
        Ok(())
    })
    .await?;
    let client = w.client(&w.interception_root);
    w.answer(
        "api.openai.com",
        200,
        "text/event-stream",
        &[
            "data: {\"kind\":\"t\",\"out\":\"Try \"}\n\n",
            "data: {\"kind\":\"t\",\"out\":\"turning it off.\"}\n\n",
        ],
    );
    let body = json!({"session": "abc", "query": "How do I fix the printer?"}).to_string();
    send(&client, "https://api.openai.com/anything/at/all", body).await?;
    w.stored(1).await?;
    let row: (String, i32, i32, String) =
        sqlx::query_as("SELECT parse, prompt_chars, response_chars, intent FROM interactions")
            .fetch_one(&w.db)
            .await?;
    assert_eq!(row, ("heuristic".into(), 25, 19, "fix".into()));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn websockets_are_relayed() -> Result<()> {
    let w = World::start(true).await?;
    let mut stream = tokio::net::TcpStream::connect(w.proxy).await?;
    stream
        .write_all(b"CONNECT chatgpt.com:443 HTTP/1.1\r\nHost: chatgpt.com:443\r\n\r\n")
        .await?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await?);
    }
    assert!(head.starts_with(b"HTTP/1.1 200"));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(pem(&w.interception_root))?;
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect("chatgpt.com".try_into()?, stream)
        .await?;
    tls.write_all(
        b"GET /ws HTTP/1.1\r\nHost: chatgpt.com\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n",
    )
    .await?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(tls.read_u8().await?);
    }
    assert!(
        head.starts_with(b"HTTP/1.1 101"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    tls.write_all(b"ping").await?;
    let mut echo = [0; 4];
    tls.read_exact(&mut echo).await?;
    assert_eq!(&echo, b"ping");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_device_stops_recording_but_not_working() -> Result<()> {
    let w = World::start(true).await?;
    let admin = w.sign_in(Role::Admin, None).await?;
    assert_eq!(
        admin
            .post(&format!("/devices/{}/revoke", w.device_id), &[])
            .await?
            .0,
        303
    );
    w.agent.control.heartbeat().await?;
    answer(&w, &["hi"]);
    let real = w.client(&w.internet_root);
    assert!(
        send(
            &real,
            MESSAGES,
            ask(json!([{"role":"user","content":"hello"}]))
        )
        .await?
        .contains("hi")
    );
    assert!(w.agent.control.buffer.is_empty()?);
    assert!(!w.dir.0.join("agent/policy.json").exists());
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn history_cannot_be_rewritten_quietly() -> Result<()> {
    let w = World::start(true).await?;
    let entries = audit::verify(&w.db, &w.app.keys).await?;
    assert!(entries >= 2);
    for sql in [
        "UPDATE audit_log SET actor = 'nobody'",
        "DELETE FROM audit_log",
        "TRUNCATE audit_log",
    ] {
        assert!(sqlx::query(sql).execute(&w.db).await.is_err(), "{sql}");
    }
    // A database administrator can remove the guard, but not the evidence.
    sqlx::query("ALTER TABLE audit_log DISABLE TRIGGER ALL")
        .execute(&w.db)
        .await?;
    sqlx::query("UPDATE audit_log SET actor = 'nobody' WHERE seq = 1")
        .execute(&w.db)
        .await?;
    let e = audit::verify(&w.db, &w.app.keys).await.unwrap_err();
    assert!(e.to_string().contains("entry 1 was altered"), "{e}");
    sqlx::query("DELETE FROM audit_log WHERE seq = 1")
        .execute(&w.db)
        .await?;
    assert!(audit::verify(&w.db, &w.app.keys).await.is_err());
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn data_expires_on_schedule_and_can_be_erased() -> Result<()> {
    let w = World::start(true).await?;
    let client = w.client(&w.interception_root);
    for text in ["one", "two"] {
        answer(&w, &["ok"]);
        send(
            &client,
            MESSAGES,
            ask(json!([{"role":"user","content":text}])),
        )
        .await?;
    }
    w.stored(2).await?;
    let files = || walk(&w.dir.0.join("content"));
    assert_eq!(files(), 2);
    sqlx::query("UPDATE interactions SET occurred_at = now() - interval '61 days' WHERE prompt_chars > 0 AND id = (SELECT min(id::text)::uuid FROM interactions)")
        .execute(&w.db)
        .await?;
    retention::enforce(&w.app).await?;
    assert_eq!(files(), 1, "expired text is gone");
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM interactions")
        .fetch_one(&w.db)
        .await?;
    assert_eq!(kept, 2, "its metadata has a longer clock");

    let pseud: String = sqlx::query_scalar("SELECT DISTINCT pseud FROM interactions")
        .fetch_one(&w.db)
        .await?;
    assert_eq!(retention::erase_person(&w.app, &pseud).await?, 2);
    assert_eq!(files(), 0);
    let totals: i64 = sqlx::query_scalar("SELECT sum(interactions) FROM usage_daily")
        .fetch_one(&w.db)
        .await?;
    assert_eq!(totals, 1, "anonymous totals remain");
    Ok(())
}

fn walk(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| {
            if e.path().is_dir() {
                walk(&e.path())
            } else {
                1
            }
        })
        .sum()
}

#[tokio::test(flavor = "multi_thread")]
async fn each_role_sees_only_its_part() -> Result<()> {
    let w = World::start(true).await?;
    let team: i32 = sqlx::query_scalar("INSERT INTO teams (name) VALUES ('Finance') RETURNING id")
        .fetch_one(&w.db)
        .await?;
    let other: i32 = sqlx::query_scalar("INSERT INTO teams (name) VALUES ('Legal') RETURNING id")
        .fetch_one(&w.db)
        .await?;
    let pages = [
        "/overview",
        "/teams",
        "/alerts",
        "/exposure",
        "/services",
        "/devices",
        "/people",
        "/users",
        "/policy",
        "/audit",
    ];
    let expect: [(Role, &[&str]); 8] = [
        (Role::Executive, &["/overview"]),
        (Role::Enablement, &["/overview", "/teams"]),
        (Role::Lead, &["/teams"]),
        (
            Role::Security,
            &["/overview", "/alerts", "/exposure", "/services"],
        ),
        (Role::Platform, &["/overview", "/services"]),
        (
            Role::Admin,
            &["/services", "/devices", "/people", "/users", "/policy"],
        ),
        (Role::Auditor, &["/audit"]),
        (Role::Employee, &[]),
    ];
    for (role, allowed) in expect {
        let console = w
            .sign_in(role, (role == Role::Lead).then_some(team))
            .await?;
        for page in pages {
            let (status, _) = console.get(page).await?;
            let open = if role == Role::Lead {
                status == 303
            } else {
                status == 200
            };
            assert_eq!(open, allowed.contains(&page), "{role:?} {page}: {status}");
            assert!(open || status == 403, "{role:?} {page}: {status}");
        }
        assert_eq!(console.get("/me").await?.0, 200);
        if role == Role::Lead {
            assert_eq!(console.get(&format!("/teams/{team}")).await?.0, 200);
            assert_eq!(console.get(&format!("/teams/{other}")).await?.0, 403);
        }
    }
    // Signed out, or posting from another site.
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    assert_eq!(
        http.get(format!("{}/alerts", w.console))
            .send()
            .await?
            .status(),
        303
    );
    let forged = http
        .post(format!("{}/policy", w.console))
        .header("origin", "https://evil.example")
        .send()
        .await?;
    assert_eq!(forged.status(), 403);
    Ok(())
}
