use anyhow::Result;
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use futures_util::{SinkExt, StreamExt};
use saiph_core::policy::ParseAt;
use saiph_e2e::{World, enable, pem};
use saiph_server::{
    audit,
    auth::Role,
    config::{Security, Smtp},
    notify, retention,
};
use serde_json::{Value, json};
use std::{
    sync::Arc,
    sync::atomic::Ordering::SeqCst,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufStream},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::{TlsConnector, client::TlsStream};
use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};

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
    let conversation = format!("/conversations/{id}");
    let (status, page) = security.get(&conversation).await?;
    assert!(status == 200 && !page.contains("Why does"), "{page}");
    assert_eq!(
        security
            .post("/access", &[("reason", "curious"), ("next", "/")])
            .await?
            .0,
        422
    );
    security.open_access("Case 1042, key rotation").await?;
    let (_, page) = security.get(&conversation).await?;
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
async fn a_service_the_agent_cannot_relay_is_passed_through() -> Result<()> {
    let w = World::start(true).await?;
    // Trusts both, so it works with and without the agent in between.
    let client = reqwest::Client::builder()
        .http1_only()
        .tls_certs_only([
            reqwest::Certificate::from_pem(w.interception_root.as_bytes())?,
            reqwest::Certificate::from_pem(w.internet_root.as_bytes())?,
        ])
        .proxy(reqwest::Proxy::all(format!("http://{}", w.proxy))?)
        .build()?;
    let get = async |count: usize| {
        let url = format!("https://claude.ai/long-headers/{count}");
        let cookie = "c".repeat(100_000);
        let response = client.get(url).header("cookie", cookie).send().await?;
        let cookies = response.headers().get_all("set-cookie").iter().count();
        anyhow::Ok((response.status().as_u16(), cookies))
    };
    // Google's are this long.
    assert_eq!(get(10).await?, (200, 10));
    // Nothing should send this much. If it does, people can still work.
    assert_eq!(get(40).await?.0, 502);
    assert_eq!(get(40).await?.0, 421);
    assert_eq!(get(40).await?, (200, 40));
    assert_eq!(w.agent.control.state.pins.hosts(), ["claude.ai"]);
    Ok(())
}

/// Such a guard compares the connection with the browser it claims to be. With
/// the agent in between they differ, and the site would stay closed.
#[tokio::test(flavor = "multi_thread")]
async fn a_service_that_suspects_the_agent_is_a_bot_is_passed_through() -> Result<()> {
    for http1 in [false, true] {
        let w = World::start(true).await?;
        let client = reqwest::Client::builder()
            .tls_certs_only([
                reqwest::Certificate::from_pem(w.interception_root.as_bytes())?,
                reqwest::Certificate::from_pem(w.internet_root.as_bytes())?,
            ])
            .proxy(reqwest::Proxy::all(format!("http://{}", w.proxy))?);
        let client = if http1 { client.http1_only() } else { client }.build()?;
        let get = async || {
            let response = client.get("https://claude.ai/guarded").send().await?;
            anyhow::Ok(response.status().as_u16())
        };
        // Browsers answer 421 by asking again, without showing it.
        assert_eq!(get().await?, 421, "HTTP/1 only: {http1}");
        assert_eq!(get().await?, 200, "HTTP/1 only: {http1}");
        assert_eq!(w.agent.control.state.pins.hosts(), ["claude.ai"]);
        // It is the agent's certificate that is gone, not just the guard.
        let other = w.client(&w.interception_root);
        let direct = other.get("https://claude.ai/guarded").send().await;
        assert_eq!(direct.is_err(), !http1);
    }
    Ok(())
}

/// Services change their formats, and new versions of Saiph follow. That has
/// to reach installations that are already running.
#[tokio::test(flavor = "multi_thread")]
async fn a_newer_list_of_services_can_be_taken_over() -> Result<()> {
    let w = World::start(true).await?;
    let admin = w.sign_in(Role::Admin, None).await?;
    assert!(!admin.get("/services").await?.1.contains("knows more about"));
    w.change(|d| {
        d.catalog.services.retain(|s| s.id != "gemini");
        d.catalog.services[0].sanctioned = true;
        Ok(())
    })
    .await?;
    let page = admin.get("/services").await?.1;
    assert!(page.contains("knows more about Gemini."), "{page}");
    assert_eq!(admin.post("/services/update", &[]).await?.0, 303);
    let page = admin.get("/services").await?.1;
    assert!(page.contains("gemini.google.com") && !page.contains("knows more about"));
    let policy = w.app.governance.current();
    assert!(policy.policy.catalog.services[0].sanctioned);
    let viewer = w.sign_in(Role::Auditor, None).await?;
    assert_ne!(viewer.post("/services/update", &[]).await?.0, 303);
    Ok(())
}

/// The Gemini app asks in one request and hears the answer in another.
#[tokio::test(flavor = "multi_thread")]
async fn a_question_and_its_answer_in_separate_requests_are_one_turn() -> Result<()> {
    fn field(number: u8, value: &[u8]) -> Vec<u8> {
        let head = [
            number << 3 | 2,
            value.len() as u8 & 0x7f | 0x80,
            (value.len() >> 7) as u8,
        ];
        [&head, value].concat()
    }
    let answer = |text: &str, done: u8| {
        let ids = field(2, &field(1, b"c_57531b53cdc81892"));
        let said = field(5, &field(2, &field(1, text.as_bytes())));
        let inner = field(4, &field(4, &[ids, said].concat()));
        let bytes = field(2, &field(7, &field(1, &[vec![8, done], inner].concat())));
        let chunk = format!("[[4,[\"{}\"]]]", BASE64.encode(bytes));
        format!("{}\n{chunk}", chunk.len())
    };
    let w = World::start(true).await?;
    let host = "geminiweb-pa.clients6.google.com";
    let whole = "Dushanbe lies on the Varzob.";
    let pieces = ["14\n[[1,[\"noop\"]]]", "14\n[[2,[\"noop\"]]]"].map(str::to_owned);
    let pieces = [
        pieces.to_vec(),
        vec![answer("Dushanbe", 0), answer(whole, 0), answer(whole, 1)],
    ];
    let pieces = pieces.concat();
    let pieces: Vec<&str> = pieces.iter().map(String::as_str).collect();
    w.answer(host, 200, "text/plain", &pieces);
    w.answer(host, 200, "text/plain", &["9\n[1,12,7]\n"]);

    let client = w.client(&w.interception_root);
    let at = |rest: &str| format!("https://{host}/v1/processSession?VER=8&SID=s1&{rest}");
    let listening = client.get(at("RID=rpc&TYPE=xmlhttp")).send().await?;
    let question = "Which river is in Dushanbe? My card is 4111 1111 1111 1111.";
    let message = field(2, &field(9, &field(1, question.as_bytes())));
    let form = [("count", "1"), ("req0___data__", &BASE64.encode(message))];
    let asked = client.post(at("RID=2")).form(&form).send().await?;
    assert_eq!(asked.bytes().await?, "9\n[1,12,7]\n", "passed on unchanged");
    let heard = listening.text().await?;
    assert_eq!(heard, pieces.concat(), "passed on unchanged");
    w.stored(1).await?;

    let row: (String, i32, i32, String, String, bool) = sqlx::query_as(
        "SELECT service, prompt_chars, response_chars, conversation_id, parse::text, truncated
         FROM interactions",
    )
    .fetch_one(&w.db)
    .await?;
    assert_eq!((row.0.as_str(), row.2), ("gemini", whole.len() as i32));
    assert_eq!((row.4.as_str(), row.5), ("mapped", false));
    assert!(row.1 > 20);
    let raw = w.everything_stored().await?;
    assert!(!raw.windows(19).any(|b| b == b"4111 1111 1111 1111"));
    Ok(())
}

/// The browser extension covers sites that refuse an agent in between.
#[tokio::test(flavor = "multi_thread")]
async fn the_browser_extension_reports_what_the_proxy_cannot_see() -> Result<()> {
    let w = World::start(true).await?;
    let local = reqwest::Client::new();
    let at = |path: &str| format!("http://{}/extension/{path}", w.proxy);
    let updates = local.get(at("updates.xml")).send().await?.text().await?;
    let id = updates.split('\'').nth(9).unwrap();
    assert_eq!(id.len(), 32, "{updates}");
    let package = local.get(at("saiph.crx")).send().await?.bytes().await?;
    assert_eq!(&package[..8], b"Cr24\x03\0\0\0");
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(package))?;
    let manifest: Value = serde_json::from_reader(zip.by_name("manifest.json")?)?;
    let pages = manifest["content_scripts"][0]["matches"].to_string();
    assert!(pages.contains("https://claude.ai/*"), "{pages}");
    assert!(
        !pages.contains("*://"),
        "it runs only where the catalog says"
    );

    let report = async |origin: &str, report: Value| {
        let request = local.post(at("reports")).header("origin", origin);
        let answer = request.header("user-agent", "Mozilla/5.0 Chrome/156.0.0.0 Safari/537.36");
        anyhow::Ok(answer.json(&report).send().await?.status().as_u16())
    };
    let origin = format!("chrome-extension://{id}");
    let exchange = |url: &str, ask: &str, answer: &str| {
        json!({
            "url": url, "method": "POST", "headers": {"content-type": "application/json"},
            "ago": 1500, "request": BASE64.encode(ask), "request_whole": true, "status": 200,
            "response_type": "text/event-stream", "response": BASE64.encode(answer),
            "response_whole": true,
        })
    };
    let chat = "https://claude.ai/api/organizations/o/chat_conversations/c/completion";
    let ask = r#"{"prompt":"Is my key AKIAIOSFODNN7EXAMPLE safe?","model":"claude-opus-5-6"}"#;
    let answer = "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"No.\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";
    // Web pages can reach this address too, but not under this name.
    for page in ["https://claude.ai", "chrome-extension://abc", "null"] {
        assert_eq!(report(page, exchange(chat, ask, answer)).await?, 403);
    }
    assert_eq!(report(&origin, exchange(chat, ask, answer)).await?, 200);
    // Not in the catalog.
    let other = "https://claude.ai/api/account";
    assert_eq!(report(&origin, exchange(other, ask, answer)).await?, 200);
    w.stored(1).await?;

    // What the proxy has read is not recorded again.
    w.answer("claude.ai", 200, "text/event-stream", &[answer]);
    let client = w.client(&w.interception_root);
    let sent = client.post(chat).header("content-type", "application/json");
    sent.body(ask).send().await?.bytes().await?;
    let mut again = exchange(chat, ask, answer);
    again["ago"] = json!(100);
    assert_eq!(report(&origin, again).await?, 200);
    w.stored(2).await?;

    // Messages arrive in batches, and one answer may span several.
    let batch = |messages: Value, closed: bool| {
        json!({
            "url": "wss://copilot.microsoft.com/c/api/chat?api-version=2", "socket": "s-1",
            "ago": 5000, "messages": messages, "closed": closed,
        })
    };
    let question = r#"{"event":"send","conversationId":"c1","content":[{"type":"text","text":"Plan a trip"}]}"#;
    let first = json!([{"sent": true, "text": question},
        {"sent": false, "text": r#"{"event":"appendText","text":"Pack "}"#}]);
    let rest = json!([{"sent": false, "text": r#"{"event":"appendText","text":"light."}"#},
        {"sent": false, "text": r#"{"event":"done"}"#}]);
    report(&origin, batch(first, false)).await?;
    report(&origin, batch(rest, true)).await?;
    w.stored(3).await?;

    let rows: Vec<(String, String, String, i32, i32, bool)> = sqlx::query_as(
        "SELECT service, channel, app, prompt_chars, response_chars, truncated
         FROM interactions ORDER BY id",
    )
    .fetch_all(&w.db)
    .await?;
    let row = |service: &str, channel: &str, app: &str, asked, told| {
        (
            service.into(),
            channel.into(),
            app.into(),
            asked,
            told,
            false,
        )
    };
    // The key was replaced on the device, as for any other question.
    let redacted = rows[0].3;
    assert_eq!(rows[0], row("claude", "web", "Chrome", redacted, 3));
    assert_eq!(rows[1], row("claude", "cli", "claude-cli", redacted, 3));
    assert_eq!(rows[2], row("microsoft-copilot", "web", "Chrome", 11, 11));
    let raw = w.everything_stored().await?;
    assert!(!raw.windows(20).any(|b| b == b"AKIAIOSFODNN7EXAMPLE"));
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

/// A connection to `host` through the proxy, decrypted by the agent.
async fn tls(w: &World, host: &'static str) -> Result<TlsStream<TcpStream>> {
    let mut stream = TcpStream::connect(w.proxy).await?;
    let ask = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
    stream.write_all(ask.as_bytes()).await?;
    assert!(read_head(&mut stream).await?.starts_with("HTTP/1.1 200"));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(pem(&w.interception_root))?;
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config))
        .connect(host.try_into()?, stream)
        .await?)
}

async fn read_head(stream: &mut (impl AsyncRead + Unpin)) -> Result<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await?);
    }
    Ok(String::from_utf8(head)?)
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_upgrades_are_relayed() -> Result<()> {
    let w = World::start(true).await?;
    let mut tls = tls(&w, "chatgpt.com").await?;
    tls.write_all(
        b"GET /ws HTTP/1.1\r\nHost: chatgpt.com\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n",
    )
    .await?;
    assert!(read_head(&mut tls).await?.starts_with("HTTP/1.1 101"));
    tls.write_all(b"ping").await?;
    let mut echo = [0; 4];
    tls.read_exact(&mut echo).await?;
    assert_eq!(&echo, b"ping");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn conversations_over_a_websocket_are_read_turn_by_turn() -> Result<()> {
    let w = World::start(true).await?;
    let connect = async |address: &str| -> Result<_> {
        let mut request = address.into_client_request()?;
        let offer = "permessage-deflate; client_max_window_bits".parse()?;
        request
            .headers_mut()
            .insert("sec-websocket-extensions", offer);
        let stream = tls(&w, "copilot.microsoft.com").await?;
        Ok(tokio_tungstenite::client_async(request, stream).await?.0)
    };
    let send = |text: &str| {
        let content = json!([{"type": "text", "text": text}]);
        Message::text(
            json!({"event": "send", "conversationId": "c1", "content": content}).to_string(),
        )
    };
    let mut chat = connect("wss://copilot.microsoft.com/c/api/chat?api-version=2").await?;
    chat.send(Message::text(r#"{"event":"setOptions","mode":"chat"}"#))
        .await?;
    let long = "Our IBAN is DE89 3704 0044 0532 0130 00. ".repeat(3000);
    for question in ["Remember the budget meeting", long.as_str()] {
        chat.send(send(question)).await?;
        let mut answer = String::new();
        while let Some(message) = chat.next().await {
            let event: Value = serde_json::from_str(message?.to_text()?)?;
            answer.extend(event["text"].as_str());
            if event["event"] == "done" {
                break;
            }
        }
        assert_eq!(answer, "Noted, and filed.");
    }
    // Both are stored while the connection stays open.
    w.stored(2).await?;
    // Signed in with a personal account: counted, not read.
    let mut own =
        connect("wss://copilot.microsoft.com/c/api/chat?api-version=2&accessToken=abc").await?;
    own.send(send("a private matter")).await?;
    w.stored(3).await?;

    type Row = (String, String, i32, i32, i16, i32, Option<String>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT service, kind, prompt_chars, response_chars, sensitivity, http_status, conversation_id
         FROM interactions ORDER BY occurred_at",
    )
    .fetch_all(&w.db)
    .await?;
    let service = || "microsoft-copilot".to_owned();
    assert_eq!(rows[0].0, service());
    assert_eq!(
        (rows[0].2, rows[0].3, rows[0].4, rows[0].5),
        (27, 17, 0, 200)
    );
    assert!(rows[1].2 > 60_000 && rows[1].4 >= 2, "{:?}", rows[1]);
    assert!(rows[0].6.is_some() && rows[0].6 == rows[1].6, "one thread");
    assert_eq!((rows[2].1.as_str(), rows[2].2), ("metadata", 0));
    let at_rest = w.everything_stored().await?;
    assert!(!contains(&at_rest, "private matter") && !contains(&at_rest, "accessToken"));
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
        "/reports",
        "/reports/usage.csv",
        "/teams",
        "/conversations",
        "/alerts",
        "/exposure",
        "/rules",
        "/services",
        "/devices",
        "/people",
        "/users",
        "/policy",
        "/audit",
    ];
    let totals = ["/overview", "/reports", "/reports/usage.csv"];
    let expect: [(Role, &[&str]); 9] = [
        (Role::Admin, &pages),
        (Role::Executive, &totals),
        (
            Role::Enablement,
            &["/overview", "/reports", "/reports/usage.csv", "/teams"],
        ),
        (Role::Lead, &["/teams"]),
        (
            Role::Security,
            &[
                "/overview",
                "/reports",
                "/reports/usage.csv",
                "/conversations",
                "/alerts",
                "/exposure",
                "/rules",
                "/services",
            ],
        ),
        (
            Role::Platform,
            &["/overview", "/reports", "/reports/usage.csv", "/services"],
        ),
        (
            Role::Operator,
            &[
                "/services",
                "/rules",
                "/devices",
                "/people",
                "/users",
                "/policy",
            ],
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

/// The administrator sees everything, but never without a trace.
#[tokio::test(flavor = "multi_thread")]
async fn an_administrator_can_read_everything_and_leaves_a_trace() -> Result<()> {
    let w = World::start(true).await?;
    let client = w.client(&w.interception_root);
    let admin = w.sign_in(Role::Admin, None).await?;
    let me = std::env::var("USER").or_else(|_| std::env::var("LOGNAME"))?;
    answer(&w, &["Try a different toner."]);
    send(
        &client,
        MESSAGES,
        ask(json!([{"role":"user","content":"The printer smears every second page"}])),
    )
    .await?;
    answer(&w, &["Ask for two references."]);
    send(
        &client,
        MESSAGES,
        ask(json!([{"role":"user","content":"How should I check a new supplier?"}])),
    )
    .await?;
    w.stored(2).await?;

    // Matching the account turns "someone on this device" into a person.
    let (_, page) = admin.get("/people").await?;
    assert!(page.contains("Accounts to match") && page.contains(&me));
    let people = "email,name,team\na.karimov@corp.example,Amir Karimov,Finance";
    let (_, page) = admin.post("/people/import", &[("csv", people)]).await?;
    assert!(page.contains("1 person"), "{page}");
    let matched = [
        ("device_id", w.device_id.as_str()),
        ("os_user", &me),
        ("email", "a.karimov@corp.example"),
    ];
    assert_eq!(admin.post("/people/accounts", &matched).await?.0, 303);
    let person: uuid::Uuid = sqlx::query_scalar("SELECT id FROM people WHERE email IS NOT NULL")
        .fetch_one(&w.db)
        .await?;
    let one = format!("/people/{person}");

    // Closed at first: no name, no text, no search.
    let (_, list) = admin.get("/conversations?q=printer").await?;
    assert!(list.contains("u_") && !list.contains("Amir") && !list.contains("smears"));
    let (_, page) = admin.get(&one).await?;
    assert!(!page.contains("Amir"), "{page}");
    assert_eq!(admin.get(&format!("{one}/export")).await?.0, 303);
    // Nor can a link send someone elsewhere after they gave a reason.
    let (_, page) = admin
        .post(
            "/access",
            &[("reason", "Yearly review 2026"), ("next", "//evil.example")],
        )
        .await?;
    assert!(!page.contains("evil"));

    let (_, list) = admin.get("/conversations?q=printer").await?;
    assert!(list.contains("Amir Karimov") && list.contains("smears every second page"));
    assert!(!list.contains("supplier"), "the search found too much");
    let (_, page) = admin.get(&one).await?;
    assert!(page.contains("Amir Karimov") && page.contains("How should I check a new supplier?"));
    let (_, file) = admin.get(&format!("{one}/export")).await?;
    assert!(file.contains("Try a different toner."), "{file}");
    let (_, log) = admin.get("/audit?only=access").await?;
    for action in [
        "Searched in captured text",
        "Opened a person's page",
        "Downloaded a person's data",
    ] {
        assert_eq!(log.matches(action).count(), 1, "{action}: {log}");
    }
    // Four entries, and the bar that says access is open.
    assert_eq!(log.matches("Yearly review 2026").count(), 5, "{log}");

    admin.post("/access/close", &[]).await?;
    let (_, list) = admin.get("/conversations").await?;
    assert!(!list.contains("Amir"), "still open");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn accounts_are_managed_without_handing_out_more_than_one_has() -> Result<()> {
    let w = World::start(true).await?;
    let admin = w.sign_in(Role::Admin, None).await?;
    let operator = w.sign_in(Role::Operator, None).await?;
    let id = async |email: &str| -> Result<uuid::Uuid> {
        Ok(sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
            .bind(email)
            .fetch_one(&w.db)
            .await?)
    };
    let new = |role: &'static str| [("email", "x@corp.example"), ("role", role), ("team", "")];
    for role in ["admin", "security", "auditor"] {
        assert_eq!(operator.post("/users", &new(role)).await?.0, 403, "{role}");
    }
    let (status, page) = operator.post("/users", &new("employee")).await?;
    assert!(status == 200 && page.contains("Account created"));
    let x = format!("/users/{}", id("x@corp.example").await?);
    let above = format!("/users/{}", id("admin@corp.example").await?);
    assert_eq!(
        operator.post(&format!("{above}/password"), &[]).await?.0,
        403
    );
    let raise = [("role", "security"), ("team", "")];
    assert_eq!(operator.post(&format!("{x}/role"), &raise).await?.0, 403);

    assert_eq!(admin.post(&format!("{x}/role"), &raise).await?.0, 303);
    let (_, page) = admin.post(&format!("{x}/password"), &[]).await?;
    let password = page
        .split("<pre>")
        .nth(1)
        .unwrap()
        .split('<')
        .next()
        .unwrap();
    let x_console = w.log_in("x@corp.example", password).await?.unwrap();
    assert_eq!(x_console.get("/alerts").await?.0, 200);

    let change = |current: &'static str, new: &'static str| [("current", current), ("new", new)];
    assert_eq!(
        x_console
            .post("/account", &change("wrong", "a long new password"))
            .await?
            .0,
        422
    );
    let short = [("current", password), ("new", "short")];
    assert_eq!(x_console.post("/account", &short).await?.0, 422);
    let good = [("current", password), ("new", "a long new password")];
    assert_eq!(x_console.post("/account", &good).await?.0, 303);
    assert!(w.log_in("x@corp.example", password).await?.is_none());
    assert!(
        w.log_in("x@corp.example", "a long new password")
            .await?
            .is_some()
    );

    assert_eq!(admin.post(&format!("{x}/disable"), &[]).await?.0, 303);
    assert_eq!(x_console.get("/alerts").await?.0, 303, "still signed in");
    assert!(
        w.log_in("x@corp.example", "a long new password")
            .await?
            .is_none()
    );
    assert_eq!(admin.post(&format!("{x}/enable"), &[]).await?.0, 303);
    assert!(
        w.log_in("x@corp.example", "a long new password")
            .await?
            .is_some()
    );
    // The last administrator cannot lock everyone out.
    assert_eq!(admin.post(&format!("{above}/disable"), &[]).await?.0, 422);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_first_administrator_needs_the_code_from_the_server() -> Result<()> {
    let w = World::start(false).await?;
    let visitor = w.visitor()?;
    let (_, page) = visitor.get("/login").await?;
    assert!(page.contains("no administrator yet"), "{page}");
    let form = |code: &str| {
        [
            ("code", code.to_owned()),
            ("email", "Boss@Corp.example".into()),
            ("password", "correct horse battery".into()),
        ]
    };
    let post = async |code: &str| -> Result<u16> {
        let form = form(code);
        let form: Vec<_> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
        Ok(visitor.post("/setup", &form).await?.0)
    };
    assert_eq!(visitor.get("/setup?code=guess").await?.0, 422);
    assert_eq!(post("guess").await?, 422);
    let code = w.app.setup_code.clone();
    assert_eq!(visitor.get(&format!("/setup?code={code}")).await?.0, 200);
    assert_eq!(post(&code).await?, 303);
    assert_eq!(post(&code).await?, 404, "claimed twice");
    let boss = w
        .log_in("boss@corp.example", "correct horse battery")
        .await?
        .unwrap();
    let (_, page) = boss.get("/overview").await?;
    assert!(page.contains("Finish setting up") && page.contains("Turn recording on"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn own_words_raise_alerts_that_are_sent_without_names_or_text() -> Result<()> {
    let hook = Hook::start().await?;
    let w = World::start(true).await?;
    let admin = w.sign_in(Role::Admin, None).await?;
    let rule = [
        ("name", "Project Orion"),
        ("words", "Project Orion\nпроект орион"),
        ("category", "internal_strategy"),
        ("severity", "critical"),
    ];
    assert_eq!(admin.post("/rules", &rule).await?.0, 303);
    assert_eq!(admin.post("/rules", &rule).await?.0, 422, "added twice");
    let delivery = [
        ("webhook", hook.url.as_str()),
        ("alert_severity", "3"),
        ("weekly", "1"),
    ];
    assert_eq!(admin.post("/reports", &delivery).await?.0, 303);
    let at_rest = w.everything_stored().await?;
    assert!(
        !contains(&at_rest, "/hook-secret"),
        "the webhook is stored openly"
    );

    let client = w.client(&w.interception_root);
    answer(&w, &["Fine."]);
    let prompt = "Когда закончится проект Ориона?";
    send(
        &client,
        MESSAGES,
        ask(json!([{"role":"user","content":prompt}])),
    )
    .await?;
    w.stored(1).await?;
    let message = hook.next().await?;
    assert!(
        message.starts_with("Critical alert: internal strategy sent to Claude."),
        "{message}"
    );
    assert!(
        message.contains("u_") && !message.contains("Орион"),
        "{message}"
    );

    // A receiver that is down only delays the message.
    hook.failing.store(true, SeqCst);
    assert_eq!(admin.post("/reports/test", &[]).await?.0, 303);
    for _ in 0..100 {
        let failed: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT FROM outbox WHERE error IS NOT NULL)")
                .fetch_one(&w.db)
                .await?;
        if failed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (_, page) = admin.get("/reports").await?;
    assert!(
        page.contains("the webhook answered 500") && !page.contains("<td>/hook-secret"),
        "{page}"
    );
    hook.failing.store(false, SeqCst);
    sqlx::query("UPDATE outbox SET ready_at = now()")
        .execute(&w.db)
        .await?;
    assert!(hook.next().await?.contains("This is a test"));

    // Summaries are made once per period, however often the server looks.
    sqlx::query("UPDATE interactions SET occurred_at = occurred_at - interval '7 days'")
        .execute(&w.db)
        .await?;
    for _ in 0..3 {
        notify::make_summaries(&w.app, chrono::Utc::now()).await?;
    }
    let summary = hook.next().await?;
    assert!(
        summary.starts_with("AI use, ") && summary.contains("Interactions: 1"),
        "{summary}"
    );
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert!(hook.queue.lock().unwrap().is_empty(), "sent twice");
    Ok(())
}

/// Takes one message the way a mail server does. Returns who it was for and
/// what it said.
async fn receive_mail(server: &TcpListener) -> Result<(Vec<String>, String)> {
    let mut stream = BufStream::new(server.accept().await?.0);
    let (mut to, mut text, mut reading) = (Vec::new(), String::new(), false);
    stream.write_all(b"220 mail.test\r\n").await?;
    stream.flush().await?;
    loop {
        let mut line = String::new();
        if stream.read_line(&mut line).await? == 0 {
            return Ok((to, text));
        }
        let command = line.to_uppercase();
        let reply = match command.trim_end() {
            "." if reading => {
                reading = false;
                "250 taken"
            }
            _ if reading => {
                text += &line;
                continue;
            }
            "DATA" => {
                reading = true;
                "354 go on"
            }
            "QUIT" => "221 bye",
            c => {
                to.extend(c.strip_prefix("RCPT TO:").map(str::to_owned));
                "250 mail.test"
            }
        };
        stream.write_all(reply.as_bytes()).await?;
        stream.write_all(b"\r\n").await?;
        stream.flush().await?;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn messages_also_go_out_by_email() -> Result<()> {
    let mail = TcpListener::bind("127.0.0.1:0").await?;
    let port = mail.local_addr()?.port();
    let w = World::start_with(true, ([127, 0, 0, 1], 0).into(), |config| {
        config.smtp = Some(Smtp {
            host: "127.0.0.1".into(),
            port: Some(port),
            security: Security::None,
            from: "Saiph <saiph@corp.example>".into(),
            user: None,
            password: None,
        });
    })
    .await?;
    let admin = w.sign_in(Role::Admin, None).await?;
    let to = [
        ("emails", "soc@corp.example, boss@corp.example"),
        ("alert_severity", "3"),
    ];
    assert_eq!(admin.post("/reports", &to).await?.0, 303);
    assert_eq!(admin.post("/reports/test", &[]).await?.0, 303);
    let (to, text) = tokio::time::timeout(Duration::from_secs(20), receive_mail(&mail)).await??;
    assert_eq!(to.len(), 2, "{to:?}");
    assert!(
        text.contains("From: ") && text.contains("saiph@corp.example"),
        "{text}"
    );
    assert!(text.contains("This is a test"), "{text}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn importing_people_matches_accounts_seen_before() -> Result<()> {
    let w = World::start(true).await?;
    let client = w.client(&w.interception_root);
    answer(&w, &["Fine."]);
    send(
        &client,
        MESSAGES,
        ask(json!([{"role":"user","content":"hello"}])),
    )
    .await?;
    w.stored(1).await?;
    let me: String = sqlx::query_scalar("SELECT os_user FROM accounts")
        .fetch_one(&w.db)
        .await?;
    // As a Windows computer in a domain reports it.
    sqlx::query("UPDATE accounts SET os_user = 'CORP\\' || os_user")
        .execute(&w.db)
        .await?;
    let admin = w.sign_in(Role::Admin, None).await?;
    let people =
        format!("{me}@corp.example,Amir Karimov,Finance\nother@corp.example,Someone Else,");
    let (_, page) = admin.post("/people/import", &[("csv", &people)]).await?;
    assert!(
        page.contains("2 people") && page.contains("1 account on devices matched"),
        "{page}"
    );
    let found: (String, String) = sqlx::query_as(
        "SELECT p.full_name, t.name FROM interactions i
         JOIN people p ON p.pseud = i.pseud JOIN teams t ON t.id = i.team_id",
    )
    .fetch_one(&w.db)
    .await?;
    assert_eq!(found, ("Amir Karimov".into(), "Finance".into()));
    // Two people who fit are a guess, so nobody is matched.
    sqlx::query("UPDATE people SET email = NULL WHERE email LIKE $1 || '@%'")
        .bind(&me)
        .execute(&w.db)
        .await?;
    let people = format!("{me}@corp.example,One,\n{me}@sub.corp.example,Two,");
    let (_, page) = admin.post("/people/import", &[("csv", &people)]).await?;
    assert!(
        page.contains("2 people") && !page.contains("on devices"),
        "{page}"
    );
    Ok(())
}

/// Receives webhooks and remembers their text.
struct Hook {
    url: String,
    queue: Arc<std::sync::Mutex<Vec<String>>>,
    failing: Arc<std::sync::atomic::AtomicBool>,
}

impl Hook {
    async fn start() -> Result<Self> {
        let queue: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
        let failing: Arc<std::sync::atomic::AtomicBool> = Arc::default();
        let (q, f) = (queue.clone(), failing.clone());
        let router = axum::Router::new().route(
            "/hook-secret",
            axum::routing::post(async move |axum::Json(body): axum::Json<Value>| {
                if f.load(SeqCst) {
                    return axum::http::StatusCode::INTERNAL_SERVER_ERROR;
                }
                q.lock()
                    .unwrap()
                    .push(body["text"].as_str().unwrap().to_owned());
                axum::http::StatusCode::OK
            }),
        );
        let url = format!("{}/hook-secret", serve_http(router).await?);
        Ok(Self {
            url,
            queue,
            failing,
        })
    }

    async fn next(&self) -> Result<String> {
        for _ in 0..150 {
            if let Some(m) = self.queue.lock().unwrap().pop() {
                return Ok(m);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        anyhow::bail!("no message arrived")
    }
}

async fn serve_http(router: axum::Router) -> Result<String> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    tokio::spawn(async move { axum::serve(listener, router).await });
    Ok(url)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_language_model_refines_labels_and_may_fail() -> Result<()> {
    let calls: Arc<std::sync::Mutex<Vec<Value>>> = Arc::default();
    let seen = calls.clone();
    let router = axum::Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(async move |axum::Json(body): axum::Json<Value>| {
            seen.lock().unwrap().push(body.clone());
            let text = body["messages"][1]["content"].as_str().unwrap();
            if text.contains("break") {
                return axum::Json(json!({"error": "overloaded"}));
            }
            let labels = json!({"topic": "legal", "intent": "review", "sensitivity": "high", "data": ["contract"]});
            axum::Json(json!({"choices": [{"message": {"content": format!("```json\n{labels}\n```")}}]}))
        }),
    );
    let url = format!("{}/v1", serve_http(router).await?);
    let w = World::start_with(true, ([127, 0, 0, 1], 0).into(), |c| {
        c.classifier = Some(saiph_server::config::Model {
            url,
            model: "small".into(),
            api_key: None,
            share: 100,
        });
    })
    .await?;
    let client = w.client(&w.interception_root);
    let secret = format!("AKIA{}", "IOSFODNN7EXAMPLE");
    let prompts = [
        format!("Is the wording on page four too generous to them? {secret}"),
        "Please break this apart for me".into(),
    ];
    for (n, prompt) in prompts.iter().enumerate() {
        answer(&w, &["Yes."]);
        send(
            &client,
            MESSAGES,
            ask(json!([{"role":"user","content":prompt}])),
        )
        .await?;
        w.stored(n as i64 + 1).await?;
    }
    let rows: Vec<(String, i16)> =
        sqlx::query_as("SELECT topic, sensitivity FROM interactions ORDER BY occurred_at")
            .fetch_all(&w.db)
            .await?;
    assert_eq!(rows[0], ("legal".into(), 3), "a key stays critical");
    assert_eq!(rows[1].1, 0, "keywords took over");
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert!(
        !calls[0].to_string().contains(&secret),
        "the model saw a secret"
    );
    Ok(())
}

/// A stand-in for the company's sign-in service.
#[tokio::test(flavor = "multi_thread")]
async fn people_sign_in_with_their_company_account() -> Result<()> {
    use axum::{Json, extract::Form, routing};
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use std::collections::HashMap;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let issuer = format!("http://{}", listener.local_addr()?);
    let (iss, iss2) = (issuer.clone(), issuer.clone());
    // What the person at the provider is called, and the nonce to repeat.
    let who: Arc<std::sync::Mutex<(String, String)>> = Arc::default();
    let who2 = who.clone();
    let router = axum::Router::new()
        .route(
            "/.well-known/openid-configuration",
            routing::get(async move || {
                Json(json!({"issuer": iss, "authorization_endpoint": format!("{iss}/authorize"),
                            "token_endpoint": format!("{iss}/token")}))
            }),
        )
        .route(
            "/token",
            routing::post(async move |Form(f): Form<HashMap<String, String>>| {
                assert_eq!((f["client_secret"].as_str(), f["code"].as_str()), ("hush", "abc"));
                assert!(f["code_verifier"].len() >= 43);
                let (email, nonce) = who2.lock().unwrap().clone();
                let exp = chrono::Utc::now().timestamp() + 60;
                let claims = json!({"iss": iss2, "aud": "saiph", "exp": exp, "nonce": nonce, "email": email});
                let token = format!("e30.{}.sig", URL_SAFE_NO_PAD.encode(claims.to_string()));
                Json(json!({"id_token": token}))
            }),
        );
    tokio::spawn(async move { axum::serve(listener, router).await });
    let w = World::start_with(true, ([127, 0, 0, 1], 0).into(), |c| {
        c.public_url = Some("https://saiph.example".into());
        c.sso = Some(saiph_server::config::Sso {
            name: "Corp ID".into(),
            issuer,
            client_id: "saiph".into(),
            client_secret: "hush".into(),
        });
    })
    .await?;
    let admin = w.sign_in(Role::Admin, None).await?;
    admin
        .post(
            "/people/import",
            &[("csv", "known@corp.example,Known Person,Finance")],
        )
        .await?;
    let (_, page) = w.visitor()?.get("/login").await?;
    assert!(page.contains("Sign in with Corp ID"));

    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    for (email, status, says) in [
        ("Known@corp.example", 200, "Continue to Saiph"),
        ("stranger@corp.example", 401, "not in the directory"),
    ] {
        let start = http.get(format!("{}/sso", w.console)).send().await?;
        let cookie = start.headers()["set-cookie"]
            .to_str()?
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let sent_to = url::Url::parse(start.headers()["location"].to_str()?)?;
        let query: HashMap<_, _> = sent_to.query_pairs().into_owned().collect();
        assert_eq!(query["redirect_uri"], "https://saiph.example/sso/callback");
        *who.lock().unwrap() = (email.into(), query["nonce"].clone());
        let back = |state: &str| {
            http.get(format!("{}/sso/callback?code=abc&state={state}", w.console))
                .header("cookie", &cookie)
        };
        assert_eq!(back("forged").send().await?.status(), 401);
        let end = back(&query["state"]).send().await?;
        assert_eq!(end.status(), status, "{email}");
        let session = end.headers().get("set-cookie").cloned();
        assert!(end.text().await?.contains(says), "{email}");
        if status == 200 {
            let cookie = session
                .unwrap()
                .to_str()?
                .split(';')
                .next()
                .unwrap()
                .to_owned();
            let me = http
                .get(format!("{}/me", w.console))
                .header("cookie", cookie)
                .send()
                .await?;
            assert!(me.text().await?.contains("known<wbr>@corp.example"));
        }
    }
    let roles: Vec<(String, String)> = sqlx::query_as(
        "SELECT email, role FROM users WHERE email LIKE '%n@corp%' AND role <> 'admin'",
    )
    .fetch_all(&w.db)
    .await?;
    assert_eq!(roles, [("known@corp.example".into(), "employee".into())]);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn devices_get_a_package_only_with_a_valid_token() -> Result<()> {
    let w = World::start(true).await?;
    let admin = w.sign_in(Role::Admin, None).await?;
    let form = [("label", "Laptops"), ("uses", "1"), ("days", "7")];
    let (_, page) = admin.post("/devices", &form).await?;
    assert!(page.contains("no agent for Linux"), "{page}");
    for (platform, name) in [
        ("linux-x86_64", "saiph-agent"),
        ("windows-x86_64", "saiph-agent.exe"),
    ] {
        let dir = w.dir.0.join("agents").join(platform);
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join(name), b"the program")?;
    }
    let (_, page) = admin.post("/devices", &form).await?;
    let token = page
        .split("/enroll/")
        .nth(1)
        .and_then(|t| t.split('/').next())
        .unwrap()
        .to_owned();
    assert!(
        page.contains("--pinnedpubkey &quot;sha256//") && page.contains("Expand-Archive"),
        "{page}"
    );

    // The way a device fetches it: curl knows the gateway by its key alone.
    let address = w.gateway.clone();
    let pin = w.app.keys.gateway_pin()?;
    let curl = async |url: String, pin: &str| {
        tokio::process::Command::new("curl")
            .args(["-fsSk", "--pinnedpubkey", pin, &url])
            .output()
            .await
    };
    let got = curl(format!("{address}/enroll/{token}/linux.tar.gz"), &pin).await?;
    assert!(
        got.status.success(),
        "{}",
        String::from_utf8_lossy(&got.stderr)
    );
    let mut names = Vec::new();
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&got.stdout[..]));
    for entry in archive.entries()? {
        let mut entry = entry?;
        let name = entry.path()?.display().to_string();
        let mut text = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut text)?;
        if name.ends_with("agent.toml") {
            assert!(
                contains(&text, "https://localhost:"),
                "{}",
                String::from_utf8_lossy(&text)
            );
        }
        names.push(name);
    }
    names.sort();
    assert_eq!(
        names,
        [
            "agent.toml",
            "ca-environment.sh",
            "enroll-token",
            "gateway-ca.pem",
            "install.sh",
            "redirect.nft",
            "release.json",
            "saiph-agent",
            "saiph-agent.service",
            "saiph-update.path",
            "saiph-update.service",
            "uninstall.sh"
        ]
        .map(|n| format!("saiph-agent/{n}"))
    );
    let other = "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    assert!(
        !curl(format!("{address}/enroll/{token}/linux.tar.gz"), other)
            .await?
            .status
            .success()
    );
    assert!(
        !curl(format!("{address}/enroll/saiph-guess/linux.tar.gz"), &pin)
            .await?
            .status
            .success()
    );

    let package = [("token", token.as_str()), ("platform", "windows.zip")];
    let zip = admin.post_bytes("/devices/package", &package).await?;
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(zip))?;
    assert!(zip.by_name("saiph-agent/install.ps1").is_ok());
    let mut gateway = String::new();
    std::io::Read::read_to_string(&mut zip.by_name("saiph-agent/gateway.txt")?, &mut gateway)?;
    assert!(gateway.starts_with("https://localhost:"));

    sqlx::query("UPDATE enroll_tokens SET uses = max_uses")
        .execute(&w.db)
        .await?;
    assert!(
        !curl(format!("{address}/enroll/{token}/linux.tar.gz"), &pin)
            .await?
            .status
            .success()
    );
    assert_eq!(admin.post("/devices/package", &package).await?.0, 422);
    Ok(())
}
