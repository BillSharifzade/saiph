//! What the company can do about AI use: stop it, change how it is read, and
//! bring changes to a few devices first.

use anyhow::Result;
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use futures_util::{SinkExt, StreamExt};
use saiph_agent::update;
use saiph_core::{
    catalog::Status,
    model::{FailedUpdate, Stopped},
    policy::{Group, SignedRelease},
};
use saiph_e2e::{World, pem};
use saiph_server::{audit, auth::Role, releases};
use serde_json::{Value, json};
use std::{fs, sync::Arc};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufStream},
    net::TcpStream,
};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;

const MESSAGES: &str = "https://api.anthropic.com/v1/messages";
const API: &str = "api.anthropic.com";
const KEY: &str = "AKIAIOSFODNN7EXAMPLE";

fn ask(messages: Value) -> String {
    json!({"model": "claude-sonnet-5-6", "messages": messages}).to_string()
}

fn answer(w: &World, text: &str) {
    let body = json!({"type": "message", "role": "assistant", "model": "claude-sonnet-5-6",
        "content": [{"type": "text", "text": text}]});
    w.answer(API, 200, "application/json", &[&body.to_string()]);
}

async fn post(client: &reqwest::Client, url: &str, body: String) -> Result<(u16, String)> {
    let request = client.post(url).header("content-type", "application/json");
    let response = request.body(body).send().await?;
    Ok((response.status().as_u16(), response.text().await?))
}

async fn count(w: &World, what: &str) -> Result<i64> {
    let sql = format!("SELECT count(*) FROM interactions WHERE {what}");
    Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .fetch_one(&w.db)
        .await?)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_with_a_password_does_not_leave_the_device() -> Result<()> {
    let w = World::start(true).await?;
    w.change(|d| {
        d.settings.block_secrets = true;
        Ok(())
    })
    .await?;
    let client = w.client(&w.interception_root);
    let user = |text: &str| json!({"role": "user", "content": text});

    answer(&w, "Paris.");
    let (status, text) = post(
        &client,
        MESSAGES,
        ask(json!([user("The capital of France?")])),
    )
    .await?;
    assert_eq!(status, 200, "{text}");
    let leak = format!("Why does this key fail: {KEY}");
    let (status, text) = post(&client, MESSAGES, ask(json!([user(&leak)]))).await?;
    assert_eq!(status, 400);
    let error: Value = serde_json::from_str(&text)?;
    let told = error["error"]["message"].as_str().unwrap();
    assert!(
        told.contains("AWS key") && told.contains("AUP-1"),
        "it says why, and by which rule: {told}"
    );
    assert!(!text.contains(KEY));

    // Services repeat the whole thread every time. What left before blocking
    // was turned on must not stop everything that follows.
    answer(&w, "Rotate it.");
    let bot = json!({"role": "assistant", "content": "It was revoked."});
    let thread = ask(json!([user(&leak), bot, user("What should I do?")]));
    assert_eq!(post(&client, MESSAGES, thread).await?.0, 200);
    let form = reqwest::multipart::Form::new().part(
        "file",
        reqwest::multipart::Part::bytes(format!("aws_access_key_id = {KEY}").into_bytes())
            .file_name("credentials.txt"),
    );
    let upload = client.post("https://api.anthropic.com/v1/files");
    assert_eq!(upload.multipart(form).send().await?.status(), 400);

    w.stored(4).await?;
    let sent = w.received.bodies(API);
    assert_eq!(sent.len(), 2, "the service got the two harmless ones");
    assert_eq!(count(&w, "blocked").await?, 2);
    assert_eq!(count(&w, "blocked AND kind = 'upload'").await?, 1);
    let raw = w.everything_stored().await?;
    assert!(!raw.windows(20).any(|b| b == KEY.as_bytes()));

    // Stopped means no leak: nothing to follow up, and not counted as use.
    let alerts: i64 = sqlx::query_scalar("SELECT count(*) FROM alerts")
        .fetch_one(&w.db)
        .await?;
    assert_eq!(alerts, 0);
    let admin = w.sign_in(Role::Admin, None).await?;
    let page = admin.get("/exposure").await?.1;
    assert!(page.contains("A password or key in the message"), "{page}");
    let page = admin.get("/services").await?.1;
    assert!(page.contains(r#"<td class="num">2</td>"#), "{page}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_blocked_service_answers_with_the_reason() -> Result<()> {
    let w = World::start(true).await?;
    let admin = w.sign_in(Role::Admin, None).await?;
    for (service, action) in [("claude", "block"), ("chatgpt", "approve")] {
        let path = format!("/services/{service}");
        assert_eq!(admin.post(&path, &[("action", action)]).await?.0, 303);
    }
    // Not recorded any more, and blocked all the same.
    admin
        .post("/services/claude", &[("action", "disable")])
        .await?;
    w.agent.control.heartbeat().await?;

    let client = w.client(&w.interception_root);
    let page = client
        .get("https://claude.ai/new")
        .header("accept", "text/html,application/xhtml+xml");
    let page = page.send().await?;
    assert_eq!(page.status(), 403);
    let page = page.text().await?;
    assert!(
        page.contains("Claude is not allowed here") && page.contains("You can use ChatGPT."),
        "{page}"
    );
    let (status, text) = post(&client, MESSAGES, ask(json!([]))).await?;
    assert_eq!(status, 403);
    assert!(serde_json::from_str::<Value>(&text)?["error"]["message"].is_string());
    // Passing a client through because it refuses the agent would be a way in.
    let other = w.client(&w.internet_root);
    for _ in 0..4 {
        assert!(other.get("https://claude.ai/new").send().await.is_err());
    }
    assert!(w.received.bodies("claude.ai").is_empty());
    assert!(w.received.bodies(API).is_empty());
    // One visit, however many requests it made.
    w.stored(1).await?;
    assert_eq!(count(&w, "blocked AND kind = 'metadata'").await?, 1);
    let page = admin.get("/exposure").await?.1;
    assert!(page.contains("The service is blocked"), "{page}");

    admin
        .post("/services/claude", &[("action", "unblock")])
        .await?;
    w.agent.control.heartbeat().await?;
    let direct = other.get("https://claude.ai/new").send().await?;
    assert_eq!(direct.status(), 200, "neither blocked nor read");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn blocking_reaches_websockets_and_the_browser_extension() -> Result<()> {
    let w = World::start(true).await?;
    w.change(|d| {
        d.settings.block_secrets = true;
        Ok(())
    })
    .await?;
    let host = "copilot.microsoft.com";
    let mut stream = BufStream::new(TcpStream::connect(w.proxy).await?);
    stream
        .write_all(format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes())
        .await?;
    stream.flush().await?;
    let mut line = String::new();
    while line != "\r\n" {
        line.clear();
        stream.read_line(&mut line).await?;
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.add(pem(&w.interception_root))?;
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tls = TlsConnector::from(Arc::new(config))
        .connect(host.try_into()?, stream)
        .await?;
    let address = "wss://copilot.microsoft.com/c/api/chat?api-version=2";
    let (mut chat, _) = tokio_tungstenite::client_async(address, tls).await?;
    let send = |text: String| {
        let content = json!([{"type": "text", "text": text}]);
        Message::text(
            json!({"event": "send", "conversationId": "c1", "content": content}).to_string(),
        )
    };
    // Long enough to arrive in several pieces.
    chat.send(send("Plan the offsite. ".repeat(5000))).await?;
    loop {
        let message = chat.next().await.unwrap()?;
        if message.to_text()?.contains("\"done\"") {
            break;
        }
    }
    chat.send(send(format!("And store {KEY} for me"))).await?;
    let ended = chat.next().await;
    assert!(
        !matches!(ended, Some(Ok(Message::Text(_)))),
        "the connection ends instead: {ended:?}"
    );
    w.stored(2).await?;
    assert_eq!(count(&w, "blocked").await?, 1);

    // Where only the extension sees the traffic, the page asks first.
    let local = reqwest::Client::new();
    let at = |path: &str| format!("http://{}/extension/{path}", w.proxy);
    let updates = local.get(at("updates.xml")).send().await?.text().await?;
    let id = updates.split('\'').nth(9).unwrap();
    let origin = format!("chrome-extension://{id}");
    let question = async |origin: &str, text: &str| {
        let body = json!({"prompt": text, "model": "claude-opus-5-6"}).to_string();
        let question = json!({
            "url": "https://claude.ai/api/organizations/o/chat_conversations/c/completion",
            "method": "POST", "headers": {"content-type": "application/json"},
            "request": BASE64.encode(body),
        });
        let request = local.post(at("questions")).header("origin", origin);
        anyhow::Ok(request.json(&question).send().await?)
    };
    let harmless = question(&origin, "Write a haiku").await?;
    assert_eq!(harmless.json::<Value>().await?, json!({"allowed": true}));
    let refused: Value = question(&origin, KEY).await?.json().await?;
    assert_eq!(refused["allowed"], false);
    assert!(
        refused["message"]
            .as_str()
            .unwrap()
            .starts_with("Not sent.")
    );
    assert_eq!(question("https://claude.ai", KEY).await?.status(), 403);
    w.stored(3).await?;
    assert_eq!(count(&w, "blocked AND service = 'claude'").await?, 1);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn changes_reach_the_pilot_group_first() -> Result<()> {
    let w = World::start(true).await?;
    let admin = w.sign_in(Role::Admin, None).await?;
    let settings = || w.agent.control.state.active.load_full().unwrap();
    w.change(|d| {
        d.settings.block_secrets = true;
        d.backend.block_for = Group::Pilot;
        d.catalog.services[0].blocked = true;
        d.catalog.services[0].status = Status::Disabled;
        Ok(())
    })
    .await?;
    assert!(!settings().policy.settings.block_secrets, "not a pilot");
    assert!(settings().catalog.blocked("claude.ai").is_none());

    // Moving a device changes nothing in the policy, and still arrives.
    let id = w.device_id.as_str();
    let form = [("id", id), ("group", "pilot")];
    assert_eq!(admin.post("/devices/group", &form).await?.0, 303);
    let version = settings().policy.version;
    w.agent.control.heartbeat().await?;
    assert_eq!(settings().policy.version, version);
    assert!(settings().policy.settings.block_secrets);
    assert!(settings().catalog.blocked("claude.ai").is_some());
    assert!(settings().ca.is_some(), "its certificate covers the hosts");

    w.change(|d| {
        d.backend.record_for = Group::Pilot;
        Ok(())
    })
    .await?;
    assert!(settings().capturing());
    let form = [("id", id), ("group", "everyone")];
    admin.post("/devices/group", &form).await?;
    w.agent.control.heartbeat().await?;
    assert!(!settings().capturing(), "recording is for pilots now");
    // The server does not help either.
    let page = admin.get("/devices?q=pilot").await?.1;
    assert!(page.contains("No device matches"), "{page}");
    assert_eq!(admin.post("/devices/group", &form[1..]).await?.0, 422);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_update_waits_until_it_is_let_through() -> Result<()> {
    let w = World::start_with(true, ([127, 0, 0, 1], 0).into(), |c| {
        for (platform, name) in [
            ("linux-x86_64", "saiph-agent"),
            ("windows-x86_64", "saiph-agent.exe"),
        ] {
            let dir = c.agent_dir.join(platform);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join(name), vec![7; 700_000]).unwrap();
        }
    })
    .await?;
    let admin = w.sign_in(Role::Admin, None).await?;
    let state = w.dir.0.join("agent/update");
    let page = admin.get("/devices").await?.1;
    assert!(!page.contains("/devices/rollout"), "it cannot: {page}");

    // As the installer leaves it.
    let install = w.dir.0.join("install");
    fs::create_dir_all(install.join("package"))?;
    let key = hex::encode(w.app.keys.policy.public_key());
    fs::write(install.join("release-key"), &key)?;
    w.agent.control.heartbeat().await?;
    assert!(!state.exists(), "nobody has let it through");
    let page = admin.get("/devices").await?.1;
    assert!(page.contains("Update the pilot group"), "{page}");
    assert!(
        admin
            .get("/overview")
            .await?
            .1
            .contains("is ready for 1 device"),
        "it is among the things to do"
    );

    for to in ["pilot", "early"] {
        admin.post("/devices/rollout", &[("to", to)]).await?;
        w.agent.control.heartbeat().await?;
        assert!(!state.exists(), "{to} is not its group");
    }
    admin
        .post("/devices/rollout", &[("to", "everyone")])
        .await?;
    w.agent.control.heartbeat().await?;
    let offer: SignedRelease = serde_json::from_slice(&fs::read(state.join("release.json"))?)?;
    let archive = fs::read(state.join("archive.zip"))?;
    let release = offer.open(&w.app.keys.policy.public_key(), &archive)?;
    assert_eq!(release.version, releases::VERSION);
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(archive))?;
    let names: Vec<String> = zip.file_names().map(str::to_owned).collect();
    let installer = if cfg!(windows) {
        "install.ps1"
    } else {
        "install.sh"
    };
    assert!(names.contains(&format!("saiph-agent/{installer}")));
    assert!(
        !names.iter().any(|n| n.contains("token")),
        "nothing in it is secret: {names:?}"
    );
    let own: update::Installed = serde_json::from_reader(zip.by_name("saiph-agent/release.json")?)?;
    assert_eq!(own.id, release.id);
    // Fetched once, not at every heartbeat.
    fs::remove_file(state.join("archive.zip"))?;
    w.agent.control.heartbeat().await?;
    assert!(!state.join("archive.zip").exists());

    let failed = FailedUpdate {
        release: release.id.clone(),
        version: release.version.clone(),
        attempts: 3,
        reason: "the installer ended with 7".into(),
    };
    let note = install.join("failed-update.json");
    fs::write(&note, serde_json::to_vec(&failed)?)?;
    w.agent.control.heartbeat().await?;
    let page = admin.get("/devices").await?.1;
    assert!(
        page.contains("Update failed") && page.contains("the installer ended with 7"),
        "{page}"
    );

    admin.post("/devices/rollout", &[("to", "none")]).await?;
    fs::remove_dir_all(&state)?;
    fs::remove_file(&note)?;
    w.agent.control.heartbeat().await?;
    assert!(!state.exists(), "held back again");
    let steps: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'agent.rollout'")
            .fetch_one(&w.db)
            .await?;
    assert_eq!(steps, 4);
    let lead = w.sign_in(Role::Auditor, None).await?;
    let refused = lead.post("/devices/rollout", &[("to", "everyone")]).await?;
    assert_eq!(refused.0, 403);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_agent_is_noticed_once() -> Result<()> {
    let w = World::start(true).await?;
    let until = chrono::Utc::now();
    let gap = Stopped {
        since: until - chrono::TimeDelta::hours(3),
        until,
    };
    w.agent.control.stopped.store(Some(Arc::new(gap)));
    for _ in 0..3 {
        w.agent.control.heartbeat().await?;
    }
    let admin = w.sign_in(Role::Admin, None).await?;
    let page = admin.get("/devices").await?.1;
    assert!(page.contains("Did not run for 3 hours"), "{page}");
    assert!(
        admin
            .get("/overview")
            .await?
            .1
            .contains("1 agent was stopped this week")
    );
    let entries: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'device.stopped'")
            .fetch_one(&w.db)
            .await?;
    assert_eq!(entries, 1);
    audit::verify(&w.db, &w.app.keys).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn people_measure_how_much_redaction_misses() -> Result<()> {
    let w = World::start(true).await?;
    let client = w.client(&w.interception_root);
    for text in ["My name is Zafar Odinaev", "Write to a@b.example please"] {
        answer(&w, "Noted.");
        let body = ask(json!([{"role": "user", "content": text}]));
        post(&client, MESSAGES, body).await?;
    }
    w.stored(2).await?;
    let admin = w.sign_in(Role::Admin, None).await?;
    let page = admin.get("/redaction").await?.1;
    assert!(page.contains("name=\"reason\"") && !page.contains("Zafar"));
    admin.open_access("Monthly redaction check").await?;
    let mut seen = Vec::new();
    for _ in 0..2 {
        let page = admin.get("/redaction").await?.1;
        let id = page.split("name=\"id\" value=\"").nth(1).unwrap();
        let id = id.split('"').next().unwrap().to_owned();
        let missed = if page.contains("Zafar") { "name" } else { "" };
        assert!(!page.contains("a@b.example"));
        let form = [("id", id.as_str()), ("missed", missed)];
        assert_eq!(admin.post("/redaction", &form).await?.0, 303);
        seen.push(id);
    }
    assert_ne!(seen[0], seen[1], "each text once");
    let page = admin.get("/redaction").await?.1;
    assert!(
        page.contains("1 of 2 checked") && page.contains("name or address"),
        "{page}"
    );
    assert!(page.contains("No text to check"), "{page}");
    let views: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'content.check'")
            .fetch_one(&w.db)
            .await?;
    assert_eq!(views, 2);
    Ok(())
}

/// A service changes its format. The mapping is corrected in the console, and
/// the next conversation is read.
#[tokio::test(flavor = "multi_thread")]
async fn a_mapping_can_be_corrected_in_the_console() -> Result<()> {
    let w = World::start(true).await?;
    let admin = w.sign_in(Role::Admin, None).await?;
    let mapping = w.app.governance.current().policy.catalog.mapping("claude");
    let mapping = mapping.unwrap().to_toml()?;
    let page = admin.get("/services/claude").await?.1;
    assert!(page.contains("chat_conversations"), "{page}");

    let changed = r#"{"input":{"text":"Where is my order? a@b.example"},"model":"claude-opus-6"}"#;
    let url = "https://claude.ai/api/organizations/o/chat_conversations/c/completion";
    let fixed = mapping.replacen(r#"prompt = ["prompt"]"#, r#"prompt = ["input.text"]"#, 1);
    assert_ne!(fixed, mapping);
    let attempt = async |mapping: &str, action: &str, note: &str| {
        let form = [
            ("mapping", mapping),
            ("url", url),
            ("request", changed),
            ("response", ""),
            ("note", note),
            ("action", action),
        ];
        admin.post("/services/claude/mapping", &form).await
    };
    let (_, page) = attempt(&mapping, "try", "").await?;
    assert!(page.contains("Nothing was read."), "{page}");
    let (_, page) = attempt(&fixed, "try", "").await?;
    assert!(
        page.contains("Where is my order?") && page.contains(">Email</span>"),
        "{page}"
    );
    let (_, page) = attempt(&fixed.replacen("hosts", "hots", 1), "publish", "typo").await?;
    assert!(page.contains("The mapping cannot be used."), "{page}");
    let (status, page) = attempt(&fixed, "publish", "").await?;
    assert!(status == 200 && page.contains("Say what changed and why."));
    assert_eq!(
        attempt(&fixed, "publish", "New request format").await?.0,
        303
    );
    w.agent.control.heartbeat().await?;

    let client = w.client(&w.interception_root);
    post(&client, url, changed.into()).await?;
    w.stored(1).await?;
    assert_eq!(
        count(&w, "parse = 'mapped' AND prompt_chars > 20").await?,
        1
    );
    // An update of the built-in list leaves it alone until it is taken back.
    assert!(!admin.get("/services").await?.1.contains("knows more about"));
    let reset = [("action", "reset")];
    assert_eq!(admin.post("/services/claude", &reset).await?.0, 303);
    let now = w.app.governance.current().policy.catalog.mapping("claude");
    assert_eq!(now.unwrap().to_toml()?, mapping);
    Ok(())
}
