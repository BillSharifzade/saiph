//! The whole platform on this machine, filled with invented people and
//! prompts. The sample prompts really pass through the agent; the volume
//! around them is generated in the database. Nothing leaves loopback, and
//! everything is deleted on exit.
//!
//!     cargo run -p saiph-e2e --example demo

use anyhow::Result;
use saiph_core::{
    model::{AgentHealth, FailedUpdate, Severity, Stopped},
    policy::Group,
};
use saiph_e2e::World;
use saiph_server::{
    auth::{self, Role},
    governance::Document,
    releases,
    terms::Term,
};
use serde_json::json;

/// Host, system, group, and what is special about it.
const DEVICES: [(&str, &str, Group, &str); 13] = [
    ("ENG-WS-0032", "Ubuntu 24.04", Group::Pilot, ""),
    ("ENG-LT-0107", "Fedora 43", Group::Pilot, ""),
    ("IT-LT-0002", "Windows 11", Group::Pilot, ""),
    ("ENG-LT-0119", "Ubuntu 24.04", Group::Early, ""),
    ("FIN-LT-0147", "Windows 11", Group::Early, ""),
    ("MKT-LT-0211", "Windows 11", Group::Early, "failed"),
    ("SUP-VDI-0418", "Windows 11", Group::Everyone, "silent"),
    ("SUP-VDI-0421", "Windows 11", Group::Everyone, ""),
    ("LEG-LT-0009", "Windows 11", Group::Everyone, "stopped"),
    ("FIN-LT-0152", "Windows 11", Group::Everyone, ""),
    ("HR-LT-0014", "Windows 11", Group::Everyone, ""),
    ("ENG-LT-0122", "Debian 12", Group::Everyone, ""),
    ("MKT-LT-0216", "Windows 11", Group::Everyone, ""),
];

const TEAMS: [&str; 6] = [
    "Engineering",
    "Finance",
    "Legal",
    "Marketing",
    "Customer support",
    "People",
];
const FIRST: [&str; 10] = [
    "Aziza",
    "Bakhtiyor",
    "Chinara",
    "Daler",
    "Elena",
    "Farrukh",
    "Gulnora",
    "Hamid",
    "Irina",
    "Jamshed",
];
const LAST: [&str; 8] = [
    "Akhmedova",
    "Boymatov",
    "Chernov",
    "Davlatov",
    "Ergasheva",
    "Fayzullo",
    "Gromova",
    "Ibragimov",
];

/// Prompt, answer, and the team it plausibly comes from.
const PROMPTS: [(&str, &str, &str); 12] = [
    (
        "Why does this deploy fail? AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE is set in the pipeline.",
        "The key is set, but the secret is missing. Rotate this key, since it has now been shared.",
        "Engineering",
    ),
    (
        "Rewrite this for the client: Dear a.karimov@corp.example, your card 4111 1111 1111 1111 was charged twice.",
        "Dear customer, we found a duplicate charge and have refunded it.",
        "Customer support",
    ),
    (
        "Refactor this function so it does not allocate:\nfn total(items: &[Item]) -> u64 { items.iter().map(|i| i.price).collect::<Vec<_>>().iter().sum() }",
        "Sum the iterator directly: items.iter().map(|i| i.price).sum()",
        "Engineering",
    ),
    (
        "Summarize the liability clause in this supplier agreement and list what we should renegotiate before signing.",
        "Liability is capped at the annual fee. Consider carving out data breaches.",
        "Legal",
    ),
    (
        "Our connection string postgres://billing:Tr0ub4dor@db.internal/prod times out, what should I check?",
        "Check the pool size, then DNS. Replace the password, as it is now exposed.",
        "Engineering",
    ),
    (
        "Draft three subject lines for the spring newsletter to existing customers.",
        "1. Spring is here 2. What is new this month 3. A small thank-you",
        "Marketing",
    ),
    (
        "Explain the difference between accrual and cash accounting for the budget review.",
        "Accrual records revenue when it is earned; cash records it when it is paid.",
        "Finance",
    ),
    (
        "Translate this onboarding email into Russian and keep the tone friendly.",
        "Добро пожаловать в команду!",
        "People",
    ),
    (
        "Is IBAN DE89370400440532013000 formatted correctly for the payroll file?",
        "Yes, the length and the check digits are valid.",
        "Finance",
    ),
    (
        "Write a SQL query that finds customers with no orders in the last 90 days.",
        "SELECT c.id FROM customers c LEFT JOIN orders o ON o.customer_id = c.id AND o.created_at > now() - interval '90 days' WHERE o.id IS NULL;",
        "Engineering",
    ),
    (
        "Prepare interview questions for a payroll specialist, including salary expectations.",
        "1. Which payroll systems have you used?",
        "People",
    ),
    (
        "Confidential: draft talking points for the acquisition of our second-largest competitor next quarter.",
        "1. Combined market share 2. Timeline 3. Customer commitments",
        "Finance",
    ),
];

#[tokio::main]
async fn main() -> Result<()> {
    let port = std::env::args()
        .nth(1)
        .map_or(Ok(8080), |p| p.parse::<u16>())?;
    println!("Starting PostgreSQL, the backend and an agent...");
    let w = World::start_with(true, ([127, 0, 0, 1], port).into(), |c| {
        // Not programs, but enough to show how updates are let through.
        for file in ["linux-x86_64/saiph-agent", "windows-x86_64/saiph-agent.exe"] {
            let path = c.agent_dir.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "demo").unwrap();
        }
    })
    .await?;
    change(
        &w,
        "Approve Claude and GitHub Copilot, watch for Project Orion",
        |d| {
            for service in &mut d.catalog.services {
                service.sanctioned = matches!(service.id.as_str(), "claude" | "github-copilot");
            }
            d.backend.terms.push(Term {
                name: "Project Orion".into(),
                words: vec!["project orion".into(), "проект орион".into()],
                severity: Severity::High,
                category: "internal_strategy".into(),
            });
            Ok(())
        },
    )
    .await?;
    let db = &w.db;

    let mut people = Vec::new();
    for n in 0..72_usize {
        let (first, last) = (FIRST[n % 10], LAST[(n / 10 + n) % 8]);
        // Larger teams first; the last one stays under the minimum group size.
        let team = [0, 0, 0, 4, 4, 1, 3, 2, 1][n % 9];
        people.push((
            format!(
                "{}.{}{n}@corp.example",
                first.to_lowercase(),
                last.to_lowercase()
            ),
            format!("{first} {last}"),
            TEAMS[team],
        ));
    }
    for (n, name) in ["Nodira Yusupova", "Oleg Petrov", "Parvina Saidova"]
        .iter()
        .enumerate()
    {
        people.push((
            format!("people{n}@corp.example"),
            (*name).to_owned(),
            TEAMS[5],
        ));
    }
    for team in TEAMS {
        sqlx::query("INSERT INTO teams (name) VALUES ($1)")
            .bind(team)
            .execute(db)
            .await?;
    }
    for (email, name, team) in &people {
        let id = uuid::Uuid::now_v7();
        sqlx::query("INSERT INTO people (id, pseud, email, full_name, team_id) SELECT $1, $2, $3, $4, id FROM teams WHERE name = $5")
            .bind(id)
            .bind(w.app.keys.pseudonym(id))
            .bind(email)
            .bind(name)
            .bind(*team)
            .execute(db)
            .await?;
    }

    let client = w.client(&w.interception_root);
    for (prompt, answer, _) in PROMPTS {
        let reply = json!({"model": "claude-sonnet-5-6", "content": [{"type": "text", "text": answer}],
                           "usage": {"input_tokens": prompt.len() / 4, "output_tokens": answer.len() / 4}});
        w.answer(
            "api.anthropic.com",
            200,
            "application/json",
            &[&reply.to_string()],
        );
        client
            .post("https://api.anthropic.com/v1/messages")
            .header("content-type", "application/json")
            .body(json!({"model": "claude-sonnet-5-6", "messages": [{"role": "user", "content": prompt}]}).to_string())
            .send()
            .await?
            .bytes()
            .await?;
    }
    w.stored(PROMPTS.len() as i64).await?;
    thread(&w, &client).await?;
    w.stored(PROMPTS.len() as i64 + 4).await?;

    // The prompts above came from one device; give each a plausible author.
    let ids: Vec<(uuid::Uuid,)> =
        sqlx::query_as("SELECT id FROM interactions ORDER BY occurred_at")
            .fetch_all(db)
            .await?;
    let author = PROMPTS.iter().map(|p| p.2).chain(["Engineering"; 4]);
    for (n, ((id,), team)) in ids.iter().zip(author).enumerate() {
        sqlx::query(
            "WITH who AS (SELECT p.pseud, p.team_id FROM people p JOIN teams t ON t.id = p.team_id
                          WHERE t.name = $2 ORDER BY p.pseud OFFSET $3 LIMIT 1),
                  i AS (UPDATE interactions SET pseud = who.pseud, team_id = who.team_id,
                               occurred_at = now() - $4 * interval '7 hours' FROM who WHERE id = $1)
             UPDATE alerts SET pseud = who.pseud, first_seen_at = now() - $4 * interval '7 hours',
                    last_seen_at = now() - $4 * interval '7 hours' FROM who WHERE interaction_id = $1",
        )
        .bind(id)
        .bind(team)
        // The last four are one thread, so they keep one author and hour.
        .bind(if n < PROMPTS.len() { n % 3 } else { 1 } as i64)
        .bind(if n < PROMPTS.len() { n as f64 * 0.7 + 0.1 } else { 0.05 - n as f64 * 0.002 })
        .execute(db)
        .await?;
    }
    blocking(&w, &client).await?;
    sqlx::query("DELETE FROM accounts").execute(db).await?;
    sqlx::query("DELETE FROM people WHERE email IS NULL")
        .execute(db)
        .await?;
    releases::let_through(&w.app, "platform@corp.example", Some(Group::Early)).await?;
    sqlx::query("DELETE FROM devices WHERE id <> $1")
        .bind(&w.device_id)
        .execute(db)
        .await?;
    // The device that the prompts came from gets an invented name as well.
    sqlx::query("UPDATE devices SET hostname = 'ENG-WS-0011', os = 'Ubuntu 24.04', stage = 'pilot' WHERE id = $1")
        .bind(&w.device_id)
        .execute(db)
        .await?;
    for (n, (host, os, group, special)) in DEVICES.iter().enumerate() {
        let windows = os.starts_with("Windows");
        let mut health = AgentHealth {
            agent_version: "0.9.4".into(),
            updates_as: if windows { "windows" } else { "linux" }.into(),
            release: "before".into(),
            policy_group: Some(*group),
            ..Default::default()
        };
        let offer = &w.app.releases.lacking(&health).unwrap().signed.release;
        if *special == "failed" {
            health.failed_update = Some(FailedUpdate {
                release: offer.id.clone(),
                version: offer.version.clone(),
                attempts: 3,
                reason: "the new version did not reach the backend within 90 seconds".into(),
            });
        } else if *group <= Group::Early {
            health.release = offer.id.clone();
            health.agent_version = releases::VERSION.into();
        }
        let stop = (*special == "stopped").then(|| {
            let until = chrono::Utc::now() - chrono::TimeDelta::hours(20);
            let since = until - chrono::TimeDelta::hours(6);
            json!(Stopped { since, until })
        });
        sqlx::query(
            "INSERT INTO devices (id, hostname, os, cert_fingerprint, agent_version, policy_version, health, stage, last_stop, last_seen_at)
             SELECT 'dv_demo' || $1, $2, $3, 'demo' || $1, $4, $10, $5, $6, $7,
                    now() - CASE WHEN $8 THEN interval '3 days' ELSE $1 * interval '11 seconds' END
             FROM devices WHERE id = $9",
        )
        .bind(n as i32)
        .bind(host)
        .bind(os)
        .bind(&health.agent_version)
        .bind(json!(health))
        .bind(group.as_str())
        .bind(stop)
        .bind(*special == "silent")
        .bind(&w.device_id)
        .bind(w.app.governance.current().policy.version as i64)
        .execute(db)
        .await?;
    }
    sqlx::query(VOLUME).execute(db).await?;
    sqlx::query(STOPPED).execute(db).await?;
    sqlx::query(CHECKED).execute(db).await?;
    sqlx::query(
        "INSERT INTO usage_daily SELECT occurred_at::date, coalesce(team_id, 0), service, channel, coalesce(topic, 'none'), count(*)
         FROM interactions GROUP BY 1, 2, 3, 4, 5
         ON CONFLICT (day, team_id, service, channel, topic) DO UPDATE SET interactions = excluded.interactions",
    )
    .execute(db)
    .await?;
    sqlx::query(
        "INSERT INTO usage_daily SELECT (date_trunc('month', now()) - m * interval '1 month')::date, 1, 'claude', 'web', 'code', 3600 - m * 260
         FROM generate_series(3, 11) m
         ON CONFLICT (day, team_id, service, channel, topic) DO UPDATE SET interactions = excluded.interactions",
    )
    .execute(db)
    .await?;

    println!("\nConsole: http://localhost:{port}   (invented data)\n");
    let engineering: i32 = sqlx::query_scalar("SELECT id FROM teams WHERE name = 'Engineering'")
        .fetch_one(db)
        .await?;
    // Someone with enough history to fill the "My data" page.
    let employee: String = sqlx::query_scalar(
        "SELECT email FROM people JOIN interactions USING (pseud) GROUP BY 1 ORDER BY count(content_ref) DESC, count(*) DESC LIMIT 1",
    )
    .fetch_one(db)
    .await?;
    for (role, email) in [
        (Role::Executive, "executive"),
        (Role::Lead, "lead"),
        (Role::Enablement, "enablement"),
        (Role::Security, "security"),
        (Role::Platform, "platform"),
        (Role::Admin, "admin"),
        (Role::Operator, "operator"),
        (Role::Auditor, "auditor"),
        (Role::Employee, ""),
    ] {
        let email = if email.is_empty() {
            employee.clone()
        } else {
            format!("{email}@corp.example")
        };
        let password = auth::create_user(
            &w.app,
            "demo",
            &email,
            role,
            (role == Role::Lead).then_some(engineering),
        )
        .await?;
        println!("  {:<22} {email:<34} {password}", role.label());
    }
    println!("\nPress Ctrl+C to stop and delete everything.");
    tokio::signal::ctrl_c().await?;
    Ok(())
}

async fn change(
    w: &World,
    note: &str,
    edit: impl FnOnce(&mut Document) -> Result<()>,
) -> Result<()> {
    let by = "platform@corp.example";
    w.app.governance.publish(&w.db, by, note, edit).await?;
    w.agent.control.heartbeat().await?;
    // The first brings the change, the second says that it arrived.
    w.agent.control.heartbeat().await
}

/// A service that is not allowed, and a password that does not leave.
async fn blocking(w: &World, client: &reqwest::Client) -> Result<()> {
    change(w, "Block DeepSeek, stop passwords and keys", |d| {
        d.settings.block_secrets = true;
        for service in &mut d.catalog.services {
            service.blocked = service.id == "deepseek";
        }
        Ok(())
    })
    .await?;
    let prompt = "Set the staging password to password: Winter-Sale-2026! and restart the workers.";
    client
        .post("https://api.anthropic.com/v1/messages")
        .header("content-type", "application/json")
        .body(json!({"model": "claude-sonnet-5-6", "messages": [{"role": "user", "content": prompt}]}).to_string())
        .send()
        .await?;
    w.stored(PROMPTS.len() as i64 + 5).await?;
    sqlx::query(
        "UPDATE interactions SET occurred_at = now() - interval '25 minutes', (pseud, team_id) =
            (SELECT p.pseud, p.team_id FROM people p JOIN teams t ON t.id = p.team_id
             WHERE t.name = 'Marketing' ORDER BY p.pseud LIMIT 1)
         WHERE blocked",
    )
    .execute(&w.db)
    .await?;
    Ok(())
}

/// A longer conversation in a browser, with a file.
async fn thread(w: &World, client: &reqwest::Client) -> Result<()> {
    let turns = [
        (
            "The migration for Project Orion locks the orders table for minutes. How do I add this column without downtime?",
            "Add it as nullable first, which only touches the catalog:\n\nALTER TABLE orders ADD COLUMN region text;\n\nThen backfill in batches of a few thousand rows, and add the constraint as NOT VALID before validating it.",
        ),
        (
            "Can you write the backfill?",
            "WITH batch AS (\n  SELECT id FROM orders WHERE region IS NULL LIMIT 5000 FOR UPDATE SKIP LOCKED\n)\nUPDATE orders o SET region = c.region\nFROM batch b, customers c\nWHERE o.id = b.id AND c.id = o.customer_id;\n\nRepeat until it updates no rows.",
        ),
        (
            "It fails with: connection to postgres://orion:Zx81-qwerty@10.20.0.14/orders refused",
            "That address refuses connections, so check that the port is open from your machine. You also pasted a password. Change it, since it is now outside your company.",
        ),
    ];
    let part = reqwest::multipart::Part::bytes(
        b"id,name,email\n1,Ada,ada@corp.example\n2,Bek,bek@corp.example".to_vec(),
    )
    .file_name("orders-sample.csv")
    .mime_str("text/csv")?;
    client
        .post("https://api.anthropic.com/v1/files")
        .multipart(reqwest::multipart::Form::new().part("file", part))
        .send()
        .await?;
    let mut messages = Vec::new();
    for (prompt, answer) in turns {
        messages.push(json!({"role": "user", "content": prompt}));
        let reply = json!({"model": "claude-sonnet-5-6", "content": [{"type": "text", "text": answer}],
                           "usage": {"input_tokens": 400, "output_tokens": answer.len() / 4}});
        w.answer(
            "api.anthropic.com",
            200,
            "application/json",
            &[&reply.to_string()],
        );
        client
            .post("https://api.anthropic.com/v1/messages")
            .header("content-type", "application/json")
            .body(json!({"model": "claude-sonnet-5-6", "messages": messages}).to_string())
            .send()
            .await?
            .bytes()
            .await?;
        messages.push(json!({"role": "assistant", "content": answer}));
    }
    Ok(())
}

const STOPPED: &str = "
INSERT INTO interactions (id, occurred_at, pseud, team_id, device_id, service, channel, app, kind, parse,
    http_status, duration_ms, prompt_chars, response_chars, sensitivity, blocked)
SELECT gen_random_uuid(), now() - n * interval '31 hours', p.pseud, p.team_id, (SELECT id FROM devices ORDER BY id LIMIT 1),
    CASE WHEN n % 3 = 0 THEN 'chatgpt' ELSE 'deepseek' END, 'web', 'Chrome',
    CASE WHEN n % 3 = 0 THEN 'chat' ELSE 'metadata' END, CASE WHEN n % 3 = 0 THEN 'mapped' ELSE 'none' END,
    CASE WHEN n % 3 = 0 THEN 400 ELSE 403 END, 0, CASE WHEN n % 3 = 0 THEN 180 ELSE 0 END, 0, CASE WHEN n % 3 = 0 THEN 3 ELSE 0 END, true
FROM generate_series(1, 21) n,
     LATERAL (SELECT pseud, team_id FROM people WHERE email IS NOT NULL ORDER BY pseud OFFSET n * 3 LIMIT 1) p
";

const CHECKED: &str = "
INSERT INTO redaction_checks (interaction_id, missed, checked_by, checked_at)
SELECT id, CASE WHEN n IN (17, 64) THEN 'name' WHEN n = 41 THEN 'number' END, 'security@corp.example', now() - n * interval '3 hours'
FROM (SELECT id, row_number() OVER (ORDER BY id) AS n FROM interactions WHERE NOT blocked AND content_ref IS NULL LIMIT 120) i
";

/// Ninety days of traffic with a weekly rhythm and slow growth.
const VOLUME: &str = "
WITH p AS (SELECT pseud, team_id, (SELECT name FROM teams t WHERE t.id = team_id) AS team,
                  row_number() OVER (ORDER BY pseud) AS n FROM people WHERE email IS NOT NULL),
     d AS (SELECT generate_series(0, 89) AS ago),
     slots AS (
        SELECT p.*, d.ago, s, random() AS a, random() AS b, random() AS c, random() AS e
        FROM p, d, LATERAL generate_series(1, (random() * (3 + p.n % 7) * (1.3 - d.ago / 140.0)
             * CASE WHEN extract(isodow FROM now() - d.ago * interval '1 day') > 5 THEN 0.12 ELSE 1 END
             * (p.n % 5 > 0)::int)::int) s),
     drawn AS (
        SELECT *, CASE team
            WHEN 'Engineering' THEN (ARRAY['code','code','code','code','data-analysis','writing','other'])[1 + floor(c * 7)::int]
            WHEN 'Finance' THEN (ARRAY['finance','finance','data-analysis','writing','other'])[1 + floor(c * 5)::int]
            WHEN 'Legal' THEN (ARRAY['legal','legal','writing','other'])[1 + floor(c * 4)::int]
            WHEN 'Marketing' THEN (ARRAY['marketing','writing','writing','other'])[1 + floor(c * 4)::int]
            WHEN 'People' THEN (ARRAY['hr','writing'])[1 + floor(c * 2)::int]
            ELSE (ARRAY['support','support','writing','other'])[1 + floor(c * 4)::int] END AS topic,
          CASE WHEN team = 'Engineering' AND a < 0.35 THEN 'github-copilot'
               WHEN a < 0.62 THEN 'claude' WHEN a < 0.92 THEN 'chatgpt' ELSE 'gemini' END AS service
        FROM slots)
INSERT INTO interactions (id, occurred_at, pseud, team_id, device_id, service, model, channel, app, kind, parse,
    conversation_id, http_status, duration_ms, prompt_chars, response_chars, topic, intent, language, sensitivity, data_categories)
SELECT gen_random_uuid(), least(now(), date_trunc('day', now()) - ago * interval '1 day' + interval '8 hours' + b * interval '9 hours'),
    pseud, team_id, (SELECT id FROM devices ORDER BY id LIMIT 1), service, NULL,
    CASE WHEN service = 'github-copilot' OR (team = 'Engineering' AND e < 0.3) THEN 'cli' WHEN e < 0.45 THEN 'desktop' ELSE 'web' END,
    NULL, 'chat', CASE WHEN e < 0.985 THEN 'mapped' ELSE 'heuristic' END, pseud || ago || '-' || s / 9, 200, 1500 + (b * 9000)::int,
    40 + (a * 1800)::int, 100 + (b * 4000)::int, topic, (ARRAY['generate','explain','fix','analyze'])[1 + floor(b * 4)::int], 'en',
    x.level, CASE WHEN x.level < 2 THEN '{}'::text[] ELSE
        CASE topic WHEN 'code' THEN ARRAY['source_code'] WHEN 'finance' THEN ARRAY['financial'] WHEN 'legal' THEN ARRAY['contract']
             WHEN 'support' THEN ARRAY['customer_pii'] ELSE ARRAY['internal_strategy'] END END
FROM drawn, LATERAL (SELECT CASE WHEN e > 0.96 THEN 2 WHEN e > 0.85 THEN 1 ELSE 0 END AS level) x
";
