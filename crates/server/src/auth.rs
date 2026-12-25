//! Console accounts, sessions and what each role may do.

use crate::{App, audit};
use anyhow::{Context, Result, anyhow, ensure};
use argon2::{
    Argon2, PasswordHash, PasswordHasher, PasswordVerifier,
    password_hash::{SaltString, rand_core::OsRng},
};
use chrono::{DateTime, Utc};
use saiph_core::{
    crypto::{random, sha256_hex},
    policy::Group,
};
use serde_json::json;
use sqlx::{FromRow, PgConnection};
use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Sees and manages everything.
    Admin,
    /// Runs the system without seeing usage.
    Operator,
    Security,
    Auditor,
    Executive,
    Lead,
    Enablement,
    Platform,
    Employee,
}

/// One per area of the console. Apart from the administrator, no role can
/// combine reading prompts, reading the audit log and changing policy, so a
/// company that wants those duties separate leaves that role unused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Area {
    Overview,
    Teams,
    /// Alerts, conversations and what one person did.
    Activity,
    Services,
    ManageServices,
    Devices,
    People,
    Policy,
    Audit,
}

impl Role {
    pub const ALL: [Self; 9] = [
        Self::Admin,
        Self::Operator,
        Self::Security,
        Self::Auditor,
        Self::Executive,
        Self::Lead,
        Self::Enablement,
        Self::Platform,
        Self::Employee,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Operator => "operator",
            Self::Security => "security",
            Self::Auditor => "auditor",
            Self::Executive => "executive",
            Self::Lead => "lead",
            Self::Enablement => "enablement",
            Self::Platform => "platform",
            Self::Employee => "employee",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Admin => "Administrator",
            Self::Operator => "Operator",
            Self::Security => "Security",
            Self::Auditor => "Auditor",
            Self::Executive => "Executive",
            Self::Lead => "Team lead",
            Self::Enablement => "Learning and development",
            Self::Platform => "Platform owner",
            Self::Employee => "Employee",
        }
    }

    pub fn sees(self) -> &'static str {
        match self {
            Self::Admin => "Everything",
            Self::Operator => "Devices, people and policy. No usage",
            Self::Security => "Alerts, conversations and exposure",
            Self::Auditor => "The audit log. No text",
            Self::Executive => "Company totals",
            Self::Lead => "Totals of their own team",
            Self::Enablement => "Totals of every team",
            Self::Platform => "Services and company totals",
            Self::Employee => "Their own data",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.as_str() == s)
    }

    /// Whether this role may create or change accounts with the other one.
    /// Otherwise an operator could hand themselves what the role lacks.
    pub fn may_grant(self, other: Self) -> bool {
        self == Self::Admin || !matches!(other, Self::Admin | Self::Security | Self::Auditor)
    }

    pub fn may(self, area: Area) -> bool {
        use Role::*;
        self == Admin
            || match area {
                Area::Overview => matches!(self, Executive | Enablement | Security | Platform),
                Area::Teams => matches!(self, Enablement | Lead),
                Area::Activity => self == Security,
                Area::Services => matches!(self, Platform | Security | Operator),
                Area::ManageServices => matches!(self, Platform | Operator),
                Area::Devices | Area::People | Area::Policy => self == Operator,
                Area::Audit => self == Auditor,
            }
    }
}

/// A stated reason to see names and text, and how long it lasts.
#[derive(Debug, Clone)]
pub struct Access {
    pub reason: String,
    pub until: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub email: String,
    pub role: Role,
    pub team_id: Option<i32>,
    pub person_id: Option<Uuid>,
    pub access: Option<Access>,
    token_hash: String,
}

const SESSION_HOURS: i32 = 10;
/// How long one reason keeps names and text open.
pub const ACCESS_MINUTES: i32 = 60;
pub const MIN_PASSWORD: usize = 12;
const MAX_FAILURES: u32 = 5;
const LOCKOUT: Duration = Duration::from_secs(15 * 60);

/// Recent failures by address, to slow down guessing.
#[derive(Default)]
pub struct Attempts(Mutex<HashMap<String, (u32, Instant)>>);

impl Attempts {
    fn locked(&self, email: &str) -> bool {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, (_, at)| at.elapsed() < LOCKOUT);
        map.get(email).is_some_and(|(n, _)| *n >= MAX_FAILURES)
    }

    fn failed(&self, email: &str) {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.entry(email.to_owned()).or_insert((0, Instant::now()));
        *entry = (entry.0 + 1, Instant::now());
    }

    fn clear(&self, email: &str) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(email);
    }
}

fn hash(password: &str) -> Result<String> {
    Argon2::default()
        .hash_password(password.as_bytes(), &SaltString::generate(&mut OsRng))
        .map(|h| h.to_string())
        .map_err(|e| anyhow!("hashing a password: {e}"))
}

fn matches(password: &str, stored: &str) -> bool {
    PasswordHash::new(stored).is_ok_and(|h| {
        Argon2::default()
            .verify_password(password.as_bytes(), &h)
            .is_ok()
    })
}

/// Returns the session token, or `None` for wrong credentials.
pub async fn log_in(app: &App, email: &str, password: &str) -> Result<Option<String>> {
    static NOBODY: LazyLock<String> = LazyLock::new(|| hash("no such account").expect("argon2"));
    let email = email.trim().to_lowercase();
    if app.attempts.locked(&email) {
        return Ok(None);
    }
    let user: Option<(Uuid, String)> =
        sqlx::query_as("SELECT id, password_hash FROM users WHERE email = $1 AND NOT disabled")
            .bind(&email)
            .fetch_optional(&app.db)
            .await?;
    // Check something either way, so timing does not reveal which addresses
    // have an account.
    let stored = user.as_ref().map_or(NOBODY.clone(), |u| u.1.clone());
    let password = password.to_owned();
    let ok = tokio::task::spawn_blocking(move || matches(&password, &stored)).await?;
    let Some((id, _)) = user.filter(|_| ok) else {
        app.attempts.failed(&email);
        return Ok(None);
    };
    app.attempts.clear(&email);
    start_session(app, id, &email, "password").await.map(Some)
}

/// Returns the token for the session cookie. Only its hash is stored.
pub async fn start_session(app: &App, user: Uuid, email: &str, how: &str) -> Result<String> {
    let token = hex::encode(random::<32>());
    let mut tx = app.db.begin().await?;
    sqlx::query(
        "INSERT INTO sessions (token_hash, user_id, expires_at)
         VALUES ($1, $2, now() + make_interval(hours => $3))",
    )
    .bind(sha256_hex(token.as_bytes()))
    .bind(user)
    .bind(SESSION_HOURS)
    .execute(&mut *tx)
    .await?;
    audit::record(
        &mut tx,
        &app.keys,
        audit::Action {
            actor: email,
            action: "session.start",
            target: "console",
            reason: None,
            detail: json!({ "by": how }),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(token)
}

pub async fn log_out(app: &App, token: &str) -> Result<()> {
    sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
        .bind(sha256_hex(token.as_bytes()))
        .execute(&app.db)
        .await?;
    Ok(())
}

#[derive(FromRow)]
struct SessionRow {
    email: String,
    role: String,
    team_id: Option<i32>,
    person_id: Option<Uuid>,
    reason: Option<String>,
    until: Option<DateTime<Utc>>,
}

pub async fn session(app: &App, token: &str) -> Result<Option<Session>> {
    let token_hash = sha256_hex(token.as_bytes());
    let row: Option<SessionRow> = sqlx::query_as(
        "SELECT u.email, u.role, u.team_id, u.person_id, s.access_reason AS reason, s.access_until AS until
         FROM sessions s JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = $1 AND s.expires_at > now() AND NOT u.disabled",
    )
    .bind(&token_hash)
    .fetch_optional(&app.db)
    .await?;
    row.map(|r| {
        Ok(Session {
            role: Role::parse(&r.role).context("unknown role")?,
            email: r.email,
            team_id: r.team_id,
            person_id: r.person_id,
            access: r
                .reason
                .zip(r.until)
                .map(|(reason, until)| Access { reason, until })
                .filter(|a| a.until > Utc::now()),
            token_hash,
        })
    })
    .transpose()
}

/// Opens names and text for this session. Every later view is logged with
/// the reason given here.
pub async fn open_access(app: &App, s: &Session, reason: &str) -> Result<()> {
    let mut tx = app.db.begin().await?;
    sqlx::query(
        "UPDATE sessions SET access_reason = $2, access_until = now() + make_interval(mins => $3)
         WHERE token_hash = $1",
    )
    .bind(&s.token_hash)
    .bind(reason)
    .bind(ACCESS_MINUTES)
    .execute(&mut *tx)
    .await?;
    audit::record(
        &mut tx,
        &app.keys,
        audit::Action {
            actor: &s.email,
            action: "access.open",
            target: "names and text",
            reason: Some(reason),
            detail: json!({ "minutes": ACCESS_MINUTES }),
        },
    )
    .await?;
    Ok(tx.commit().await?)
}

pub async fn close_access(app: &App, s: &Session) -> Result<()> {
    sqlx::query(
        "UPDATE sessions SET access_reason = NULL, access_until = NULL WHERE token_hash = $1",
    )
    .bind(&s.token_hash)
    .execute(&app.db)
    .await?;
    Ok(())
}

fn check_password(password: &str) -> Result<()> {
    ensure!(
        password.chars().count() >= MIN_PASSWORD,
        "a password needs at least {MIN_PASSWORD} characters"
    );
    Ok(())
}

/// Changes one's own password and signs out every other session.
pub async fn change_password(app: &App, s: &Session, current: &str, new: &str) -> Result<()> {
    check_password(new)?;
    let stored: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE email = $1")
        .bind(&s.email)
        .fetch_one(&app.db)
        .await?;
    let current = current.to_owned();
    let ok = tokio::task::spawn_blocking(move || matches(&current, &stored)).await?;
    ensure!(ok, "the current password is not right");
    set_password(app, &s.email, &s.email, new, Some(&s.token_hash)).await
}

/// Gives an account a new generated password and signs it out everywhere.
pub async fn reset_password(app: &App, actor: &str, email: &str) -> Result<String> {
    let password = hex::encode(random::<10>());
    set_password(app, actor, email, &password, None).await?;
    Ok(password)
}

async fn set_password(
    app: &App,
    actor: &str,
    email: &str,
    password: &str,
    keep: Option<&str>,
) -> Result<()> {
    let mut tx = app.db.begin().await?;
    let user: Option<Uuid> =
        sqlx::query_scalar("UPDATE users SET password_hash = $2 WHERE email = $1 RETURNING id")
            .bind(email)
            .bind(hash(password)?)
            .fetch_optional(&mut *tx)
            .await?;
    let user = user.ok_or_else(|| anyhow!("{email} has no account"))?;
    sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND token_hash IS DISTINCT FROM $2")
        .bind(user)
        .bind(keep)
        .execute(&mut *tx)
        .await?;
    audit::record(
        &mut tx,
        &app.keys,
        audit::Action {
            actor,
            action: "user.password",
            target: email,
            reason: None,
            detail: json!({}),
        },
    )
    .await?;
    Ok(tx.commit().await?)
}

/// Whether nobody can sign in yet, so the first visitor sets up the system.
pub async fn unclaimed(app: &App) -> Result<bool> {
    Ok(sqlx::query_scalar("SELECT NOT EXISTS (SELECT FROM users)")
        .fetch_one(&app.db)
        .await?)
}

/// Creates the first administrator, with a password they chose.
pub async fn claim(app: &App, email: &str, password: &str) -> Result<()> {
    check_password(password)?;
    let mut tx = app.db.begin().await?;
    // Two people opening the same setup link must not both succeed.
    sqlx::query("LOCK TABLE users IN EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await?;
    let taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM users)")
        .fetch_one(&mut *tx)
        .await?;
    ensure!(!taken, "this system already has an administrator");
    insert_user(&mut tx, app, "setup", email, password, Role::Admin, None).await?;
    Ok(tx.commit().await?)
}

/// Creates an account and returns its generated password, shown only once.
pub async fn create_user(
    app: &App,
    actor: &str,
    email: &str,
    role: Role,
    team_id: Option<i32>,
) -> Result<String> {
    let password = hex::encode(random::<10>());
    let mut tx = app.db.begin().await?;
    insert_user(&mut tx, app, actor, email, &password, role, team_id).await?;
    tx.commit().await?;
    Ok(password)
}

async fn insert_user(
    tx: &mut PgConnection,
    app: &App,
    actor: &str,
    email: &str,
    password: &str,
    role: Role,
    team_id: Option<i32>,
) -> Result<()> {
    let email = email.trim().to_lowercase();
    ensure!(email.contains('@'), "that is not an email address");
    ensure!(
        role != Role::Lead || team_id.is_some(),
        "a team lead needs a team"
    );
    let created = sqlx::query(
        "INSERT INTO users (id, email, password_hash, role, team_id, person_id)
         VALUES ($1, $2, $3, $4, $5, (SELECT id FROM people WHERE lower(email) = $2))
         ON CONFLICT (email) DO NOTHING",
    )
    .bind(Uuid::now_v7())
    .bind(&email)
    .bind(hash(password)?)
    .bind(role.as_str())
    .bind(team_id)
    .execute(&mut *tx)
    .await?;
    ensure!(
        created.rows_affected() == 1,
        "{email} already has an account"
    );
    audit::record(
        tx,
        &app.keys,
        audit::Action {
            actor,
            action: "user.create",
            target: &email,
            reason: None,
            detail: json!({ "role": role.as_str(), "team": team_id }),
        },
    )
    .await
}

pub async fn change_role(
    app: &App,
    actor: &str,
    user: Uuid,
    role: Role,
    team_id: Option<i32>,
) -> Result<()> {
    ensure!(
        role != Role::Lead || team_id.is_some(),
        "a team lead needs a team"
    );
    let mut tx = app.db.begin().await?;
    let email: String = sqlx::query_scalar(
        "UPDATE users SET role = $2, team_id = $3 WHERE id = $1 RETURNING email",
    )
    .bind(user)
    .bind(role.as_str())
    .bind(team_id)
    .fetch_one(&mut *tx)
    .await?;
    changed(
        &mut tx,
        app,
        actor,
        "user.role",
        &email,
        user,
        json!({ "role": role.as_str(), "team": team_id }),
    )
    .await?;
    Ok(tx.commit().await?)
}

pub async fn set_disabled(app: &App, actor: &str, user: Uuid, disabled: bool) -> Result<()> {
    let mut tx = app.db.begin().await?;
    let email: String =
        sqlx::query_scalar("UPDATE users SET disabled = $2 WHERE id = $1 RETURNING email")
            .bind(user)
            .bind(disabled)
            .fetch_one(&mut *tx)
            .await?;
    let action = if disabled {
        "user.disable"
    } else {
        "user.enable"
    };
    changed(&mut tx, app, actor, action, &email, user, json!({})).await?;
    Ok(tx.commit().await?)
}

/// Ends the account's sessions, so that a change applies at once, and logs it.
async fn changed(
    tx: &mut PgConnection,
    app: &App,
    actor: &str,
    action: &str,
    email: &str,
    user: Uuid,
    detail: serde_json::Value,
) -> Result<()> {
    sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(user)
        .execute(&mut *tx)
        .await?;
    let action = audit::Action {
        actor,
        action,
        target: email,
        reason: None,
        detail,
    };
    audit::record(tx, &app.keys, action).await
}

/// Creates a token that enrolls devices and returns it. Only its hash is kept.
pub async fn create_enroll_token(
    app: &App,
    actor: &str,
    label: &str,
    devices: i32,
    days: i32,
    group: Group,
) -> Result<String> {
    let label = label.trim();
    ensure!(
        (1..=5000).contains(&devices) && (1..=30).contains(&days) && !label.is_empty(),
        "a token needs a purpose, 1 to 5000 devices and 1 to 30 days"
    );
    let token = format!("saiph-{}", hex::encode(random::<16>()));
    let mut tx = app.db.begin().await?;
    sqlx::query(
        "INSERT INTO enroll_tokens (token_hash, label, max_uses, created_by, expires_at, stage)
         VALUES ($1, $2, $3, $4, now() + make_interval(days => $5), $6)",
    )
    .bind(sha256_hex(token.as_bytes()))
    .bind(label)
    .bind(devices)
    .bind(actor)
    .bind(days)
    .bind(group.as_str())
    .execute(&mut *tx)
    .await?;
    audit::record(
        &mut tx,
        &app.keys,
        audit::Action {
            actor,
            action: "device.token",
            target: label,
            reason: None,
            detail: json!({ "devices": devices, "days": days, "group": group }),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duties_are_separated() {
        for role in Role::ALL.into_iter().filter(|r| *r != Role::Admin) {
            let sensitive = [Area::Activity, Area::Audit, Area::Policy];
            let held = sensitive.iter().filter(|a| role.may(**a)).count();
            assert!(held <= 1, "{role:?} holds {held} conflicting duties");
        }
        assert!(!Role::Employee.may(Area::Overview));
        assert!(!Role::Lead.may(Area::Overview));
    }

    #[test]
    fn guessing_locks_an_address_out() {
        let attempts = Attempts::default();
        for _ in 0..MAX_FAILURES {
            assert!(!attempts.locked("a@b.c"));
            attempts.failed("a@b.c");
        }
        assert!(attempts.locked("a@b.c"));
        assert!(!attempts.locked("other@b.c"));
    }
}
