//! Console accounts, sessions and what each role may do.

use crate::{App, audit};
use anyhow::{Context, Result, anyhow, ensure};
use argon2::{
    Argon2, PasswordHash, PasswordHasher, PasswordVerifier,
    password_hash::{SaltString, rand_core::OsRng},
};
use saiph_core::crypto::{random, sha256_hex};
use serde_json::json;
use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Executive,
    Lead,
    Enablement,
    Security,
    Platform,
    Admin,
    Auditor,
    Employee,
}

/// One per area of the console. Reading prompts and reading the audit log are
/// never granted to the same role, nor to the one that changes policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Area {
    Overview,
    Teams,
    Alerts,
    Services,
    ManageServices,
    Devices,
    People,
    Policy,
    Audit,
}

impl Role {
    pub const ALL: [Self; 8] = [
        Self::Executive,
        Self::Lead,
        Self::Enablement,
        Self::Security,
        Self::Platform,
        Self::Admin,
        Self::Auditor,
        Self::Employee,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Executive => "executive",
            Self::Lead => "lead",
            Self::Enablement => "enablement",
            Self::Security => "security",
            Self::Platform => "platform",
            Self::Admin => "admin",
            Self::Auditor => "auditor",
            Self::Employee => "employee",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Executive => "Executive",
            Self::Lead => "Team lead",
            Self::Enablement => "Learning and development",
            Self::Security => "Security",
            Self::Platform => "Platform owner",
            Self::Admin => "Administrator",
            Self::Auditor => "Auditor",
            Self::Employee => "Employee",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.as_str() == s)
    }

    pub fn may(self, area: Area) -> bool {
        use Role::*;
        match area {
            Area::Overview => matches!(self, Executive | Enablement | Security | Platform),
            Area::Teams => matches!(self, Enablement | Lead),
            Area::Alerts => self == Security,
            Area::Services => matches!(self, Platform | Security | Admin),
            Area::ManageServices => matches!(self, Platform | Admin),
            Area::Devices | Area::People | Area::Policy => self == Admin,
            Area::Audit => self == Auditor,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Session {
    pub email: String,
    pub role: Role,
    pub team_id: Option<i32>,
    pub person_id: Option<Uuid>,
}

const SESSION_HOURS: i32 = 10;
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

    let token = hex::encode(random::<32>());
    let mut tx = app.db.begin().await?;
    sqlx::query(
        "INSERT INTO sessions (token_hash, user_id, expires_at)
         VALUES ($1, $2, now() + make_interval(hours => $3))",
    )
    .bind(sha256_hex(token.as_bytes()))
    .bind(id)
    .bind(SESSION_HOURS)
    .execute(&mut *tx)
    .await?;
    audit::record(
        &mut tx,
        &app.keys,
        audit::Action {
            actor: &email,
            action: "session.start",
            target: "console",
            reason: None,
            detail: json!({}),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(Some(token))
}

pub async fn log_out(app: &App, token: &str) -> Result<()> {
    sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
        .bind(sha256_hex(token.as_bytes()))
        .execute(&app.db)
        .await?;
    Ok(())
}

pub async fn session(app: &App, token: &str) -> Result<Option<Session>> {
    let row: Option<(String, String, Option<i32>, Option<Uuid>)> = sqlx::query_as(
        "SELECT u.email, u.role, u.team_id, u.person_id FROM sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = $1 AND s.expires_at > now() AND NOT u.disabled",
    )
    .bind(sha256_hex(token.as_bytes()))
    .fetch_optional(&app.db)
    .await?;
    row.map(|(email, role, team_id, person_id)| {
        Ok(Session {
            role: Role::parse(&role).context("unknown role")?,
            email,
            team_id,
            person_id,
        })
    })
    .transpose()
}

/// Creates an account and returns its generated password, shown only once.
pub async fn create_user(
    app: &App,
    actor: &str,
    email: &str,
    role: Role,
    team_id: Option<i32>,
) -> Result<String> {
    let email = email.trim().to_lowercase();
    ensure!(email.contains('@'), "that is not an email address");
    ensure!(
        role != Role::Lead || team_id.is_some(),
        "a team lead needs a team"
    );
    let password = hex::encode(random::<10>());
    let mut tx = app.db.begin().await?;
    let created = sqlx::query(
        "INSERT INTO users (id, email, password_hash, role, team_id, person_id)
         VALUES ($1, $2, $3, $4, $5, (SELECT id FROM people WHERE lower(email) = $2))
         ON CONFLICT (email) DO NOTHING",
    )
    .bind(Uuid::now_v7())
    .bind(&email)
    .bind(hash(&password)?)
    .bind(role.as_str())
    .bind(team_id)
    .execute(&mut *tx)
    .await?;
    ensure!(
        created.rows_affected() == 1,
        "{email} already has an account"
    );
    audit::record(
        &mut tx,
        &app.keys,
        audit::Action {
            actor,
            action: "user.create",
            target: &email,
            reason: None,
            detail: json!({ "role": role.as_str(), "team": team_id }),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(password)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duties_are_separated() {
        for role in Role::ALL {
            let sensitive = [Area::Alerts, Area::Audit, Area::Policy];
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
