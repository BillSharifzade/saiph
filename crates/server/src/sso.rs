//! Company sign-in with OpenID Connect: the authorization code flow with
//! PKCE. The identity token comes straight from the provider's token address
//! over TLS, which the standard accepts in place of checking its signature.

use crate::{App, auth, config::Sso};
use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use saiph_core::crypto::{random, sha256};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;
use uuid::Uuid;

/// A refusal whose text is written for the person signing in.
#[derive(Debug)]
pub struct Refused(pub String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

#[derive(Deserialize)]
struct Provider {
    issuer: String,
    authorization_endpoint: Url,
    token_endpoint: Url,
}

/// Kept by the browser, sealed, while the person is at the provider.
#[derive(Serialize, Deserialize)]
struct Attempt {
    state: String,
    nonce: String,
    verifier: String,
    expires: i64,
}

async fn provider(app: &App, config: &Sso) -> Result<Provider> {
    let issuer = config.issuer.trim_end_matches('/');
    let found: Provider = app
        .http
        .get(format!("{issuer}/.well-known/openid-configuration"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await
        .context("reading the provider's configuration")?;
    ensure!(
        found.issuer.trim_end_matches('/') == issuer,
        "the provider calls itself {}",
        found.issuer
    );
    Ok(found)
}

fn callback(app: &App) -> Result<String> {
    let base = app
        .config
        .public_url
        .as_deref()
        .context("company sign-in needs `public_url` in the configuration")?;
    Ok(format!("{}/sso/callback", base.trim_end_matches('/')))
}

/// Returns where to send the browser, and what it should hold meanwhile.
pub async fn begin(app: &App, config: &Sso) -> Result<(String, String)> {
    let provider = provider(app, config).await?;
    let text = || URL_SAFE_NO_PAD.encode(random::<32>());
    let attempt = Attempt {
        state: text(),
        nonce: text(),
        verifier: text(),
        expires: Utc::now().timestamp() + 600,
    };
    let mut address = provider.authorization_endpoint;
    address
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &config.client_id)
        .append_pair("redirect_uri", &callback(app)?)
        .append_pair("scope", "openid email profile")
        .append_pair("state", &attempt.state)
        .append_pair("nonce", &attempt.nonce)
        .append_pair(
            "code_challenge",
            &URL_SAFE_NO_PAD.encode(sha256(attempt.verifier.as_bytes())),
        )
        .append_pair("code_challenge_method", "S256");
    let sealed = app.keys.queue.seal(b"sso", &serde_json::to_vec(&attempt)?);
    Ok((address.into(), URL_SAFE_NO_PAD.encode(sealed)))
}

#[derive(Deserialize)]
struct Tokens {
    id_token: String,
}

/// Returns the token of a new console session.
pub async fn finish(
    app: &App,
    config: &Sso,
    sealed: &str,
    code: &str,
    state: &str,
) -> Result<String> {
    let opened = app
        .keys
        .queue
        .open(b"sso", &URL_SAFE_NO_PAD.decode(sealed)?)?;
    let attempt: Attempt = serde_json::from_slice(&opened)?;
    ensure!(attempt.expires > Utc::now().timestamp(), "took too long");
    ensure!(attempt.state == state, "the answer is for another attempt");
    ensure!(!code.is_empty(), "the provider sent no code");

    let provider = provider(app, config).await?;
    let answer = app
        .http
        .post(provider.token_endpoint)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &callback(app)?),
            ("client_id", &config.client_id),
            ("client_secret", &config.client_secret),
            ("code_verifier", &attempt.verifier),
        ])
        .send()
        .await?;
    if !answer.status().is_success() {
        bail!("the provider answered {}", answer.status());
    }
    let tokens: Tokens = answer.json().await?;
    let email = verified_email(
        &tokens.id_token,
        &provider.issuer,
        &config.client_id,
        &attempt.nonce,
    )?;

    let user = account(app, &email).await?.ok_or_else(|| {
        anyhow!(Refused(format!(
            "{email} is not in the directory. Ask an administrator to add you."
        )))
    })?;
    auth::start_session(app, user, &email, "company sign-in").await
}

fn verified_email(token: &str, issuer: &str, client: &str, nonce: &str) -> Result<String> {
    let body = token.split('.').nth(1).context("not a token")?;
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body)?)?;
    ensure!(claims["iss"] == issuer, "issued by someone else");
    let audience = &claims["aud"];
    ensure!(
        audience == client
            || audience
                .as_array()
                .is_some_and(|a| a.iter().any(|x| x == client)),
        "issued for another application"
    );
    ensure!(
        claims["exp"]
            .as_i64()
            .is_some_and(|t| t > Utc::now().timestamp()),
        "expired"
    );
    ensure!(claims["nonce"] == nonce, "issued for another attempt");
    ensure!(
        claims["email_verified"] != false && claims["email_verified"] != "false",
        Refused("Your email address is not confirmed with your company account.".into())
    );
    let email = claims["email"].as_str().ok_or_else(|| {
        anyhow!(Refused(
            "Your company account did not share an email address.".into()
        ))
    })?;
    Ok(email.trim().to_lowercase())
}

/// The console account for this address. Anyone in the directory gets one
/// that shows their own data; nobody else does.
async fn account(app: &App, email: &str) -> Result<Option<Uuid>> {
    let known: Option<(Uuid, bool)> =
        sqlx::query_as("SELECT id, disabled FROM users WHERE email = $1")
            .bind(email)
            .fetch_optional(&app.db)
            .await?;
    if let Some((id, disabled)) = known {
        ensure!(!disabled, Refused("Your account is disabled.".into()));
        return Ok(Some(id));
    }
    let in_directory: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM people WHERE lower(email) = $1)")
            .bind(email)
            .fetch_one(&app.db)
            .await?;
    if !in_directory {
        return Ok(None);
    }
    auth::create_user(app, "company sign-in", email, auth::Role::Employee, None).await?;
    let id = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
        .bind(email)
        .fetch_one(&app.db)
        .await?;
    Ok(Some(id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_a_fresh_token_for_this_attempt_is_accepted() {
        let good = json!({
            "iss": "https://id.example", "aud": "saiph", "nonce": "n", "email": "A.Karimov@corp.example",
            "exp": Utc::now().timestamp() + 60,
        });
        let check = |change: Value| {
            let mut claims = good.clone();
            for (k, v) in change.as_object().unwrap() {
                claims[k] = v.clone();
            }
            let token = format!("h.{}.s", URL_SAFE_NO_PAD.encode(claims.to_string()));
            verified_email(&token, "https://id.example", "saiph", "n")
        };
        assert_eq!(check(json!({})).unwrap(), "a.karimov@corp.example");
        assert!(check(json!({"aud": ["other", "saiph"]})).is_ok());
        for wrong in [
            json!({"iss": "https://evil.example"}),
            json!({"aud": "other"}),
            json!({"nonce": "older"}),
            json!({"exp": 1}),
            json!({"email_verified": false}),
            json!({"email": null}),
        ] {
            assert!(check(wrong.clone()).is_err(), "{wrong}");
        }
    }
}
