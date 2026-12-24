//! Signing in: the first administrator, passwords and company sign-in.

use super::{COOKIE, Done, Fail, Page, invalid, ui};
use crate::{
    App,
    auth::{self, MIN_PASSWORD, Session},
    sso,
};
use axum::{
    Form,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use maud::{Markup, html};
use serde::Deserialize;
use std::sync::Arc;

const SSO_COOKIE: &str = "saiph_sso";

fn signed_in(token: &str) -> String {
    format!("{COOKIE}={token}; Path=/; HttpOnly; Secure; SameSite=Strict")
}

fn login_form(app: &App, email: &str, error: Option<&str>) -> Markup {
    ui::bare(
        "Sign in",
        html! {
            h1 { "Sign in to Saiph" }
            @if let Some(error) = error { p class="error" role="alert" { (error) } }
            @if let Some(sso) = &app.config.sso {
                a href="/sso" class="button primary" { "Sign in with " (sso.name) }
                p class="or" { "or with a password" }
            }
            form method="post" action="/login" class="stack" {
                (ui::field("Work email", html! {
                    input type="email" name="email" value=(email) autocomplete="username" required autofocus[app.config.sso.is_none()];
                }))
                (ui::field("Password", html! {
                    input type="password" name="password" autocomplete="current-password" required;
                }))
                button class=[app.config.sso.is_none().then_some("primary")] { "Sign in" }
            }
        },
    )
}

pub async fn login_page(State(app): State<Arc<App>>) -> Result<Response, Fail> {
    if auth::unclaimed(&app).await? {
        return Ok(ui::bare(
            "Set up Saiph",
            html! {
                h1 { "Saiph is running, but has no administrator yet" }
                p { "Open the setup link that the server printed when it started. To see it again:" }
                pre { "docker compose logs server | grep setup" }
                p { "Or create the account from a shell on the server:" }
                pre { "saiph-server create-user you@company.com --role admin" }
            },
        )
        .into_response());
    }
    Ok(login_form(&app, "", None).into_response())
}

#[derive(Deserialize)]
pub struct Credentials {
    email: String,
    password: String,
}

pub async fn login(
    State(app): State<Arc<App>>,
    Form(c): Form<Credentials>,
) -> Result<Response, Fail> {
    let Some(token) = auth::log_in(&app, &c.email, &c.password).await? else {
        let text = "That email and password do not match. After five attempts, wait 15 minutes.";
        let page = login_form(&app, &c.email, Some(text));
        return Ok((StatusCode::UNAUTHORIZED, page).into_response());
    };
    Ok(([(header::SET_COOKIE, signed_in(&token))], Redirect::to("/")).into_response())
}

pub async fn logout(State(app): State<Arc<App>>, headers: HeaderMap) -> Result<Response, Fail> {
    if let Some(token) = super::cookie(&headers, COOKIE) {
        auth::log_out(&app, token).await?;
    }
    let value = format!("{COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict");
    Ok(([(header::SET_COOKIE, value)], Redirect::to("/login")).into_response())
}

#[derive(Deserialize)]
pub struct SetupQuery {
    #[serde(default)]
    code: String,
}

/// Only whoever can read the server's output knows the code, so a stranger
/// who finds the address first cannot take the system over.
async fn may_set_up(app: &App, code: &str) -> Result<(), Fail> {
    if !auth::unclaimed(app).await? {
        return Err(Fail::NotFound);
    }
    if code != app.setup_code {
        return Err(invalid(
            "this setup link is not valid any more. Use the newest one the server printed",
        ));
    }
    Ok(())
}

fn password_field(label: &str, name: &str) -> Markup {
    let help = format!("At least {MIN_PASSWORD} characters. A few unrelated words work well.");
    ui::field_with_help(
        label,
        &help,
        html! { input type="password" name=(name) autocomplete="new-password" required minlength=(MIN_PASSWORD); },
    )
}

pub async fn setup_page(State(app): State<Arc<App>>, Query(q): Query<SetupQuery>) -> Page {
    may_set_up(&app, &q.code).await?;
    Ok(ui::bare(
        "Set up Saiph",
        html! {
            h1 { "Create the administrator" }
            p { "This account sees and manages everything. You can add narrower ones later." }
            form method="post" action="/setup" class="stack" {
                input type="hidden" name="code" value=(q.code);
                (ui::field("Your work email", html! { input type="email" name="email" autocomplete="username" required autofocus; }))
                (password_field("Password", "password"))
                button class="primary" { "Create account" }
            }
        },
    ))
}

#[derive(Deserialize)]
pub struct Setup {
    code: String,
    email: String,
    password: String,
}

pub async fn setup(State(app): State<Arc<App>>, Form(f): Form<Setup>) -> Result<Response, Fail> {
    may_set_up(&app, &f.code).await?;
    auth::claim(&app, &f.email, &f.password)
        .await
        .map_err(invalid)?;
    let token = auth::log_in(&app, &f.email, &f.password)
        .await?
        .ok_or(Fail::Internal)?;
    Ok(([(header::SET_COOKIE, signed_in(&token))], Redirect::to("/")).into_response())
}

#[derive(Deserialize)]
pub struct Flash {
    done: Option<String>,
}

pub async fn account(State(app): State<Arc<App>>, s: Session, Query(q): Query<Flash>) -> Markup {
    ui::page(
        &s,
        "/account",
        "Password",
        "Only you see this page.",
        html! {
            (ui::notice(q.done.as_deref()))
            @if let Some(sso) = &app.config.sso { p { "You can also sign in with " (sso.name) ", which needs no password here." } }
            form method="post" action="/account" class="stack" {
                // Tells password managers which account this is.
                input type="email" value=(s.email) autocomplete="username" hidden;
                (ui::field("Current password", html! { input type="password" name="current" autocomplete="current-password" required; }))
                (password_field("New password", "new"))
                button class="primary" { "Change password" }
            }
        },
    )
}

#[derive(Deserialize)]
pub struct NewPassword {
    current: String,
    new: String,
}

pub async fn change_password(
    State(app): State<Arc<App>>,
    s: Session,
    Form(f): Form<NewPassword>,
) -> Done {
    auth::change_password(&app, &s, &f.current, &f.new)
        .await
        .map_err(invalid)?;
    Ok(Redirect::to("/account?done=password"))
}

pub async fn sso_start(State(app): State<Arc<App>>) -> Result<Response, Fail> {
    let config = app.config.sso.as_ref().ok_or(Fail::NotFound)?;
    let (address, sealed) = sso::begin(&app, config).await?;
    // Lax, because the answer arrives from another site.
    let value =
        format!("{SSO_COOKIE}={sealed}; Path=/sso; Max-Age=600; HttpOnly; Secure; SameSite=Lax");
    Ok(([(header::SET_COOKIE, value)], Redirect::to(&address)).into_response())
}

#[derive(Deserialize)]
pub struct SsoAnswer {
    #[serde(default)]
    code: String,
    #[serde(default)]
    state: String,
}

pub async fn sso_finish(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(q): Query<SsoAnswer>,
) -> Result<Response, Fail> {
    let config = app.config.sso.as_ref().ok_or(Fail::NotFound)?;
    let sealed = super::cookie(&headers, SSO_COOKIE).unwrap_or("");
    let token = match sso::finish(&app, config, sealed, &q.code, &q.state).await {
        Ok(token) => token,
        Err(e) => {
            tracing::warn!("company sign-in: {e:#}");
            let text = match e.downcast_ref::<sso::Refused>() {
                Some(sso::Refused(text)) => text.clone(),
                None => format!("Signing in with {} did not work. Try again.", config.name),
            };
            let page = login_form(&app, "", Some(&text));
            return Ok((StatusCode::UNAUTHORIZED, page).into_response());
        }
    };
    // A redirect would still count as coming from the other site, and the
    // session cookie would not be sent. A page that moves on is our own.
    let page = html! {
        (maud::DOCTYPE)
        html lang="en" { head { meta charset="utf-8"; meta http-equiv="refresh" content="0;url=/"; title { "Signed in" } }
            body { a href="/" { "Continue to Saiph" } } }
    };
    let clear = format!("{SSO_COOKIE}=; Path=/sso; Max-Age=0; HttpOnly; Secure; SameSite=Lax");
    let mut response = page.into_response();
    for value in [signed_in(&token), clear] {
        response
            .headers_mut()
            .append(header::SET_COOKIE, value.parse()?);
    }
    Ok(response)
}
