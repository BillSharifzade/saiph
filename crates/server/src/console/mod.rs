//! The console: server-rendered, and scoped to the signed-in role.

mod admin;
mod alerts;
mod oversight;
mod overview;
mod services;
mod ui;

use crate::{
    App,
    auth::{self, Area, Role, Session},
};
use axum::{
    Form, Router,
    extract::{FromRequestParts, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header, request::Parts},
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use maud::{Markup, html};
use serde::Deserialize;
use std::sync::Arc;

const COOKIE: &str = "saiph_session";

pub type Page = Result<Markup, Fail>;
pub type Done = Result<Redirect, Fail>;

/// Why a page could not be shown, in terms the reader can act on.
pub enum Fail {
    SignIn,
    Denied,
    NotFound,
    Invalid(String),
    Internal,
}

impl<E: Into<anyhow::Error>> From<E> for Fail {
    fn from(e: E) -> Self {
        tracing::error!("console: {:#}", e.into());
        Self::Internal
    }
}

/// For mistakes the person can correct, whose text is written for them.
pub fn invalid(e: impl std::fmt::Display) -> Fail {
    let text = e.to_string();
    let mut chars = text.chars();
    let sentence: Option<String> = chars
        .next()
        .map(|c| c.to_uppercase().chain(chars).collect());
    Fail::Invalid(sentence.unwrap_or(text) + ".")
}

impl IntoResponse for Fail {
    fn into_response(self) -> Response {
        let (status, title, text) = match self {
            Self::SignIn => return Redirect::to("/login").into_response(),
            Self::Denied => (
                StatusCode::FORBIDDEN,
                "Not available to your role",
                "If you need this page for your work, ask an administrator to change your role."
                    .to_owned(),
            ),
            Self::NotFound => (
                StatusCode::NOT_FOUND,
                "Nothing here",
                "It may have expired: content and events are deleted on schedule.".to_owned(),
            ),
            Self::Invalid(text) => (StatusCode::UNPROCESSABLE_ENTITY, "That was not saved", text),
            Self::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "This page could not be loaded",
                "The error was logged. Try again; if it keeps happening, tell the platform team."
                    .to_owned(),
            ),
        };
        let body = ui::bare(
            title,
            html! {
                h1 { (title) }
                p { (text) }
                p { button type="button" class="link" data-back { "Go back" } " or " a href="/" { "open the start page" } "." }
            },
        );
        (status, body).into_response()
    }
}

fn cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| c.trim().strip_prefix(COOKIE)?.strip_prefix('='))
}

impl FromRequestParts<Arc<App>> for Session {
    type Rejection = Fail;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, Fail> {
        let token = cookie(&parts.headers).ok_or(Fail::SignIn)?;
        auth::session(app, token).await?.ok_or(Fail::SignIn)
    }
}

impl Session {
    pub fn need(&self, area: Area) -> Result<(), Fail> {
        if self.role.may(area) {
            Ok(())
        } else {
            Err(Fail::Denied)
        }
    }
}

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/", get(start))
        .route("/login", get(login_page).post(login))
        .route("/logout", post(logout))
        .route("/overview", get(overview::org))
        .route("/teams", get(overview::teams))
        .route("/teams/{id}", get(overview::team))
        .route("/alerts", get(alerts::queue))
        .route("/alerts/{id}", get(alerts::detail))
        .route("/alerts/{id}/status", post(alerts::set_status))
        .route("/interactions/{id}/content", post(alerts::open_content))
        .route("/alerts/{id}/identity", post(alerts::reveal_identity))
        .route("/exposure", get(alerts::exposure))
        .route("/services", get(services::list).post(services::add))
        .route("/services/{id}", post(services::change))
        .route("/devices", get(admin::devices))
        .route("/devices/tokens", post(admin::create_token))
        .route("/devices/{id}/revoke", post(admin::revoke))
        .route("/people", get(admin::people))
        .route("/people/import", post(admin::import_people))
        .route("/people/accounts", post(admin::match_account))
        .route("/people/{id}/erase", post(admin::erase))
        .route("/users", get(admin::users).post(admin::create_user))
        .route("/users/{id}/disable", post(admin::disable_user))
        .route("/policy", get(admin::policy).post(admin::save_policy))
        .route("/audit", get(oversight::audit))
        .route("/me", get(oversight::me))
        .route("/me/export", get(oversight::export))
        .route(
            "/assets/console.css",
            get(|| asset("text/css", include_str!("../../assets/console.css"))),
        )
        .route(
            "/assets/console.js",
            get(|| asset("text/javascript", include_str!("../../assets/console.js"))),
        )
        .fallback(|| async { Fail::NotFound })
        .layer(middleware::from_fn(protect))
        .with_state(app)
}

async fn asset(kind: &'static str, body: &'static str) -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, kind),
            (header::CACHE_CONTROL, "max-age=300"),
        ],
        body,
    )
}

/// Refuses form posts from other sites and tells browsers what these pages
/// may do. Captured text is hostile input, so no inline script ever runs.
async fn protect(request: Request, next: Next) -> Response {
    let headers = request.headers();
    if request.method() == Method::POST {
        let host = headers.get(header::HOST).and_then(|h| h.to_str().ok());
        let origin = headers
            .get(header::ORIGIN)
            .and_then(|o| o.to_str().ok())
            .and_then(|o| o.split_once("://"))
            .map(|(_, host)| host);
        if origin.is_none() || origin != host {
            return (StatusCode::FORBIDDEN, "cross-site request refused\n").into_response();
        }
    }
    let is_asset = request.uri().path().starts_with("/assets/");
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    for (name, value) in [
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'self'; script-src 'self'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "same-origin"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    if !is_asset {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

/// Everyone lands where their work is.
async fn start(session: Session) -> Redirect {
    Redirect::to(match session.role {
        Role::Security => "/alerts",
        Role::Executive | Role::Platform | Role::Enablement => "/overview",
        Role::Lead => "/teams",
        Role::Admin => "/devices",
        Role::Auditor => "/audit",
        Role::Employee => "/me",
    })
}

#[derive(Deserialize)]
struct Credentials {
    email: String,
    password: String,
}

fn login_form(email: &str, error: Option<&str>) -> Markup {
    ui::bare(
        "Sign in",
        html! {
            h1 { "Sign in to Saiph" }
            form method="post" action="/login" class="stack" {
                @if let Some(error) = error { p class="error" role="alert" { (error) } }
                (ui::field("Work email", html! {
                    input type="email" name="email" value=(email) autocomplete="username" required autofocus;
                }))
                (ui::field("Password", html! {
                    input type="password" name="password" autocomplete="current-password" required;
                }))
                button class="primary" { "Sign in" }
            }
        },
    )
}

async fn login_page() -> Markup {
    login_form("", None)
}

async fn login(State(app): State<Arc<App>>, Form(c): Form<Credentials>) -> Result<Response, Fail> {
    let Some(token) = auth::log_in(&app, &c.email, &c.password).await? else {
        let text = "That email and password do not match. After five attempts, wait 15 minutes.";
        return Ok((StatusCode::UNAUTHORIZED, login_form(&c.email, Some(text))).into_response());
    };
    let value = format!("{COOKIE}={token}; Path=/; HttpOnly; Secure; SameSite=Strict");
    Ok(([(header::SET_COOKIE, value)], Redirect::to("/")).into_response())
}

async fn logout(State(app): State<Arc<App>>, headers: HeaderMap) -> Result<Response, Fail> {
    if let Some(token) = cookie(&headers) {
        auth::log_out(&app, token).await?;
    }
    let value = format!("{COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict");
    Ok(([(header::SET_COOKIE, value)], Redirect::to("/login")).into_response())
}
