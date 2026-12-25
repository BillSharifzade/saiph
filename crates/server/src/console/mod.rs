//! The console: server-rendered, and scoped to the signed-in role.

mod account;
mod activity;
mod admin;
mod alerts;
mod checks;
mod devices;
mod oversight;
mod overview;
mod reports;
mod rules;
mod services;
mod start;
pub mod ui;

use crate::{
    App,
    auth::{self, Area, Role, Session},
};
use axum::{
    Router,
    extract::{DefaultBodyLimit, FromRequestParts, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header, request::Parts},
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use maud::{Markup, html};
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

fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| c.trim().strip_prefix(name)?.strip_prefix('='))
}

impl FromRequestParts<Arc<App>> for Session {
    type Rejection = Fail;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, Fail> {
        let token = cookie(&parts.headers, COOKIE).ok_or(Fail::SignIn)?;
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
        .route("/healthz", get(healthy))
        .route("/login", get(account::login_page).post(account::login))
        .route("/logout", post(account::logout))
        .route("/setup", get(account::setup_page).post(account::setup))
        .route("/sso", get(account::sso_start))
        .route("/sso/callback", get(account::sso_finish))
        .route(
            "/account",
            get(account::account).post(account::change_password),
        )
        .route("/access", post(activity::open_access))
        .route("/access/close", post(activity::close_access))
        .route("/overview", get(overview::org))
        .route("/teams", get(overview::teams))
        .route("/teams/{id}", get(overview::team))
        .route("/conversations", get(activity::list))
        .route("/conversations/{id}", get(activity::conversation))
        .route("/alerts", get(alerts::queue))
        .route("/alerts/{id}", get(alerts::detail))
        .route("/alerts/{id}/status", post(alerts::set_status))
        .route("/exposure", get(alerts::exposure))
        .route("/rules", get(rules::rules).post(rules::add))
        .route("/rules/remove", post(rules::remove))
        .route("/reports", get(reports::reports).post(reports::save))
        .route("/reports/test", post(reports::test))
        .route("/reports/usage.csv", get(reports::usage_csv))
        .route("/services", get(services::list).post(services::add))
        .route("/services/update", post(services::update))
        .route(
            "/services/{id}",
            get(services::service).post(services::change),
        )
        .route("/services/{id}/mapping", post(services::map))
        .route("/redaction", get(checks::page).post(checks::judge))
        .route("/devices", get(devices::devices).post(devices::add_devices))
        .route("/devices/package", post(devices::package))
        .route("/devices/group", post(devices::move_devices))
        .route("/devices/rollout", post(devices::let_through))
        .route("/devices/{id}/revoke", post(devices::revoke))
        .route("/people", get(admin::people))
        .route(
            "/people/import",
            post(admin::import_people).layer(DefaultBodyLimit::max(16 * 1024 * 1024)),
        )
        .route("/people/accounts", post(admin::match_account))
        .route("/people/{id}", get(activity::one_person))
        .route("/people/{id}/export", get(activity::export_person))
        .route("/people/{id}/erase", post(admin::erase))
        .route("/users", get(admin::users).post(admin::create_user))
        .route("/users/{id}/{change}", post(admin::change_user))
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

async fn healthy(State(app): State<Arc<App>>) -> Result<&'static str, Fail> {
    sqlx::query("SELECT 1").execute(&app.db).await?;
    Ok("ok\n")
}

/// Everyone lands where their work is.
async fn start(session: Session) -> Redirect {
    Redirect::to(match session.role {
        Role::Security => "/alerts",
        Role::Admin | Role::Executive | Role::Platform | Role::Enablement => "/overview",
        Role::Lead => "/teams",
        Role::Operator => "/devices",
        Role::Auditor => "/audit",
        Role::Employee => "/me",
    })
}
