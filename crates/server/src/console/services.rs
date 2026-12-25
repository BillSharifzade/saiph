//! The catalog of AI services: what is recorded, and whether it is approved.

use super::{Done, Fail, Page, invalid, overview::smallest_group, ui};
use crate::{
    App,
    auth::{Area, Session},
};
use anyhow::Context;
use axum::{
    Form,
    extract::{Path, Query, State},
    response::{IntoResponse, Redirect, Response},
};
use maud::{Markup, html};
use saiph_core::{
    catalog::{Catalog, CompiledCatalog, Mapping, MatchKind, Service, Status, WEBSOCKET},
    model::Parsed,
    parse::{Exchange, parse},
    redact, webchannel,
};
use serde::Deserialize;
use sqlx::FromRow;
use std::{collections::HashMap, sync::Arc};

#[derive(FromRow)]
struct Use {
    service: String,
    interactions: i64,
    people: i64,
    chats: i64,
    unread: i64,
    unread_today: i64,
    chats_today: i64,
}

#[derive(Deserialize)]
pub struct ListQuery {
    done: Option<String>,
}

pub async fn list(State(app): State<Arc<App>>, s: Session, Query(q): Query<ListQuery>) -> Page {
    s.need(Area::Services)?;
    let current = app.governance.current();
    let min = smallest_group(&app, &s);
    let manage = s.role.may(Area::ManageServices);
    let used: HashMap<String, Use> = sqlx::query_as(
        "SELECT service, count(*) AS interactions, count(DISTINCT pseud) AS people,
                count(*) FILTER (WHERE kind = 'chat') AS chats,
                count(*) FILTER (WHERE parse = 'failed') AS unread,
                count(*) FILTER (WHERE kind = 'chat' AND occurred_at >= now() - interval '1 day') AS chats_today,
                count(*) FILTER (WHERE parse = 'failed' AND occurred_at >= now() - interval '1 day') AS unread_today
         FROM interactions WHERE NOT blocked AND occurred_at >= now() - interval '30 days' GROUP BY 1",
    )
    .fetch_all(&app.db)
    .await?
    .into_iter()
    .map(|u: Use| (u.service.clone(), u))
    .collect();
    let drifting = |u: &Use| u.chats_today >= 5 && u.unread_today * 5 >= u.chats_today;
    let services = &current.policy.catalog.services;
    let updates = match manage {
        true => (current.policy.catalog.clone()).update_from(&Catalog::builtin()),
        false => vec![],
    };
    Ok(ui::page(
        &s,
        "/services",
        "AI services",
        &if min > 1 {
            format!("Totals only, last 30 days. Counts under {min} people are not shown.")
        } else {
            "The last 30 days.".to_owned()
        },
        html! {
            (ui::notice(q.done.as_deref()))
            @for service in services.iter().filter(|x| used.get(&x.id).is_some_and(drifting)) {
                p class="warning" role="alert" {
                    strong { (service.name) " changed its format. " }
                    "At least a fifth of today's conversations could not be read. "
                    @if manage { a href={ "/services/" (service.id) } { "Change how it is read" } "." }
                }
            }
            @if !updates.is_empty() {
                form method="post" action="/services/update" class="notice stack" {
                    p {
                        strong { "This version of Saiph knows more about " (updates.join(", ")) ". " }
                        "Until you update the list, conversations there may be missed. Your approvals and the services you added stay as they are."
                    }
                    button class="primary" { "Update the list" }
                }
            }
            @if manage {
                form method="post" action="/services" class="inline" {
                    (ui::field("Add a service by its address", html! {
                        input name="link" type="text" inputmode="url" required placeholder="https://chat.example.com" autocomplete="off";
                    }))
                    button class="primary" { "Add service" }
                }
            }
            table class="rows" {
                thead { tr {
                    th { "Service" } th { "Reading" } th { "Approved" } th class="num" { "People" }
                    th class="num" { "Interactions" } th class="num" { "Read correctly" } @if manage { th { "Change" } }
                } }
                tbody {
                    @for service in services {
                        @let u = used.get(&service.id);
                        tr {
                            td {
                                @if manage { a href={ "/services/" (service.id) } { (service.name) } } @else { (service.name) }
                                div class="muted" { (service.matchers.iter().flat_map(|m| &m.hosts).fold(Vec::<&str>::new(), |mut v, h| { if !v.contains(&h.as_str()) { v.push(h) } v }).join(", ")) }
                            }
                            td { (reading(service)) }
                            td { @if service.blocked { "Blocked" } @else if service.sanctioned { "Yes" } @else { "No" } }
                            td class="num" { @match u { Some(u) if u.people >= min => (ui::number(u.people)), Some(_) => { "Under " (min) } None => "0" } }
                            td class="num" { (ui::number(u.map_or(0, |u| u.interactions))) }
                            td class="num" { (u.map_or("–".into(), |u| ui::percent(u.chats - u.unread, u.chats))) }
                            @if manage {
                                td {
                                    form method="post" action={ "/services/" (service.id) } class="actions" {
                                        @if service.blocked { button name="action" value="unblock" { "Unblock" } }
                                        @else if service.sanctioned { button name="action" value="disapprove" { "Withdraw approval" } }
                                        @else {
                                            button name="action" value="approve" { "Approve" }
                                            button name="action" value="block" { "Block" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
    ))
}

fn reading(service: &Service) -> &'static str {
    match service.status {
        Status::Disabled => "Not recorded",
        _ if service.edited => "Mapped here",
        Status::Validated => "Mapped",
        Status::Provisional => "Provisional, best guess",
    }
}

pub async fn service(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<String>,
    Query(q): Query<ListQuery>,
) -> Page {
    s.need(Area::ManageServices)?;
    let current = app.governance.current();
    let mapping = current.policy.catalog.mapping(&id).ok_or(Fail::NotFound)?;
    let form = MappingForm {
        mapping: mapping.to_toml()?,
        ..MappingForm::default()
    };
    detail(&app, &s, &id, &form, ui::notice(q.done.as_deref()))
}

/// A service with its mapping as text. `news` says how the last try went.
fn detail(app: &App, s: &Session, id: &str, f: &MappingForm, news: Markup) -> Page {
    let current = app.governance.current();
    let service = current.policy.catalog.service(id).ok_or(Fail::NotFound)?;
    let builtin = Catalog::builtin().service(id).is_some();
    let action = format!("/services/{id}");
    Ok(ui::page(
        s,
        "/services",
        &service.name,
        "How this service is recognised and read.",
        html! {
            p class="crumbs" { a href="/services" { "AI services" } }
            (news)
            dl class="record" {
                div { dt { "Vendor" } dd { (service.vendor) } }
                div { dt { "Reading" } dd { (reading(service)) } }
                div { dt { "Approved" } dd { @if service.sanctioned { "Yes" } @else { "No" } } }
                div { dt { "Blocked" } dd { @if service.blocked { "Yes, on company devices" } @else { "No" } } }
            }
            form method="post" action=(action) class="actions" {
                @if service.sanctioned { button name="action" value="disapprove" { "Withdraw approval" } }
                @else { button name="action" value="approve" { "Approve" } }
                @if service.blocked { button name="action" value="unblock" { "Unblock" } }
                @else { button name="action" value="block" { "Block" } }
                @if service.status == Status::Disabled { button name="action" value="enable" { "Record again" } }
                @else { button name="action" value="disable" { "Stop recording" } }
                @if service.edited && builtin { button name="action" value="reset" { "Go back to the built-in mapping" } }
            }
            section {
                h2 { "Mapping" }
                p { "Says which requests are conversations, and where the text is in them. Services change this without notice. When reading fails, correct it here: devices take the new mapping within a minute, without an update." }
                form method="post" action={ (action) "/mapping" } class="stack wide" {
                    label class="field" { span { "Mapping" }
                        textarea class="code" name="mapping" rows="24" required spellcheck="false" { (f.mapping) }
                    }
                    details open[!f.request.is_empty()] {
                        summary { "Try it on a sample first" }
                        div class="stack" {
                            p { "Copy one request from the network tab of a browser's developer tools. It is read here and not stored." }
                            (ui::field("Address", html! { input name="url" value=(f.url) placeholder="https://claude.ai/api/…/completion" autocomplete="off"; }))
                            (ui::field("Request body", html! { textarea class="code" name="request" rows="5" spellcheck="false" { (f.request) } }))
                            (ui::field("Answer", html! { textarea class="code" name="response" rows="5" spellcheck="false" { (f.response) } }))
                            button name="action" value="try" { "Try the mapping" }
                        }
                    }
                    (ui::field_with_help("What changed and why", "Kept in the policy history.", html! { input name="note" value=(f.note) maxlength="200" autocomplete="off"; }))
                    button class="primary" name="action" value="publish" { "Publish the mapping" }
                }
            }
        },
    ))
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct MappingForm {
    mapping: String,
    url: String,
    request: String,
    response: String,
    note: String,
    action: String,
}

pub async fn map(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<String>,
    Form(f): Form<MappingForm>,
) -> Result<Response, Fail> {
    s.need(Area::ManageServices)?;
    let mut catalog = app.governance.current().policy.catalog.clone();
    let name = catalog.service(&id).ok_or(Fail::NotFound)?.name.clone();
    let checked = Mapping::from_toml(&f.mapping).and_then(|m| {
        catalog.set_mapping(&id, m.clone())?;
        catalog.validate()?;
        Ok(m)
    });
    // The text stays on the page, so that a mistake can be corrected.
    let again = |news| detail(&app, &s, &id, &f, news).map(IntoResponse::into_response);
    let mapping = match checked {
        Ok(mapping) => mapping,
        Err(e) => return again(problem("The mapping cannot be used.", &format!("{e:#}"))),
    };
    if f.action == "try" {
        return again(match attempt(catalog, &id, &f) {
            Ok(parsed) => outcome(&parsed),
            Err(e) => problem("Nothing was read.", &e.to_string()),
        });
    }
    let note = f.note.trim();
    if note.chars().count() < 5 {
        return again(problem("Not published.", "Say what changed and why."));
    }
    let note = format!("{name}: {note}");
    let published = app
        .governance
        .publish(&app.db, &s.email, &note, |d| {
            d.catalog.set_mapping(&id, mapping)
        })
        .await;
    match published {
        Ok(_) => Ok(Redirect::to(&format!("/services/{id}?done=mapping")).into_response()),
        Err(e) => again(problem("Not published.", &ui::sentence(&e.to_string()))),
    }
}

fn problem(title: &str, text: &str) -> Markup {
    html! { div class="warning" role="alert" { p { strong { (title) } } pre { (text) } } }
}

fn outcome(p: &Parsed) -> Markup {
    let files: Vec<&str> = p.files.iter().filter_map(|f| f.name.as_deref()).collect();
    let rows = [
        ("Question", p.prompt.as_str()),
        ("Sent along", &p.context),
        ("Answer", &p.response),
        ("Model", p.model.as_deref().unwrap_or("")),
        (
            "Conversation",
            p.conversation_id.as_deref().unwrap_or("Not named"),
        ),
        ("Files", &files.join(", ")),
    ];
    html! {
        div class="notice" role="status" {
            p { strong { "This is what the mapping reads." } " Passwords and personal details are removed as usual." }
            dl class="read" {
                @for (name, value) in rows {
                    @if !value.is_empty() { div { dt { (name) } dd { (ui::marked(&value.chars().take(2000).collect::<String>())) } } }
                }
            }
        }
    }
}

/// Reads a sample the way agents and the backend would.
fn attempt(catalog: Catalog, id: &str, f: &MappingForm) -> anyhow::Result<Parsed> {
    let url = url::Url::parse(f.url.trim()).context("the address is not a complete one")?;
    let host = url.host_str().context("the address has no host")?;
    let catalog = CompiledCatalog::new(catalog)?;
    let hit = ["POST", "PUT", "GET", WEBSOCKET]
        .into_iter()
        .find_map(|method| catalog.find(host, method, url.path()))
        .filter(|hit| hit.service.id == id)
        .context("no matcher fits this address")?;
    if hit.matcher.kind == MatchKind::Upload {
        anyhow::bail!("this address takes file uploads, which are described without a mapping");
    }
    let spec = &catalog.catalog().parsers[&hit.matcher.parser];
    let (request, response) = match &spec.channel {
        None => (f.request.clone(), f.response.clone()),
        Some(c) => webchannel::exchange(f.request.trim(), &f.response, c)
            .context("the request holds no message")?,
    };
    let exchange = Exchange {
        path: url.path(),
        request: request.trim(),
        response: &response,
        cut_short: false,
    };
    let mut parsed = parse(spec, &exchange).context("no text where the mapping looks for it")?;
    for text in [
        &mut parsed.prompt,
        &mut parsed.context,
        &mut parsed.response,
    ] {
        *text = redact::text(text);
    }
    Ok(parsed)
}

#[derive(Deserialize)]
pub struct Link {
    link: String,
}

pub async fn add(State(app): State<Arc<App>>, s: Session, Form(f): Form<Link>) -> Done {
    s.need(Area::ManageServices)?;
    let note = format!("Added {}", f.link.trim());
    app.governance
        .publish(&app.db, &s.email, &note, |d| {
            d.catalog.add_from_url(&f.link).map(|_| ())
        })
        .await
        .map_err(invalid)?;
    Ok(Redirect::to("/services?done=service"))
}

pub async fn update(State(app): State<Arc<App>>, s: Session) -> Done {
    s.need(Area::ManageServices)?;
    app.governance
        .publish(&app.db, &s.email, "Updated the list of services", |d| {
            d.catalog.update_from(&Catalog::builtin());
            Ok(())
        })
        .await
        .map_err(invalid)?;
    Ok(Redirect::to("/services?done=service"))
}

#[derive(Deserialize)]
pub struct Change {
    action: String,
}

pub async fn change(
    State(app): State<Arc<App>>,
    s: Session,
    Path(id): Path<String>,
    Form(f): Form<Change>,
) -> Done {
    s.need(Area::ManageServices)?;
    let current = app.governance.current();
    let name = current
        .policy
        .catalog
        .service(&id)
        .ok_or(Fail::NotFound)?
        .name
        .clone();
    let note = match f.action.as_str() {
        "approve" => format!("Approved {name}"),
        "disapprove" => format!("Withdrew approval of {name}"),
        "disable" => format!("Stopped recording {name}"),
        "enable" => format!("Resumed recording {name}"),
        "block" => format!("Blocked {name}"),
        "unblock" => format!("Unblocked {name}"),
        "reset" => format!("Went back to the built-in mapping of {name}"),
        _ => return Err(Fail::NotFound),
    };
    app.governance
        .publish(&app.db, &s.email, &note, |d| {
            if f.action == "reset" {
                return d.catalog.reset_mapping(&id, &Catalog::builtin());
            }
            let service = d.catalog.services.iter_mut().find(|x| x.id == id);
            let service = service.ok_or_else(|| anyhow::anyhow!("that service was removed"))?;
            match f.action.as_str() {
                "approve" => (service.sanctioned, service.blocked) = (true, false),
                "block" => (service.sanctioned, service.blocked) = (false, true),
                "unblock" => service.blocked = false,
                "disapprove" => service.sanctioned = false,
                "disable" => service.status = Status::Disabled,
                _ => {
                    let guessed = service
                        .matchers
                        .iter()
                        .all(|m| m.parser == saiph_core::catalog::GENERIC_PARSER);
                    service.status = if guessed {
                        Status::Provisional
                    } else {
                        Status::Validated
                    };
                }
            }
            Ok(())
        })
        .await
        .map_err(invalid)?;
    Ok(Redirect::to("/services?done=service"))
}
