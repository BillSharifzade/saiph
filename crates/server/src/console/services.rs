//! The catalog of AI services: what is recorded, and whether it is approved.

use super::{Done, Fail, Page, invalid, overview::smallest_group, ui};
use crate::{
    App,
    auth::{Area, Session},
};
use axum::{
    Form,
    extract::{Path, Query, State},
    response::Redirect,
};
use maud::html;
use saiph_core::catalog::{Catalog, Status};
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
         FROM interactions WHERE occurred_at >= now() - interval '30 days' GROUP BY 1",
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
                    "At least a fifth of today's conversations could not be read. Update its parser and add a sample to the corpus."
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
                                (service.name)
                                div class="muted" { (service.matchers.iter().flat_map(|m| &m.hosts).fold(Vec::<&str>::new(), |mut v, h| { if !v.contains(&h.as_str()) { v.push(h) } v }).join(", ")) }
                            }
                            td { (match service.status { Status::Validated => "Mapped", Status::Provisional => "Provisional, best guess", Status::Disabled => "Not recorded" }) }
                            td { @if service.sanctioned { "Yes" } @else { "No" } }
                            td class="num" { @match u { Some(u) if u.people >= min => (ui::number(u.people)), Some(_) => { "Under " (min) } None => "0" } }
                            td class="num" { (ui::number(u.map_or(0, |u| u.interactions))) }
                            td class="num" { (u.map_or("–".into(), |u| ui::percent(u.chats - u.unread, u.chats))) }
                            @if manage {
                                td {
                                    form method="post" action={ "/services/" (service.id) } class="actions" {
                                        @if service.status != Status::Disabled {
                                            @if service.sanctioned { button name="action" value="disapprove" { "Withdraw approval" } }
                                            @else { button name="action" value="approve" { "Approve" } }
                                            button name="action" value="disable" { "Stop recording" }
                                        } @else {
                                            button name="action" value="enable" { "Record again" }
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
        _ => return Err(Fail::NotFound),
    };
    app.governance
        .publish(&app.db, &s.email, &note, |d| {
            let service = d.catalog.services.iter_mut().find(|x| x.id == id);
            let service = service.ok_or_else(|| anyhow::anyhow!("that service was removed"))?;
            match f.action.as_str() {
                "approve" => service.sanctioned = true,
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
