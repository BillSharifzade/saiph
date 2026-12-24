//! What counts as sensitive: the built-in detectors and the company's words.

use super::{Done, Fail, Page, invalid, ui};
use crate::{
    App,
    auth::{Area, Session},
    terms::{CATEGORIES, Term},
};
use axum::{
    Form,
    extract::{Query, State},
    response::Redirect,
};
use maud::html;
use saiph_core::{model::Severity, redact};
use serde::Deserialize;
use std::{collections::HashMap, sync::Arc};

#[derive(Deserialize)]
pub struct Flash {
    done: Option<String>,
}

pub async fn rules(State(app): State<Arc<App>>, s: Session, Query(q): Query<Flash>) -> Page {
    let manage = s.role.may(Area::Policy);
    if !manage && !s.role.may(Area::Activity) {
        return Err(Fail::Denied);
    }
    let hits: HashMap<String, i64> = sqlx::query_as(
        "SELECT f->>'rule', count(*) FROM interactions CROSS JOIN jsonb_array_elements(findings) f
         WHERE occurred_at >= now() - interval '30 days' GROUP BY 1",
    )
    .fetch_all(&app.db)
    .await?
    .into_iter()
    .collect();
    let seen = |rule: &str| ui::number(hits.get(rule).copied().unwrap_or(0));
    let current = app.governance.current();
    let terms = &current.backend.terms;
    Ok(ui::page(
        &s,
        "/rules",
        "Detection rules",
        "Counts of the last 30 days.",
        html! {
            (ui::notice(q.done.as_deref()))
            section {
                h2 { "Your own words" }
                p { "Project names, customers, products: anything that should raise an alert when it is sent to an AI service. They are looked for in new records; the text itself stays readable." }
                @if terms.is_empty() { p class="muted" { "None yet." } }
                @else {
                    table class="rows" {
                        thead { tr { th { "Rule" } th { "Words" } th { "Kind of data" } th { "Severity" } th class="num" { "Interactions" } @if manage { th { "Change" } } } }
                        tbody { @for t in terms { tr {
                            td { (t.name) }
                            td { (t.words.join(", ")) }
                            td { (ui::category(&t.category)) }
                            td { (ui::severity(t.severity as i16)) }
                            td class="num" { (seen(&format!("TERM:{}", t.name))) }
                            @if manage { td { form method="post" action="/rules/remove" { button name="name" value=(t.name) { "Remove" } } } }
                        } } }
                    }
                }
                @if manage {
                    form method="post" action="/rules" class="stack" {
                        (ui::field("Name of the rule", html! { input name="name" required minlength="2" maxlength="60" autocomplete="off" placeholder="Project Orion"; }))
                        (ui::field_with_help("Words or phrases, one per line", "Upper and lower case are the same, and other endings of a word are found too.", html! {
                            textarea name="words" rows="4" required placeholder="project orion\nпроект орион" {}
                        }))
                        label class="field" { span { "Kind of data" } select name="category" { @for c in CATEGORIES { option value=(c) { (ui::category(c)) } } } }
                        (ui::select("Severity", "severity", "", "high", &[("medium", "Medium, no alert"), ("high", "High"), ("critical", "Critical")]))
                        button class="primary" { "Add rule" }
                    }
                }
            }
            section {
                h2 { "Built in" }
                p { "These are removed from text on the device, and again on arrival. Contracts, financial data and internal plans are recognised by their vocabulary." }
                table {
                    thead { tr { th { "Finds" } th { "Severity" } th class="num" { "Interactions" } } }
                    tbody { @for (rule, severity) in redact::rules() { tr {
                        td { (ui::rule(rule)) } td { (ui::severity(severity as i16)) } td class="num" { (seen(rule)) }
                    } } }
                }
            }
        },
    ))
}

#[derive(Deserialize)]
pub struct NewRule {
    name: String,
    words: String,
    category: String,
    severity: String,
}

pub async fn add(State(app): State<Arc<App>>, s: Session, Form(f): Form<NewRule>) -> Done {
    s.need(Area::Policy)?;
    let term = Term {
        name: f.name.trim().to_owned(),
        words: f
            .words
            .lines()
            .map(|w| w.trim().to_lowercase())
            .filter(|w| !w.is_empty())
            .collect(),
        severity: match f.severity.as_str() {
            "medium" => Severity::Medium,
            "critical" => Severity::Critical,
            _ => Severity::High,
        },
        category: f.category,
    };
    let note = format!("Added the detection rule {}", term.name);
    app.governance
        .publish(&app.db, &s.email, &note, |d| {
            d.backend.terms.push(term);
            Ok(())
        })
        .await
        .map_err(invalid)?;
    Ok(Redirect::to("/rules?done=rule"))
}

#[derive(Deserialize)]
pub struct Named {
    name: String,
}

pub async fn remove(State(app): State<Arc<App>>, s: Session, Form(f): Form<Named>) -> Done {
    s.need(Area::Policy)?;
    let note = format!("Removed the detection rule {}", f.name);
    app.governance
        .publish(&app.db, &s.email, &note, |d| {
            d.backend.terms.retain(|t| t.name != f.name);
            Ok(())
        })
        .await
        .map_err(invalid)?;
    Ok(Redirect::to("/rules?done=rule"))
}
