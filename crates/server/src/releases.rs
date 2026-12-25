//! Agent updates: what this server can offer, and how far an administrator
//! has let it through.

use crate::{
    App, audit,
    bundle::{self, Platform},
};
use anyhow::{Result, ensure};
use bytes::Bytes;
use futures_util::{Stream, stream};
use saiph_core::{
    crypto::{Signer, sha256_hex},
    model::AgentHealth,
    policy::{Group, Release, SignedRelease},
};
use serde_json::json;
use std::{convert::Infallible, path::Path, sync::Arc};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// More devices than this at once have to come back a minute later.
const DOWNLOADS: usize = 40;
const PIECE: usize = 256 * 1024;

pub struct Offer {
    pub signed: SignedRelease,
    archive: Bytes,
}

/// What this version of the server can install on devices.
pub struct Releases {
    /// Names the offers together. Empty if there are none.
    pub id: String,
    offers: Vec<Offer>,
    downloads: Arc<Semaphore>,
}

impl Releases {
    pub fn load(agent_dir: &Path, signer: &Signer) -> Self {
        let mut offers = Vec::new();
        for platform in Platform::ALL {
            if !platform.file(agent_dir).is_file() {
                continue;
            }
            match bundle::update(agent_dir, platform) {
                Ok((id, archive)) => {
                    let release = Release {
                        id,
                        version: VERSION.into(),
                        platform: platform.code().into(),
                        sha256: sha256_hex(&archive),
                        size: archive.len() as u64,
                    };
                    offers.push(Offer {
                        signed: release.sign(signer),
                        archive: archive.into(),
                    });
                }
                Err(e) => tracing::error!("no updates for {}: {e:#}", platform.label()),
            }
        }
        let ids: Vec<&str> = offers.iter().map(|o| o.id()).collect();
        Self {
            id: match ids.is_empty() {
                true => String::new(),
                false => sha256_hex(ids.join(" ").as_bytes())[..16].to_owned(),
            },
            offers,
            downloads: Arc::new(Semaphore::new(DOWNLOADS)),
        }
    }

    /// What this device lacks, whether or not it may have it yet.
    pub fn lacking(&self, health: &AgentHealth) -> Option<&Offer> {
        self.offers.iter().find(|o| {
            let r = &o.signed.release;
            r.platform == health.updates_as
                && r.id != health.release
                && Release::order(&r.version) >= Release::order(&health.agent_version)
        })
    }

    /// The archive in pieces, or `None` while too many devices fetch one.
    pub fn download(
        &self,
        id: &str,
    ) -> Option<Option<impl Stream<Item = Result<Bytes, Infallible>> + use<>>> {
        let offer = self.offers.iter().find(|o| o.id() == id)?;
        let permit = self.downloads.clone().try_acquire_owned().ok();
        Some(permit.map(|permit| pieces(offer.archive.clone(), permit)))
    }
}

impl Offer {
    fn id(&self) -> &str {
        &self.signed.release.id
    }
}

fn pieces(
    archive: Bytes,
    permit: OwnedSemaphorePermit,
) -> impl Stream<Item = Result<Bytes, Infallible>> {
    stream::unfold((archive, permit), |(mut rest, permit)| async move {
        if rest.is_empty() {
            return None;
        }
        let piece = rest.split_to(PIECE.min(rest.len()));
        Some((Ok(piece), (rest, permit)))
    })
}

/// The group that this server's agents have reached.
pub async fn reached(app: &App) -> Result<Option<Group>> {
    let stage: Option<String> = sqlx::query_scalar("SELECT stage FROM rollouts WHERE release = $1")
        .bind(&app.releases.id)
        .fetch_optional(&app.db)
        .await?;
    Ok(stage.as_deref().and_then(Group::parse))
}

/// Lets the update through up to this group, or holds it back again.
/// Devices that have it keep it.
pub async fn let_through(app: &App, actor: &str, to: Option<Group>) -> Result<()> {
    let id = &app.releases.id;
    ensure!(!id.is_empty(), "this server has no agent to offer");
    let mut tx = app.db.begin().await?;
    match to {
        Some(group) => {
            sqlx::query(
                "INSERT INTO rollouts (release, version, stage, changed_by) VALUES ($1, $2, $3, $4)
                 ON CONFLICT (release) DO UPDATE SET stage = $3, changed_by = $4, changed_at = now()",
            )
            .bind(id)
            .bind(VERSION)
            .bind(group.as_str())
            .bind(actor)
            .execute(&mut *tx)
            .await?;
        }
        None => {
            sqlx::query("DELETE FROM rollouts WHERE release = $1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
    }
    audit::record(
        &mut tx,
        &app.keys,
        audit::Action {
            actor,
            action: "agent.rollout",
            target: &format!("agent {VERSION}"),
            reason: None,
            detail: json!({ "release": id, "up_to": to }),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}
