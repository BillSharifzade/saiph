//! Keeps the device in step with the backend: policy, certificates, events.

use crate::{
    buffer::Buffer,
    capture::Counters,
    config::{Config, write_private, write_public},
    gateway::{Gateway, refused_with},
    identity::{Identity, hostname, os_name},
    intercept_ca::InterceptCa,
    state::{Active, State},
    update::{self, Installed},
};
use anyhow::{Context, Result};
use arc_swap::{ArcSwap, ArcSwapOption};
use hyper::StatusCode;
use saiph_core::{
    catalog::{CompiledCatalog, Status},
    crypto,
    model::{AgentHealth, Stopped},
    policy::{Policy, SignedPolicy, SignedRelease},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs,
    path::Path,
    sync::{Arc, atomic::Ordering::Relaxed},
    time::{Duration, Instant},
};
use tokio::sync::Notify;

const BATCH_EVENTS: usize = 50;
const BATCH_BYTES: usize = 4 * 1024 * 1024;
const MAX_BACKOFF: Duration = Duration::from_secs(300);

#[derive(Serialize, Deserialize)]
pub struct HeartbeatAnswer {
    /// Present when the backend has a newer policy than the agent reported.
    pub policy: Option<SignedPolicy>,
    /// A newer agent that this device may install.
    #[serde(default)]
    pub update: Option<SignedRelease>,
}

#[derive(Serialize, Deserialize)]
pub struct Accepted {
    pub accepted: usize,
}

/// What any local user may see. This is how the agent stays accountable: it
/// has no interface, but it never hides that it runs or what it covers.
#[derive(Serialize, Deserialize)]
pub struct StatusReport {
    pub agent_version: String,
    pub device_id: String,
    pub capturing: bool,
    pub policy_version: Option<u64>,
    pub services: Vec<String>,
    pub notice_reference: Option<String>,
    pub notice_url: Option<String>,
    /// The installed release, and when it last reached the backend.
    #[serde(default)]
    pub release: String,
    #[serde(default)]
    pub contact: Option<chrono::DateTime<chrono::Utc>>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

pub struct Control {
    pub config: Config,
    pub identity: ArcSwap<Identity>,
    pub gateway: ArcSwap<Gateway>,
    pub state: Arc<State>,
    pub buffer: Arc<Buffer>,
    pub counters: Arc<Counters>,
    pub started: Instant,
    /// Heartbeats replace files and certificates, so only one may run.
    pub beating: tokio::sync::Mutex<()>,
    pub contact: ArcSwapOption<chrono::DateTime<chrono::Utc>>,
    pub release: Installed,
    /// Found at the start, and reported until the next one.
    pub stopped: ArcSwapOption<Stopped>,
}

impl Control {
    /// Starts from the last known policy, so capture resumes offline.
    pub fn restore(&self) -> Result<()> {
        let path = self.config.state_dir.join("policy.json");
        let Ok(bytes) = fs::read(&path) else {
            return Ok(());
        };
        let signed: SignedPolicy = serde_json::from_slice(&bytes)?;
        let policy = signed.open(&self.identity.load().policy_public_key)?;
        let catalog = CompiledCatalog::new(policy.catalog.clone())?;
        let mut active = Active {
            policy,
            catalog,
            ca: None,
        };
        let hosts = active.hosts();
        active.ca = InterceptCa::load(&self.config.state_dir)
            .ok()
            .filter(|ca| ca.serves(&hosts));
        self.state.active.store(Some(Arc::new(active)));
        Ok(())
    }

    pub async fn heartbeat_loop(&self) {
        let mut failures = 0;
        loop {
            match self.heartbeat().await {
                Ok(()) => failures = 0,
                Err(e) => {
                    failures += 1;
                    tracing::warn!("heartbeat: {e:#}");
                }
            }
            if let Err(e) = self.write_status() {
                tracing::warn!("status file: {e:#}");
            }
            let every = self
                .state
                .active
                .load()
                .as_ref()
                .map_or(30, |a| a.policy.settings.heartbeat_secs);
            let pause = Duration::from_secs(every);
            tokio::time::sleep(if failures > 0 {
                backoff(failures).max(pause)
            } else {
                pause
            })
            .await;
        }
    }

    /// Reports health and applies whatever the backend answers.
    pub async fn heartbeat(&self) -> Result<()> {
        let _one_at_a_time = self.beating.lock().await;
        match self.exchange().await {
            Err(e) if refused_with(&e) == Some(StatusCode::FORBIDDEN) => {
                // Revoked: stop collecting, but keep relaying traffic.
                if self.state.active.swap(None).is_some() {
                    tracing::warn!("this device was revoked; capture stopped");
                }
                let _ = fs::remove_file(self.config.state_dir.join("policy.json"));
                Ok(())
            }
            result => result,
        }
    }

    async fn exchange(&self) -> Result<()> {
        let active = self.state.active.load_full();
        let current = active.as_ref().map_or(0, |a| a.policy.version);
        let group = active.as_ref().map(|a| a.policy.group);
        let install_dir = &self.config.install_dir;
        let answer: HeartbeatAnswer = self
            .gateway
            .load()
            .post(
                "/v1/heartbeat",
                &AgentHealth {
                    agent_version: crate::VERSION.into(),
                    os: os_name(),
                    hostname: hostname(),
                    policy_version: current,
                    uptime_secs: self.started.elapsed().as_secs(),
                    buffered_events: self.buffer.len()?,
                    captured_total: self.counters.captured.load(Relaxed),
                    dropped_total: self.counters.dropped.load(Relaxed),
                    pinned_hosts: self.state.pins.hosts(),
                    policy_group: group,
                    updates_as: update::platform(install_dir).into(),
                    release: self.release.id.clone(),
                    failed_update: update::failed(install_dir),
                    stopped: self.stopped.load().as_deref().cloned(),
                },
            )
            .await?;
        self.contact.store(Some(Arc::new(chrono::Utc::now())));

        let newer = match answer.policy {
            Some(signed) => {
                let policy = signed.open(&self.identity.load().policy_public_key)?;
                // Replaying an old policy must not undo a newer one.
                let moved = policy.version == current && Some(policy.group) != group;
                (policy.version > current || moved).then_some((policy, signed))
            }
            None => None,
        };
        match newer {
            Some((policy, signed)) => {
                let version = policy.version;
                self.activate(policy).await?;
                let path = self.config.state_dir.join("policy.json");
                write_private(&path, &serde_json::to_vec(&signed)?)?;
                tracing::info!(version, "policy applied");
            }
            None => self.renew_certificates().await?,
        }
        if let Some(offer) = answer.update {
            let (gateway, key) = (self.gateway.load(), self.identity.load());
            let taken = update::take(&self.config, &gateway, &key.policy_public_key, &offer).await;
            // The agent in use works, so this is no reason to hurry.
            if let Err(e) = taken {
                tracing::warn!("update: {e:#}");
            }
        }
        Ok(())
    }

    async fn activate(&self, policy: Policy) -> Result<()> {
        let catalog = CompiledCatalog::new(policy.catalog.clone())?;
        let mut active = Active {
            policy,
            catalog,
            ca: None,
        };
        active.ca = self.certificate_for(&active).await?;
        self.state.active.store(Some(Arc::new(active)));
        Ok(())
    }

    /// The new catalog only takes effect together with a certificate that
    /// covers it: otherwise new hosts would fail in the browser.
    async fn certificate_for(&self, active: &Active) -> Result<Option<InterceptCa>> {
        let hosts: BTreeSet<String> = active.hosts();
        if !active.policy.settings.capture_enabled || hosts.is_empty() {
            return Ok(None);
        }
        let dir = &self.config.state_dir;
        if let Ok(ca) = InterceptCa::load(dir)
            && ca.serves(&hosts)
        {
            return Ok(Some(ca));
        }
        InterceptCa::request(dir, &self.gateway.load(), hosts)
            .await
            .map(Some)
    }

    async fn renew_certificates(&self) -> Result<()> {
        let dir: &Path = &self.config.state_dir;
        if self.identity.load().needs_renewal() {
            let renewed = self
                .identity
                .load()
                .renew(dir, &self.gateway.load())
                .await
                .context("renewing the client certificate")?;
            self.gateway.store(Arc::new(renewed.gateway(&self.config)?));
            self.identity.store(Arc::new(renewed));
            tracing::info!("client certificate renewed");
        }
        if let Some(active) = self.state.active.load_full() {
            let wanted = active.policy.settings.capture_enabled;
            let hosts = active.hosts();
            if wanted && !active.ca.as_ref().is_some_and(|ca| ca.serves(&hosts)) {
                self.activate(active.policy.clone()).await?;
            }
        }
        Ok(())
    }

    fn write_status(&self) -> Result<()> {
        let active = self.state.active.load();
        let policy = active.as_ref().map(|a| &a.policy);
        let notice = policy.and_then(|p| p.settings.disclosure.as_ref());
        let status = StatusReport {
            agent_version: crate::VERSION.into(),
            device_id: self.identity.load().device_id.clone(),
            capturing: active.as_ref().is_some_and(|a| a.capturing()),
            policy_version: policy.map(|p| p.version),
            services: policy
                .into_iter()
                .flat_map(|p| &p.catalog.services)
                .filter(|s| s.status != Status::Disabled)
                .map(|s| s.name.clone())
                .collect(),
            notice_reference: notice.map(|n| n.notice_reference.clone()),
            notice_url: notice.and_then(|n| n.notice_url.clone()),
            release: self.release.id.clone(),
            contact: self.contact.load().as_deref().copied(),
            updated_at: chrono::Utc::now(),
        };
        write_public(
            &self.config.status_file,
            &serde_json::to_vec_pretty(&status)?,
        )
    }

    pub async fn send_loop(&self, wake: Arc<Notify>) {
        let mut failures = 0;
        // Drops to one after a refusal, to isolate the event at fault.
        let mut batch_events = BATCH_EVENTS;
        loop {
            match self.send(&mut batch_events).await {
                Ok(true) => {
                    failures = 0;
                    continue;
                }
                Ok(false) => {
                    failures = 0;
                    let _ = tokio::time::timeout(Duration::from_secs(30), wake.notified()).await;
                }
                Err(e) => {
                    failures += 1;
                    tracing::warn!("sending events: {e:#}");
                    tokio::time::sleep(backoff(failures)).await;
                }
            }
        }
    }

    /// Returns whether anything was sent.
    async fn send(&self, batch_events: &mut usize) -> Result<bool> {
        let (buffer, n) = (self.buffer.clone(), *batch_events);
        let batch = tokio::task::spawn_blocking(move || buffer.peek(n, BATCH_BYTES)).await??;
        let Some(batch) = batch else {
            return Ok(false);
        };
        if !batch.events.is_empty() {
            let sent = self
                .gateway
                .load()
                .post::<Accepted>("/v1/events", &batch.events)
                .await;
            match sent {
                Ok(_) => *batch_events = BATCH_EVENTS,
                Err(e) => match refused_with(&e) {
                    Some(
                        StatusCode::BAD_REQUEST
                        | StatusCode::PAYLOAD_TOO_LARGE
                        | StatusCode::UNPROCESSABLE_ENTITY,
                    ) if batch.events.len() == 1 => {
                        tracing::error!("the backend refused an event; discarding it: {e:#}");
                        self.counters.dropped.fetch_add(1, Relaxed);
                    }
                    Some(
                        StatusCode::BAD_REQUEST
                        | StatusCode::PAYLOAD_TOO_LARGE
                        | StatusCode::UNPROCESSABLE_ENTITY,
                    ) => {
                        *batch_events = 1;
                        return Ok(true);
                    }
                    _ => return Err(e),
                },
            }
        }
        let buffer = self.buffer.clone();
        tokio::task::spawn_blocking(move || buffer.acknowledge(&batch)).await??;
        Ok(true)
    }
}

/// Exponential with jitter, so a fleet does not return in one wave.
fn backoff(failures: u32) -> Duration {
    let base = Duration::from_secs(1 << failures.min(9)).min(MAX_BACKOFF);
    let jitter = f64::from(u16::from_be_bytes(crypto::random())) / f64::from(u16::MAX);
    base.mul_f64(0.5 + jitter / 2.0)
}
