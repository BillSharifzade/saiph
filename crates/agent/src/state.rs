//! The policy in force, and the clients interception must leave alone.

use crate::intercept_ca::InterceptCa;
use arc_swap::ArcSwapOption;
use saiph_core::{catalog::CompiledCatalog, policy::Policy};
use std::{
    collections::{BTreeSet, HashMap},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::Notify;

/// Policy, catalog and certificate change together or not at all.
pub struct Active {
    pub policy: Policy,
    pub catalog: CompiledCatalog,
    pub ca: Option<InterceptCa>,
}

impl Active {
    pub fn capturing(&self) -> bool {
        let today = chrono::Local::now().date_naive();
        self.ca.is_some() && self.policy.settings.may_capture(today)
    }

    pub fn hosts(&self) -> BTreeSet<String> {
        self.catalog.host_patterns().map(str::to_owned).collect()
    }
}

#[derive(Default)]
pub struct State {
    pub active: ArcSwapOption<Active>,
    pub pins: Pins,
}

impl State {
    /// The current policy, if it allows intercepting this host right now.
    pub fn intercepting(&self, host: &str) -> Option<Arc<Active>> {
        self.active
            .load_full()
            .filter(|a| a.capturing() && a.catalog.intercepts(host))
    }
}

/// Stands for every client, for hosts whose answers the agent cannot relay.
pub const EVERYONE: u64 = 0;

/// Clients that refuse our certificate, usually because they pin the real
/// one. After a few refusals they are passed through, so the app works.
#[derive(Debug, Default)]
pub struct Pins {
    known: Mutex<HashMap<(String, u64), Pin>>,
    /// Woken whenever another client is passed through.
    changed: Notify,
}

#[derive(Debug, Default)]
struct Pin {
    refusals: u32,
    pass_until: Option<Instant>,
}

const REFUSALS: u32 = 2;
const PASS_FOR: Duration = Duration::from_secs(24 * 3600);
const MAX_PINS: usize = 4096;

impl Pins {
    fn with<T>(&self, f: impl FnOnce(&mut HashMap<(String, u64), Pin>) -> T) -> T {
        f(&mut self.known.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// `client` is a fingerprint, so one pinned app does not stop capture
    /// from other software using the same host. Programs built on the same
    /// TLS library look alike and are passed through together.
    pub fn pass(&self, host: &str, client: u64) -> bool {
        self.with(|pins| {
            [client, EVERYONE].into_iter().any(|client| {
                pins.get(&(host.to_owned(), client))
                    .and_then(|p| p.pass_until)
                    .is_some_and(|until| until > Instant::now())
            })
        })
    }

    /// Returns true when this refusal is the one that opens the bypass.
    pub fn refused(&self, host: &str, client: u64) -> bool {
        let enough = self.with(|pins| {
            if pins.len() >= MAX_PINS {
                pins.retain(|_, p| p.pass_until.is_some_and(|t| t > Instant::now()));
            }
            let pin = pins.entry((host.to_owned(), client)).or_default();
            pin.refusals += 1;
            pin.refusals >= REFUSALS
        });
        if enough {
            self.open(host, client);
        }
        enough
    }

    /// Passes this client through at once.
    pub fn open(&self, host: &str, client: u64) {
        self.with(|pins| {
            let pass_until = Some(Instant::now() + PASS_FOR);
            let pin = Pin {
                refusals: 0,
                pass_until,
            };
            pins.insert((host.to_owned(), client), pin);
        });
        self.changed.notify_waiters();
    }

    /// Resolves once this client is passed through.
    pub async fn opened(&self, host: &str, client: u64) {
        loop {
            let changed = self.changed.notified();
            if self.pass(host, client) {
                return;
            }
            changed.await;
        }
    }

    /// Forgets earlier refusals. A connection made just before the client was
    /// passed through does not end that.
    pub fn accepted(&self, host: &str, client: u64) {
        self.with(|pins| {
            let key = (host.to_owned(), client);
            if pins.get(&key).is_some_and(|p| p.pass_until.is_none()) {
                pins.remove(&key);
            }
        });
    }

    pub fn hosts(&self) -> Vec<String> {
        let now = Instant::now();
        let hosts: BTreeSet<String> = self.with(|pins| {
            pins.iter()
                .filter(|(_, p)| p.pass_until.is_some_and(|t| t > now))
                .map(|((host, _), _)| host.clone())
                .collect()
        });
        hosts.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pinning_client_is_passed_through_without_affecting_others() {
        let pins = Pins::default();
        assert!(!pins.refused("claude.ai", 1));
        assert!(!pins.pass("claude.ai", 1));
        assert!(pins.refused("claude.ai", 1));
        assert!(pins.pass("claude.ai", 1));
        assert!(!pins.pass("claude.ai", 2));
        assert_eq!(pins.hosts(), ["claude.ai"]);
    }

    #[test]
    fn one_success_clears_earlier_refusals() {
        let pins = Pins::default();
        pins.refused("claude.ai", 1);
        pins.accepted("claude.ai", 1);
        assert!(!pins.refused("claude.ai", 1));
        pins.open("claude.ai", 1);
        pins.accepted("claude.ai", 1);
        assert!(pins.pass("claude.ai", 1));
    }
}
