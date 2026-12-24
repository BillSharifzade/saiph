//! Policy pushed to agents, and the signature that protects it.

use crate::{
    catalog::Catalog,
    crypto::{Signer, verify},
};
use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ParseAt {
    /// Agents send edge-redacted bodies; the backend parses them.
    Backend,
    /// Agents parse too, so only the new turn leaves the device.
    Edge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WhenFull {
    DropOldest,
    StopCapturing,
}

/// Evidence that employees were told, required before capture can start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Disclosure {
    /// The acceptable-use or monitoring policy, for example `AUP-2026-04`.
    pub notice_reference: String,
    pub notice_url: Option<String>,
    pub effective_from: NaiveDate,
    /// The data protection impact assessment covering this deployment.
    pub dpia_reference: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Settings {
    pub capture_enabled: bool,
    pub disclosure: Option<Disclosure>,
    pub parse_at: ParseAt,
    /// Record usage, but not content, for accounts recognisably personal.
    pub exclude_personal_accounts: bool,
    pub max_body_bytes: usize,
    pub buffer_max_bytes: u64,
    pub when_full: WhenFull,
    pub heartbeat_secs: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            capture_enabled: false,
            disclosure: None,
            parse_at: ParseAt::Backend,
            exclude_personal_accounts: true,
            max_body_bytes: 4 * 1024 * 1024,
            buffer_max_bytes: 256 * 1024 * 1024,
            when_full: WhenFull::DropOldest,
            heartbeat_secs: 60,
        }
    }
}

impl Settings {
    /// Capture needs the switch on *and* a disclosure already in effect.
    pub fn may_capture(&self, today: NaiveDate) -> bool {
        self.capture_enabled
            && self
                .disclosure
                .as_ref()
                .is_some_and(|d| d.effective_from <= today)
    }

    pub fn validate(&self) -> Result<()> {
        if self.capture_enabled && self.disclosure.is_none() {
            bail!("capture cannot be enabled before a disclosure notice is recorded");
        }
        if let Some(d) = &self.disclosure
            && (d.notice_reference.trim().is_empty() || d.dpia_reference.trim().is_empty())
        {
            bail!("the disclosure needs both a notice reference and a DPIA reference");
        }
        if !(10..=3600).contains(&self.heartbeat_secs) {
            bail!("the heartbeat must be between 10 and 3600 seconds");
        }
        if !(64 * 1024..=64 * 1024 * 1024).contains(&self.max_body_bytes) {
            bail!("the body limit must be between 64 KiB and 64 MiB");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Policy {
    pub version: u64,
    pub issued_at: DateTime<Utc>,
    pub settings: Settings,
    pub catalog: Catalog,
}

/// The exact bytes that were signed, so no re-serialisation is needed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedPolicy {
    pub payload: String,
    pub signature: String,
}

impl SignedPolicy {
    pub fn sign(policy: &Policy, signer: &Signer) -> Self {
        let bytes = serde_json::to_vec(policy).expect("policy serialises");
        Self {
            signature: STANDARD.encode(signer.sign(&bytes)),
            payload: STANDARD.encode(bytes),
        }
    }

    /// Checks the signature before looking at anything inside.
    pub fn open(&self, public_key: &[u8]) -> Result<Policy> {
        let bytes = STANDARD.decode(&self.payload).context("policy payload")?;
        let signature = STANDARD.decode(&self.signature).context("signature")?;
        if !verify(public_key, &bytes, &signature) {
            bail!("the policy signature is not valid");
        }
        let policy: Policy = serde_json::from_slice(&bytes).context("policy body")?;
        policy.settings.validate()?;
        policy.catalog.validate()?;
        Ok(policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disclosure(date: &str) -> Disclosure {
        Disclosure {
            notice_reference: "AUP-1".into(),
            notice_url: None,
            effective_from: date.parse().unwrap(),
            dpia_reference: "DPIA-1".into(),
        }
    }

    #[test]
    fn capture_waits_for_the_disclosure() {
        let today = "2026-12-24".parse().unwrap();
        let mut s = Settings {
            capture_enabled: true,
            ..Default::default()
        };
        assert!(s.validate().is_err());
        assert!(!s.may_capture(today));
        s.disclosure = Some(disclosure("2027-01-01"));
        assert!(s.validate().is_ok());
        assert!(!s.may_capture(today));
        s.disclosure = Some(disclosure("2026-12-01"));
        assert!(s.may_capture(today));
    }

    #[test]
    fn policy_from_another_key_is_refused() {
        let ours = Signer::from_pkcs8(&Signer::generate_pkcs8()).unwrap();
        let other = Signer::from_pkcs8(&Signer::generate_pkcs8()).unwrap();
        let policy = Policy {
            version: 3,
            issued_at: Utc::now(),
            settings: Settings::default(),
            catalog: Catalog::builtin(),
        };
        let signed = SignedPolicy::sign(&policy, &ours);
        assert_eq!(signed.open(&ours.public_key()).unwrap(), policy);
        assert!(signed.open(&other.public_key()).is_err());
    }
}
