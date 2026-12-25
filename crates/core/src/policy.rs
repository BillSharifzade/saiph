//! Policy pushed to agents, and the signature that protects it.

use crate::{
    catalog::Catalog,
    crypto::{Signer, sha256_hex, verify},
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

/// Changes start with a few devices. Each group includes the ones before it.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Group {
    Pilot,
    Early,
    #[default]
    Everyone,
}

impl Group {
    pub const ALL: [Self; 3] = [Self::Pilot, Self::Early, Self::Everyone];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pilot => "pilot",
            Self::Early => "early",
            Self::Everyone => "everyone",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|g| g.as_str() == s)
    }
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
    /// Stop a message with a password or key in it before it is sent.
    #[serde(default)]
    pub block_secrets: bool,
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
            block_secrets: false,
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
    /// Which devices this copy is for: the same version may differ by group.
    #[serde(default)]
    pub group: Group,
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

/// An agent program that devices may install by themselves: an archive with
/// the installer, vouched for by the key that also signs policies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    /// Names exactly these files. Two builds of one version differ in it.
    pub id: String,
    pub version: String,
    /// `linux` or `windows`.
    pub platform: String,
    /// Of the archive.
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRelease {
    pub release: Release,
    pub signature: String,
}

impl Release {
    /// Starts with a purpose, so that no other signature can stand in for it.
    fn message(&self) -> Vec<u8> {
        let fields = (
            "saiph agent release",
            &self.id,
            &self.version,
            &self.platform,
            &self.sha256,
            self.size,
        );
        serde_json::to_vec(&fields).expect("strings serialise")
    }

    pub fn sign(self, signer: &Signer) -> SignedRelease {
        SignedRelease {
            signature: STANDARD.encode(signer.sign(&self.message())),
            release: self,
        }
    }

    /// For comparing versions: `1.10.0` comes after `1.9.2`.
    pub fn order(version: &str) -> [u64; 3] {
        let mut parts = version
            .split(['.', '-', '+'])
            .map(|p| p.parse().unwrap_or_default());
        std::array::from_fn(|_| parts.next().unwrap_or_default())
    }
}

impl SignedRelease {
    /// Checks the signature, and that `archive` is what was signed.
    pub fn open(&self, public_key: &[u8], archive: &[u8]) -> Result<&Release> {
        let signature = STANDARD.decode(&self.signature).context("signature")?;
        if !verify(public_key, &self.release.message(), &signature) {
            bail!("the signature of the update is not valid");
        }
        if self.release.size != archive.len() as u64 || self.release.sha256 != sha256_hex(archive) {
            bail!("the update is damaged");
        }
        Ok(&self.release)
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
            group: Group::Everyone,
            settings: Settings::default(),
            catalog: Catalog::builtin(),
        };
        let signed = SignedPolicy::sign(&policy, &ours);
        assert_eq!(signed.open(&ours.public_key()).unwrap(), policy);
        assert!(signed.open(&other.public_key()).is_err());
    }

    #[test]
    fn a_policy_from_before_groups_and_blocking_still_opens() {
        let mut old = serde_json::to_value(Policy {
            version: 1,
            issued_at: Utc::now(),
            group: Group::Pilot,
            settings: Settings::default(),
            catalog: Catalog::builtin(),
        })
        .unwrap();
        old.as_object_mut().unwrap().remove("group");
        old["settings"]
            .as_object_mut()
            .unwrap()
            .remove("block_secrets");
        let read: Policy = serde_json::from_value(old).unwrap();
        assert_eq!(read.group, Group::Everyone);
        assert!(!read.settings.block_secrets);
    }

    #[test]
    fn an_update_is_taken_only_as_signed() {
        let signer = Signer::from_pkcs8(&Signer::generate_pkcs8()).unwrap();
        let release = |version: &str| Release {
            id: "0a1b".into(),
            version: version.into(),
            platform: "linux".into(),
            sha256: sha256_hex(b"archive"),
            size: 7,
        };
        let key = signer.public_key();
        let signed = release("1.2.0").sign(&signer);
        assert_eq!(signed.open(&key, b"archive").unwrap(), &release("1.2.0"));
        assert!(signed.open(&key, b"another").is_err());
        let forged = SignedRelease {
            release: release("9.0.0"),
            ..signed
        };
        assert!(forged.open(&key, b"archive").is_err());
        assert!(Release::order("1.10.0") > Release::order("1.9.2"));
        assert!(Group::Pilot < Group::Everyone);
    }
}
