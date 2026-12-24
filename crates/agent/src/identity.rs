//! Who this device is: enrollment, client certificate, renewal.

use crate::{
    config::{Config, create_private_dir, write_private, write_public},
    gateway::Gateway,
};
use anyhow::{Context, Result};
use rcgen::{CertificateParams, KeyPair};
use saiph_core::{
    crypto,
    model::{CertResponse, CsrRequest, EnrollRequest, EnrollResponse},
};
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};
use time::{Duration, OffsetDateTime};

const RENEW_BEFORE: Duration = Duration::days(30);

#[derive(Serialize, Deserialize)]
struct DeviceFile {
    device_id: String,
    policy_public_key: String,
}

pub struct Identity {
    pub device_id: String,
    pub policy_public_key: Vec<u8>,
    pub client_cert: String,
    client_key: String,
    pub buffer_key: [u8; 32],
}

/// A key pair stays on the device; only the request to certify it leaves.
pub fn new_csr() -> Result<(KeyPair, String)> {
    let key = KeyPair::generate()?;
    let csr = CertificateParams::default()
        .serialize_request(&key)?
        .pem()?;
    Ok((key, csr))
}

pub fn hostname() -> String {
    #[cfg(unix)]
    let name = nix::unistd::gethostname()
        .ok()
        .map(|n| n.to_string_lossy().into_owned());
    #[cfg(windows)]
    let name = std::env::var("COMPUTERNAME").ok();
    name.unwrap_or_else(|| "unknown".into())
}

pub fn os_name() -> String {
    let pretty = fs::read_to_string("/etc/os-release").ok().and_then(|s| {
        s.lines()
            .find_map(|l| l.strip_prefix("PRETTY_NAME="))
            .map(|v| v.trim_matches('"').to_owned())
    });
    pretty.unwrap_or_else(|| std::env::consts::OS.to_owned())
}

/// Trades a one-time token for a certificate and the policy signing key.
/// Returns the device id.
pub async fn enroll(config: &Config, token: &str) -> Result<String> {
    let ca = fs::read_to_string(&config.gateway_ca)
        .with_context(|| format!("reading {}", config.gateway_ca.display()))?;
    let (key, client_csr_pem) = new_csr()?;
    let answer: EnrollResponse = Gateway::new(&config.gateway, &ca, None)?
        .post(
            "/v1/enroll",
            &EnrollRequest {
                token: token.to_owned(),
                hostname: hostname(),
                os: os_name(),
                agent_version: crate::VERSION.into(),
                client_csr_pem,
            },
        )
        .await
        .context("enrolling this device")?;

    let dir = &config.state_dir;
    create_private_dir(dir)?;
    // A buffer or policy from an earlier enrollment belongs to another device.
    for stale in [
        "buffer.db",
        "buffer.db-wal",
        "buffer.db-shm",
        "policy.json",
        "intercept.json",
    ] {
        let _ = fs::remove_file(dir.join(stale));
    }
    write_private(&dir.join("client.key"), key.serialize_pem().as_bytes())?;
    write_private(&dir.join("client.pem"), answer.client_cert_pem.as_bytes())?;
    write_private(&dir.join("buffer.key"), &crypto::random::<32>())?;
    write_public(
        &dir.join("interception-root.pem"),
        answer.interception_root_pem.as_bytes(),
    )?;
    let device = DeviceFile {
        device_id: answer.device_id.clone(),
        policy_public_key: answer.policy_public_key,
    };
    write_private(
        &dir.join("device.json"),
        &serde_json::to_vec_pretty(&device)?,
    )?;
    Ok(answer.device_id)
}

impl Identity {
    pub fn load(dir: &Path) -> Result<Self> {
        let read = |name: &str| {
            fs::read(dir.join(name))
                .with_context(|| format!("reading {name}; is this device enrolled?"))
        };
        let device: DeviceFile = serde_json::from_slice(&read("device.json")?)?;
        Ok(Self {
            device_id: device.device_id,
            policy_public_key: hex::decode(device.policy_public_key)?,
            client_cert: String::from_utf8(read("client.pem")?)?,
            client_key: String::from_utf8(read("client.key")?)?,
            buffer_key: read("buffer.key")?
                .try_into()
                .map_err(|_| anyhow::anyhow!("buffer.key has the wrong length"))?,
        })
    }

    pub fn gateway(&self, config: &Config) -> Result<Gateway> {
        let ca = fs::read_to_string(&config.gateway_ca)?;
        Gateway::new(
            &config.gateway,
            &ca,
            Some((&self.client_cert, &self.client_key)),
        )
    }

    pub fn needs_renewal(&self) -> bool {
        expires(&self.client_cert).is_ok_and(|at| at - OffsetDateTime::now_utc() < RENEW_BEFORE)
    }

    /// Gets a certificate for a fresh key, then replaces both on disk.
    pub async fn renew(&self, dir: &Path, gateway: &Gateway) -> Result<Self> {
        let (key, csr_pem) = new_csr()?;
        let answer: CertResponse = gateway.post("/v1/renew", &CsrRequest { csr_pem }).await?;
        write_private(&dir.join("client.key"), key.serialize_pem().as_bytes())?;
        write_private(&dir.join("client.pem"), answer.cert_pem.as_bytes())?;
        Self::load(dir)
    }
}

pub fn expires(cert_pem: &str) -> Result<OffsetDateTime> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes())?;
    let cert = pem.parse_x509()?;
    Ok(cert.validity().not_after.to_datetime())
}
