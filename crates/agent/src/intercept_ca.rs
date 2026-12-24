//! Mints certificates for intercepted hosts.
//!
//! The device never holds the corporate root key. It has a short-lived
//! intermediate, issued by the backend for a key generated here and
//! name-constrained to the catalog's hosts: stolen, it can impersonate those
//! AI services to this company's devices for a few weeks, and nothing else.

use crate::identity::{expires, new_csr};
use anyhow::{Context, Result};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, pem::PemObject},
};
use saiph_core::model::{CertResponse, CsrRequest};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, HashMap},
    fs,
    path::Path,
    sync::{Arc, Mutex},
};
use time::{Duration, OffsetDateTime};

const RENEW_BEFORE: Duration = Duration::days(7);
const LEAF_LIFETIME: Duration = Duration::days(2);

#[derive(Serialize, Deserialize)]
struct Stored {
    key_pem: String,
    cert_pem: String,
    hosts: BTreeSet<String>,
}

pub struct InterceptCa {
    issuer: Issuer<'static, KeyPair>,
    chain: CertificateDer<'static>,
    expires: OffsetDateTime,
    hosts: BTreeSet<String>,
    leaf_key: KeyPair,
    leaves: Mutex<HashMap<String, (OffsetDateTime, Arc<ServerConfig>)>>,
}

impl InterceptCa {
    pub fn load(dir: &Path) -> Result<Self> {
        let stored = fs::read(dir.join("intercept.json")).context("no interception certificate")?;
        Self::from_stored(serde_json::from_slice(&stored)?)
    }

    fn from_stored(stored: Stored) -> Result<Self> {
        let key = KeyPair::from_pem(&stored.key_pem)?;
        Ok(Self {
            expires: expires(&stored.cert_pem)?,
            chain: CertificateDer::from_pem_slice(stored.cert_pem.as_bytes())?,
            issuer: Issuer::from_ca_cert_pem(&stored.cert_pem, key)?,
            hosts: stored.hosts,
            leaf_key: KeyPair::generate()?,
            leaves: Mutex::default(),
        })
    }

    /// Asks the backend for an intermediate covering `hosts`.
    pub async fn request(
        dir: &Path,
        gateway: &crate::gateway::Gateway,
        hosts: BTreeSet<String>,
    ) -> Result<Self> {
        let (key, csr_pem) = new_csr()?;
        let answer: CertResponse = gateway
            .post("/v1/interception-ca", &CsrRequest { csr_pem })
            .await
            .context("requesting an interception certificate")?;
        let stored = Stored {
            key_pem: key.serialize_pem(),
            cert_pem: answer.cert_pem,
            hosts,
        };
        crate::config::write_private(&dir.join("intercept.json"), &serde_json::to_vec(&stored)?)?;
        Self::from_stored(stored)
    }

    /// Whether clients would accept what this CA signs for exactly these hosts.
    pub fn serves(&self, hosts: &BTreeSet<String>) -> bool {
        self.hosts == *hosts && self.expires - OffsetDateTime::now_utc() > RENEW_BEFORE
    }

    pub fn server_config(&self, host: &str) -> Result<Arc<ServerConfig>> {
        let now = OffsetDateTime::now_utc();
        let mut leaves = self.leaves.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((made, config)) = leaves.get(host)
            && now - *made < LEAF_LIFETIME / 2
        {
            return Ok(config.clone());
        }
        let mut params = CertificateParams::new(vec![host.to_owned()])?;
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, host);
        params.not_before = now - Duration::hours(1);
        params.not_after = (now + LEAF_LIFETIME).min(self.expires);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let leaf = params.signed_by(&self.leaf_key, &self.issuer)?;

        let mut config = crate::tls::server()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone(), self.chain.clone()],
                PrivateKeyDer::from(PrivatePkcs8KeyDer::from(self.leaf_key.serialize_der())),
            )?;
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let config = Arc::new(config);
        leaves.insert(host.to_owned(), (now, config.clone()));
        Ok(config)
    }
}
