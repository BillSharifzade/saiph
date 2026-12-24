//! Every private key the backend holds, and what it signs with them.

use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    NameConstraints,
};
use saiph_core::crypto::{SealKey, Signer, hmac_hex, random, sha256, sha256_hex};
use std::{fs, io::Write, path::Path};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use x509_parser::pem::parse_x509_pem;

const GATEWAY_LIFETIME: Duration = Duration::days(1825);
const CLIENT_LIFETIME: Duration = Duration::days(180);
const INTERCEPTION_LIFETIME: Duration = Duration::days(30);

pub struct Keys {
    pub gateway_ca_pem: String,
    pub gateway_cert_pem: String,
    pub gateway_key_pem: String,
    pub interception_root_pem: String,
    gateway_ca: Issuer<'static, KeyPair>,
    interception_root: Issuer<'static, KeyPair>,
    pub policy: Signer,
    pub content: SealKey,
    pub queue: SealKey,
    pseudonym: Vec<u8>,
    pub audit: Vec<u8>,
}

fn subject(params: &mut CertificateParams, name: &str) {
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::OrganizationName, "Saiph");
    params.distinguished_name.push(DnType::CommonName, name);
}

fn valid_for(params: &mut CertificateParams, lifetime: Duration) {
    let now = OffsetDateTime::now_utc();
    // Tolerates clocks that run a little behind.
    params.not_before = now - Duration::hours(1);
    params.not_after = now + lifetime;
}

fn root(name: &str) -> Result<(String, KeyPair)> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::default();
    subject(&mut params, name);
    valid_for(&mut params, Duration::days(3650));
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    Ok((params.self_signed(&key)?.pem(), key))
}

pub fn missing(dir: &Path) -> bool {
    fs::read_dir(dir).map_or(true, |mut d| d.next().is_none())
}

/// Creates a full set of keys. Refuses to touch a directory that has any.
pub fn generate(dir: &Path) -> Result<()> {
    if !missing(dir) {
        bail!("{} is not empty; keys are never overwritten", dir.display());
    }
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    let write = |name: &str, data: &[u8]| -> Result<()> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options
            .open(dir.join(name))?
            .write_all(data)
            .with_context(|| format!("writing {name}"))
    };

    let (ca_pem, ca_key) = root("Saiph device CA")?;
    write("gateway-ca.pem", ca_pem.as_bytes())?;
    write("gateway-ca.key", ca_key.serialize_pem().as_bytes())?;
    write(
        "gateway.key",
        KeyPair::generate()?.serialize_pem().as_bytes(),
    )?;

    let (root_pem, root_key) = root("Saiph AI service inspection root")?;
    write("interception-root.pem", root_pem.as_bytes())?;
    write("interception-root.key", root_key.serialize_pem().as_bytes())?;

    write("policy.key", &Signer::generate_pkcs8())?;
    for name in ["content.key", "queue.key", "pseudonym.key", "audit.key"] {
        write(name, &random::<32>())?;
    }
    Ok(())
}

impl Keys {
    /// What `curl --pinnedpubkey` needs to recognise the gateway, whose
    /// certificate no computer trusts before the agent is installed.
    pub fn gateway_pin(&self) -> Result<String> {
        let (_, pem) = parse_x509_pem(self.gateway_cert_pem.as_bytes())?;
        let certificate = pem.parse_x509()?;
        let digest = sha256(certificate.public_key().raw);
        Ok(format!("sha256//{}", STANDARD.encode(digest)))
    }

    /// `gateway_names` go into a fresh certificate for the same key, so it
    /// follows the configuration and does not run out between restarts.
    pub fn load(dir: &Path, gateway_names: &[String]) -> Result<Self> {
        let read = |name: &str| {
            fs::read(dir.join(name))
                .with_context(|| format!("reading {name} in {}; run `init` first", dir.display()))
        };
        let pem = |name: &str| -> Result<String> { Ok(String::from_utf8(read(name)?)?) };
        let seal = |name: &str| -> Result<SealKey> {
            let key: [u8; 32] = read(name)?
                .try_into()
                .map_err(|_| anyhow!("{name} has the wrong length"))?;
            Ok(SealKey::new(&key))
        };
        let issuer = |name: &str| -> Result<Issuer<'static, KeyPair>> {
            let key = KeyPair::from_pem(&pem(&format!("{name}.key"))?)?;
            Ok(Issuer::from_ca_cert_pem(
                &pem(&format!("{name}.pem"))?,
                key,
            )?)
        };
        let gateway_ca = issuer("gateway-ca")?;
        let gateway_key_pem = pem("gateway.key")?;
        let mut params = CertificateParams::new(gateway_names.to_vec())
            .context("`gateway_names` has something that is not a host name")?;
        subject(&mut params, "Saiph gateway");
        valid_for(&mut params, GATEWAY_LIFETIME);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let gateway = params.signed_by(&KeyPair::from_pem(&gateway_key_pem)?, &gateway_ca)?;
        Ok(Self {
            gateway_ca_pem: pem("gateway-ca.pem")?,
            gateway_cert_pem: gateway.pem(),
            gateway_key_pem,
            interception_root_pem: pem("interception-root.pem")?,
            gateway_ca,
            interception_root: issuer("interception-root")?,
            policy: Signer::from_pkcs8(&read("policy.key")?)?,
            content: seal("content.key")?,
            queue: seal("queue.key")?,
            pseudonym: read("pseudonym.key")?,
            audit: read("audit.key")?,
        })
    }

    /// Stable for one person, and meaningless without the key.
    pub fn pseudonym(&self, person: Uuid) -> String {
        format!("u_{}", &hmac_hex(&self.pseudonym, person.as_bytes())[..10])
    }

    /// Certifies a device. Returns the certificate and its fingerprint.
    pub fn sign_client(&self, csr_pem: &str, device_id: &str) -> Result<(String, String)> {
        let mut csr = parse_csr(csr_pem)?;
        subject(&mut csr.params, device_id);
        valid_for(&mut csr.params, CLIENT_LIFETIME);
        csr.params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        csr.params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cert = csr.signed_by(&self.gateway_ca)?;
        Ok((cert.pem(), sha256_hex(cert.der())))
    }

    /// Lets one device decrypt the catalog's hosts and, through the critical
    /// name constraint, no others.
    pub fn sign_interception(
        &self,
        csr_pem: &str,
        device_id: &str,
        hosts: impl Iterator<Item = String>,
    ) -> Result<String> {
        let permitted: Vec<GeneralSubtree> = hosts
            // A DNS constraint covers the name and everything below it.
            .map(|h| GeneralSubtree::DnsName(h.trim_start_matches("*.").to_owned()))
            .collect();
        if permitted.is_empty() {
            // An empty list would mean "no constraint", the exact opposite.
            bail!("the catalog has no hosts to intercept");
        }
        let mut csr = parse_csr(csr_pem)?;
        subject(
            &mut csr.params,
            &format!("Saiph AI service inspection, {device_id}"),
        );
        valid_for(&mut csr.params, INTERCEPTION_LIFETIME);
        csr.params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        csr.params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        csr.params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        csr.params.name_constraints = Some(NameConstraints {
            permitted_subtrees: permitted,
            excluded_subtrees: vec![],
        });
        Ok(csr.signed_by(&self.interception_root)?.pem())
    }
}

/// Keeps the public key only; whatever else a device asked for is discarded.
fn parse_csr(pem: &str) -> Result<CertificateSigningRequestParams> {
    let mut csr = CertificateSigningRequestParams::from_pem(pem)
        .map_err(|e| anyhow!("unusable certificate request: {e}"))?;
    csr.params = CertificateParams::default();
    csr.params.use_authority_key_identifier_extension = true;
    Ok(csr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> (std::path::PathBuf, Keys) {
        let dir = std::env::temp_dir().join(format!("saiph-keys-{}", Uuid::now_v7()));
        generate(&dir).unwrap();
        let keys = Keys::load(&dir, &["localhost".into()]).unwrap();
        (dir, keys)
    }

    #[test]
    fn devices_get_only_the_powers_they_need() {
        let (dir, keys) = keys();
        assert!(generate(&dir).is_err(), "existing keys are kept");
        fs::remove_dir_all(dir).unwrap();

        // The device asks to be a certificate authority for another name.
        let key = KeyPair::generate().unwrap();
        let mut ask = CertificateParams::new(vec!["bank.example".into()]).unwrap();
        subject(&mut ask, "someone else");
        let csr = ask.serialize_request(&key).unwrap().pem().unwrap();

        let (pem, _) = keys.sign_client(&csr, "dv_1").unwrap();
        let (_, pem) = parse_x509_pem(pem.as_bytes()).unwrap();
        let cert = pem.parse_x509().unwrap();
        assert!(!cert.is_ca());
        assert!(cert.subject_alternative_name().unwrap().is_none());
        assert!(cert.subject().to_string().contains("dv_1"));

        let hosts = ["claude.ai".to_owned(), "*.example-ai.com".to_owned()];
        let pem = keys
            .sign_interception(&csr, "dv_1", hosts.into_iter())
            .unwrap();
        let (_, pem) = parse_x509_pem(pem.as_bytes()).unwrap();
        let cert = pem.parse_x509().unwrap();
        let limits = cert.name_constraints().unwrap().unwrap();
        assert!(limits.critical);
        let names: Vec<_> = limits
            .value
            .permitted_subtrees
            .as_ref()
            .unwrap()
            .iter()
            .map(|s| s.base.to_string())
            .collect();
        assert_eq!(names.len(), 2, "{names:?}");
        assert!(
            keys.sign_interception(&csr, "dv_1", std::iter::empty())
                .is_err()
        );
    }
}
