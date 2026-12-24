//! Thin wrappers over `aws-lc-rs`: authenticated encryption, signing, hashing.

use anyhow::{Result, anyhow};
use aws_lc_rs::{
    aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey},
    digest, hmac,
    rand::{SecureRandom, SystemRandom},
    signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey},
};

const NONCE_LEN: usize = 12;

pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    SystemRandom::new()
        .fill(&mut out)
        .expect("the operating system random generator failed");
    out
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = digest::digest(&digest::SHA256, data);
    digest.as_ref().try_into().expect("SHA-256 is 32 bytes")
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(digest::digest(&digest::SHA256, data))
}

pub fn hmac_hex(key: &[u8], data: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    hex::encode(hmac::sign(&key, data))
}

/// Encrypts blobs at rest. Output layout is `nonce || ciphertext || tag`.
pub struct SealKey(LessSafeKey);

impl SealKey {
    pub fn new(key: &[u8; 32]) -> Self {
        let key = UnboundKey::new(&CHACHA20_POLY1305, key).expect("key length is fixed");
        Self(LessSafeKey::new(key))
    }

    /// `context` is authenticated but not stored: a blob sealed for one
    /// purpose or row cannot be opened as another.
    pub fn seal(&self, context: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let nonce = random::<NONCE_LEN>();
        let mut body = plaintext.to_vec();
        self.0
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(context),
                &mut body,
            )
            .expect("sealing only fails above the cipher's 256 GiB limit");
        let mut out = nonce.to_vec();
        out.append(&mut body);
        out
    }

    pub fn open(&self, context: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
        let (nonce, body) = sealed
            .split_at_checked(NONCE_LEN)
            .ok_or_else(|| anyhow!("sealed blob is too short"))?;
        let mut body = body.to_vec();
        let nonce = Nonce::try_assume_unique_for_key(nonce).expect("length checked above");
        let plain = self
            .0
            .open_in_place(nonce, Aad::from(context), &mut body)
            .map_err(|_| anyhow!("sealed blob failed authentication"))?;
        Ok(plain.to_vec())
    }
}

pub struct Signer(Ed25519KeyPair);

impl Signer {
    /// Returns a fresh key as PKCS#8 bytes, to be written to protected storage.
    pub fn generate_pkcs8() -> Vec<u8> {
        Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .expect("the operating system random generator failed")
            .as_ref()
            .to_vec()
    }

    pub fn from_pkcs8(der: &[u8]) -> Result<Self> {
        Ed25519KeyPair::from_pkcs8(der)
            .map(Self)
            .map_err(|e| anyhow!("invalid signing key: {e}"))
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.0.public_key().as_ref().to_vec()
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.0.sign(message).as_ref().to_vec()
    }
}

pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(message, signature)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_blobs_are_bound_to_their_context() {
        let key = SealKey::new(&random());
        let sealed = key.seal(b"row:1", b"prompt text");
        assert_eq!(key.open(b"row:1", &sealed).unwrap(), b"prompt text");
        assert!(key.open(b"row:2", &sealed).is_err());
        assert!(key.open(b"row:1", &sealed[..5]).is_err());
        assert!(SealKey::new(&random()).open(b"row:1", &sealed).is_err());
    }

    #[test]
    fn signatures_reject_changed_messages() {
        let signer = Signer::from_pkcs8(&Signer::generate_pkcs8()).unwrap();
        let sig = signer.sign(b"policy v1");
        assert!(verify(&signer.public_key(), b"policy v1", &sig));
        assert!(!verify(&signer.public_key(), b"policy v2", &sig));
    }
}
