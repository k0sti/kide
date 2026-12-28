//! Host signing callback and BIP-340 Schnorr verification.

use crate::error::{Result, invalid};
use k256::schnorr::{Signature, SigningKey, VerifyingKey};
use kide::auth::PeerKey;
use kide::hash::{Hash, h};

/// Host signing callback : private keys stay with the host.
pub trait Signer: Send + Sync {
    /// The key that signs.
    fn public_key(&self) -> PeerKey;
    /// The person it signs for: itself, or the owner of a listed device.
    fn person(&self) -> PeerKey {
        self.public_key()
    }
    fn sign(&self, digest: &Hash) -> Result<[u8; 64]>;
}

/// In-memory BIP-340 signer backed by a 32-byte secp256k1 secret key.
pub struct KeySigner(SigningKey);

impl KeySigner {
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self> {
        SigningKey::from_slice(bytes)
            .map(Self)
            .map_err(|_| crate::error::Error::Invalid("not a secp256k1 secret key".into()))
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes().into()
    }
}

impl Signer for KeySigner {
    fn public_key(&self) -> PeerKey {
        self.0.verifying_key().to_bytes().into()
    }

    fn sign(&self, digest: &Hash) -> Result<[u8; 64]> {
        // Zero auxiliary randomness is valid in BIP-340 and keeps tests deterministic.
        self.0
            .sign_raw(&digest.0, &[0; 32])
            .map(|s| s.to_bytes())
            .map_err(|_| crate::error::Error::Invalid("signing failed".into()))
    }
}

/// A listed device's key, signing for its person.
pub struct DeviceSigner {
    pub key: KeySigner,
    pub person: PeerKey,
}

impl Signer for DeviceSigner {
    fn public_key(&self) -> PeerKey {
        self.key.public_key()
    }

    fn person(&self) -> PeerKey {
        self.person
    }

    fn sign(&self, digest: &Hash) -> Result<[u8; 64]> {
        self.key.sign(digest)
    }
}

/// The device `signer` signs with, if it is not the person's own key.
pub(crate) fn device_of(signer: &dyn Signer) -> Option<PeerKey> {
    Some(signer.public_key()).filter(|k| *k != signer.person())
}

/// Domain-separated SHA-256 digest: `H("kide-space " || kind || " v3\0" || body)`.
pub fn domain_digest(kind: &str, body: &[u8]) -> Result<Hash> {
    if kind.is_empty() || kind.as_bytes().contains(&0) {
        return invalid("invalid signature domain kind");
    }
    let mut buf = Vec::with_capacity(15 + kind.len() + body.len());
    buf.extend_from_slice(b"kide-space ");
    buf.extend_from_slice(kind.as_bytes());
    buf.extend_from_slice(b" v3\0");
    buf.extend_from_slice(body);
    Ok(h(&buf))
}

/// Verifies a BIP-340 Schnorr signature over `digest` for `key`.
pub fn verify_sig(key: &PeerKey, digest: &Hash, sig: &[u8; 64]) -> bool {
    let (Ok(vk), Ok(s)) = (VerifyingKey::from_slice(key), Signature::try_from(&sig[..])) else {
        return false;
    };
    vk.verify_raw(&digest.0, &s).is_ok()
}
