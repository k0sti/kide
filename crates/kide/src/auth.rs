//! The Nostr-key challenges of §4.2: a client proves it holds a key by a
//! BIP-340 signature over the server's name and the server's challenge, and,
//! where the transport does not authenticate the server, so does the server
//! over the client's.

use crate::error::{Result, invalid};
use crate::hash::{Hash, h};
use k256::schnorr::{Signature, SigningKey, VerifyingKey};

/// An x-only public key (BIP-340), as Nostr uses.
pub type PeerKey = [u8; 32];

/// A Nostr secret key, which answers challenges.
pub struct Secret(SigningKey);

impl Secret {
    /// `Invalid` unless `bytes` is a valid secp256k1 secret key.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Secret> {
        match SigningKey::from_slice(bytes) {
            Ok(k) => Ok(Secret(k)),
            Err(_) => invalid("not a secp256k1 secret key"),
        }
    }

    /// The secret's bytes, for a device that keeps its key.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes().into()
    }

    pub fn public(&self) -> PeerKey {
        self.0.verifying_key().to_bytes().into()
    }

    /// The signature that answers `challenge` from the server `name`.
    pub fn answer(&self, name: &str, challenge: &[u8; 32]) -> Result<[u8; 64]> {
        self.sign(&digest(name, challenge)?)
    }

    /// The signature by which the server `name` answers a client's
    /// `challenge`; never valid as a client's answer.
    pub fn prove(&self, name: &str, challenge: &[u8; 32]) -> Result<[u8; 64]> {
        self.sign(&message(SERVER, name, challenge)?)
    }

    /// The signature over a Nostr event's id, as of a snapshot (§5.10).
    pub fn sign_id(&self, id: &Hash) -> Result<[u8; 64]> {
        self.sign(id)
    }

    fn sign(&self, d: &Hash) -> Result<[u8; 64]> {
        // Zero auxiliary randomness is allowed by BIP-340: the nonce still
        // depends on the secret key and the message.
        match self.0.sign_raw(&d.0, &[0; 32]) {
            Ok(s) => Ok(s.to_bytes()),
            Err(_) => invalid("signing failed"),
        }
    }
}

const CLIENT: &[u8] = b"kide auth\0";
const SERVER: &[u8] = b"kide serve\0";

/// What a client signs: H("kide auth" ‖ 0 ‖ name ‖ 0 ‖ challenge). A name
/// holding a NUL byte is `Invalid`.
pub fn digest(name: &str, challenge: &[u8; 32]) -> Result<Hash> {
    message(CLIENT, name, challenge)
}

fn message(role: &[u8], name: &str, challenge: &[u8; 32]) -> Result<Hash> {
    if name.as_bytes().contains(&0) {
        return invalid("a server name with a NUL byte");
    }
    let mut m = role.to_vec();
    m.extend(name.as_bytes());
    m.push(0);
    m.extend(challenge);
    Ok(h(&m))
}

/// Whether `sig` by `key` answers `challenge` from the server `name`.
pub fn verify(key: &PeerKey, name: &str, challenge: &[u8; 32], sig: &[u8; 64]) -> bool {
    signed(CLIENT, key, name, challenge, sig)
}

/// Whether `sig` by `key` proves the server `name` to `challenge`.
pub fn verify_server(key: &PeerKey, name: &str, challenge: &[u8; 32], sig: &[u8; 64]) -> bool {
    signed(SERVER, key, name, challenge, sig)
}

fn signed(role: &[u8], key: &PeerKey, name: &str, challenge: &[u8; 32], sig: &[u8; 64]) -> bool {
    let (Ok(d), Ok(k), Ok(s)) = (
        message(role, name, challenge),
        VerifyingKey::from_slice(key),
        Signature::try_from(&sig[..]),
    ) else {
        return false;
    };
    k.verify_raw(&d.0, &s).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(i: u8) -> Secret {
        Secret::from_bytes(&h(&[i]).0).unwrap()
    }

    #[test]
    fn a_secret_survives_its_bytes() {
        let s = secret(3);
        let back = Secret::from_bytes(&s.to_bytes()).unwrap();
        assert_eq!(back.public(), s.public());
    }

    #[test]
    fn an_answer_verifies_only_for_its_key_name_and_challenge() {
        let (s, c) = (secret(1), [7; 32]);
        let sig = s.answer("edge.example", &c).unwrap();
        assert!(verify(&s.public(), "edge.example", &c, &sig));
        assert!(
            !verify(&secret(2).public(), "edge.example", &c, &sig),
            "key"
        );
        assert!(!verify(&s.public(), "other.example", &c, &sig), "name");
        assert!(
            !verify(&s.public(), "edge.example", &[8; 32], &sig),
            "challenge"
        );
        let mut bent = sig;
        bent[10] ^= 1;
        assert!(!verify(&s.public(), "edge.example", &c, &bent), "signature");
        assert!(!verify(&[0; 32], "edge.example", &c, &sig), "not a key");
    }

    #[test]
    fn a_server_proof_and_a_client_answer_never_stand_for_each_other() {
        let (s, c) = (secret(1), [7; 32]);
        let (answer, proof) = (s.answer("a", &c).unwrap(), s.prove("a", &c).unwrap());
        assert!(verify_server(&s.public(), "a", &c, &proof));
        assert!(!verify_server(&s.public(), "b", &c, &proof), "name");
        assert!(!verify_server(&s.public(), "a", &c, &answer));
        assert!(!verify(&s.public(), "a", &c, &proof));
    }

    #[test]
    fn answers_are_deterministic_and_names_are_checked() {
        let s = secret(3);
        let c = [1; 32];
        assert_eq!(s.answer("a", &c).unwrap(), s.answer("a", &c).unwrap());
        assert!(s.answer("a\0b", &c).is_err());
        assert!(Secret::from_bytes(&[0; 32]).is_err(), "zero is no key");
        assert!(Secret::from_bytes(&[0xff; 32]).is_err(), "beyond the order");
    }

    /// BIP-340 test vector 0: secret key 3, zero auxiliary randomness,
    /// the all-zero message.
    #[test]
    fn bip340_vector_0() {
        let mut sk = [0; 32];
        sk[31] = 3;
        let k = SigningKey::from_slice(&sk).unwrap();
        let sig = k.sign_raw(&[0; 32], &[0; 32]).unwrap().to_bytes();
        let want = "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215\
                    25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0";
        assert_eq!(crate::hash::to_hex(&sig), want);
    }
}
