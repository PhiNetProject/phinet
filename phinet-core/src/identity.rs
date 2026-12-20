// phinet-core/src/identity.rs
//! # Relay identity
//!
//! A node's identity is an Ed25519 key, and its node id is a hash of that
//! key's public half. Anything that names a node id can therefore be checked:
//! the holder of the key can sign, nobody else can.
//!
//! This replaces the `PhiCert`-derived node id. A `PhiCert` is public
//! arithmetic (n, φ, J) with no secret in it, so anyone who had seen a
//! relay's cert could present it and claim that relay's node id. The cert
//! still travels in the handshake, as the input to the admission
//! proof-of-work, but it no longer names anyone.
//!
//! ## Link authentication
//!
//! The link key comes from an X25519 exchange of fresh ephemerals, which on
//! its own authenticates nobody. Each side therefore signs a transcript of
//! that exchange with its identity key: both ephemerals (so the signature is
//! good for this connection only, and an attacker in the middle, who must
//! use ephemerals of its own on each side, can't reuse it), its X25519
//! static key (binding the ntor key clients will use to the identity), its
//! listening port, and which side it is. Tor does the same with an Ed25519
//! identity, a signing key and an AUTHENTICATE cell over the TLS transcript
//! (tor-spec section 4, cert-spec).

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

/// Domain separation for the node-id hash.
const NODE_ID_TAG: &[u8] = b"phinet-node-id-v3";
/// Domain separation for the link-authentication transcript.
const LINK_AUTH_TAG: &[u8] = b"phinet-link-auth-v1";

/// Which end of a link a signature is from. Part of the transcript so a
/// responder's signature can't be reflected back as an initiator's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role { Initiator, Responder }

/// A node id: SHA-256 over a tag and the Ed25519 identity public key.
pub fn node_id(identity_pub: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(NODE_ID_TAG);
    h.update(identity_pub);
    h.finalize().into()
}

/// The bytes a side signs to authenticate a link.
pub fn link_transcript(
    role: Role,
    initiator_ephem: &[u8; 32],
    responder_ephem: &[u8; 32],
    static_pub: &[u8; 32],
    listen_port: u16,
) -> Vec<u8> {
    let mut t = Vec::with_capacity(LINK_AUTH_TAG.len() + 1 + 32 * 3 + 2);
    t.extend_from_slice(LINK_AUTH_TAG);
    t.push(match role { Role::Initiator => b'I', Role::Responder => b'R' });
    t.extend_from_slice(initiator_ephem);
    t.extend_from_slice(responder_ephem);
    t.extend_from_slice(static_pub);
    t.extend_from_slice(&listen_port.to_be_bytes());
    t
}

/// Sign a link transcript.
pub fn sign_link(identity: &SigningKey, transcript: &[u8]) -> [u8; 64] {
    identity.sign(transcript).to_bytes()
}

/// Check a peer's link signature. On success returns the peer's node id,
/// derived from the key that signed.
pub fn verify_link(
    identity_pub_hex: &str,
    sig_hex: &str,
    transcript: &[u8],
) -> Option<[u8; 32]> {
    let pk: [u8; 32] = hex::decode(identity_pub_hex).ok()?.try_into().ok()?;
    let sig: [u8; 64] = hex::decode(sig_hex).ok()?.try_into().ok()?;
    let vk = VerifyingKey::from_bytes(&pk).ok()?;
    vk.verify(transcript, &Signature::from_bytes(&sig)).ok()?;
    Some(node_id(&pk))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn a_signature_names_the_signer_and_only_this_connection() {
        let k = SigningKey::generate(&mut OsRng);
        let pk = k.verifying_key().to_bytes();
        let t = link_transcript(Role::Responder, &[1; 32], &[2; 32], &[3; 32], 7700);
        let sig = sign_link(&k, &t);
        assert_eq!(verify_link(&hex::encode(pk), &hex::encode(sig), &t), Some(node_id(&pk)));

        // Another connection (different ephemerals) or the other role: no.
        let other = link_transcript(Role::Responder, &[9; 32], &[2; 32], &[3; 32], 7700);
        assert_eq!(verify_link(&hex::encode(pk), &hex::encode(sig), &other), None);
        let reflected = link_transcript(Role::Initiator, &[1; 32], &[2; 32], &[3; 32], 7700);
        assert_eq!(verify_link(&hex::encode(pk), &hex::encode(sig), &reflected), None);
        // A different static key: no.
        let swapped = link_transcript(Role::Responder, &[1; 32], &[2; 32], &[4; 32], 7700);
        assert_eq!(verify_link(&hex::encode(pk), &hex::encode(sig), &swapped), None);
    }

    #[test]
    fn claiming_someone_elses_key_doesnt_verify() {
        let real = SigningKey::generate(&mut OsRng);
        let attacker = SigningKey::generate(&mut OsRng);
        let t = link_transcript(Role::Initiator, &[1; 32], &[2; 32], &[3; 32], 1);
        let sig = sign_link(&attacker, &t);
        let real_pk = hex::encode(real.verifying_key().to_bytes());
        assert_eq!(verify_link(&real_pk, &hex::encode(sig), &t), None);
    }
}
