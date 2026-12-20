// phinet-core/src/hs_desc.rs
//! # Sealed hidden-service descriptors
//!
//! What a directory stores and serves is a [`SealedHsDescriptor`]: the
//! service's descriptor encrypted under a key only someone who knows the
//! address can derive, indexed and signed by the service's blinded key for
//! the period. This is the shape of rend-spec-v3 §2.4–2.5:
//!
//! - **Index:** `blinded_pub = h(identity_pub, epoch) · identity_pub`. A
//!   client computes it from the address; a directory sees only a key that
//!   changes every period and can't be linked to the service or to last
//!   period's key.
//! - **Signature:** by the blinded key over the index, epoch and
//!   ciphertext, so a directory can refuse forgeries without reading
//!   anything.
//! - **Encryption:** ChaCha20-Poly1305 under
//!   `SHA-256(tag ‖ identity_pub ‖ blinded_pub ‖ epoch)`. The identity key is
//!   in the address and nowhere on the wire, so only clients who know the
//!   address can read where the service introduces.
//!
//! Inside is the ordinary signed [`HsDescriptor`], checked again with
//! [`crate::hs_identity::verify_descriptor`] after decryption.

use crate::hs_identity::{current_epoch, derive_blinded_pub_v2, HsIdentity};
use crate::wire::{HsDescriptor, SealedHsDescriptor};
use crate::{Error, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

const KEY_TAG: &[u8] = b"phinet-hs-desc-key-v1";
const SIG_TAG: &[u8] = b"phinet-hs-sealed-v1";

/// Largest body a directory will hold. Real descriptors are around 1-2 KiB
/// even with client auth for many clients.
pub const MAX_BODY_HEX: usize = 64 * 1024;

/// The lookup index for a service in `epoch`, hex.
pub fn index(identity_pub: &[u8; 32], epoch: u64) -> Option<String> {
    derive_blinded_pub_v2(identity_pub, epoch).ok().map(hex::encode)
}

fn body_key(identity_pub: &[u8; 32], blinded_pub: &[u8; 32], epoch: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(KEY_TAG);
    h.update(identity_pub);
    h.update(blinded_pub);
    h.update(epoch.to_be_bytes());
    h.finalize().into()
}

fn aad(blinded_pub: &[u8; 32], epoch: u64) -> Vec<u8> {
    let mut a = blinded_pub.to_vec();
    a.extend_from_slice(&epoch.to_be_bytes());
    a
}

fn signed_bytes(blinded_pub_hex: &str, epoch: u64, body_hex: &str) -> Vec<u8> {
    let mut m = Vec::with_capacity(SIG_TAG.len() + 64 + 8 + body_hex.len());
    m.extend_from_slice(SIG_TAG);
    m.extend_from_slice(blinded_pub_hex.as_bytes());
    m.extend_from_slice(&epoch.to_be_bytes());
    m.extend_from_slice(body_hex.as_bytes());
    m
}

fn decode32(h: &str, what: &str) -> Result<[u8; 32]> {
    hex::decode(h).ok().and_then(|v| v.try_into().ok())
        .ok_or_else(|| Error::Crypto(format!("sealed descriptor: bad {what}")))
}

/// Seal a descriptor already signed with `sign_descriptor`, for that
/// descriptor's epoch.
pub fn seal(identity: &HsIdentity, inner: &HsDescriptor) -> Result<SealedHsDescriptor> {
    let pk = identity.public_key();
    let epoch = inner.epoch;
    let bp = derive_blinded_pub_v2(&pk, epoch)?;
    let plain = serde_json::to_vec(inner)
        .map_err(|e| Error::Crypto(format!("seal: {e}")))?;
    // The nonce is derived from the key and the plaintext, so sealing the
    // same descriptor twice gives the same bytes. Directories forward only
    // descriptors that changed; a random nonce made every 20-minute
    // republish look new and re-flooded the mesh. A repeated nonce only
    // ever comes with an identical plaintext, which leaks nothing.
    let key = body_key(&pk, &bp, epoch);
    let mut nh = Sha256::new();
    nh.update(b"phinet-hs-desc-nonce-v1");
    nh.update(key);
    nh.update(&plain);
    let nonce: [u8; 12] = nh.finalize()[..12].try_into().expect("12 bytes");
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    let ct = cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: &plain, aad: &aad(&bp, epoch) })
        .map_err(|_| Error::Crypto("seal: encryption failed".into()))?;
    let mut body = nonce.to_vec();
    body.extend_from_slice(&ct);

    let blinded_pub = hex::encode(bp);
    let body = hex::encode(body);
    let sig = crate::hs_identity::sign_blinded_v2(
        &identity.secret_bytes(), &pk, epoch, &signed_bytes(&blinded_pub, epoch, &body));
    Ok(SealedHsDescriptor { blinded_pub, epoch, body, sig: hex::encode(sig) })
}

/// What a directory checks before storing: size, period (±1 for clock
/// skew) and the blinded key's signature. Needs no address.
pub fn verify_sealed(d: &SealedHsDescriptor) -> Result<()> {
    if d.body.len() > MAX_BODY_HEX {
        return Err(Error::Crypto("sealed descriptor: body too large".into()));
    }
    let now = current_epoch();
    if d.epoch + 1 < now || d.epoch > now + 1 {
        return Err(Error::Crypto(format!(
            "sealed descriptor: epoch {} outside window (now={now})", d.epoch)));
    }
    let bp = decode32(&d.blinded_pub, "blinded_pub")?;
    let sig: [u8; 64] = hex::decode(&d.sig).ok().and_then(|v| v.try_into().ok())
        .ok_or_else(|| Error::Crypto("sealed descriptor: bad sig".into()))?;
    let vk = VerifyingKey::from_bytes(&bp)
        .map_err(|_| Error::Crypto("sealed descriptor: blinded_pub not a key".into()))?;
    vk.verify(&signed_bytes(&d.blinded_pub, d.epoch, &d.body), &Signature::from_bytes(&sig))
        .map_err(|_| Error::Crypto("sealed descriptor: bad signature".into()))
}

/// What a client does with what a directory returned: check it, check it
/// is this service's descriptor for its epoch, decrypt it, and verify the
/// inner descriptor.
pub fn open(d: &SealedHsDescriptor, identity_pub: &[u8; 32]) -> Result<HsDescriptor> {
    verify_sealed(d)?;
    let bp = decode32(&d.blinded_pub, "blinded_pub")?;
    if derive_blinded_pub_v2(identity_pub, d.epoch)? != bp {
        return Err(Error::Crypto("sealed descriptor: not this service's key".into()));
    }
    let body = hex::decode(&d.body)
        .map_err(|_| Error::Crypto("sealed descriptor: bad body".into()))?;
    if body.len() < 12 + 16 {
        return Err(Error::Crypto("sealed descriptor: body too short".into()));
    }
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&body_key(identity_pub, &bp, d.epoch)));
    let plain = cipher.decrypt(Nonce::from_slice(&body[..12]),
                               Payload { msg: &body[12..], aad: &aad(&bp, d.epoch) })
        .map_err(|_| Error::Crypto("sealed descriptor: decryption failed".into()))?;
    let inner: HsDescriptor = serde_json::from_slice(&plain)
        .map_err(|e| Error::Crypto(format!("sealed descriptor: {e}")))?;
    crate::hs_identity::verify_descriptor(&inner)?;
    if inner.identity_pub != hex::encode(identity_pub) || inner.epoch != d.epoch {
        return Err(Error::Crypto("sealed descriptor: inner doesn't match".into()));
    }
    Ok(inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hs_identity::sign_descriptor;

    fn inner(id: &HsIdentity, epoch: u64) -> HsDescriptor {
        let d = HsDescriptor {
            hs_id: id.hs_id(), name: "svc".into(),
            intro_pub: hex::encode([9u8; 32]),
            intro_host: Some("203.0.113.9".into()), intro_port: Some(7700),
            intro_node_id: hex::encode([5u8; 32]),
            identity_pub: String::new(), epoch: 0, sig: String::new(),
            blinded_pub: String::new(), client_auth: None,
            pow: None,
        };
        sign_descriptor(id, d, epoch)
    }

    #[test]
    fn directory_sees_neither_the_address_nor_the_intro_point() {
        let id = HsIdentity::generate();
        let e = current_epoch();
        let s = seal(&id, &inner(&id, e)).unwrap();
        let wire = serde_json::to_string(&s).unwrap();
        for leak in [id.hs_id(), hex::encode(id.public_key()), "203.0.113.9".into(),
                     hex::encode([5u8; 32]), hex::encode([9u8; 32]), "svc".to_string()] {
            assert!(!wire.contains(&leak), "sealed descriptor leaks {leak}");
        }
        verify_sealed(&s).expect("a directory can check it without the address");
        assert_eq!(Some(s.blinded_pub.clone()), index(&id.public_key(), e));
    }

    #[test]
    fn client_with_the_address_opens_it() {
        let id = HsIdentity::generate();
        let e = current_epoch();
        let d = inner(&id, e);
        let got = open(&seal(&id, &d).unwrap(), &id.public_key()).unwrap();
        assert_eq!(got.intro_node_id, d.intro_node_id);
        assert_eq!(got.intro_host.as_deref(), Some("203.0.113.9"));
    }

    #[test]
    fn tampering_or_the_wrong_service_is_refused() {
        let id = HsIdentity::generate();
        let other = HsIdentity::generate();
        let e = current_epoch();
        let s = seal(&id, &inner(&id, e)).unwrap();

        assert!(open(&s, &other.public_key()).is_err(), "another address must not open it");

        let mut t = s.clone();
        let mut b = hex::decode(&t.body).unwrap();
        b[20] ^= 1;
        t.body = hex::encode(b);
        assert!(verify_sealed(&t).is_err(), "directory must refuse a changed body");

        // A forger with its own key can sign, but not under this index.
        let forged = seal(&other, &inner(&other, e)).unwrap();
        let mut f = forged.clone();
        f.blinded_pub = s.blinded_pub.clone();
        assert!(verify_sealed(&f).is_err());

        let mut old = s.clone();
        old.epoch = e.saturating_sub(5);
        assert!(verify_sealed(&old).is_err(), "out-of-period descriptors are refused");
    }

    #[test]
    fn sealing_the_same_descriptor_twice_gives_the_same_bytes() {
        // Directories only re-gossip a descriptor that changed.
        let id = HsIdentity::generate();
        let d = inner(&id, current_epoch());
        assert_eq!(seal(&id, &d).unwrap(), seal(&id, &d).unwrap());
    }

    #[test]
    fn index_changes_every_period() {
        let id = HsIdentity::generate();
        let e = current_epoch();
        assert_ne!(index(&id.public_key(), e), index(&id.public_key(), e + 1));
    }
}
