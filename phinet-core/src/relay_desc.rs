//! # Relay descriptors
//!
//! How does an authority learn that a relay's operator also runs three other
//! relays?
//!
//! Today: it doesn't. ΦNET's authorities vote on what they can *observe* — a
//! relay's address, whether it answers, how fast it is. Observation can't see
//! intent, and family is pure intent: two relays in different datacentres,
//! run by one person, look exactly like two unrelated relays from outside. So
//! `--family` only works when the operator's own authority reports it, which
//! means it only works for people who run authorities. For everyone else the
//! flag does nothing, and the path diversity it promises is a fiction.
//!
//! The missing piece is a way for a relay to *say* something and have that
//! statement survive leaving the wire. A ΦNET handshake authenticates a link:
//! it proves the peer at the other end holds the key for a node id, right
//! now, to us. It says nothing a third party can check later, so a claim made
//! over a link can't be relayed, cached, or voted on by anyone who wasn't
//! there.
//!
//! A descriptor is that statement: a small signed document in which a relay
//! declares what it is, which anyone can verify without having spoken to it.
//!
//! ## The key that didn't exist
//!
//! A relay's identity is a `PhiCert` plus an x25519 static secret. The cert
//! establishes the node id; x25519 does key agreement — neither signs. So
//! relays acquire an Ed25519 identity key here, and the descriptor is signed
//! with it.
//!
//! ## Binding: the signing key is the identity
//!
//! A signature only means something if you know whose key it is. The node id
//! is the hash of the Ed25519 identity key (`identity::node_id`), so a
//! descriptor binds itself: its node id must hash from the key that signed
//! it, and only that node holds the key. A descriptor can travel through any
//! peer and be checked by anyone, with no prior meeting.
//!
//! (Before node ids came from identity keys, the binding was a key pinned
//! over the first authenticated link, and whoever connected first could set
//! it; and a `PhiCert` holds no secret, so the link didn't authenticate
//! anyone either.)
//!
//! ## Self-declared, therefore not trusted
//!
//! Nothing here is a claim about honesty. A relay can lie about its exit
//! policy, and bandwidth stays measured rather than declared because it's
//! the one field with an incentive to inflate. A descriptor proves *who
//! said it*, not that it's true.
//!
//! ## Family keys (prop 321)
//!
//! Family used to be a free-form label, and that one was worth lying about:
//! a relay that tagged itself with an honest operator's label was never put
//! in a circuit with that operator's relays, which shifts its circuits
//! towards other relays, including its owner's. Tor requires family
//! membership to be mutual for this reason, and prop 321 makes it a key: an
//! operator keeps one Ed25519 family key, and each of their relays carries a
//! certificate from it over the relay's identity key. The family id is a
//! hash of the family key, so joining a family takes the family's secret.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

/// How long a descriptor stays fresh.
///
/// A descriptor is a statement about the present. Left to stand forever, a
/// relay that changed its policy a year ago would still be advertising the
/// old one, and — worse — an attacker replaying an old descriptor could undo
/// a change the operator made deliberately.
pub const DESC_LIFETIME_SECS: u64 = 24 * 60 * 60;

/// How often a relay re-signs and re-sends its descriptor.
///
/// A descriptor used to go out only when a link came up, so a relay whose
/// links stayed up for a day expired at every authority and dropped out of
/// the next vote while still running. Half the lifetime leaves room for one
/// missed round (Tor republishes every 18 hours against a 48-hour lifetime).
pub const REPUBLISH_SECS: u64 = DESC_LIFETIME_SECS / 2;

/// Reject descriptors claiming to be from the future by more than this.
///
/// Clocks disagree; a few minutes of skew is ordinary. A descriptor dated
/// next week is not a clock problem.
pub const MAX_CLOCK_SKEW_SECS: u64 = 10 * 60;

/// A relay's signed self-declaration.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct RelayDescriptor {
    /// The node this describes: `identity::node_id(signing_pub)`.
    pub node_id_hex: String,
    /// Ed25519 public key that signs this descriptor, hex.
    pub signing_pub_hex: String,
    /// Address the relay believes it's reachable at.
    pub host: String,
    pub port: u16,
    /// x25519 static public key, hex — the `B` clients use for ntor.
    pub static_pub_hex: String,
    /// Family id: `family_id(family key)`, hex. Empty means unaffiliated.
    #[serde(default)]
    pub family: String,
    /// The family's Ed25519 public key, hex. Empty when `family` is.
    #[serde(default)]
    pub family_pub_hex: String,
    /// The family key's signature over this relay's identity key, hex:
    /// proof the operator holding the family key put this relay in it.
    #[serde(default)]
    pub family_cert_hex: String,
    /// Exit policy summary the relay claims to enforce.
    #[serde(default)]
    pub exit_policy_summary: String,
    /// Unix seconds this was published.
    pub published: u64,
    /// Ed25519 signature over `canonical_bytes`, hex.
    pub signature_hex: String,
}

/// Everything the signature covers.
///
/// Length-prefixed rather than concatenated: without prefixes, a relay in
/// family "ab" with host "c" and one in family "a" with host "bc" produce the
/// same bytes, and a signature over one would verify the other. Every field
/// the reader acts on is included — a field outside the signature is a field
/// an attacker can rewrite in transit, which is the bug that forced tonight's
/// re-vote.
pub fn canonical_bytes(d: &RelayDescriptor) -> Vec<u8> {
    fn lp(out: &mut Vec<u8>, s: &str) {
        out.extend_from_slice(&(s.len() as u32).to_be_bytes());
        out.extend_from_slice(s.as_bytes());
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"phinet-relay-desc-v2");
    lp(&mut out, &d.node_id_hex);
    lp(&mut out, &d.signing_pub_hex);
    lp(&mut out, &d.host);
    out.extend_from_slice(&d.port.to_be_bytes());
    lp(&mut out, &d.static_pub_hex);
    lp(&mut out, &d.family);
    lp(&mut out, &d.family_pub_hex);
    lp(&mut out, &d.family_cert_hex);
    lp(&mut out, &d.exit_policy_summary);
    out.extend_from_slice(&d.published.to_be_bytes());
    out
}

const FAMILY_ID_TAG: &[u8] = b"phinet-family-id-v1";
const FAMILY_CERT_TAG: &[u8] = b"phinet-family-cert-v1";

/// A family's id: hash of its key. What path selection compares.
pub fn family_id(family_pub: &[u8; 32]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(FAMILY_ID_TAG);
    h.update(family_pub);
    hex::encode(h.finalize())
}

fn family_cert_msg(relay_identity_pub: &[u8; 32]) -> Vec<u8> {
    let mut m = FAMILY_CERT_TAG.to_vec();
    m.extend_from_slice(relay_identity_pub);
    m
}

/// Build and sign a descriptor. `family` is the operator's family key, if
/// this relay belongs to one.
#[allow(clippy::too_many_arguments)]
pub fn build(
    signing: &SigningKey,
    node_id_hex: String,
    host: String,
    port: u16,
    static_pub_hex: String,
    family: Option<&SigningKey>,
    exit_policy_summary: String,
    published: u64,
) -> RelayDescriptor {
    let me = signing.verifying_key().to_bytes();
    let (family, family_pub_hex, family_cert_hex) = match family {
        Some(fk) => {
            let fp = fk.verifying_key().to_bytes();
            (family_id(&fp), hex::encode(fp),
             hex::encode(fk.sign(&family_cert_msg(&me)).to_bytes()))
        }
        None => (String::new(), String::new(), String::new()),
    };
    let mut d = RelayDescriptor {
        node_id_hex,
        signing_pub_hex: hex::encode(me),
        host,
        port,
        static_pub_hex,
        family,
        family_pub_hex,
        family_cert_hex,
        exit_policy_summary,
        published,
        signature_hex: String::new(),
    };
    let sig = signing.sign(&canonical_bytes(&d));
    d.signature_hex = hex::encode(sig.to_bytes());
    d
}

#[derive(Debug, PartialEq)]
pub enum DescError {
    BadSignature,
    /// The node id isn't the hash of the key that signed: someone signed a
    /// claim to be a node they aren't.
    WrongKey,
    /// The family id, family key and certificate don't fit together: the
    /// relay claims a family whose key didn't certify it.
    BadFamily,
    Expired,
    FromTheFuture,
    Malformed(&'static str),
}

/// Check a descriptor's signature, freshness and identity.
///
/// Self-certifying: the node id must be `identity::node_id` of the signing
/// key, so only the node's own identity key can sign for it. (Before relay
/// identities were Ed25519 keys this needed a key pinned over a link, which
/// whoever connected first could set.)
pub fn verify(
    d: &RelayDescriptor,
    now: u64,
) -> Result<(), DescError> {
    let pk_check: [u8; 32] = hex::decode(&d.signing_pub_hex).ok()
        .and_then(|v| v.try_into().ok())
        .ok_or(DescError::Malformed("signing_pub"))?;
    if hex::encode(crate::identity::node_id(&pk_check)) != d.node_id_hex {
        return Err(DescError::WrongKey);
    }

    if d.published > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
        return Err(DescError::FromTheFuture);
    }
    if now.saturating_sub(d.published) > DESC_LIFETIME_SECS {
        return Err(DescError::Expired);
    }

    let pk_bytes: [u8; 32] = hex::decode(&d.signing_pub_hex).ok()
        .and_then(|v| v.try_into().ok())
        .ok_or(DescError::Malformed("signing_pub"))?;
    let vk = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|_| DescError::Malformed("signing_pub not a point"))?;
    let sig_bytes: [u8; 64] = hex::decode(&d.signature_hex).ok()
        .and_then(|v| v.try_into().ok())
        .ok_or(DescError::Malformed("signature"))?;
    let sig = Signature::from_bytes(&sig_bytes);

    vk.verify(&canonical_bytes(d), &sig).map_err(|_| DescError::BadSignature)?;

    // Family: empty all round, or a certificate from the family key over
    // this relay's identity, with the id derived from that key.
    if d.family.is_empty() {
        if !d.family_pub_hex.is_empty() || !d.family_cert_hex.is_empty() {
            return Err(DescError::BadFamily);
        }
        return Ok(());
    }
    let fp: [u8; 32] = hex::decode(&d.family_pub_hex).ok()
        .and_then(|v| v.try_into().ok()).ok_or(DescError::BadFamily)?;
    if family_id(&fp) != d.family { return Err(DescError::BadFamily); }
    let fvk = VerifyingKey::from_bytes(&fp).map_err(|_| DescError::BadFamily)?;
    let cert: [u8; 64] = hex::decode(&d.family_cert_hex).ok()
        .and_then(|v| v.try_into().ok()).ok_or(DescError::BadFamily)?;
    fvk.verify(&family_cert_msg(&pk_bytes), &Signature::from_bytes(&cert))
        .map_err(|_| DescError::BadFamily)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    fn key() -> SigningKey { SigningKey::generate(&mut OsRng) }

    fn id_of(k: &SigningKey) -> String {
        hex::encode(crate::identity::node_id(&k.verifying_key().to_bytes()))
    }

    fn desc(k: &SigningKey, family: Option<&SigningKey>, published: u64) -> RelayDescriptor {
        build(k, id_of(k), "10.0.0.1".into(), 7700, "bb".repeat(32),
              family, "default".into(), published)
    }

    #[test]
    fn a_relays_own_descriptor_verifies() {
        let k = key();
        let fam = key();
        let d = desc(&k, Some(&fam), 1000);
        assert_eq!(verify(&d, 1000), Ok(()));
        assert_eq!(d.family, family_id(&fam.verifying_key().to_bytes()));
    }

    #[test]
    fn a_correct_signature_over_someone_elses_node_id_is_refused() {
        // A valid signature proves someone owns a key, not that the key owns
        // the node id. The id must be the hash of the signing key.
        let k = key();
        let other = key();
        let d = build(&k, id_of(&other), "10.0.0.1".into(), 7700, "bb".repeat(32),
                      None, "default".into(), 1000);
        assert_eq!(verify(&d, 1000), Err(DescError::WrongKey));
    }

    #[test]
    fn impersonation_with_a_different_key_is_refused() {
        let real = key();
        let attacker = key();
        // Attacker claims the real node's id, signs perfectly with their key.
        let forged = build(&attacker, id_of(&real), "10.0.0.1".into(), 7700,
                           "bb".repeat(32), None, "default".into(), 1000);
        assert_eq!(verify(&forged, 1000), Err(DescError::WrongKey));
    }

    #[test]
    fn joining_a_family_takes_the_family_key() {
        // An attacker copies an honest family's id, public key and another
        // relay's certificate into its own signed descriptor.
        let fam = key();
        let honest = desc(&key(), Some(&fam), 1000);
        let attacker = key();
        let mut d = build(&attacker, id_of(&attacker), "10.0.0.9".into(), 7700,
                          "cc".repeat(32), None, "default".into(), 1000);
        d.family = honest.family.clone();
        d.family_pub_hex = honest.family_pub_hex.clone();
        d.family_cert_hex = honest.family_cert_hex.clone();
        d.signature_hex = hex::encode(attacker.sign(&canonical_bytes(&d)).to_bytes());
        assert_eq!(verify(&d, 1000), Err(DescError::BadFamily));

        // Its own key as "family" gives a different id, so no overlap.
        let own = desc(&attacker, Some(&attacker), 1000);
        assert_eq!(verify(&own, 1000), Ok(()));
        assert_ne!(own.family, honest.family);
    }

    #[test]
    fn tampering_with_family_breaks_the_signature() {
        // Family is the field with an attack behind it: tag every relay into
        // one family and path selection refuses to build anything.
        let k = key();
        let mut d = desc(&k, None, 1000);
        d.family = "everyone".into();
        assert_eq!(verify(&d, 1000), Err(DescError::BadSignature));
    }

    #[test]
    fn tampering_with_the_address_breaks_the_signature() {
        let k = key();
        let mut d = desc(&k, None, 1000);
        d.host = "evil.example".into();
        assert_eq!(verify(&d, 1000), Err(DescError::BadSignature));
    }

    #[test]
    fn tampering_with_the_static_key_breaks_the_signature() {
        // Swapping `B` would let an attacker terminate ntor handshakes meant
        // for this relay.
        let k = key();
        let mut d = desc(&k, None, 1000);
        d.static_pub_hex = "cc".repeat(32);
        assert_eq!(verify(&d, 1000), Err(DescError::BadSignature));
    }

    #[test]
    fn an_old_descriptor_expires() {
        // Otherwise a replayed descriptor could undo a policy change the
        // operator made deliberately.
        let k = key();
        let d = desc(&k, None, 1000);
        assert_eq!(verify(&d, 1000 + DESC_LIFETIME_SECS + 1),
                   Err(DescError::Expired));
    }

    #[test]
    fn small_clock_skew_is_tolerated() {
        let k = key();
        let d = desc(&k, None, 1000);
        assert_eq!(verify(&d, 999), Ok(()), "clocks disagree; that's normal");
    }

    #[test]
    fn a_descriptor_from_next_week_is_refused() {
        let k = key();
        let d = desc(&k, None, 100_000);
        assert_eq!(verify(&d, 1000), Err(DescError::FromTheFuture));
    }

    #[test]
    fn field_boundaries_are_unambiguous() {
        // Without length prefixes, ("ab","c") and ("a","bc") hash the same,
        // and a signature over one verifies the other.
        let k = key();
        let a = build(&k, "n".into(), "ab".into(), 1, "c".into(),
                      None, "x".into(), 1);
        let b = build(&k, "n".into(), "a".into(), 1, "bc".into(),
                      None, "x".into(), 1);
        assert_ne!(canonical_bytes(&a), canonical_bytes(&b));
    }

    #[test]
    fn round_trips_through_json() {
        let k = key();
        let fam = key();
        let d = desc(&k, Some(&fam), 1000);
        let s = serde_json::to_string(&d).unwrap();
        let back: RelayDescriptor = serde_json::from_str(&s).unwrap();
        assert_eq!(d, back);
        assert_eq!(verify(&back, 1000), Ok(()));
    }
}
