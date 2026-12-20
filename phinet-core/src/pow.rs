// phinet-core/src/pow.rs
//! Proof-of-Work: Argon2id admission PoW + Hashcash intro puzzles.

use crate::{
    cert::{CertBits, PhiCert},
    Error, Result,
};
use argon2::{
    password_hash::{rand_core::OsRng as Argon2OsRng, SaltString},
    Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier,
    Version, Algorithm,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Instant;
use tracing::info;

// ── Argon2id parameters by cert bit-size ──────────────────────────────

pub struct ArgonParams { pub m_cost: u32, pub t_cost: u32, pub p_cost: u32 }

impl ArgonParams {
    pub fn for_cert(bits: CertBits) -> Self {
        match bits {
            CertBits::B256  => ArgonParams { m_cost:     65_536, t_cost: 3, p_cost: 1 },
            CertBits::B512  => ArgonParams { m_cost:    262_144, t_cost: 4, p_cost: 1 },
            CertBits::B1024 => ArgonParams { m_cost:  1_048_576, t_cost: 5, p_cost: 2 },
            CertBits::B2048 => ArgonParams { m_cost:  4_194_304, t_cost: 6, p_cost: 4 },
        }
    }
}

// ── Admission PoW ─────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdmissionPoW {
    pub hash:   String,
    pub salt:   String,
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

/// Solve the admission proof-of-work for `cert` and the node's Ed25519
/// identity key.
///
/// The proof covers the identity key, so it costs one solve per identity
/// and can't be lifted onto another one: a proof seen on the wire is only
/// good for the node that made it.
pub fn solve_admission(cert: &PhiCert, identity_pub: &[u8; 32]) -> Result<AdmissionPoW> {
    let p    = ArgonParams::for_cert(cert.bits);
    let pass = admission_input(cert, identity_pub);
    let salt = SaltString::generate(&mut Argon2OsRng);

    let params = Params::new(p.m_cost, p.t_cost, p.p_cost, None)
        .map_err(|e| Error::PowFailed(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let t0   = Instant::now();
    let hash = argon2
        .hash_password(&pass, &salt)
        .map_err(|e| Error::PowFailed(e.to_string()))?
        .to_string();

    info!(
        "Admission PoW: {:.2}s  m={}KiB t={} p={}",
        t0.elapsed().as_secs_f64(),
        p.m_cost / 1024, p.t_cost, p.p_cost,
    );
    Ok(AdmissionPoW { hash, salt: salt.to_string(), m_cost: p.m_cost, t_cost: p.t_cost, p_cost: p.p_cost })
}

/// Check a peer's admission proof-of-work for `cert`.
///
/// Argon2 verification recomputes the hash with the parameters encoded in
/// the hash string itself, and those come from the peer. So the cost has to
/// be checked here: at least what `solve_admission` uses for this cert size
/// (or a peer could prove nothing with `m=8,t=1`), and at most the largest
/// cost any honest node uses (or a peer could make us allocate gigabytes
/// per handshake). The `m_cost`/`t_cost`/`p_cost` fields of `AdmissionPoW`
/// are informational and not trusted.
pub fn verify_admission(cert: &PhiCert, identity_pub: &[u8; 32], pow: &AdmissionPoW) -> bool {
    let parsed = match PasswordHash::new(&pow.hash) {
        Ok(h)  => h,
        Err(_) => return false,
    };
    if parsed.algorithm.as_str() != "argon2id" { return false; }
    let params = match Params::try_from(&parsed) {
        Ok(p)  => p,
        Err(_) => return false,
    };
    let min = ArgonParams::for_cert(cert.bits);
    let max = ArgonParams::for_cert(CertBits::B2048);
    let within = |v: u32, lo: u32, hi: u32| v >= lo && v <= hi;
    if !within(params.m_cost(), min.m_cost, max.m_cost)
        || !within(params.t_cost(), min.t_cost, max.t_cost)
        || !within(params.p_cost(), min.p_cost, max.p_cost)
    {
        return false;
    }
    let pass   = admission_input(cert, identity_pub);
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    argon2.verify_password(&pass, &parsed).is_ok()
}

/// What the admission proof is computed over: the cert and the identity key.
fn admission_input(cert: &PhiCert, identity_pub: &[u8; 32]) -> Vec<u8> {
    let mut b = cert_canonical_bytes(cert);
    b.extend_from_slice(b"phinet-admission-v3");
    b.extend_from_slice(identity_pub);
    b
}

fn cert_canonical_bytes(cert: &PhiCert) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&cert.j.to_bytes_be());
    b.extend_from_slice(&cert.phi.to_bytes_be());
    b.push(cert.mu);
    b.push(cert.dr);
    b.push(0x02); // v2 cert
    b
}

// ── Introduction puzzle ───────────────────────────────────────────────

/// Threshold-based introduction puzzle.
///
/// **Superseded by `pow_effort` for services under attack.** This asks
/// whether a client can afford the work at all, which an attacker with more
/// compute simply pays — and having paid, competes on volume like everyone
/// else. Raising the difficulty raises the floor for legitimate clients
/// first, since they have the least compute to spare.
///
/// Kept because it is cheap, already deployed, and adequate for the ordinary
/// case of discouraging trivial automated probing. `pow_effort` is what a
/// service reaches for when it is actually being flooded.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntroPuzzle {
    pub challenge:  String,
    pub difficulty: u8,
    pub issued_at:  u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntroPuzzleSolution {
    pub challenge: String,
    pub nonce:     u64,
}

impl IntroPuzzle {
    pub fn generate(difficulty: u8) -> Self {
        let mut ch = [0u8; 32];
        OsRng.fill_bytes(&mut ch);
        IntroPuzzle {
            challenge:  hex::encode(ch),
            difficulty,
            issued_at:  unix_now(),
        }
    }

    pub fn solve(&self) -> Result<IntroPuzzleSolution> {
        let cb = hex::decode(&self.challenge)
            .map_err(|e| Error::PowFailed(e.to_string()))?;
        for nonce in 0u64.. {
            let mut input = cb.clone();
            input.extend_from_slice(&nonce.to_le_bytes());
            if leading_zeros(&Sha256::digest(&input)) >= self.difficulty as usize {
                return Ok(IntroPuzzleSolution { challenge: self.challenge.clone(), nonce });
            }
        }
        Err(Error::PowFailed("exhausted".into()))
    }

    pub fn verify(&self, sol: &IntroPuzzleSolution) -> bool {
        if sol.challenge != self.challenge { return false; }
        let Ok(cb) = hex::decode(&self.challenge) else { return false };
        let mut input = cb;
        input.extend_from_slice(&sol.nonce.to_le_bytes());
        leading_zeros(&Sha256::digest(&input)) >= self.difficulty as usize
    }

    pub fn is_fresh(&self) -> bool {
        unix_now().saturating_sub(self.issued_at) < 120
    }
}

// ── Puzzle controller ─────────────────────────────────────────────────

pub struct PuzzleController {
    pub target_rps: f64,
    pub difficulty: u8,
    recent:         std::collections::VecDeque<std::time::Instant>,
    window_secs:    f64,
}

impl PuzzleController {
    pub fn new(target_rps: f64) -> Self {
        Self { target_rps, difficulty: 16, recent: Default::default(), window_secs: 10.0 }
    }

    pub fn record_request(&mut self) -> u8 {
        let now = std::time::Instant::now();
        self.recent.push_back(now);
        let cutoff = now - std::time::Duration::from_secs_f64(self.window_secs);
        while self.recent.front().map_or(false, |t| *t < cutoff) { self.recent.pop_front(); }
        let rps = self.recent.len() as f64 / self.window_secs;
        if      rps > self.target_rps * 2.0 { self.difficulty = self.difficulty.saturating_add(2).min(28); }
        else if rps > self.target_rps       { self.difficulty = self.difficulty.saturating_add(1).min(28); }
        else if rps < self.target_rps * 0.5 { self.difficulty = self.difficulty.saturating_sub(1).max(12); }
        self.difficulty
    }
}

// ── Helpers ───────────────────────────────────────────────────────────

fn leading_zeros(hash: &[u8]) -> usize {
    let mut n = 0;
    for &b in hash {
        let z = b.leading_zeros() as usize;
        n += z;
        if z < 8 { break; }
    }
    n
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

// ── Tests ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// A proof hashed with almost no work must not admit a peer: the
    /// verifier used to recompute with whatever cost the hash string named.
    #[test]
    fn admission_pow_rejects_cheap_parameters() {
        let cert = PhiCert::generate(CertBits::B256).unwrap();
        let salt = SaltString::generate(&mut Argon2OsRng);
        let cheap = Params::new(8, 1, 1, None).unwrap();
        let hash = Argon2::new(Algorithm::Argon2id, Version::V0x13, cheap)
            .hash_password(&admission_input(&cert, &[7; 32]), &salt).unwrap().to_string();
        // Claim honest costs in the informational fields; only the hash counts.
        let p = ArgonParams::for_cert(cert.bits);
        let pow = AdmissionPoW { hash, salt: salt.to_string(),
                                 m_cost: p.m_cost, t_cost: p.t_cost, p_cost: p.p_cost };
        assert!(!verify_admission(&cert, &[7; 32], &pow), "a near-free proof must be refused");
        // An honest proof still passes.
        assert!(verify_admission(&cert, &[7; 32], &solve_admission(&cert, &[7; 32]).unwrap()));
    }

    /// A proof naming a cost far above any honest node's is refused before
    /// the verifier tries to allocate it.
    #[test]
    fn admission_pow_rejects_absurd_parameters() {
        let cert = PhiCert::generate(CertBits::B256).unwrap();
        let pow = AdmissionPoW {
            hash: "$argon2id$v=19$m=67108864,t=3,p=1$c29tZXNhbHRzb21lc2FsdA$\
                   AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".replace(' ', ""),
            salt: String::new(), m_cost: 0, t_cost: 0, p_cost: 0,
        };
        let t0 = std::time::Instant::now();
        assert!(!verify_admission(&cert, &[7; 32], &pow));
        assert!(t0.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn intro_puzzle_solve_verify() {
        let p   = IntroPuzzle::generate(10);
        let sol = p.solve().unwrap();
        assert!(p.verify(&sol));
    }

    #[test]
    fn intro_puzzle_wrong_nonce() {
        let p = IntroPuzzle::generate(10);
        let mut sol = p.solve().unwrap();
        sol.nonce += 1;
        assert!(!p.verify(&sol));
    }

    #[test]
    fn controller_adjusts() {
        let mut c = PuzzleController::new(10.0);
        let init  = c.difficulty;
        for _ in 0..500 { c.record_request(); }
        assert!(c.difficulty > init);
    }
}
