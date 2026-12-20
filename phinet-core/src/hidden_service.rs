// phinet-core/src/hidden_service.rs
//! ΦNET Hidden Services

use crate::{
    cert::PhiCert,
    crypto::blake2b_256,
    pow::{IntroPuzzle, IntroPuzzleSolution, PuzzleController},
    store::SiteStore,
    wire::HsDescriptor,
    Result,
};
use rand::{rngs::OsRng, seq::SliceRandom, RngCore};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use tokio::sync::RwLock;
use x25519_dalek::{PublicKey, StaticSecret};

// ── Hidden service ────────────────────────────────────────────────────

/// How many introduction requests may wait at once.
///
/// Bounded deliberately. An unbounded queue under flood is just a slower way
/// to run out of memory, and the whole point of ordering by effort is that
/// when the queue is full the *cheapest* request is the one dropped — which
/// requires there to be a full.
pub const INTRO_QUEUE_CAPACITY: usize = 256;

/// An introduction waiting to be serviced.
///
/// Deliberately just the rendezvous details: the queue orders by proven
/// effort and nothing here influences that, so there is no field an attacker
/// could set to jump the line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntroRequest {
    /// Rendezvous point the client is waiting at.
    pub rp_node_id_hex: String,
    /// One-time cookie identifying this client at that rendezvous point.
    pub rendezvous_cookie_hex: String,
    /// Client's ephemeral public key for the end-to-end handshake.
    pub client_pub_hex: String,
    /// When it arrived, for expiring entries that waited too long behind
    /// higher-effort traffic.
    pub queued_at: u64,
}

/// Where a service's introduction point lives: an ordinary relay, reached
/// by an anonymous circuit the service built and keeps open.
///
/// The service never publishes its own address. Clients only learn this
/// relay, ask it to pass an INTRODUCE1 along, and it forwards the cell
/// down the service's circuit without knowing where that circuit ends
/// (rend-spec-v3 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntroPoint {
    /// The service's own circuit whose terminal hop is the intro relay.
    pub cid:     crate::circuit::CircuitId,
    /// The intro relay's node id, host and port, as listed in the consensus.
    pub node_id: [u8; 32],
    pub host:    String,
    pub port:    u16,
}

pub struct HiddenService {
    pub hs_id:     String,
    pub name:      String,
    pub nonce:     [u8; 16],
    intro_secret:  StaticSecret,
    pub intro_pub: PublicKey,
    puzzle_ctl:    Mutex<PuzzleController>,
    /// Introduction requests waiting to be serviced, ordered by proven
    /// effort. Bounded: an unbounded queue under flood is just a slower way
    /// to run out of memory.
    intro_queue:   Mutex<crate::pow_effort::IntroQueue<IntroRequest>>,
    rendezvous:    RwLock<HashMap<[u8; 32], RendezvousSlot>>,
    /// Long-term Ed25519 identity key for signing descriptors. Kept
    /// alongside the service; the `hs_id` field is derived from this
    /// identity so the two stay consistent.
    pub identity:  crate::hs_identity::HsIdentity,
    /// The (host, port) last published in a descriptor. Used by the
    /// periodic republishing loop to sign a fresh descriptor for the
    /// current epoch. `None` until the service has been published at
    /// least once.
    pub published_endpoint: RwLock<Option<(String, u16)>>,
    /// The live introduction point, once the service has stood one up.
    pub intro_point: RwLock<Option<IntroPoint>>,
    /// PoW seeds published in descriptors (prop 327), newest first; the
    /// previous one is kept so clients holding an older descriptor still
    /// get credit for their work.
    pow_seeds:     Mutex<Vec<crate::pow_effort::PowParams>>,
    /// The effort this service currently asks for. 0 when it isn't under
    /// load; raised by the node when its introduction queue fills.
    pub pow_suggested: std::sync::atomic::AtomicU32,
}

#[allow(dead_code)]
struct RendezvousSlot {
    pub rend_host: String,
    pub rend_port: u16,
    pub created:   std::time::Instant,
}

impl HiddenService {
    pub fn new(_cert: &PhiCert, name: &str) -> Self {
        let intro_secret = StaticSecret::random_from_rng(OsRng);
        let intro_pub    = PublicKey::from(&intro_secret);
        let mut nonce    = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);

        // Generate a fresh HS identity; `hs_id` is derived from it,
        // not from (cert, nonce, name). Operators who want a stable
        // identity across restarts should use `from_identity` below
        // with a previously-saved HsIdentity.
        let identity = crate::hs_identity::HsIdentity::generate();
        let hs_id    = identity.hs_id();

        HiddenService {
            hs_id,
            name:        name.to_string(),
            nonce,
            intro_secret,
            intro_pub,
            puzzle_ctl:  Mutex::new(PuzzleController::new(5.0)),
            intro_queue: Mutex::new(crate::pow_effort::IntroQueue::new(INTRO_QUEUE_CAPACITY)),
            rendezvous:  RwLock::new(HashMap::new()),
            identity,
            published_endpoint: RwLock::new(None),
            intro_point: RwLock::new(None),
            pow_seeds:   Mutex::new(Vec::new()),
            pow_suggested: std::sync::atomic::AtomicU32::new(0),
        }
    }

    /// Construct from a pre-existing HS identity (e.g. loaded from
    /// disk by an operator who wants a persistent hs_id).
    pub fn from_identity(
        identity: crate::hs_identity::HsIdentity,
        name: &str,
    ) -> Self {
        let intro_secret = StaticSecret::random_from_rng(OsRng);
        let intro_pub    = PublicKey::from(&intro_secret);
        let mut nonce    = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let hs_id = identity.hs_id();
        HiddenService {
            hs_id,
            name:        name.to_string(),
            nonce,
            intro_secret,
            intro_pub,
            puzzle_ctl:  Mutex::new(PuzzleController::new(5.0)),
            intro_queue: Mutex::new(crate::pow_effort::IntroQueue::new(INTRO_QUEUE_CAPACITY)),
            rendezvous:  RwLock::new(HashMap::new()),
            identity,
            published_endpoint: RwLock::new(None),
            intro_point: RwLock::new(None),
            pow_seeds:   Mutex::new(Vec::new()),
            pow_suggested: std::sync::atomic::AtomicU32::new(0),
        }
    }

    pub fn descriptor(&self, intro_host: Option<&str>, intro_port: Option<u16>) -> HsDescriptor {
        HsDescriptor {
            hs_id:      self.hs_id.clone(),
            name:       self.name.clone(),
            intro_pub:  hex::encode(self.intro_pub.as_bytes()),
            intro_host: intro_host.map(|s| s.to_string()),
            intro_port,
            intro_node_id: String::new(),
            identity_pub: String::new(),
            epoch:        0,
            sig:          String::new(),
            blinded_pub:  String::new(),
            client_auth:  None,
            pow: None,
        }
    }

    /// Build a client-authorized descriptor.
    ///
    /// The intro point fields (intro_pub, intro_host, intro_port)
    /// are encrypted to the set of authorized clients via
    /// `client_auth::encrypt_intro_for_clients`. The plaintext
    /// fields are left empty in the resulting descriptor — only
    /// authorized clients can recover them.
    ///
    /// `client_pubs` is the list of authorized clients' X25519
    /// public keys (32 bytes each). The descriptor will fail to
    /// build if this list is empty (would result in a permanently
    /// inaccessible service).
    ///
    /// The returned descriptor is unsigned; pass to `sign_descriptor`
    /// to produce a publishable copy.
    pub fn descriptor_with_client_auth(
        &self,
        intro_host: Option<&str>,
        intro_port: Option<u16>,
        client_pubs: &[[u8; 32]],
    ) -> Result<HsDescriptor> {
        use crate::client_auth::{encrypt_intro_for_clients, IntroPointSecret};

        let intro = IntroPointSecret {
            intro_pub:  hex::encode(self.intro_pub.as_bytes()),
            intro_host: intro_host.map(|s| s.to_string()),
            intro_port,
            intro_node_id: String::new(),
        };
        let block = encrypt_intro_for_clients(&intro, client_pubs)?;

        Ok(HsDescriptor {
            hs_id:        self.hs_id.clone(),
            name:         self.name.clone(),
            intro_pub:    String::new(),       // hidden behind client_auth
            intro_host:   None,
            intro_port:   None,
            intro_node_id: String::new(),      // hidden behind client_auth
            identity_pub: String::new(),
            epoch:        0,
            sig:          String::new(),
            blinded_pub:  String::new(),
            client_auth:  Some(block),
            pow: None,
        })
    }

    /// The secret half of `intro_pub`. INTRODUCE2 cells are encrypted to
    /// `intro_pub`, and the rendezvous handshake is keyed by it, so the
    /// service needs this to answer a client.
    pub(crate) fn intro_secret(&self) -> &StaticSecret { &self.intro_secret }

    /// The descriptor for a service introduced at `ip`.
    ///
    /// The intro fields name the relay, never this node: its node id, host
    /// and port are public consensus data. `intro_pub` is the service's own
    /// introduction key, which says nothing about where the service runs.
    /// With `client_pubs` empty the intro fields are in the clear; otherwise
    /// they are encrypted to those clients.
    pub fn descriptor_for_intro(
        &self,
        ip: &IntroPoint,
        client_pubs: &[[u8; 32]],
    ) -> Result<HsDescriptor> {
        if client_pubs.is_empty() {
            let mut d = self.descriptor(Some(&ip.host), Some(ip.port));
            d.intro_node_id = hex::encode(ip.node_id);
            d.pow = Some(self.pow_params());
            return Ok(d);
        }
        use crate::client_auth::{encrypt_intro_for_clients, IntroPointSecret};
        let intro = IntroPointSecret {
            intro_pub:     hex::encode(self.intro_pub.as_bytes()),
            intro_host:    Some(ip.host.clone()),
            intro_port:    Some(ip.port),
            intro_node_id: hex::encode(ip.node_id),
        };
        let block = encrypt_intro_for_clients(&intro, client_pubs)?;
        let mut d = self.descriptor_with_client_auth(None, None, client_pubs)?;
        d.client_auth = Some(block);
        d.pow = Some(self.pow_params());
        Ok(d)
    }

    /// The PoW parameters to put in the next descriptor. The seed is kept
    /// for half its lifetime and replaced sooner if the asked-for effort
    /// changed.
    pub fn pow_params(&self) -> crate::pow_effort::PowParams {
        use std::sync::atomic::Ordering;
        let now = crate::com::now_secs();
        let want = self.pow_suggested.load(Ordering::Relaxed);
        let mut seeds = self.pow_seeds.lock().unwrap();
        let reuse = seeds.first().map_or(false, |p| p.suggested_effort == want
            && now.saturating_sub(p.issued_at) < crate::pow_effort::CHALLENGE_LIFETIME_SECS / 2);
        if !reuse {
            seeds.insert(0, crate::pow_effort::PowParams::new(want, now));
            seeds.truncate(2);
        }
        seeds[0].clone()
    }

    /// The effort a client's solution proves against one of our current
    /// seeds; 0 for none, a stale seed, or a bad solution. Nothing is
    /// refused for being cheap: it only decides queue order.
    pub fn pow_effort_of(&self, sol: &crate::pow_effort::PowSolution) -> u32 {
        let now = crate::com::now_secs();
        self.pow_seeds.lock().unwrap().iter()
            .find_map(|p| crate::pow_effort::verify(p, sol, now).ok())
            .unwrap_or(0)
    }

    pub fn issue_puzzle(&self) -> IntroPuzzle {
        let d = self.puzzle_ctl.lock().unwrap().record_request();
        IntroPuzzle::generate(d)
    }

    pub fn verify_puzzle(&self, puzzle: &IntroPuzzle, sol: &IntroPuzzleSolution) -> bool {
        puzzle.is_fresh() && puzzle.verify(sol)
    }

    // ── Effort-based introduction (prop 327) ──────────────────────────
    //
    // Runs alongside the older threshold puzzle rather than replacing it in
    // place: the two answer different questions, and a service under attack
    // wants the queue. See `pow_effort` for why a threshold alone doesn't
    // hold up — briefly, it asks whether a client can afford the work at
    // all, and an attacker who can simply pays it and then competes on
    // volume.

    /// Parameters to advertise, including what it currently takes to be
    /// served promptly.
    pub fn issue_pow_params(&self) -> crate::pow_effort::PowParams {
        let suggested = self.intro_queue.lock().unwrap().suggested_effort();
        crate::pow_effort::PowParams::new(suggested, crate::com::now_secs())
    }

    /// Verify a client's solution and queue it by the effort it proves.
    ///
    /// Returns the queue position implied by that effort, or an error if the
    /// solution doesn't hold up. A low-effort request is *not* an error —
    /// nothing is refused for being cheap, it simply waits behind anything
    /// more expensive, and under normal load waits for no time at all.
    pub fn submit_intro(
        &self,
        params: &crate::pow_effort::PowParams,
        sol: &crate::pow_effort::PowSolution,
        request: IntroRequest,
    ) -> std::result::Result<u32, crate::pow_effort::PowError> {
        let effort = crate::pow_effort::verify(params, sol, crate::com::now_secs())?;
        let mut q = self.intro_queue.lock().unwrap();
        if !q.push(effort, request) {
            // Dropped: the queue is full of requests that each paid more.
            // Reported as a bad solution rather than silently discarded so
            // the client knows to retry at higher effort.
            return Err(crate::pow_effort::PowError::BadSolution);
        }
        Ok(effort)
    }

    /// Take the next introduction to service, highest effort first.
    pub fn next_intro(&self) -> Option<IntroRequest> {
        self.intro_queue.lock().unwrap().pop()
    }

    pub fn rotate_intro_key(&mut self) {
        self.intro_secret = StaticSecret::random_from_rng(OsRng);
        self.intro_pub    = PublicKey::from(&self.intro_secret);
    }

    pub async fn evict_old_rendezvous(&self) {
        self.rendezvous.write().await
            .retain(|_, s| s.created.elapsed() < std::time::Duration::from_secs(600));
    }
}

/// Derive hs_id = hex(BLAKE2b-256(J ‖ nonce ‖ name)[..20]).
pub fn derive_hs_id(j_bytes: &[u8], nonce: &[u8; 16], name: &str) -> String {
    let mut input = Vec::with_capacity(j_bytes.len() + 16 + name.len());
    input.extend_from_slice(j_bytes);
    input.extend_from_slice(nonce);
    input.extend_from_slice(name.as_bytes());
    hex::encode(&blake2b_256(&input)[..20])
}

// ── HS manager ────────────────────────────────────────────────────────

pub struct HsManager {
    services: RwLock<HashMap<String, Arc<HiddenService>>>,
    store:    Arc<SiteStore>,
}

impl HsManager {
    pub fn new(store: Arc<SiteStore>) -> Self {
        Self { services: RwLock::new(HashMap::new()), store }
    }

    pub async fn register(&self, cert: &PhiCert, name: &str) -> Arc<HiddenService> {
        // Load an existing HS identity from disk if present, else
        // generate a fresh one and save it. This keeps the hs_id
        // stable across daemon restarts — without persistence, every
        // restart would produce a new hs_id and all previously-
        // published links would break.
        let path = crate::store::hs_identity_path(name);
        let identity = if path.exists() {
            match crate::hs_identity::HsIdentity::load(&path) {
                Ok(id) => {
                    tracing::info!(
                        "HS identity loaded from {} (hs_id={})",
                        path.display(), id.hs_id()
                    );
                    id
                }
                Err(e) => {
                    // If the file is corrupt, fall back to generating
                    // a fresh identity rather than failing the whole
                    // registration. The operator should investigate,
                    // but a broken file shouldn't prevent serving.
                    tracing::warn!(
                        "HS identity at {} is unreadable ({}); generating fresh",
                        path.display(), e
                    );
                    let id = crate::hs_identity::HsIdentity::generate();
                    if let Err(se) = id.save(&path) {
                        tracing::warn!("HS identity save failed: {}", se);
                    }
                    id
                }
            }
        } else {
            let id = crate::hs_identity::HsIdentity::generate();
            if let Err(e) = id.save(&path) {
                tracing::warn!("HS identity save failed for {}: {}",
                               path.display(), e);
            } else {
                tracing::info!(
                    "HS identity generated and saved to {} (hs_id={})",
                    path.display(), id.hs_id()
                );
            }
            id
        };

        // Discard the unused cert param (legacy signature compat);
        // from_identity uses the loaded/generated HsIdentity directly.
        let _ = cert;

        let hs = Arc::new(HiddenService::from_identity(identity, name));
        self.services.write().await.insert(hs.hs_id.clone(), Arc::clone(&hs));
        tracing::info!("HS registered: {} ({})", hs.hs_id, name);
        hs
    }

    pub async fn get(&self, hs_id: &str) -> Option<Arc<HiddenService>> {
        self.services.read().await.get(hs_id).cloned()
    }

    pub async fn list(&self) -> Vec<String> {
        self.services.read().await.keys().cloned().collect()
    }

    /// Serve an HTTP request from the local disk store.
    pub async fn serve_http(&self, hs_id: &str, path: &str) -> Option<(u16, String, Vec<u8>)> {
        self.store.get_file(hs_id, path).await
    }
}

// ── PIR-style oblivious lookup ────────────────────────────────────────

/// Return a shuffled batch of DHT keys that hides which hs_id we want.
pub fn pir_query_keys(hs_id: &str, noise: usize) -> Vec<String> {
    let mut keys = vec![format!("hs:{}", hs_id)];
    for _ in 0..noise {
        let mut rnd = [0u8; 10];
        OsRng.fill_bytes(&mut rnd);
        keys.push(format!("hs:{}", hex::encode(rnd)));
    }
    keys.shuffle(&mut OsRng);
    keys
}

// ── Tests ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::{CertBits, PhiCert};

    fn cert() -> PhiCert { PhiCert::generate(CertBits::B256).unwrap() }

    #[test]
    fn pow_seeds_score_work_and_rotate_when_the_ask_changes() {
        use std::sync::atomic::Ordering;
        let hs = HiddenService::new(&cert(), "powsvc");
        let p0 = hs.pow_params();
        assert_eq!(p0.suggested_effort, 0);
        assert_eq!(hs.pow_params(), p0, "same ask, same seed");

        hs.pow_suggested.store(200, Ordering::Relaxed);
        let p1 = hs.pow_params();
        assert_ne!(p1.seed_hex, p0.seed_hex);
        let sol = crate::pow_effort::solve(&p1, 200, Some(1_000_000)).unwrap();
        assert_eq!(hs.pow_effort_of(&sol), 200);
        // A client still holding the previous descriptor gets credit too.
        let old = crate::pow_effort::solve(&p0, 50, Some(1_000_000)).unwrap();
        assert_eq!(hs.pow_effort_of(&old), 50);
        // Work against someone else's seed proves nothing.
        let other = crate::pow_effort::PowParams::new(200, crate::com::now_secs());
        let foreign = crate::pow_effort::solve(&other, 200, Some(1_000_000)).unwrap();
        assert_eq!(hs.pow_effort_of(&foreign), 0);
        // And the descriptor carries the current parameters.
        let ip = IntroPoint { cid: crate::circuit::CircuitId(1), node_id: [1; 32],
                              host: "203.0.113.5".into(), port: 7700 };
        assert_eq!(hs.descriptor_for_intro(&ip, &[]).unwrap().pow, Some(p1));
    }

    #[test]
    fn hs_id_is_a_checksummed_base32_address() {
        // base32(identity_pub ‖ checksum ‖ version): 56 characters.
        let c  = cert();
        let hs = HiddenService::new(&c, "site");
        assert_eq!(hs.hs_id.len(), 56);
        assert!(crate::hs_identity::parse_hs_id(&hs.hs_id).is_some());
    }

    #[test]
    fn hs_id_matches_derived_from_identity() {
        let c  = cert();
        let hs = HiddenService::new(&c, "site");
        // The hs_id must equal what the identity module would derive
        // from the HS's identity pub. This is what clients use to
        // verify descriptors.
        assert_eq!(
            hs.hs_id,
            crate::hs_identity::derive_hs_id(&hs.identity.public_key())
        );
    }

    #[test]
    fn hs_id_deterministic() {
        let j = b"jbytes";
        let n = [0u8; 16];
        assert_eq!(derive_hs_id(j, &n, "a"), derive_hs_id(j, &n, "a"));
        assert_ne!(derive_hs_id(j, &n, "a"), derive_hs_id(j, &n, "b"));
    }

    #[test]
    fn puzzle_roundtrip() {
        let c      = cert();
        let hs     = HiddenService::new(&c, "t");
        let puzzle = hs.issue_puzzle();
        let sol    = puzzle.solve().unwrap();
        assert!(hs.verify_puzzle(&puzzle, &sol));
    }

    #[test]
    fn pir_contains_real_key() {
        let keys = pir_query_keys("aabbccdd1122334455aa", 7);
        assert_eq!(keys.len(), 8);
        assert!(keys.contains(&"hs:aabbccdd1122334455aa".to_string()));
    }

    #[tokio::test]
    async fn manager_register_get() {
        let store = Arc::new(SiteStore::new_test());
        let mgr   = HsManager::new(store);
        let c     = cert();
        let hs    = mgr.register(&c, "svc").await;
        assert_eq!(mgr.get(&hs.hs_id).await.unwrap().name, "svc");
    }

    /// Helper: run a test inside a fresh HOME so the stable-hs_id test
    /// doesn't collide with other tests' HS files or the user's real
    /// ~/.phinet directory.
    fn with_home<F, R>(f: F) -> R
    where F: FnOnce() -> R,
    {
        let tmp = tempfile::tempdir().unwrap();
        let old = std::env::var("HOME").ok();
        std::env::set_var("HOME", tmp.path());
        let r = f();
        match old {
            Some(v) => std::env::set_var("HOME", v),
            None    => std::env::remove_var("HOME"),
        }
        drop(tmp);
        r
    }

    // These two tests share HOME mutation, so they must serialize.
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn hs_id_is_stable_across_re_register() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        with_home(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all().build().unwrap();
            rt.block_on(async {
                let store = Arc::new(SiteStore::new_test());
                let mgr1  = HsManager::new(Arc::clone(&store));
                let c     = cert();

                // First registration — generates identity, saves to disk
                let hs1 = mgr1.register(&c, "blog").await;
                let id1 = hs1.hs_id.clone();

                // Second registration (e.g. daemon restart, new manager)
                // — should LOAD the saved identity, not generate fresh
                let mgr2 = HsManager::new(store);
                let hs2  = mgr2.register(&c, "blog").await;

                assert_eq!(hs1.hs_id, hs2.hs_id,
                    "hs_id must be stable across re-registrations — \
                     otherwise previously-published links break on restart");
                assert_eq!(id1, hs2.hs_id);
            });
        });
    }

    #[test]
    fn different_service_names_have_different_persistent_ids() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        with_home(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all().build().unwrap();
            rt.block_on(async {
                let store = Arc::new(SiteStore::new_test());
                let mgr   = HsManager::new(store);
                let c     = cert();

                let hs_a = mgr.register(&c, "blog").await;
                let hs_b = mgr.register(&c, "shop").await;
                assert_ne!(hs_a.hs_id, hs_b.hs_id,
                    "different service names must get different identities");
            });
        });
    }

    #[test]
    fn hs_identity_path_sanitizes_dangerous_chars() {
        let p = crate::store::hs_identity_path("../../../etc/passwd");
        let s = p.to_string_lossy();
        // Path traversal must be neutralized
        assert!(!s.contains("/etc/"),
            "path traversal must be blocked: got {}", s);
        // Spaces / slashes normalize to _
        let p2 = crate::store::hs_identity_path("my svc/with slash");
        assert!(p2.file_name().unwrap().to_string_lossy()
                .starts_with("hs_identity_my_svc_with_slash"));
    }
}
