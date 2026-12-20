//! Public node API and circuit-building API.

#![allow(unused_imports)]

use super::*;
use crate::{
    board::MessageBoard,
    cert::PhiCert,
    crypto::StaticKeypair,
    dht::{DhtStore, PeerInfo, RoutingTable},
    error::{Error, Result},
    hidden_service::HsManager,
    onion::{self},
    pow::{solve_admission, verify_admission, AdmissionPoW},
    session::{EphemeralKeypair, Session, TrafficPadder},
    store::SiteStore,
    wire::{
        self, BoardFetch, BoardPost, BoardPosts, DhtFind, DhtFound,
        DhtPeerInfo, DhtValue, Handshake,
        HandshakeAck, HsFound, HsLookup, Message, Onion, Padding,
        PowChallenge, Reject,
    },
};
use rand::{rngs::OsRng, RngCore};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, RwLock, atomic::{AtomicU64, Ordering}},
    time::Duration,
};
use tokio::{
    io::{BufReader, BufWriter},
    net::TcpListener,
    sync::{mpsc, Mutex, RwLock as ARwLock},
    time,
};
use tracing::{debug, info, warn};
use x25519_dalek::PublicKey;


impl PhiNode {
    // ── Public API ────────────────────────────────────────────────────

    /// Is this node id a relay listed in the current consensus?
    ///
    /// The consensus is the only authority on who is a relay. Holding a link to
    /// someone does not make them one: clients dial relays constantly, and a
    /// client is precisely the party whose address must not travel beyond the
    /// relay it connected to.
    ///
    /// Returns `false` when we have no consensus yet — fail closed. During
    /// bootstrap it is better to under-populate the routing table (the relink
    /// loop repopulates it from the consensus as soon as one arrives) than to
    /// admit unknown addresses and gossip them onward.
    pub async fn is_consensus_relay(&self, node_id: &[u8; 32]) -> bool {
        let hexid = hex::encode(node_id);
        match self.cached_consensus.read().await.as_ref() {
            Some(doc) => doc.peers.iter().any(|p| p.node_id_hex == hexid),
            None => false,
        }
    }

    /// May this relay open a new link to `next` to extend a circuit?
    ///
    /// Only to a relay listed in the signed consensus, and only at public
    /// addresses. Otherwise any client could use a relay to reach hosts on
    /// its private network or loopback, or to scan arbitrary addresses
    /// (Tor: ExtendAllowPrivateAddresses 0). An isolated `--testnet` runs on
    /// private addresses with no consensus, so it is exempt.
    pub(super) async fn extend_target_allowed(
        &self,
        next: &crate::circuit::LinkSpec,
    ) -> std::result::Result<(), String> {
        if self.unsigned_testnet.load(Ordering::Relaxed) { return Ok(()); }
        if !self.is_consensus_relay(&next.node_id).await {
            return Err("target is not a relay in the consensus".into());
        }
        let addrs: Vec<std::net::SocketAddr> =
            match tokio::net::lookup_host((next.host.as_str(), next.port)).await {
                Ok(a) => a.collect(),
                Err(e) => return Err(format!("cannot resolve {}: {e}", next.host)),
            };
        if addrs.is_empty() || addrs.iter().any(|a| crate::exit_policy::is_private(&a.ip())) {
            return Err(format!("{} is not a public address", next.host));
        }
        Ok(())
    }

    /// Live link read-tasks. Should always equal `all_peers().len()`; a
    /// standing excess means a socket is open that no peer entry owns.
    pub fn live_link_count(&self) -> usize {
        self.link_count.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub async fn all_peers(&self) -> Vec<PeerInfo> {
        self.peers.read().await.values().map(|p| p.info.clone()).collect()
    }

    /// Snapshot the live peer connections as Arc handles, releasing the peers
    /// lock before returning. Use this for every broadcast/gossip loop instead
    /// of iterating `self.peers.read().await` directly.
    ///
    /// Holding the peers read guard across `send_msg().await` is a deadlock:
    /// send_msg can block when a peer's send queue is full, and tokio's RwLock
    /// is write-preferring, so once peer teardown (`peers.write().await.remove`)
    /// queues for the write lock, every subsequent reader — including the
    /// control socket's status/all_peers — blocks behind it, while the writer
    /// waits on the gossip loop that is parked in send_msg still holding a read
    /// guard. This manifested as the control socket accepting connections then
    /// never replying, specifically on nodes originating frequent broadcasts
    /// (the HS-hosting node on every republish). Snapshotting first breaks the
    /// cycle: the lock is never held across an await.
    pub async fn peer_conns(&self) -> Vec<Arc<PeerConn>> {
        self.peers.read().await.values().map(Arc::clone).collect()
    }

    pub async fn post_to_board(&self, channel: &str, text: &str) {
        let cluster = self.cert.read().unwrap().cluster_id();
        let post    = self.board.post(channel, text, Some(cluster));
        for p in self.peer_conns().await {
            let _ = p.send_msg(&Message::BoardPost(post.clone())).await;
        }
    }

    /// The entry guard for a new circuit: the first primary guard from the
    /// persistent sample that is listed in `consensus`, isn't in `avoid`,
    /// and isn't waiting out a retry delay after failing.
    ///
    /// Fails rather than falling back to a random relay when no primary is
    /// usable. A fallback is exactly what an attacker who can make guards
    /// look unreachable wants: every fresh draw is another relay that
    /// learns the client's address (guard-spec section 4.9). The sample is
    /// topped up from the consensus here if it is too thin, so a node that
    /// hasn't run guard maintenance yet still has guards.
    pub async fn entry_guard(
        &self,
        consensus: &crate::directory::ConsensusDocument,
        avoid: &[String],
    ) -> Result<crate::directory::PeerEntry> {
        use crate::path_select::{eligible_for_position, Position};
        let me = hex::encode(self.node_id());
        let eligible: Vec<&crate::directory::PeerEntry> =
            eligible_for_position(consensus, Position::Guard).into_iter()
                .filter(|p| p.node_id_hex != me)
                .collect();
        let live: Vec<String> = eligible.iter().map(|p| p.node_id_hex.clone()).collect();
        let now = crate::com::now_secs();
        let added = {
            let mut smp = self.guard_sample.write().unwrap();
            let mut rng = rand::thread_rng();
            smp.maybe_extend(&mut rng, &live, &live, now)
        };
        if added > 0 { self.save_guard_sample(); }

        let primary = self.guard_sample.read().unwrap().primary(&live);
        let waiting: std::collections::HashSet<String> = self.guard_mgr.list().into_iter()
            .filter(|g| g.unreachable_since.is_some() && !g.should_try(now))
            .map(|g| g.node_id)
            .collect();
        primary.iter()
            .filter(|id| !avoid.contains(id) && !waiting.contains(*id))
            .find_map(|id| eligible.iter().find(|p| &p.node_id_hex == id))
            .map(|p| (*p).clone())
            .ok_or_else(|| Error::Handshake(format!(
                "no usable primary guard ({} primary, {} waiting to retry, {} avoided); \
                 not falling back to an unsampled relay",
                primary.len(), waiting.len(), avoid.len())))
    }

    /// The consensus to build circuits from.
    ///
    /// Normally only the verified, threshold-signed consensus. A node started
    /// as an isolated test network (`unsigned_testnet`) with no signed
    /// consensus instead gets a stand-in built from its connected peers,
    /// every one flagged for every position. That stand-in trusts whatever
    /// connected and the keys it claimed, which is why nothing else may use
    /// it (dir-spec section 5: clients build circuits only from a consensus
    /// signed by their authorities).
    pub async fn circuit_consensus(&self)
        -> std::result::Result<crate::directory::ConsensusDocument, String>
    {
        use crate::directory::{ConsensusDocument, PeerEntry, PeerFlags};
        if let Some(c) = self.cached_consensus.read().await.clone() {
            return Ok(c);
        }
        if !self.unsigned_testnet.load(Ordering::Relaxed) {
            return Err("no signed consensus yet: check --trusted-authority and \
                        --consensus-url (or start an isolated network with --testnet)".into());
        }
        let peers = self.peers_snapshot().await;
        if peers.len() < 3 {
            return Err(format!(
                "testnet: no consensus and only {} peer(s); need at least 3 relays",
                peers.len()));
        }
        let flags = (PeerFlags::STABLE | PeerFlags::FAST | PeerFlags::GUARD
                     | PeerFlags::EXIT | PeerFlags::RUNNING | PeerFlags::VALID).bits();
        let entry = |node_id: [u8; 32], host: String, port: u16, static_pub_hex: String| PeerEntry {
            family:         String::new(),
            node_id_hex:    hex::encode(node_id),
            host, port, static_pub_hex, flags,
            bandwidth_kbs:  1000,
            // Every relay here has the EXIT flag; say what it accepts, or no
            // client could pick it for a stream.
            exit_policy_summary: "default".into(),
        };
        let mut peers: Vec<PeerEntry> = peers.iter()
            .map(|p| entry(p.node_id, p.host.clone(), p.port, p.static_pub.clone()))
            .collect();
        // A signed consensus lists this relay too, so other nodes' choices
        // that land on it (a service's intro point, say) resolve to its real
        // key. Paths still exclude it by node id. Leaving it out made a
        // client whose own relay was the intro point fall back to the
        // service's intro key and fail every ntor handshake to itself.
        peers.push(entry(self.node_id(), self.host.clone(), self.port,
                         hex::encode(self.keypair.public_bytes())));
        Ok(ConsensusDocument {
            network_id:      "phinet-local".to_string(),
            shared_random:   String::new(),
            srv_commitments: Vec::new(),
            valid_after:     0,
            valid_until:     u64::MAX,
            peers,
            signatures:      Vec::new(),
        })
    }

    pub async fn register_hs(&self, name: &str) -> Arc<crate::hidden_service::HiddenService> {
        let cert = self.cert.read().unwrap().clone();
        self.hs_mgr.register(&cert, name).await
    }

    // ── Circuit API ───────────────────────────────────────────────────

    /// Build a multi-hop circuit through the given path. Each entry in
    /// `path` must correspond to a peer this node is already connected
    /// to (use [`PhiNode::connect`] first). The first entry is the
    /// guard; subsequent entries are reached via RELAY_EXTEND2.
    ///
    /// Returns the originating [`CircuitId`] once all hops are built.
    /// The caller can then send application-level relay cells through
    /// the circuit using APIs not yet exposed (stream layer).
    /// Build one clean circuit for the pool.
    ///
    /// Uses exactly the same machinery as an on-demand build — weighted path
    /// selection, guard, layer-2 vanguard substitution via `build_hs_circuit`
    /// — because a pooled circuit that cut corners would be a quietly weaker
    /// circuit, and the caller can't tell the difference.
    pub(super) async fn build_pool_circuit(
        self: &Arc<Self>,
        consensus: &crate::directory::ConsensusDocument,
        avoid_terminal_hex: Option<&str>,
    ) -> Result<crate::circuit_pool::PooledCircuit> {
        use crate::path_select::{select_path, PathError};
        let self_id = hex::encode(self.node_id());
        let guard = self.entry_guard(consensus, &[]).await?;
        let path = {
            let mut rng = rand::thread_rng();
            // Redraw rather than exclude: a rendezvous point on the service's
            // own relay means rendezvousing with itself, but on a small
            // network that relay is in *every* path — only the draws that
            // don't place it last are unusable. Excluding it outright would
            // leave nothing to pick from.
            let mut chosen = None;
            for _ in 0..24 {
                let p = select_path(&mut rng, consensus, &[self_id.clone()], Some(&guard))
                    .map_err(|PathError::InsufficientRelays(s)| Error::Handshake(
                        format!("circuit pool: {s}")))?;
                let ok = match avoid_terminal_hex {
                    None => true,
                    Some(bad) => p.hops.last().map(|h| h.node_id_hex != bad).unwrap_or(false),
                };
                if ok { chosen = Some(p); break; }
            }
            match chosen {
                Some(p) => p,
                None => return Err(Error::Handshake(
                    "circuit pool: every draw put the terminal hop on the \
                     service's own relay — the network needs more relays".into())),
            }
        };
        let specs = path.to_link_specs()
            .map_err(|e| Error::Handshake(format!("circuit pool: link specs: {e:?}")))?;
        let cid = Arc::clone(self).build_hs_circuit(specs.clone()).await?;
        Ok(crate::circuit_pool::PooledCircuit {
            cid, path: specs, built_at: std::time::Instant::now(),
        })
    }

    /// Keep a couple of circuits warm, and retire ones that have gone stale.
    ///
    /// This is the whole point of the pool: the handshakes happen while the
    /// user is reading, not while they're waiting.
    pub async fn circuit_pool_loop(self: Arc<Self>) {
        loop {
            tokio::select! {
                _ = time::sleep(Duration::from_secs(10)) => {}
                _ = self.shutdown.notified() => break,
            }
            if self.is_shutting_down() { break; }

            // Retire stale circuits first, so the rebuild below refills with
            // paths drawn from the current consensus.
            let stale = {
                let mut p = self.pool.lock().unwrap();
                p.drain_stale(std::time::Instant::now())
            };
            for c in stale {
                debug!("circuit pool: retiring stale circuit {:?}", c.cid);
                let _ = self.destroy_circuit(c.cid).await;
            }

            loop {
                let want = {
                    let p = self.pool.lock().unwrap();
                    p.wants_more(std::time::Instant::now())
                };
                if !want || self.is_shutting_down() { break; }

                let consensus = {
                    let g = self.cached_consensus.read().await;
                    match g.as_ref() { Some(d) => d.clone(), None => {
                        debug!("circuit pool: no consensus yet, waiting");
                        break;
                    }}
                };
                match self.build_pool_circuit(&consensus, None).await {
                    Ok(c) => {
                        debug!("circuit pool: warm circuit {:?} ready ({} hop)",
                               c.cid, c.path.len());
                        self.pool.lock().unwrap().push(c);
                    }
                    Err(e) => {
                        // Expected on a cold start or a small network; don't
                        // spin on it.
                        debug!("circuit pool: build failed ({}), backing off", e);
                        self.pool.lock().unwrap().note_failure(std::time::Instant::now());
                        break;
                    }
                }
            }
        }
        // Don't leave circuits open on the relays behind us.
        let left = self.pool.lock().unwrap().take_all();
        for c in left { let _ = self.destroy_circuit(c.cid).await; }
        debug!("circuit_pool_loop: shutting down");
    }

    /// A rendezvous circuit: warm if one is available, freshly built if not.
    ///
    /// Returns the circuit id and its terminal hop (the rendezvous point).
    /// `avoid_hex` is the service's own relay — a rendezvous point there
    /// would mean rendezvousing with itself.
    pub(super) async fn rp_circuit(
        self: &Arc<Self>,
        consensus: &crate::directory::ConsensusDocument,
        avoid_hex: &str,
    ) -> Result<(crate::circuit::CircuitId, Vec<crate::circuit::LinkSpec>)> {
        if let Some(c) = {
            let mut p = self.pool.lock().unwrap();
            p.take(std::time::Instant::now(), Some(avoid_hex))
        } {
            if !c.path.is_empty() {
                info!("hs_fetch: using a warm circuit ({:?}) — no build wait", c.cid);
                return Ok((c.cid, c.path));
            }
        }
        debug!("hs_fetch: no warm circuit available, building one now");
        let c = self.build_pool_circuit(consensus, Some(avoid_hex)).await?;
        if c.path.is_empty() {
            return Err(Error::Handshake("hs_fetch: empty RP path".into()));
        }
        Ok((c.cid, c.path))
    }

    /// Which relays should hold this service's descriptor this period.
    ///
    /// Both the publisher and the client compute this, which is what lets a
    /// lookup ask specific relays instead of shouting at the whole network.
    /// Falls back to `None` when we have no consensus to draw a ring from —
    /// the caller then uses every peer it knows, which is what the old
    /// broadcast did.
    pub async fn responsible_hsdirs_for(&self, hs_id: &str) -> Option<Vec<String>> {
        use crate::directory::PeerFlags;
        // The same document circuits are built from (on --testnet, the
        // stand-in built from peers).
        let doc = self.circuit_consensus().await.ok()?;
        let relays: Vec<String> = doc.peers.iter()
            .filter(|p| PeerFlags::from_bits_truncate(p.flags).contains(PeerFlags::RUNNING))
            .map(|p| p.node_id_hex.clone())
            .collect();
        if relays.is_empty() { return None; }
        // Salt with the period's shared random value, so next period's ring
        // can't be computed today and ground against. If the authorities
        // didn't agree one, fall back to the network id and accept that the
        // ring is predictable — a predictable ring still beats a broadcast,
        // and pretending otherwise would be worse than saying so.
        let salt = if doc.shared_random.is_empty() {
            debug!("consensus carries no shared random value — HSDir ring \
                    positions are predictable this period. The authorities \
                    need two consecutive vote cycles to agree one.");
            doc.network_id.clone()
        } else {
            doc.shared_random.clone()
        };
        let period = crate::hs_identity::current_epoch();

        // Index by the blinded key, not the identity. A directory then holds
        // a descriptor it cannot attribute to a service, and cannot link to
        // the same service next period. Clients derive the same blinded key
        // from the address they typed, so they still know exactly who to ask.
        let ring_key = match crate::hs_identity::parse_hs_id(hs_id)
            .and_then(|pk| crate::hs_blind::blind_public(&pk, period, &salt))
        {
            Some(b) => hex::encode(b),
            // Not a valid key — nothing will resolve anyway, but fall back to
            // the raw id rather than silently returning no directories.
            None => hs_id.to_string(),
        };
        Some(crate::hsdir_ring::responsible_hsdirs(
            &ring_key, &relays, period, &salt))
    }

    /// Read-only propagation diagnostic for every local hidden service.
    ///
    /// For each service this reports the responsible HSDir set computed from
    /// the current consensus/ring, and which of those directories we currently
    /// hold a live link to. This is the fast way to tell whether descriptors
    /// can actually reach the nodes meant to hold them: if `linked_responsible`
    /// is empty while `responsible` is not, publishes fall back to broadcasting
    /// to whatever peers we do have, and the intended directories never receive
    /// the descriptor — which presents as dht_keys=0 on every node but the
    /// origin. Does not publish or mutate anything.
    pub async fn hs_diag(&self) -> Vec<serde_json::Value> {
        let linked: std::collections::HashSet<String> = {
            let peers = self.peers.read().await;
            peers.keys().map(hex::encode).collect()
        };
        let mut out = Vec::new();
        for hs_id in self.hs_mgr.list().await {
            let responsible = self.responsible_hsdirs_for(&hs_id).await;
            let (resp_list, linked_resp): (Vec<String>, Vec<String>) = match &responsible {
                Some(dirs) => {
                    let lr: Vec<String> = dirs.iter()
                        .filter(|d| linked.contains(*d))
                        .cloned()
                        .collect();
                    (dirs.clone(), lr)
                }
                None => (Vec::new(), Vec::new()),
            };
            out.push(serde_json::json!({
                "hs_id": hs_id,
                "responsible": resp_list,
                "responsible_count": resp_list.len(),
                "linked_responsible": linked_resp,
                "linked_responsible_count": linked_resp.len(),
                "has_consensus_ring": responsible.is_some(),
            }));
        }
        out
    }

    /// Load the sampled guard set from disk, or start one.
    ///
    /// The set is only a bound on how many guards ever learn our address if
    /// it survives restarts — an in-memory sample would be redrawn on every
    /// launch, which is the churn attack, self-inflicted.
    pub fn load_guard_sample(&self, path: std::path::PathBuf) {
        if let Ok(bytes) = std::fs::read(&path) {
            if let Ok(s) = serde_json::from_slice::<crate::guard_sample::SampledSet>(&bytes) {
                info!("guard sample: {} guard(s) remembered", s.len());
                *self.guard_sample.write().unwrap() = s;
            }
        }
        *self.guard_sample_path.write().unwrap() = Some(path);
    }

    pub(super) fn save_guard_sample(&self) {
        let path = match self.guard_sample_path.read().unwrap().clone() {
            Some(p) => p,
            None => return,
        };
        let s = self.guard_sample.read().unwrap().clone();
        if let Ok(j) = serde_json::to_vec_pretty(&s) {
            let _ = std::fs::write(&path, j);
        }
    }

    /// Note that a circuit completed through this guard.
    pub fn confirm_guard(&self, node_id_hex: &str) {
        {
            let mut s = self.guard_sample.write().unwrap();
            s.confirm(node_id_hex, crate::com::now_secs());
        }
        self.save_guard_sample();
    }

    /// This relay's own descriptor, signed with its identity key.
    ///
    /// A client-only node has none: a descriptor announces a relay to the
    /// authorities, and a client that sent one would be voted into the
    /// public consensus under its own address.
    pub fn my_descriptor(&self) -> Option<crate::relay_desc::RelayDescriptor> {
        if self.client_only.load(Ordering::Relaxed) { return None; }
        Some(crate::relay_desc::build(
            &self.identity,
            self.node_id_hex(),
            self.host.clone(),
            self.port,
            hex::encode(self.keypair.public_bytes()),
            self.family_key.read().unwrap().as_ref(),
            "default".to_string(),
            crate::com::now_secs(),
        ))
    }

    /// Verify and store a relay descriptor. A descriptor is self-certifying:
    /// its node id must be the hash of the key that signed it.
    ///
    /// Returns `true` only when the descriptor is NEW or CHANGED — that is the
    /// signal callers use to decide whether to gossip it onward. Returning true
    /// unconditionally (as this used to) made descriptor gossip non-
    /// terminating: every relay re-broadcast every descriptor it received to
    /// all of its peers, who re-broadcast in turn, forever. Because a
    /// descriptor is also sent on every new link, each reconnect kicked off a
    /// fresh flood; the floods saturated send queues, dropped links, and the
    /// drops caused more reconnects — a self-sustaining churn loop. Comparing
    /// against what we already hold makes the gossip terminate: a descriptor
    /// propagates once and then goes quiet until it genuinely changes.
    pub fn accept_descriptor(&self, d: crate::relay_desc::RelayDescriptor) -> bool {
        match crate::relay_desc::verify(&d, crate::com::now_secs()) {
            Ok(()) => {
                let mut map = self.descriptors.write().unwrap();
                // Only a strictly newer descriptor is news. A relay re-signs
                // its descriptor with a fresh `published` on every new link,
                // so several versions circulate at once; treating "different
                // signature" as news let an older version overwrite a newer
                // one and be re-gossiped, and two versions then chased each
                // other around the mesh indefinitely (thousands per second per
                // node). Older or repeated versions are neither stored nor
                // forwarded, so each version spreads once and then stops.
                let newer = match map.get(&d.node_id_hex) {
                    Some(existing) => d.published > existing.published,
                    None => true,
                };
                if newer {
                    map.insert(d.node_id_hex.clone(), d);
                }
                newer
            }
            Err(e) => {
                debug!("rejecting descriptor for {}: {:?}",
                       &d.node_id_hex[..12.min(d.node_id_hex.len())], e);
                false
            }
        }
    }

    /// Re-sign this relay's descriptor and send it to every peer, which
    /// gossips it on. Also stored locally, so an authority's own scanner
    /// sees its own relay the same way it sees everyone else's.
    pub async fn republish_descriptor(&self) {
        let Some(d) = self.my_descriptor() else { return };
        self.accept_descriptor(d.clone());
        for p in self.peer_conns().await {
            p.try_send_msg(&Message::RelayDesc(d.clone()));
        }
    }

    pub(super) async fn relay_desc_republish_loop(self: Arc<Self>) {
        let every = Duration::from_secs(crate::relay_desc::REPUBLISH_SECS);
        loop {
            tokio::select! {
                _ = tokio::time::sleep(every) => {}
                _ = self.shutdown.notified() => break,
            }
            if self.is_shutting_down() { break; }
            self.republish_descriptor().await;
        }
    }

    /// Every descriptor we hold, for the bandwidth scanner's vote.
    pub fn known_descriptors(&self) -> Vec<crate::relay_desc::RelayDescriptor> {
        self.descriptors.read().unwrap().values().cloned().collect()
    }

    /// Turn per-address rate limiting on. Off by default — a limiter that
    /// enables itself is a good way to break someone's testnet.
    pub fn set_dos_protection(&self, on: bool) {
        self.dos.lock().unwrap().set_enabled(on);
    }

    pub fn dos_enabled(&self) -> bool { self.dos.lock().unwrap().is_enabled() }

    /// Addresses currently being refused, worst first.
    pub fn dos_offenders(&self) -> Vec<(std::net::IpAddr, u64)> {
        self.dos.lock().unwrap().offenders()
    }

    /// Guards whose circuits fail far more often than the rest — possibly a
    /// guard steering us onto paths it controls, possibly just a bad relay.
    pub fn suspicious_guards(&self) -> Vec<(String, crate::path_bias::GuardStats)> {
        self.path_bias.lock().unwrap().suspicious()
    }

    /// Every guard's circuit success record, worst first.
    pub fn guard_stats(&self) -> Vec<(String, crate::path_bias::GuardStats)> {
        self.path_bias.lock().unwrap().all()
    }

    /// How long to wait for a circuit, learned from how long circuits
    /// actually take on this client's view of the network.
    pub fn circuit_timeout(&self) -> Duration {
        self.build_times.lock().unwrap().timeout()
    }

    /// Put this relay in an operator family by giving it the family key.
    ///
    /// Use the same key on every relay you run. Each relay's descriptor then
    /// carries a certificate from that key, and clients refuse to build a
    /// circuit through two of them, because two relays with one operator
    /// provide one relay's worth of anonymity while looking like two.
    pub fn set_family_key(&self, k: ed25519_dalek::SigningKey) {
        *self.family_key.write().unwrap() = Some(k);
    }

    /// This relay's family id (empty when it has no family key).
    pub fn family(&self) -> String {
        self.family_key.read().unwrap().as_ref()
            .map(|k| crate::relay_desc::family_id(&k.verifying_key().to_bytes()))
            .unwrap_or_default()
    }

    /// Dial a peer, with the future's type erased.
    ///
    /// `connect` spawns the peer read loop, which handles cells, which (for
    /// EXTEND2) dials the next hop — a genuine cycle. Every link in it is an
    /// `async fn` with an opaque return type, so the compiler chases the cycle
    /// forever ("cycle detected when computing type of opaque ..."). Declaring
    /// a concrete boxed type here breaks the chain.
    pub(super) fn connect_boxed(self: Arc<Self>, host: String, port: u16)
        -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>>
    {
        Box::pin(async move { self.connect(&host, port).await })
    }

    pub async fn build_circuit(
        self: Arc<Self>,
        path: Vec<crate::circuit::LinkSpec>,
    ) -> Result<crate::circuit::CircuitId> {
        use crate::circuit::{MAX_HOPS, CELL_SIZE};

        if path.is_empty() || path.len() > MAX_HOPS {
            return Err(Error::Handshake(format!(
                "build_circuit: path length {} out of range [1,{}]",
                path.len(), MAX_HOPS
            )));
        }
        // Link to the guard, and *only* the guard.
        //
        // This node used to open a direct connection to every hop, including
        // its own exit — which handed the exit operator the client's address
        // alongside the traffic it was carrying, the one pairing onion
        // routing exists to prevent. It also made guard pinning pointless:
        // guards limit who ever sees your address, which means nothing if you
        // dial every relay you route through.
        //
        // Now the client links to path[0] and extends through the circuit:
        // the guard dials the middle, the middle dials the exit (see the
        // Extend2 handler). Nobody past the guard learns who we are.
        {
            let ls = &path[0];
            let linked = self.peers.read().await.contains_key(&ls.node_id);
            if !linked {
                let host = ls.host.clone();
                let port = ls.port;
                debug!("build_circuit: dialling guard {}:{}", host, port);
                if let Err(e) = Arc::clone(&self).connect(&host, port).await {
                    // Record it, so entry_guard moves to the next primary
                    // instead of retrying a dead one on every circuit.
                    self.guard_mgr.mark_failure(&ls.node_id);
                    return Err(Error::Handshake(format!(
                        "build_circuit: dial guard {}:{} failed: {}", host, port, e
                    )));
                }
            }
            let ok = self.peers.read().await.contains_key(&ls.node_id);
            if !ok {
                return Err(Error::Handshake(format!(
                    "build_circuit: guard {} ({}:{}) answered with a different identity",
                    hex::encode(&ls.node_id[..6]), ls.host, ls.port
                )));
            }
        }
        {
            let peers = self.peers.read().await;
            // Only the guard needs a link — the rest of the path is reached
            // by extending through the circuit, which is the entire point.
            let ls = &path[0];
            if !peers.contains_key(&ls.node_id) {
                return Err(Error::Handshake(format!(
                    "build_circuit: guard ({}) not connected",
                    hex::encode(&ls.node_id[..6])
                )));
            }
        }

        // 1. CREATE to guard. The `guard_b` arg is the guard's x25519
        //    static public key — NOT its node_id. The receiver's
        //    server_handshake validates that the B in the message
        //    matches its own static public key.
        let guard = &path[0];
        let (cid, create_bytes) = {
            let mut mgr = self.circuits.write().await;
            mgr.start_circuit(guard.node_id, &guard.node_id, &guard.static_pub)?
        };
        self.send_circuit_cell(&guard.node_id, &create_bytes).await?;

        // 2. Wait for CREATED — we poll the origin state until the first
        //    hop appears. In practice the dispatch task installs it.
        //
        // The wait is learned rather than fixed: fifteen seconds is far too
        // long on a fast network (a dead guard costs the user the whole
        // fifteen) and too short on a slow one (we abandon circuits that were
        // about to complete, and rebuild them, making it slower still).
        let timeout = self.circuit_timeout();
        let build_started = std::time::Instant::now();
        // Counted from here: the guard has taken the circuit, so what happens
        // next is something it had a hand in. An unreachable guard is a
        // different failure and doesn't belong in this statistic.
        let guard_hex = hex::encode(guard.node_id);
        self.path_bias.lock().unwrap().note_attempt(&guard_hex);
        let start = std::time::Instant::now();
        loop {
            {
                let mgr = self.circuits.read().await;
                if let Some(oc) = mgr.origins.get(&cid) {
                    if oc.hops.len() >= 1 { break; }
                }
            }
            if start.elapsed() > timeout {
                return Err(Error::Handshake("circuit: CREATE timed out".into()));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // 3. Extend through remaining hops one at a time
        for (i, next) in path.iter().enumerate().skip(1) {
            let extend_bytes: [u8; CELL_SIZE] = {
                let mut mgr = self.circuits.write().await;
                mgr.extend_circuit(cid, next.clone())?
            };
            self.send_circuit_cell(&guard.node_id, &extend_bytes).await?;

            let need_hops = i + 1;
            let start = std::time::Instant::now();
            loop {
                {
                    let mgr = self.circuits.read().await;
                    if let Some(oc) = mgr.origins.get(&cid) {
                        if oc.hops.len() >= need_hops { break; }
                    }
                }
                if start.elapsed() > timeout {
                    return Err(Error::Handshake(format!(
                        "circuit: EXTEND to hop {} timed out", i
                    )));
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }

        // ── Padding pump ─────────────────────────────────────────
        //
        // Each circuit gets a per-circuit padding scheduler. By
        // default this is `NoPadding` (no traffic generated); set
        // a different scheduler via `CircuitManager::set_padding_scheduler`
        // before/during construction to enable padding.
        //
        // This task polls the scheduler at most every 50ms and
        // emits RELAY_DROP cells through the guard hop on the
        // scheduler's say-so. The DROP cells are recognized and
        // discarded by the receiving relay (see
        // `RelayCommand::Drop` handling in node.rs::dispatch).
        //
        // The task exits when the circuit is destroyed (origin
        // record removed from the manager).
        let pad_node = Arc::clone(&self);
        let pad_cid = cid;
        tokio::spawn(async move {
            pad_node.padding_pump_loop(pad_cid).await;
        });

        // Only successful builds are recorded. A timeout says how long we
        // were willing to wait, not how long circuits take — feeding it back
        // would drag the timeout down towards itself until nothing ever
        // completed.
        self.build_times.lock().unwrap().record(build_started.elapsed());
        self.path_bias.lock().unwrap().note_success(&guard_hex);
        // A guard that has actually carried a circuit outranks one that
        // merely looks reachable, and keeps that seniority.
        self.confirm_guard(&guard_hex);

        Ok(cid)
    }

    /// Per-circuit padding pump. Runs until the circuit is destroyed
    /// or the scheduler indicates `Never`. Polls at most every 50ms;
    /// when the scheduler says `Now`, emits a RELAY_DROP cell. When
    /// it says `SleepFor(d)`, sleeps for `d` (capped at 5s so the
    /// task is responsive to circuit teardown).
    pub(super) async fn padding_pump_loop(self: Arc<Self>, cid: crate::circuit::CircuitId) {
        use crate::circuit::{RelayCell, RelayCommand};
        use crate::padding::PadDecision;
        use std::time::Instant;

        const MAX_SLEEP: Duration = Duration::from_secs(5);
        const MIN_SLEEP: Duration = Duration::from_millis(50);
        let mut idle_polls = 0u32;

        loop {
            // Snapshot what we need from the circuit and drop the lock
            // before sleeping or emitting (lock contention would
            // otherwise stall the dispatch path).
            let (scheduler, _guard_peer, scheduler_name) = {
                let mgr = self.circuits.read().await;
                let Some(oc) = mgr.origins.get(&cid) else {
                    // Circuit gone → exit task.
                    return;
                };
                (Arc::clone(&oc.padding_scheduler), oc.peer, oc.padding_scheduler.name().to_string())
            };

            // For NoPadding we still want a low-frequency wake-up
            // so the pump can pick up a scheduler that's swapped in
            // later via set_padding_scheduler. Sleep ~5s and re-check.
            if scheduler_name == "none" {
                // Short at first, so a scheduler installed just after the
                // build (HS setup padding) starts while the circuit is new.
                tokio::time::sleep(if idle_polls < 10 { MIN_SLEEP * 2 } else { MAX_SLEEP }).await;
                idle_polls += 1;
                continue;
            }

            let now = Instant::now();
            match scheduler.should_pad_now(now) {
                PadDecision::Never => return,
                PadDecision::SleepFor(d) => {
                    let dur = d.clamp(MIN_SLEEP, MAX_SLEEP);
                    tokio::time::sleep(dur).await;
                    continue;
                }
                PadDecision::Now => {
                    // Build a DROP cell. Payload bytes are random so
                    // the cell isn't distinguishable from real DATA
                    // traffic by ciphertext alone.
                    let mut payload = vec![0u8; 32];
                    rand::rngs::OsRng.fill_bytes(&mut payload);
                    // Validate it round-trips cleanly before sending.
                    if RelayCell::new(
                        RelayCommand::Drop, 0, payload.clone(),
                    ).is_err() {
                        return;
                    }

                    // Onion-encrypt and send via the guard. We use
                    // send_stream_relay which handles the layered
                    // encryption; if it fails (circuit destroyed),
                    // exit the task.
                    if let Err(_) = self.send_stream_relay(
                        cid, 0, RelayCommand::Drop, payload,
                    ).await {
                        return;
                    }

                    scheduler.on_padding_cell(now);
                    // After emitting, give the scheduler a chance to
                    // re-evaluate; loop back to should_pad_now.
                    tokio::time::sleep(MIN_SLEEP).await;
                }
            }
        }
    }

    /// Build a circuit with a specific padding scheduler attached.
    ///
    /// Equivalent to calling `build_circuit` and then immediately
    /// `set_padding_scheduler`, except: this version installs the
    /// scheduler *before* spawning the padding pump, so the pump
    /// immediately uses the requested scheduler instead of cycling
    /// through one wakeup with `NoPadding` before being replaced.
    ///
    /// Pass an `Arc<NoPadding>` (the default) to disable padding
    /// for this circuit even if the operator sets a network-wide
    /// default later — useful for circuits where padding overhead
    /// matters more than fingerprinting resistance (e.g. internal
    /// bandwidth scans).
    pub async fn build_circuit_with_padding(
        self: Arc<Self>,
        path: Vec<crate::circuit::LinkSpec>,
        scheduler: Arc<dyn crate::padding::PaddingScheduler>,
    ) -> Result<crate::circuit::CircuitId> {
        let cid = Arc::clone(&self).build_circuit(path).await?;
        // Install scheduler before the next padding pump iteration
        // wakes up. There's a small race window where the pump may
        // sample the default `NoPadding` once; we accept that — the
        // worst case is one missed pad cycle (~50ms), which is
        // operationally insignificant.
        let mut mgr = self.circuits.write().await;
        mgr.set_padding_scheduler(cid, scheduler);
        Ok(cid)
    }

    /// The padding an HS circuit gets: the operator's scheduler if one is
    /// set, otherwise prop 302-style setup padding, fresh per circuit.
    pub(super) async fn hs_padding_for_circuit(&self) -> Arc<dyn crate::padding::PaddingScheduler> {
        match self.hs_padding_scheduler.read().await.clone() {
            Some(s) => s,
            None => Arc::new(crate::padding::SetupPadding::new_random()),
        }
    }

    /// Build an HS-related circuit using layer-2 vanguards for hop 2.
    ///
    /// HS-related circuits include:
    /// - introduction circuits (HS → IP)
    /// - rendezvous circuits (HS → RP, client → RP)
    ///
    /// For these circuits, the second hop is selected from a small
    /// rotating set of "vanguards" — long-lived (~10 day) helper
    /// relays. This defends against guard-discovery attacks where
    /// an adversary forces the HS to build many circuits and waits
    /// to be selected as the random second hop, then probes from
    /// there to find the actual guard.
    ///
    /// `candidate_paths` is a list of paths the daemon would
    /// otherwise have built. The first hop is taken from
    /// `candidate_paths[0]` (caller's guard choice). The second hop
    /// is replaced with a layer-2 vanguard when available; if no
    /// vanguards are populated yet, the original second hop is
    /// used and added to the vanguard set for next time.
    /// Subsequent hops (if any) come from the original path.
    ///
    /// Returns the cid of the built circuit.
    pub async fn build_hs_circuit(
        self: Arc<Self>,
        candidate_path: Vec<crate::circuit::LinkSpec>,
    ) -> Result<crate::circuit::CircuitId> {
        if candidate_path.len() < 2 {
            // Vanguards only matter for ≥2-hop circuits. Fall through
            // to regular build for trivial cases.
            return Arc::clone(&self).build_circuit_with_padding(candidate_path, self.hs_padding_for_circuit().await).await;
        }

        let mut path = candidate_path.clone();

        // Try to substitute hop 2 with a layer-2 vanguard. If we
        // have one, use it. If not, populate the vanguard set with
        // hop 2 (the originally-selected relay) so next time we have
        // a vanguard to pick from.
        // A vanguard that is already another hop on this path would make a
        // relay extend to itself; build the candidate path unchanged instead.
        let pick = self.vanguards.pick_layer2().filter(|vg| {
            !path.iter().enumerate().any(|(i, h)| i != 1 && hex::encode(h.node_id) == vg.node_id_hex)
        });
        if let Some(vg) = pick {
            // Convert vanguard entry into LinkSpec
            let vg_node_id: [u8; 32] = match hex::decode(&vg.node_id_hex)
                .ok().and_then(|v| v.try_into().ok())
            {
                Some(b) => b,
                None => {
                    tracing::warn!("vanguard has malformed node_id, falling back to candidate");
                    // Fall through to populating with the candidate
                    self.populate_vanguard(&path[1]);
                    return Arc::clone(&self).build_circuit_with_padding(path, self.hs_padding_for_circuit().await).await;
                }
            };
            let vg_static_pub: [u8; 32] = match hex::decode(&vg.static_pub_hex)
                .ok().and_then(|v| v.try_into().ok())
            {
                Some(b) => b,
                None => {
                    self.populate_vanguard(&path[1]);
                    return Arc::clone(&self).build_circuit_with_padding(path, self.hs_padding_for_circuit().await).await;
                }
            };

            // No direct link to the vanguard is needed, or wanted: hop 2 is
            // reached by EXTEND through the guard, and only the guard should
            // ever see this node's address. Whether the vanguard is up is
            // learned from the build itself (marked unreachable on failure).
            tracing::debug!("HS circuit using vanguard {} for hop 2",
                &vg.node_id_hex[..8]);
            path[1] = crate::circuit::LinkSpec {
                host:       vg.host.clone(),
                port:       vg.port,
                node_id:    vg_node_id,
                static_pub: vg_static_pub,
            };

            // Build, then mark vanguard as used on success
            let result = Arc::clone(&self).build_circuit_with_padding(path, self.hs_padding_for_circuit().await).await;
            if result.is_ok() {
                self.vanguards.mark_used(&vg.node_id_hex);
            } else {
                self.vanguards.mark_unreachable(&vg.node_id_hex);
            }
            return result;
        }

        // No vanguards populated yet — use candidate path as-is and
        // populate the vanguard set with hop 2 for next time.
        self.populate_vanguard(&path[1]);
        Arc::clone(&self).build_circuit_with_padding(path, self.hs_padding_for_circuit().await).await
    }

    pub(super) fn populate_vanguard(&self, hop: &crate::circuit::LinkSpec) {
        let added = self.vanguards.add_candidate(
            &hex::encode(hop.node_id),
            &hop.host,
            hop.port,
            &hex::encode(hop.static_pub),
        );
        if added {
            tracing::debug!("vanguard set: added {} ({}:{})",
                &hex::encode(&hop.node_id[..6]), hop.host, hop.port);
        }
    }

    /// Set the padding scheduler used for HS-side circuits.
    ///
    /// Applies to circuits built by the HS rendezvous drain. Pass
    /// `None` to disable padding (default behavior). Pass an
    /// `Arc<ConstantRate>` or `Arc<AdaptiveBurst>` to enable
    /// per-circuit padding for every HS rendezvous circuit this
    /// node builds going forward.
    ///
    /// Existing circuits aren't retroactively updated — their
    /// schedulers were captured at build time. Only new circuits
    /// pick up this change.
    pub async fn set_hs_padding_scheduler(
        &self,
        scheduler: Option<Arc<dyn crate::padding::PaddingScheduler>>,
    ) {
        *self.hs_padding_scheduler.write().await = scheduler;
    }

    /// Resolve an HS descriptor to a usable intro point.
    ///
    /// Two cases:
    ///
    /// **Public service** (`descriptor.client_auth.is_none()`):
    /// returns `descriptor.intro_pub` parsed as `[u8; 32]`. This is
    /// what every client could already do; the helper just centralizes
    /// the parsing.
    ///
    /// **Client-authorized service** (`descriptor.client_auth.is_some()`):
    /// the plaintext intro fields are blank. The function tries each
    /// of `client_secrets` in turn against the descriptor's
    /// `ClientAuthBlock`. The first secret that successfully decrypts
    /// a wrapped key (and thus the intro details) wins; we return the
    /// recovered (intro_pub, intro_host, intro_port).
    ///
    /// Returns `Ok(None)` if the descriptor is client-authorized and
    /// none of the supplied secrets are authorized — i.e. this client
    /// can't reach this hidden service. Caller should treat this as
    /// "not authorized," not as a transient error.
    ///
    /// Returns `Err(...)` if the descriptor signature doesn't verify,
    /// the public intro_pub is malformed, or the AEAD decrypt of an
    /// authorized entry fails (which shouldn't happen — that would
    /// indicate corruption).
    pub fn resolve_hs_descriptor(
        descriptor: &crate::wire::HsDescriptor,
        client_secrets: &[x25519_dalek::StaticSecret],
    ) -> Result<Option<ResolvedIntro>> {
        // Step 1: signature must verify regardless of auth model
        crate::hs_identity::verify_descriptor(descriptor)?;

        // Step 2: dispatch on auth model
        match &descriptor.client_auth {
            None => {
                // Public service — parse the plaintext intro_pub
                let intro_pub_bytes: [u8; 32] = hex::decode(&descriptor.intro_pub)
                    .map_err(|e| Error::Crypto(format!("intro_pub hex: {e}")))?
                    .try_into()
                    .map_err(|_| Error::Crypto("intro_pub size".into()))?;
                Ok(Some(ResolvedIntro {
                    intro_pub:  intro_pub_bytes,
                    intro_host: descriptor.intro_host.clone(),
                    intro_port: descriptor.intro_port,
                    intro_node_id: hex::decode(&descriptor.intro_node_id)
                        .ok().and_then(|v| v.try_into().ok())
                        .unwrap_or([0u8; 32]),
                    pow: descriptor.pow.clone(),
                }))
            }
            Some(block) => {
                // Client-authorized — try each provided secret. We
                // don't short-circuit on first error; a malformed
                // entry should be skipped silently (already done by
                // decrypt_intro_with_client_secret).
                for sec in client_secrets {
                    match crate::client_auth::decrypt_intro_with_client_secret(
                        block, sec,
                    )? {
                        Some(intro_secret) => {
                            // Successfully recovered the intro point
                            let intro_pub_bytes: [u8; 32] = hex::decode(&intro_secret.intro_pub)
                                .map_err(|e| Error::Crypto(
                                    format!("recovered intro_pub hex: {e}")))?
                                .try_into()
                                .map_err(|_| Error::Crypto(
                                    "recovered intro_pub size".into()))?;
                            return Ok(Some(ResolvedIntro {
                                intro_pub:  intro_pub_bytes,
                                intro_host: intro_secret.intro_host,
                                intro_port: intro_secret.intro_port,
                                intro_node_id: hex::decode(&intro_secret.intro_node_id)
                                    .ok().and_then(|v| v.try_into().ok())
                                    .unwrap_or([0u8; 32]),
                                pow: descriptor.pow.clone(),
                            }));
                        }
                        None => continue, // try next secret
                    }
                }
                // No supplied secret was authorized
                Ok(None)
            }
        }
    }

    /// Report on existing circuits. Returns `(origin_count,
    /// relay_count)` — how many circuits this node originated vs.
    /// how many it participates in as a middle/exit hop.
    pub async fn circuit_status(&self) -> (usize, usize) {
        let mgr = self.circuits.read().await;
        (mgr.origins.len(), mgr.relays.len())
    }

    /// Tear down an origin circuit. Sends DESTROY upstream and removes
    /// local state.
    pub async fn destroy_circuit(&self, cid: crate::circuit::CircuitId) -> Result<()> {
        self.hs_streams.write().await.remove(&cid);
        use crate::circuit::{Cell, CellCommand};

        let guard_peer = {
            let mgr = self.circuits.read().await;
            mgr.origins.get(&cid).map(|c| c.peer)
        };
        let Some(guard) = guard_peer else { return Ok(()); };

        let cell  = Cell::with_payload(cid, CellCommand::Destroy, &[0u8])?;
        let bytes = cell.to_bytes();
        let _ = self.send_circuit_cell(&guard, &bytes).await;

        let mut mgr = self.circuits.write().await;
        mgr.destroy(guard, cid);
        Ok(())
    }
}
