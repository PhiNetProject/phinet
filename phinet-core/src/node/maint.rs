//! Background maintenance loops: reaper, keepalive, guards, links, consensus, republish.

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
    // ── Background loops ──────────────────────────────────────────────

    /// Evict peers silent (no cell, not even padding) for more than
    /// `STALE_PEER_SECS` as of `now`. Returns the evicted node ids.
    /// Removing them from the peer table + routing is what stops a
    /// vanished node from being snapshotted into the consensus as a
    /// ghost. Called on a timer; also directly unit-tested.
    pub async fn reap_dead_peers(&self, now: u64) -> Vec<[u8; 32]> {
        let dead: Vec<([u8; 32], Arc<PeerConn>)> = {
            let peers = self.peers.read().await;
            peers.iter()
                .filter(|(_, p)| p.idle_secs(now) > STALE_PEER_SECS)
                .map(|(id, p)| (*id, Arc::clone(p)))
                .collect()
        };
        let mut reaped = Vec::new();
        for (id, conn) in dead {
            // Same pointer-identity discipline the reader cleanup uses. The
            // snapshot above is taken under a read guard that is then released;
            // a peer that relinks before we get the write guard has a NEW
            // entry, and removing it by id alone would delete a live link whose
            // own cleanup can then never fire (its ptr-eq check won't match).
            let removed = {
                let mut peers = self.peers.write().await;
                match peers.get(&id) {
                    Some(p) if Arc::ptr_eq(p, &conn) => peers.remove(&id).is_some(),
                    _ => false,
                }
            };
            if !removed { continue; }
            self.forget_link(&id, &conn.queues).await;
            // Evicting the entry is not closing the link. Without this the
            // reader/writer/padding tasks keep the socket open and keep padding
            // a peer we have forgotten, so the remote never sees silence, never
            // reaps its side, and rejects every redial as a duplicate.
            conn.close();
            self.routing.remove_peer(&id);
            self.guard_mgr.mark_failure(&id);
            info!("Peer {}… reaped (silent >{}s)",
                  &hex::encode(id)[..12], STALE_PEER_SECS);
            reaped.push(id);
        }
        reaped
    }

    pub(super) async fn guard_refresh_loop(self: Arc<Self>) {
        loop {
            tokio::select! {
                _ = time::sleep(Duration::from_secs(60)) => {}
                _ = self.shutdown.notified() => break,
            }
            if self.is_shutting_down() { break; }

            // Consensus-driven guard maintenance: pin a persistent guard
            // set drawn from the *consensus* (not just peers we already
            // know) and actively dial guards we aren't linked to. This is
            // what turns a bootstrap star into a consensus-driven
            // topology — every node learns all relays from the consensus
            // and maintains links to its sticky guards, instead of only
            // knowing whoever it happened to bootstrap against.
            self.maintain_guards_from_consensus().await;

            // Guards aren't enough. `build_circuit` needs a live link to
            // *every* hop, and lookups broadcast to whatever is in `peers`,
            // so a client whose middle/exit links have dropped can neither
            // build a path nor find a hidden service — it just reports
            // "not connected" and "not found" while the consensus insists
            // those relays are running. Redial anything in the consensus
            // we've lost. On a small network that's a handful of links; a
            // large one should narrow this to relays we actually intend to
            // use.
            self.maintain_links_from_consensus().await;

            // Keep the exemption list current: a relay's normal work — many
            // circuits, constantly — is indistinguishable from the flood we're
            // defending against, so rate-limiting our own peers would break
            // the network to protect it. Refreshed from the consensus so a
            // relay that joins stops being limited without a restart.
            {
                let exempt: Vec<std::net::IpAddr> = match self.cached_consensus.read().await.as_ref() {
                    Some(doc) => doc.peers.iter()
                        .filter_map(|p| p.host.parse::<std::net::IpAddr>().ok())
                        .collect(),
                    None => Vec::new(),
                };
                let mut g = self.dos.lock().unwrap();
                g.set_exempt(exempt);
                g.cleanup();
                if g.is_enabled() {
                    for (ip, n) in g.offenders().into_iter().take(3) {
                        warn!("rate limiting {}: {} request(s) refused", ip, n);
                    }
                }
            }

            // A guard that fails almost every circuit may be steering us onto
            // paths it controls — the failures look like an unreliable
            // network, and retrying is exactly what the attack wants. Say so
            // rather than acting: dropping guards automatically hands an
            // attacker a lever to make us go shopping for new ones.
            for (g, st) in self.suspicious_guards() {
                warn!("guard {} has completed {}/{} circuits ({:.0}%). That is far \
                       worse than a healthy relay and may mean it is failing \
                       circuits it can't observe, to push you onto ones it can. \
                       Consider replacing it.",
                      &g[..12.min(g.len())], st.successes, st.attempts,
                      st.success_rate() * 100.0);
            }

            // Keep the in-memory guard set — the one circuit path selection
            // actually uses — in sync with the PERSISTENT sample.
            //
            // This used to be `select_guards(routing.all_peers(), 3, &[])`,
            // which re-derived guards every tick by walking the routing table
            // and taking the first three with distinct /16s. That bypassed the
            // entire guard discipline: the sample, the confirmed ordering, the
            // stickiness, the retry backoff — all of it landed in guard_mgr and
            // was then ignored by the code that picks the first hop. Because
            // routing.all_peers() has no stable order and changes as links come
            // and go, the effective guard could change on any tick. That is the
            // behaviour guards exist to prevent: every rotation is another relay
            // learning this client's address, and an adversary who can churn
            // your links can walk you across the network.
            //
            // Tor's rule (entrynodes.c, entry_guards_update_primary) is to build
            // the primary list from confirmed guards first, then previously
            // primary ones, then fill from the sample — never fresh from the
            // consensus. SampledSet::primary() already implements exactly that
            // ordering, so the fix is to use it: resolve the primary node ids to
            // the PeerInfo we hold for them and publish that as the guard set.
            let primary_ids: Vec<String> = {
                let live: Vec<String> = self.routing.all_peers()
                    .iter().map(|p| p.node_id_hex()).collect();
                self.guard_sample.read().unwrap().primary(&live)
            };
            let guards: Vec<PeerInfo> = if primary_ids.is_empty() {
                // No sample yet (first run, before the first consensus). Seed
                // from the routing table so the client can bootstrap at all;
                // maintain_guards_from_consensus will populate the sample on
                // the next tick and this branch stops being taken.
                let peers = self.routing.all_peers();
                onion::select_guards(&peers, 3, &[]).into_iter().cloned().collect()
            } else {
                let peers = self.routing.all_peers();
                primary_ids.iter()
                    .filter_map(|id| peers.iter().find(|p| &p.node_id_hex() == id).cloned())
                    .collect()
            };
            *self.guards.write().await = guards;
        }
    }

    /// Feed the current consensus into the persistent guard manager and
    /// dial any pinned guard we're not currently connected to. Guards are
    /// sticky (persisted across restarts by `GuardManager`), reachability
    /// is tracked per-guard, and unreachable guards are eventually
    /// dropped and replaced — the Tor guard discipline.
    /// Re-dial consensus relays we've lost a link to.
    ///
    /// Bootstrap only runs at startup, and guard maintenance only redials
    /// guards — so a dropped link to a middle or exit was never restored.
    /// Circuits through it then failed permanently ("hop N not connected")
    /// even though the relay was up and in the consensus, and a client that
    /// lost every link went quiet: nothing to send an HsLookup to, so every
    /// address resolved to "not found".
    pub(super) async fn maintain_links_from_consensus(self: &Arc<Self>) {
        let me = self.node_id();
        let entries = match self.cached_consensus.read().await.as_ref() {
            Some(doc) => doc.peers.clone(),
            None => return,
        };

        // Repopulate the DHT routing table from our LIVE PEERS.
        //
        // register_peer admits a peer to the routing table only if it is a
        // consensus relay, and that check fails closed when no consensus has
        // loaded yet. On startup, links form before the first consensus fetch
        // completes, so every peer is (correctly) refused — but nothing ever
        // re-admitted them, leaving the routing table permanently empty. A node
        // with an empty table cannot answer DHT lookups, which surfaced as
        // "EXTEND to hop 1 timed out".
        //
        // Crucially this re-admits *connected* peers, not consensus entries.
        // The consensus does not carry a WireCert, and handle_dht_find hands
        // routing entries (cert included) to other nodes in DhtFound replies —
        // so synthesising entries with a default/empty cert publishes garbage
        // records network-wide. A live PeerConn carries the real cert from its
        // handshake, so re-admitting from `peers` keeps every routing entry
        // authentic. Anything in the consensus we are not linked to does not
        // belong in a routing table that describes who we can actually reach.
        let client_only = self.client_only.load(std::sync::atomic::Ordering::Relaxed);
        {
            let live: Vec<PeerInfo> = {
                let p = self.peers.read().await;
                p.values().map(|c| c.info.clone()).collect()
            };
            for info in live {
                if info.node_id == me { continue; }
                if self.is_consensus_relay(&info.node_id).await {
                    self.routing.add_peer(info);
                }
            }
        }

        // Which relays do we open links to?
        //
        // A relay links to every other relay: that mesh is the network.
        //
        // A CLIENT links only to its guards. This is the whole point of the
        // guard design — a client's address is learned by whichever relay it
        // connects to, so the number of relays it ever connects to is the
        // number that can ever learn where it is. Dialing every relay in the
        // consensus hands the client's address to the entire network, which
        // defeats guard selection no matter how carefully the guards are
        // sampled. (Observed directly: a client appeared in all five relays'
        // peer tables, each with its real IP.)
        //
        // Circuits reach non-guard relays by *extending through* a guard, never
        // by dialing them, so restricting outbound links costs a client
        // nothing in reachability.
        //
        // Note the bootstrap case: a client with no guards yet has nothing to
        // dial, so guard candidates must be seeded first. maintain_guards_from_
        // consensus offers every consensus relay as a candidate and the
        // GuardManager pins a capped set, which this then honours.
        for p in &entries {
            let nid = match hex::decode(&p.node_id_hex).ok()
                .and_then(|v| <[u8; 32]>::try_from(v).ok()) {
                Some(n) => n,
                None => continue,
            };
            if nid == me { continue; }
            if client_only && !self.guard_mgr.is_guard(&nid) {
                continue;
            }
            if self.peers.read().await.contains_key(&nid) { continue; }
            // Both ends may dial (this restores full connectivity — an earlier
            // attempt to have only the lower id dial stranded pairs whenever the
            // designated dialer couldn't reach its peer, with no fallback). The
            // simultaneous-dial race is instead resolved in register_peer, where
            // a duplicate link is dropped and a dead entry may be replaced.
            let node = Arc::clone(self);
            let host = p.host.clone();
            let port = p.port;
            tokio::spawn(async move {
                match node.connect(&host, port).await {
                    Ok(_)  => info!("relinked to {}:{}", host, port),
                    Err(e) => debug!("relink {}:{} failed: {}", host, port, e),
                }
            });
        }

        // Settle a client onto its guards.
        //
        // Restricting the dial loop above is not enough on its own: bootstrap
        // dials every --bootstrap address at startup, before any guard exists,
        // and those links then persist because nothing tears them down. The
        // observable result was a client holding links to four relays while
        // only one was its guard — four relays learning an address that should
        // have reached one.
        //
        // Bootstrap is still how a client gets in; it just shouldn't be where
        // it stays. Once guards are chosen, drop links that are neither a guard
        // nor carrying traffic, and the client converges on its guard set.
        //
        // Two conditions protect live work. A link with any origin circuit
        // through it, or any relay circuit touching it, is left alone — closing
        // those would break in-flight requests, including a hidden-service
        // rendezvous mid-fetch. And this only runs in client mode: a relay is
        // supposed to hold links to the whole mesh.
        if client_only {
            let guard_ok = self.guard_mgr.active_count() > 0;
            if guard_ok {
                // Protect the guards circuits actually use. These are the
                // primaries derived from the persistent sample and published to
                // self.guards; keying off a different set (e.g. guard_mgr alone)
                // can disagree with what circuits are built through, and then
                // settling drops the link a circuit is about to need.
                let guard_ids: std::collections::HashSet<[u8; 32]> = {
                    let g = self.guards.read().await;
                    g.iter().map(|p| p.node_id).collect()
                };
                let busy: std::collections::HashSet<[u8; 32]> = {
                    let c = self.circuits.read().await;
                    let mut s: std::collections::HashSet<[u8; 32]> =
                        c.origins.values().map(|o| o.peer).collect();
                    for (pid, _) in c.relays.keys() {
                        s.insert(*pid);
                    }
                    s
                };
                let drop_ids: Vec<[u8; 32]> = {
                    let peers = self.peers.read().await;
                    peers.keys()
                        .filter(|id| !guard_ids.contains(*id))
                        .filter(|id| !self.guard_mgr.is_guard(id))
                        .filter(|id| !busy.contains(*id))
                        .copied()
                        .collect()
                };
                for id in drop_ids {
                    if let Some(c) = self.peers.write().await.remove(&id) {
                        self.forget_link(&id, &c.queues).await;
                    }
                    self.routing.remove_peer(&id);
                    info!("client: released non-guard link {}… (settling onto guards)",
                          &hex::encode(id)[..12]);
                }
            }
        }
    }

    pub(super) async fn maintain_guards_from_consensus(self: &Arc<Self>) {        let me = self.node_id();

        // 1. Offer every consensus relay (except us) as a guard
        //    candidate. GuardManager caps the set at MAX_GUARDS and
        //    ignores duplicates, so this pins a stable set.
        let entries = {
            match self.cached_consensus.read().await.as_ref() {
                Some(doc) => doc.peers.clone(),
                None => return, // no consensus yet — nothing to do
            }
        };
        // Build the set of node_ids currently in the consensus, and
        // retire any pinned guard no longer in it (a stale ghost whose
        // identity no longer exists). Doing this first frees slots so the
        // current relays can be pinned.
        let consensus_ids: std::collections::HashSet<[u8; 32]> = entries.iter()
            .filter_map(|p| hex::decode(&p.node_id_hex).ok()
                .and_then(|v| <[u8; 32]>::try_from(v).ok()))
            .filter(|id| *id != me)
            .collect();
        let pruned = self.guard_mgr.retain_ids(&consensus_ids);
        if pruned > 0 {
            info!("guard: retired {} stale guard(s) not in the consensus", pruned);
        }

        // Same treatment for the DHT routing table: evict any identity not in
        // the current consensus. Without this the table accumulates foreign
        // node_ids — observed as known_nodes=6 on a 5-relay fleet, where two of
        // the six were ids belonging to no consensus relay (stale ghosts from a
        // previous incarnation or unauthorized ids learned via DHT gossip).
        // These inflate the count and can distort ring/closest() selection.
        let routing_pruned = self.routing.retain_ids(&consensus_ids);
        if routing_pruned > 0 {
            info!("routing: evicted {} node(s) not in the consensus", routing_pruned);
        }

        // Only guards from the sample are ever offered as candidates.
        //
        // Previously every relay in the consensus was a candidate, and
        // whenever a guard slot freed — retirement, a day of unreachability —
        // the next relay in consensus order filled it. That put no bound on
        // how many distinct guards a client would try over its life, and each
        // one it tries learns its address. An adversary didn't need luck,
        // only patience: cause churn, wait for the client to draw again.
        //
        // The sample decides once which guards we are ever willing to use.
        // Churn now rotates us within that set instead of introducing us to
        // the network.
        let me_hex = hex::encode(me);
        let candidates: Vec<String> = entries.iter()
            .filter(|p| p.node_id_hex != me_hex)
            .map(|p| p.node_id_hex.clone())
            .collect();
        let live = candidates.clone();   // entries are already RUNNING-filtered
        let added = {
            let mut smp = self.guard_sample.write().unwrap();
            let mut rng = rand::thread_rng();
            smp.maybe_extend(&mut rng, &candidates, &live, crate::com::now_secs())
        };
        if added > 0 {
            info!("guard sample: added {} guard(s) (sample is the bound on how \
                   many relays ever learn this client's address)", added);
            self.save_guard_sample();
        }

        let primary = self.guard_sample.read().unwrap().primary(&live);
        // Tell the guard manager which entries are primary so retry backoff
        // uses the eager schedule for the guards we actually depend on.
        self.guard_mgr.set_primaries(&primary);
        for p in &entries {
            if !primary.contains(&p.node_id_hex) { continue; }
            let nid = match hex::decode(&p.node_id_hex).ok()
                .and_then(|v| <[u8; 32]>::try_from(v).ok()) {
                Some(n) => n,
                None => continue,
            };
            if nid == me { continue; }
            self.guard_mgr.add_candidate(&nid, &p.host, p.port);
        }

        // 2. Dial guards we're not linked to (respecting retry backoff).
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs()).unwrap_or(0);
        let connected: std::collections::HashSet<[u8; 32]> =
            self.peers.read().await.keys().copied().collect();

        for g in self.guard_mgr.list() {
            let nid = match g.node_id_bytes() { Ok(n) => n, Err(_) => continue };
            if connected.contains(&nid) {
                self.guard_mgr.mark_success(&nid);   // still linked — refresh liveness
                continue;
            }
            if !g.should_try(now) { continue; }      // backoff not elapsed
            // Bounded dial so an unreachable (e.g. NAT'd) guard can't
            // stall the loop.
            let dial = tokio::time::timeout(
                Duration::from_secs(10),
                Arc::clone(self).connect(&g.host, g.port),
            ).await;
            match dial {
                Ok(Ok(())) => {
                    self.guard_mgr.mark_success(&nid);
                    info!("guard: connected to {} @{}:{}",
                          &g.node_id[..12.min(g.node_id.len())], g.host, g.port);
                }
                Ok(Err(e)) => {
                    self.guard_mgr.mark_failure(&nid);
                    debug!("guard: dial {} failed: {}",
                           &g.node_id[..12.min(g.node_id.len())], e);
                }
                Err(_) => {
                    self.guard_mgr.mark_failure(&nid);
                    debug!("guard: dial {} timed out", &g.node_id[..12.min(g.node_id.len())]);
                }
            }
        }
        self.guard_mgr.save_best_effort();
    }


}
