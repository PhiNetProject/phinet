//! Directory/DHT: lookups, hidden-service descriptor resolution, board.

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
    // ── DHT ───────────────────────────────────────────────────────────

    pub(super) async fn handle_dht_find(&self, msg: DhtFind, src: &Arc<PeerConn>) {
        let target: [u8; 32] = hex::decode(&msg.target)
            .ok().and_then(|b| b.try_into().ok()).unwrap_or([0u8; 32]);
        let nodes = self.routing.closest(&target, crate::dht::K)
            .into_iter().map(|p| DhtPeerInfo {
                node_id:    p.node_id_hex(),
                host:       p.host,
                port:       p.port,
                cert:       p.cert,
                static_pub: p.static_pub,
            }).collect();
        let _ = src.send_msg(&Message::DhtFound(DhtFound {
            req_id: msg.req_id,
            target: msg.target,
            nodes,
        })).await;
    }

    /// Add nodes learned from a DHT lookup reply.
    ///
    /// Gated on consensus membership for the same reason as `register_peer`:
    /// this is the path by which addresses travel between nodes, so an
    /// unlisted address admitted here is an address propagated network-wide.
    /// Without the check, a client's address learned by one relay would spread
    /// to every relay that queried it — which is exactly how a phone on a
    /// carrier NAT ended up in the routing table of a relay it had never
    /// spoken to. A peer we cannot find in the consensus is not routing
    /// infrastructure and is dropped.
    pub(super) async fn handle_dht_found(&self, msg: DhtFound) {
        for n in msg.nodes {
            if let Ok(b) = hex::decode(&n.node_id) {
                if let Ok(id) = b.try_into() {
                    if !self.is_consensus_relay(&id).await {
                        debug!("dht_found: ignoring {}… — not a consensus relay",
                               &n.node_id[..12.min(n.node_id.len())]);
                        continue;
                    }
                    self.routing.add_peer(PeerInfo {
                        node_id: id, host: n.host, port: n.port,
                        cert: n.cert, static_pub: n.static_pub,
                    });
                }
            }
        }
    }

    pub(super) async fn handle_dht_fetch(&self, msg: crate::wire::DhtFetch, src: &Arc<PeerConn>) {
        let value = self.dht.get(&msg.key);
        let _ = src.send_msg(&Message::DhtValue(DhtValue {
            req_id: msg.req_id, key: msg.key, value,
        })).await;
    }

    // ── Hidden services ───────────────────────────────────────────────

    pub(super) async fn handle_hs_lookup(&self, msg: HsLookup, src: &Arc<PeerConn>) {
        let descriptor = self.dht.get_hs(&msg.blinded_pub);
        debug!("hs lookup request {}: have_descriptor={}",
               &msg.blinded_pub[..12.min(msg.blinded_pub.len())], descriptor.is_some());
        let _ = src.send_msg(&Message::HsFound(HsFound {
            req_id: msg.req_id, blinded_pub: msg.blinded_pub, descriptor, puzzle: None,
        })).await;
    }

    /// Client side: a peer answered our HsLookup. Cache a descriptor that
    /// is the one asked for and checks out, and wake the waiting lookup.
    pub(super) async fn handle_hs_found(&self, msg: HsFound) {
        // Only a descriptor-bearing answer resolves the lookup. Peers that
        // don't have it reply with `None`; ignore those so they can't
        // preempt a peer that does (or the timeout). A descriptor for some
        // other index, or one that doesn't verify, is ignored too, so a
        // directory can't plant entries in our cache.
        let Some(desc) = msg.descriptor else { return };
        if desc.blinded_pub != msg.blinded_pub
            || crate::hs_desc::verify_sealed(&desc).is_err() {
            debug!("hs found: ignoring a descriptor that doesn't check out");
            return;
        }
        self.dht.put_hs(&desc);
        if let Some(tx) = self.hs_lookup_waiters.write().await.remove(&msg.req_id) {
            let _ = tx.send(Some(desc));
        }
    }

    /// Resolve a service's descriptor from its address. The address holds
    /// the service's identity key, from which the period's blinded key (the
    /// only thing directories are asked for) and the decryption key follow.
    /// Tries this period's index, then the previous one, which covers a
    /// service that hasn't republished since the period turned and a small
    /// clock difference.
    pub async fn lookup_hs_descriptor(self: &Arc<Self>, hs_id: &str)
        -> Option<crate::wire::HsDescriptor>
    {
        let short = &hs_id[..12.min(hs_id.len())];
        let Some(pk) = crate::hs_identity::parse_hs_id(hs_id) else {
            warn!("hs lookup {short}: not a valid .phinet address");
            return None;
        };
        let now = crate::hs_identity::current_epoch();
        let epochs = [now, now.saturating_sub(1), now + 1];

        // 1. local cache — no network needed.
        for &e in &epochs {
            let key = crate::hs_desc::index(&pk, e)?;
            if let Some(s) = self.dht.get_hs(&key) {
                match crate::hs_desc::open(&s, &pk) {
                    Ok(d) => return Some(d),
                    Err(e) => debug!("hs lookup {short}: cached descriptor unusable: {e}"),
                }
            }
        }

        // 2. ask the directories, this period first, through circuits so
        //    no directory sees who is asking. Direct links only when there
        //    is no consensus to build circuits from.
        for &e in &epochs[..2] {
            let key = crate::hs_desc::index(&pk, e)?;
            let got = match self.fetch_sealed_via_circuits(hs_id, &key).await {
                Some(found) => found,
                None => {
                    warn!("hs lookup {short}: no consensus for circuits, asking over direct links");
                    self.note_direct_hsdir_use();
                    self.query_hs_index(hs_id, &key).await
                }
            };
            if let Some(s) = got {
                match crate::hs_desc::open(&s, &pk) {
                    Ok(d) => {
                        info!("hs lookup {short}: resolved descriptor");
                        return Some(d);
                    }
                    Err(err) => warn!("hs lookup {short}: descriptor didn't open: {err}"),
                }
            }
        }
        warn!("hs lookup {short}: no descriptor from any peer (timeout/miss)");
        None
    }

    /// Ask the directories responsible for `hs_id` for the sealed
    /// descriptor at `key`, waiting up to 10 seconds.
    async fn query_hs_index(&self, hs_id: &str, key: &str)
        -> Option<crate::wire::SealedHsDescriptor>
    {
        let short = &key[..12.min(key.len())];
        let req_id = hex::encode(rand::random::<[u8; 16]>());
        let rx = {
            let (tx, rx) = tokio::sync::oneshot::channel();
            self.hs_lookup_waiters.write().await.insert(req_id.clone(), tx);
            rx
        };
        // Ask the relays the ring says should have it. Broadcasting instead
        // wakes the whole network to find one record.
        let responsible = self.responsible_hsdirs_for(hs_id).await;
        let targets: Vec<Arc<PeerConn>> = {
            let peers = self.peers.read().await;
            if peers.is_empty() {
                warn!("hs lookup {short}: no peers connected");
                drop(peers);
                self.hs_lookup_waiters.write().await.remove(&req_id);
                return None;
            }
            match &responsible {
                Some(dirs) if !dirs.is_empty() => {
                    let want: Vec<_> = peers.iter()
                        .filter(|(id, _)| dirs.contains(&hex::encode(id)))
                        .map(|(_, p)| Arc::clone(p))
                        .collect();
                    // We may not be linked to the responsible relays; better a
                    // broadcast that works than a targeted query that reaches
                    // nobody.
                    if want.is_empty() {
                        debug!("hs lookup {short}: not linked to any responsible HSDir, \
                                asking everyone");
                        peers.values().map(Arc::clone).collect()
                    } else {
                        debug!("hs lookup {short}: asking {} responsible HSDir(s)", want.len());
                        want
                    }
                }
                _ => {
                    debug!("hs lookup {short}: no consensus ring, asking all {} peer(s)",
                           peers.len());
                    peers.values().map(Arc::clone).collect()
                }
            }
        };
        for p in targets {
            let _ = p.send_msg(&Message::HsLookup(HsLookup {
                req_id:          req_id.clone(),
                blinded_pub:     key.to_string(),
                puzzle_solution: None,
            })).await;
        }

        let res = time::timeout(Duration::from_secs(10), rx).await;
        self.hs_lookup_waiters.write().await.remove(&req_id);
        match res {
            Ok(Ok(Some(desc))) => Some(desc),
            _ => self.dht.get_hs(key), // late arrival may have cached it
        }
    }

    // ── Board ─────────────────────────────────────────────────────────

    pub(super) async fn handle_board_post(&self, msg: BoardPost, src: &Arc<PeerConn>) {
        if self.board.merge(&msg) {
            for p in self.peer_conns().await {
                if p.info.node_id != src.info.node_id {
                    let _ = p.send_msg(&Message::BoardPost(msg.clone())).await;
                }
            }
        }
    }

    pub(super) async fn handle_board_fetch(&self, msg: BoardFetch, src: &Arc<PeerConn>) {
        let posts = self.board.get(&msg.channel, msg.limit as usize);
        let _ = src.send_msg(&Message::BoardPosts(BoardPosts {
            req_id: msg.req_id, channel: msg.channel, posts,
        })).await;
    }
}
