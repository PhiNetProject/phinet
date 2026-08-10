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
        let descriptor = self.dht.get_hs(&msg.hs_id);
        info!("hs lookup request {}: have_descriptor={}",
              &msg.hs_id[..12.min(msg.hs_id.len())], descriptor.is_some());
        let puzzle = if let Some(hs) = self.hs_mgr.get(&msg.hs_id).await {
            Some(hs.issue_puzzle())
        } else { None };
        let _ = src.send_msg(&Message::HsFound(HsFound {
            req_id: msg.req_id, hs_id: msg.hs_id, descriptor, puzzle,
        })).await;
    }

    /// Client side: a peer answered our HsLookup. Cache any descriptor it
    /// carried and wake the waiting `lookup_hs_descriptor` call.
    pub(super) async fn handle_hs_found(&self, msg: HsFound) {
        info!("hs found {}: has_descriptor={}",
              &msg.hs_id[..12.min(msg.hs_id.len())], msg.descriptor.is_some());
        // Only a descriptor-bearing answer resolves the lookup. Peers that
        // don't have it reply with `None`; ignore those so they can't
        // preempt a peer that does (or the timeout).
        if let Some(desc) = msg.descriptor {
            self.dht.put_hs(&desc);
            if let Some(tx) = self.hs_lookup_waiters.write().await.remove(&msg.req_id) {
                let _ = tx.send(Some(desc));
            }
        }
    }

    /// Actively resolve an HS descriptor from the network. Checks the local
    /// DHT cache first; on a miss, broadcasts an HsLookup to all connected
    /// peers and awaits the first HsFound that carries a descriptor (up to
    /// `timeout`). The result is cached, so subsequent fetches are local.
    pub async fn lookup_hs_descriptor(&self, hs_id: &str)
        -> Option<crate::wire::HsDescriptor>
    {
        // 1. local cache hit — no network needed.
        if let Some(d) = self.dht.get_hs(hs_id) { return Some(d); }

        // 2. register a waiter, then broadcast the query.
        let req_id = hex::encode(rand::random::<[u8; 16]>());
        let rx = {
            let (tx, rx) = tokio::sync::oneshot::channel();
            self.hs_lookup_waiters.write().await.insert(req_id.clone(), tx);
            rx
        };
        // Ask the relays the ring says should have it. Broadcasting instead
        // wakes the whole network to find one record, and tells every relay
        // which services are being visited.
        let responsible = self.responsible_hsdirs_for(hs_id).await;
        {
            let peers = self.peers.read().await;
            if peers.is_empty() {
                warn!("hs lookup {}: no peers connected", &hs_id[..12.min(hs_id.len())]);
                self.hs_lookup_waiters.write().await.remove(&req_id);
                return None;
            }
            let targets: Vec<_> = match &responsible {
                Some(dirs) if !dirs.is_empty() => {
                    let want: Vec<_> = peers.iter()
                        .filter(|(id, _)| dirs.contains(&hex::encode(id)))
                        .map(|(_, p)| Arc::clone(p))
                        .collect();
                    // We may not be linked to the responsible relays; better a
                    // broadcast that works than a targeted query that reaches
                    // nobody.
                    if want.is_empty() {
                        debug!("hs lookup {}: not linked to any responsible HSDir, \
                                asking everyone", &hs_id[..12.min(hs_id.len())]);
                        peers.values().map(Arc::clone).collect()
                    } else {
                        info!("hs lookup {}: asking {} responsible HSDir(s)",
                              &hs_id[..12.min(hs_id.len())], want.len());
                        want
                    }
                }
                _ => {
                    debug!("hs lookup {}: no consensus ring, asking all {} peer(s)",
                           &hs_id[..12.min(hs_id.len())], peers.len());
                    peers.values().map(Arc::clone).collect()
                }
            };
            for p in targets {
                let _ = p.send_msg(&Message::HsLookup(HsLookup {
                    req_id:          req_id.clone(),
                    hs_id:           hs_id.to_string(),
                    puzzle_solution: None,
                })).await;
            }
        }

        // 3. await the first descriptor-bearing answer (bounded wait).
        let res = time::timeout(Duration::from_secs(10), rx).await;
        self.hs_lookup_waiters.write().await.remove(&req_id);
        match res {
            Ok(Ok(Some(desc))) => {
                info!("hs lookup {}: resolved descriptor", &hs_id[..12.min(hs_id.len())]);
                Some(desc)
            }
            _ => {
                warn!("hs lookup {}: no descriptor from any peer (timeout/miss)",
                      &hs_id[..12.min(hs_id.len())]);
                self.dht.get_hs(hs_id) // late arrival may have cached it
            }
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
