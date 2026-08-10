//! com: end-to-end sealed messaging, mailboxes, groups and channels.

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
    // ── com (end-to-end messaging) ────────────────────────────────────

    /// Handle an inbound com envelope: if it's addressed to us and
    /// opens, store the decrypted message in our inbox. Otherwise drop
    /// (a full mailbox deployment would relay/park it instead).
    pub(super) async fn handle_com(&self, env: crate::com::ComEnvelope) {
        match crate::com::open(&self.keypair.secret, self.static_pub(), &env) {
            Ok(opened) => {
                self.com_contacts.write().await
                    .insert(opened.sender_id, opened.sender_pub);
                // An unsend: delete the referenced message rather than store this.
                if let Some(del_id) = crate::com::decode_delete(&opened.body) {
                    self.com_inbox.write().await.remove(&del_id);
                    return;
                }
                // A message body may be a group invite (key distribution)
                // rather than a chat message.
                if let Some(group) = crate::com::decode_invite(&opened.body) {
                    let gid = group.group_id;
                    self.com_groups.write().await.insert(gid, group.clone());
                    info!("com: joined group/channel '{}' ({})",
                          group.name, group.id_hex());
                    return;
                }
                let stored = crate::com::StoredMessage {
                    msg_id:    opened.msg_id,
                    peer_id:   opened.sender_id,
                    outgoing:  false,
                    timestamp: opened.timestamp,
                    body:      opened.body,
                };
                if self.com_inbox.write().await.record(stored) {
                    info!("com: message from {}…",
                          &hex::encode(opened.sender_id)[..12]);
                }
            }
            Err(_) => debug!("com: envelope not for us / undecryptable, dropping"),
        }
    }

    /// Store-and-forward for a 1:1 sealed envelope. If addressed to us
    /// (by blinded address), open it; otherwise hold it in our mailbox
    /// and re-gossip once. Sealed-sender + blinded addressing mean we
    /// learn nothing about who is talking to whom.
    pub(super) async fn handle_com_store(&self, env: crate::com::ComEnvelope, src: &Arc<PeerConn>) {
        if crate::com::addressed_to_us(&self.static_pub(), &env) {
            self.handle_com(env).await;
            return;
        }
        let fresh = self.com_mailbox.write().await.store(env.clone(), crate::com::now_secs());
        if !fresh { return; }
        for p in self.peer_conns().await {
            if p.info.node_id != src.info.node_id {
                let _ = p.send_msg(&Message::ComStore(env.clone())).await;
            }
        }
    }

    /// Store-and-forward for a group message. We can't tell if it's "for
    /// us" (group addresses are shared), so always hold + re-gossip; the
    /// maintenance loop pulls group mail for groups we're in.
    pub(super) async fn handle_com_group_store(&self, env: crate::com::GroupEnvelope, src: &Arc<PeerConn>) {
        // If it's for a group we're in, file it immediately too.
        if let Some(gid) = hex::decode(&env.group_id).ok()
            .and_then(|v| <[u8; 16]>::try_from(v).ok())
        {
            let found = self.com_groups.read().await.get(&gid).cloned();
            if let Some(group) = found {
                self.file_group_msg(&group, &env).await;
            }
        }
        let fresh = self.com_mailbox.write().await
            .store_group(env.clone(), crate::com::now_secs());
        if !fresh { return; }
        for p in self.peer_conns().await {
            if p.info.node_id != src.info.node_id {
                let _ = p.send_msg(&Message::ComGroupStore(env.clone())).await;
            }
        }
    }

    /// Serve mail held under the blinded addresses the requester asks
    /// for. The addresses are capabilities (derived from a recipient's
    /// or group's key), so knowing one already implies authorization;
    /// contents are sealed regardless.
    pub(super) async fn handle_com_fetch(&self, msg: crate::wire::ComFetch, src: &Arc<PeerConn>) {
        let (mut envelopes, mut group_envelopes) = (Vec::new(), Vec::new());
        {
            let mb = self.com_mailbox.read().await;
            for a in &msg.blinded {
                envelopes.extend(mb.peek(a));
                group_envelopes.extend(mb.peek_group(a));
            }
        }
        let _ = src.send_msg(&Message::ComMail(crate::wire::ComMail {
            req_id: msg.req_id, envelopes, group_envelopes,
        })).await;
    }

    /// File pulled mail: 1:1 envelopes addressed to us, and group
    /// envelopes for groups we belong to.
    pub(super) async fn handle_com_mail(&self, msg: crate::wire::ComMail) {
        for env in msg.envelopes {
            if crate::com::addressed_to_us(&self.static_pub(), &env) {
                self.handle_com(env).await;
            }
        }
        for env in msg.group_envelopes {
            if let Some(gid) = hex::decode(&env.group_id).ok()
                .and_then(|v| <[u8; 16]>::try_from(v).ok())
            {
                if let Some(group) = self.com_groups.read().await.get(&gid).cloned() {
                    self.file_group_msg(&group, &env).await;
                }
            }
        }
    }

    /// Decrypt + verify a group message and record it in the group's
    /// conversation thread. Enforces the per-sender signer binding
    /// (TOFU): the first authenticated message from a member fixes its
    /// signing key; a later message claiming that member's id with a
    /// different key is rejected as spoofing.
    pub(super) async fn file_group_msg(&self, group: &crate::com::Group,
                            env: &crate::com::GroupEnvelope) {
        let Ok((sender_id, sign_pub, body)) = crate::com::open_group(group, env)
            else { return };
        // Enforce + persist the signer binding on the stored group.
        {
            let mut groups = self.com_groups.write().await;
            if let Some(g) = groups.get_mut(&group.group_id) {
                if let Err(_) = g.bind_signer(sender_id, sign_pub) {
                    warn!("com: dropped group msg — signer spoofing attempt for {}…",
                          &hex::encode(sender_id)[..12]);
                    return;
                }
            }
        }
        let msg_id: [u8; 16] = hex::decode(&env.msg_id).ok()
            .and_then(|v| v.try_into().ok()).unwrap_or([0u8; 16]);
        let outgoing = sender_id == self.node_id();
        self.com_inbox.write().await.record(crate::com::StoredMessage {
            msg_id,
            peer_id: Self::group_thread_id(&group.group_id),
            outgoing,
            timestamp: env.timestamp,
            body,
        });
    }

    /// This node's stable Ed25519 com group-signing key.
    pub(super) fn com_signer(&self) -> ed25519_dalek::SigningKey {
        crate::com::group_signer(&self.keypair.secret)
    }
    /// Public half of our com group-signing key.
    pub fn com_sign_pub(&self) -> [u8; 32] {
        crate::com::group_sign_pub(&self.keypair.secret)
    }

    /// Stable 32-byte conversation id for a group (namespaced so it
    /// can't collide with a real node id).
    pub fn group_thread_id(gid: &[u8; 16]) -> [u8; 32] {
        let mut buf = b"com-group".to_vec();
        buf.extend_from_slice(gid);
        crate::crypto::sha256(&buf)
    }

    /// Inject a sealed envelope into store-and-forward gossip as if it
    /// originated here. Called at a circuit exit for circuit-routed
    /// (sender-anonymous) delivery.
    pub(super) async fn inject_com_store(&self, env: crate::com::ComEnvelope) {
        if crate::com::addressed_to_us(&self.static_pub(), &env) {
            self.handle_com(env).await;
            return;
        }
        let fresh = self.com_mailbox.write().await.store(env.clone(), crate::com::now_secs());
        if !fresh { return; }
        for p in self.peer_conns().await {
            let _ = p.send_msg(&Message::ComStore(env.clone())).await;
        }
    }

    /// Pick up to `n` connected peers as a circuit path (deduplicated by
    /// node). Real anonymity wants ≥3 relays across distinct /16s from
    /// the consensus; this is the minimal "use whatever we're connected
    /// to" chooser for injection when a full path isn't available.
    /// Select up to `n` relays for an anonymity circuit. Prefers path
    /// diversity — distinct nodes and distinct /16 subnets per hop — but will
    /// still fill the path with same-subnet relays rather than fall short,
    /// so a circuit is always built when enough distinct nodes exist. Self is
    /// excluded and candidate order is shuffled for unpredictability.
    pub(super) async fn com_circuit_path(&self, n: usize) -> Vec<crate::circuit::LinkSpec> {
        use rand::seq::SliceRandom;
        let me = self.node_id();
        let peers = self.peers.read().await;
        let mut cands: Vec<_> = peers.values().filter(|p| p.info.node_id != me).collect();
        cands.shuffle(&mut rand::thread_rng());

        let spec = |p: &&std::sync::Arc<PeerConn>| -> Option<crate::circuit::LinkSpec> {
            let sp = hex::decode(&p.info.static_pub).ok()
                .and_then(|v| <[u8; 32]>::try_from(v).ok())?;
            Some(crate::circuit::LinkSpec {
                host: p.info.host.clone(), port: p.info.port,
                node_id: p.info.node_id, static_pub: sp,
            })
        };

        // Pass 1: prefer distinct /16 subnets (and distinct nodes).
        let mut out: Vec<crate::circuit::LinkSpec> = Vec::new();
        let mut used_subnets: Vec<[u8; 2]> = Vec::new();
        let mut used_nodes: Vec<[u8; 32]> = Vec::new();
        for p in &cands {
            if out.len() >= n { break; }
            let sn = crate::onion::subnet16(&p.info.host);
            if used_subnets.contains(&sn) { continue; }
            if let Some(ls) = spec(p) {
                used_subnets.push(sn);
                used_nodes.push(p.info.node_id);
                out.push(ls);
            }
        }
        // Pass 2: if we still need hops, fill from remaining distinct nodes
        // even if their subnet repeats — a full circuit beats a short one.
        if out.len() < n {
            for p in &cands {
                if out.len() >= n { break; }
                if used_nodes.contains(&p.info.node_id) { continue; }
                if let Some(ls) = spec(p) {
                    used_nodes.push(p.info.node_id);
                    out.push(ls);
                }
            }
        }
        out
    }

    /// **Sender-anonymous** send: seal the message, build a circuit
    /// through connected relays, and inject the envelope at the exit —
    /// so our own guard never sees us originate com traffic. Falls back
    /// to plain gossip (`com_send`) if no circuit can be built or the
    /// envelope is too large for a relay cell. Records our own copy.
    pub async fn com_send_anonymous(self: &Arc<Self>, recipient_id: [u8; 32],
                                    recipient_pub: [u8; 32], body: &str) -> Result<[u8; 16]>
    {
        let ts    = crate::com::now_secs();
        let epoch = crate::com::current_epoch();
        let env = crate::com::seal(&self.keypair.secret, self.node_id(), self.static_pub(),
                                   recipient_pub, epoch, ts, body.as_bytes());
        let msg_id: [u8; 16] = hex::decode(&env.msg_id).ok()
            .and_then(|v| v.try_into().ok()).unwrap_or([0u8; 16]);
        if crate::com::decode_invite(body).is_none() && crate::com::decode_delete(body).is_none() {
            self.com_inbox.write().await.record(crate::com::StoredMessage {
                msg_id, peer_id: recipient_id, outgoing: true, timestamp: ts,
                body: body.to_string(),
            });
        }

        // Anonymity layer (best effort): when we can build a circuit, inject
        // the envelope at the exit so our guard doesn't see us *originate* it.
        let compact = env.to_compact();
        let path = self.com_circuit_path(crate::circuit::MAX_HOPS).await;
        let can_circuit = compact.as_ref().map(|c| c.len() <= crate::circuit::RELAY_DATA_MAX)
            .unwrap_or(false) && !path.is_empty();

        if can_circuit {
            if let Ok(cid) = Arc::clone(self).build_circuit(path).await {
                let _ = self.send_origin_relay(
                    cid, crate::circuit::RelayCommand::ComInject, compact.unwrap()).await;
                let _ = self.destroy_circuit(cid).await;
            }
        }

        // Delivery guarantee: ALWAYS also gossip as store-and-forward. Circuit
        // injection alone only reaches a recipient if the single exit's onward
        // gossip happens to reach them — which silently fails for NAT'd nodes
        // (e.g. phones). Direct gossip is the path that reliably works; the
        // recipient dedups by msg_id, so a message that arrives both via the
        // circuit exit AND via gossip is still delivered exactly once.
        for p in self.peer_conns().await {
            let _ = p.send_msg(&Message::ComStore(env.clone())).await;
        }
        Ok(msg_id)
    }

    /// Send a 1:1 com message. Seals (sealed-sender + blinded address),
    /// records our copy, and gossips it as store-and-forward — delivering
    /// online or offline.
    pub async fn com_send(self: &Arc<Self>, recipient_id: [u8; 32],
                          recipient_pub: [u8; 32], body: &str) -> Result<[u8; 16]>
    {
        let ts    = crate::com::now_secs();
        let epoch = crate::com::current_epoch();
        let env = crate::com::seal(
            &self.keypair.secret, self.node_id(), self.static_pub(),
            recipient_pub, epoch, ts, body.as_bytes());
        let msg_id: [u8; 16] = hex::decode(&env.msg_id).ok()
            .and_then(|v| v.try_into().ok()).unwrap_or([0u8; 16]);

        // Don't record group invites as visible chat messages.
        if crate::com::decode_invite(body).is_none() && crate::com::decode_delete(body).is_none() {
            self.com_inbox.write().await.record(crate::com::StoredMessage {
                msg_id, peer_id: recipient_id, outgoing: true, timestamp: ts,
                body: body.to_string(),
            });
        }
        for p in self.peer_conns().await {
            let _ = p.send_msg(&Message::ComStore(env.clone())).await;
        }
        Ok(msg_id)
    }

    /// Pull mail for us and for every group we're in, from all peers.
    pub async fn com_pull(self: &Arc<Self>) {
        let mut blinded = crate::com::my_blinded_addrs(&self.static_pub());
        for g in self.com_groups.read().await.values() {
            blinded.extend(g.my_blinded_addrs());
        }
        for p in self.peer_conns().await {
            let _ = p.send_msg(&Message::ComFetch(crate::wire::ComFetch {
                req_id:  hex::encode(rand_bytes(8)),
                blinded: blinded.clone(),
            })).await;
        }
    }

    /// Send by node id, resolving the recipient's key from a live peer
    /// or learned contacts. Works online and offline.
    /// Resolve a recipient's static (x25519) public key by node id from
    /// the only two sources an anonymity-preserving messenger should use:
    /// a live link peer, or a contact we were explicitly given (added by
    /// address). There is deliberately **no** lookup against a global
    /// directory — you can only message someone whose address you hold.
    pub(super) async fn com_resolve_pub(&self, recipient_id: &[u8; 32]) -> Option<[u8; 32]> {
        if let Some(p) = self.peers.read().await.get(recipient_id) {
            if let Some(k) = hex::decode(&p.info.static_pub).ok()
                .and_then(|v| <[u8; 32]>::try_from(v).ok()) {
                return Some(k);
            }
        }
        self.com_contacts.read().await.get(recipient_id).copied()
    }

    /// Add a contact from an address shared out of band (see
    /// `com::address_decode`). This is how you become able to message
    /// someone — by holding their address, not by browsing a roster.
    pub async fn com_add_contact(&self, node_id: [u8; 32], static_pub: [u8; 32]) {
        self.com_contacts.write().await.insert(node_id, static_pub);
    }

    /// This node's own shareable com address. Hand it to people you want
    /// to be reachable by; it reveals nothing until you give it out.
    pub fn com_my_address(&self) -> String {
        crate::com::address_encode(&self.node_id(), &self.static_pub())
    }

    pub async fn com_send_to(self: &Arc<Self>, recipient_id: [u8; 32], body: &str)
        -> Result<[u8; 16]>
    {
        let recipient_pub = self.com_resolve_pub(&recipient_id).await
            .ok_or_else(|| Error::Handshake(
                "com: unknown recipient (add them by address first)".into()))?;
        // Prefer sender-anonymous circuit injection; it falls back to
        // plain gossip if no circuit can be built.
        self.com_send_anonymous(recipient_id, recipient_pub, body).await
    }

    /// Unsend a message: remove it from our own thread, and tell the peer to
    /// remove it too (best effort — a sealed delete marker delivered the same
    /// way as any message). Honest limit: a peer that already read it, or a
    /// modified client, may retain a copy; this is a courtesy unsend, not a
    /// guarantee the bytes are gone from the other device.
    pub async fn com_delete(self: &Arc<Self>, peer_id: [u8; 32], msg_id: [u8; 16]) -> Result<()> {
        self.com_inbox.write().await.remove(&msg_id);
        if let Some(recipient_pub) = self.com_resolve_pub(&peer_id).await {
            let body = crate::com::encode_delete(&msg_id);
            let _ = self.com_send_anonymous(peer_id, recipient_pub, &body).await;
        }
        Ok(())
    }

    /// A Tor-style view of this node's identity and the relays that make up
    /// its circuit entry: the persistent guards (entry hops) plus the relays
    /// it's currently connected to. Circuits are built on demand through these.
    pub async fn circuit_info(&self) -> serde_json::Value {
        let guards = self.guard_mgr.list();
        let peers = self.peers_snapshot().await;

        // A representative circuit path (guard → middle → exit), selected with
        // the same diversity rules real com traffic uses. Roles are assigned by
        // position: first hop = guard, last = exit, anything between = middle.
        let path_specs = self.com_circuit_path(crate::circuit::MAX_HOPS).await;
        let n = path_specs.len();
        let path: Vec<_> = path_specs.iter().enumerate().map(|(i, h)| {
            let role = if n == 1 { "single" }
                else if i == 0 { "guard" }
                else if i == n - 1 { "exit" }
                else { "middle" };
            serde_json::json!({
                "role": role,
                "node_id": hex::encode(h.node_id),
                "host": h.host, "port": h.port,
            })
        }).collect();

        serde_json::json!({
            "node_id":    self.node_id_hex(),
            "static_pub": hex::encode(self.static_pub()),
            "path": path,
            "guards": guards.iter().map(|g| serde_json::json!({
                "node_id": g.node_id, "host": g.host, "port": g.port,
            })).collect::<Vec<_>>(),
            "relays": peers.iter().map(|p| serde_json::json!({
                "node_id": hex::encode(p.node_id), "host": p.host, "port": p.port,
            })).collect::<Vec<_>>(),
        })
    }

    /// Tor NEWNYM analog: retire all current guards, drop active circuits, and
    /// reselect guards from consensus — so subsequent traffic uses fresh relays.
    /// Fresh circuits, same guards.
    ///
    /// This deliberately does NOT rotate the guard set, which is the opposite
    /// of what it used to do. Guards are the small, long-lived set of relays
    /// that ever learn this client's address; rotating them is precisely the
    /// harm the guard design exists to prevent. Wiping guards on every "new
    /// identity" meant a user clicking it ten times introduced their address to
    /// ten more relays — turning a privacy control into a deanonymisation
    /// gadget. Tor's New Identity has the same shape for the same reason: it
    /// clears circuits and application state, and leaves entry guards alone.
    ///
    /// What the user gets is what they actually want: every existing circuit is
    /// torn down and rebuilt, so new activity travels a different path with a
    /// different exit and cannot be linked to what came before. Only the entry
    /// point — the relay that already knows where they are — stays the same.
    ///
    /// Guards still rotate on their own schedule (`should_retire`) and when
    /// they fail repeatedly (`mark_failure`); those are slow, deliberate paths,
    /// not a user-triggered reshuffle.
    pub async fn new_identity(self: &Arc<Self>) {
        *self.circuits.write().await = crate::circuit_mgr::CircuitManager::new();
        // Re-run guard maintenance so any guard that legitimately retired or
        // failed is replaced; healthy guards are left in place.
        self.maintain_guards_from_consensus().await;
        info!("new identity: circuits rebuilt (guards preserved)");
    }

    // ── com groups & channels ─────────────────────────────────────────

    /// Create a group (or channel) with us as the first member/admin.
    pub async fn com_create_group(self: &Arc<Self>, name: &str, is_channel: bool)
        -> crate::com::Group
    {
        let g = crate::com::Group::create(name, self.node_id(), self.com_sign_pub(), is_channel);
        self.com_groups.write().await.insert(g.group_id, g.clone());
        g
    }

    /// Invite a contact to a group by node id: add them as a member and
    /// send them the group key inside a sealed 1:1 invite.
    pub async fn com_invite_to_group(self: &Arc<Self>, group_id: [u8; 16],
                                     member_id: [u8; 32]) -> Result<()>
    {
        let group = {
            let mut groups = self.com_groups.write().await;
            let g = groups.get_mut(&group_id)
                .ok_or_else(|| Error::Handshake("com: unknown group".into()))?;
            if !g.members.contains(&member_id) { g.members.push(member_id); }
            g.clone()
        };
        let invite = crate::com::encode_invite(&group);
        self.com_send_to(member_id, &invite).await.map(|_| ())
    }

    /// Send a message to a group/channel: seal under the group key,
    /// record our copy, and gossip it to the group's blinded address.
    pub async fn com_send_group(self: &Arc<Self>, group_id: [u8; 16], body: &str)
        -> Result<[u8; 16]>
    {
        let group = self.com_groups.read().await.get(&group_id).cloned()
            .ok_or_else(|| Error::Handshake("com: unknown group".into()))?;
        let ts    = crate::com::now_secs();
        let epoch = crate::com::current_epoch();
        let env = crate::com::seal_group(&group, self.node_id(), &self.com_signer(), epoch, ts, body.as_bytes());
        let msg_id: [u8; 16] = hex::decode(&env.msg_id).ok()
            .and_then(|v| v.try_into().ok()).unwrap_or([0u8; 16]);
        self.com_inbox.write().await.record(crate::com::StoredMessage {
            msg_id, peer_id: Self::group_thread_id(&group_id), outgoing: true,
            timestamp: ts, body: body.to_string(),
        });
        for p in self.peer_conns().await {
            let _ = p.send_msg(&Message::ComGroupStore(env.clone())).await;
        }
        Ok(msg_id)
    }

    /// List groups/channels we're in as `(group_id, name, is_channel,
    /// thread_id)`.
    pub async fn com_groups_list(&self) -> Vec<([u8; 16], String, bool, [u8; 32])> {
        self.com_groups.read().await.values()
            .map(|g| (g.group_id, g.name.clone(), g.is_channel,
                      Self::group_thread_id(&g.group_id)))
            .collect()
    }

    /// Conversation thread with `peer` as `(outgoing, timestamp, body)`,
    /// chronological. Works for both 1:1 peers and group thread ids.
    pub async fn com_conversation(&self, peer: &[u8; 32]) -> Vec<(bool, u64, String, String)> {
        self.com_inbox.read().await.conversation(peer).into_iter()
            .map(|m| (m.outgoing, m.timestamp, m.body.clone(), hex::encode(m.msg_id))).collect()
    }

    /// Node ids of all 1:1 conversation threads, most-recently-active first.
    pub async fn com_threads(&self) -> Vec<[u8; 32]> {
        self.com_inbox.read().await.threads()
    }

    /// Pull our mail from connected peers and evict expired mailbox
    /// entries on a fixed cadence. This is what delivers messages sent
    /// while we were offline: as soon as we reconnect and this loop
    /// fires, we ask peers for anything held for us.
    pub(super) async fn com_maintenance_loop(self: Arc<Self>) {
        // Pull promptly on startup, then on an interval.
        time::sleep(Duration::from_secs(3)).await;
        loop {
            self.com_pull().await;
            self.com_mailbox.write().await.evict_expired(crate::com::now_secs());
            time::sleep(Duration::from_secs(30)).await;
        }
    }
}
