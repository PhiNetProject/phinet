//! Circuits: onion handling, circuit-cell dispatch, rendezvous plumbing, exit-side streams.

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
    // ── Circuit cell dispatch ─────────────────────────────────────────

    /// Send a 512-byte cell to a specific peer by its node_id. Used
    /// both by the manager's forwarding logic and by origin-circuit
    /// construction. Returns Err if the peer is no longer connected.
    pub async fn send_circuit_cell(
        &self,
        peer_id: &[u8; 32],
        cell_bytes: &[u8; crate::circuit::CELL_SIZE],
    ) -> Result<()> {
        let peers = self.peers.read().await;
        let peer = peers.get(peer_id)
            .ok_or_else(|| Error::Handshake("peer not connected".into()))?;
        // The circuit id is the first four bytes of the cell (little-endian);
        // the scheduler needs it to know whose queue this belongs in.
        let cid = u32::from_le_bytes(cell_bytes[0..4].try_into().unwrap());
        peer.send_circuit_msg(cid, Message::CircuitCell(crate::wire::CircuitCellMsg {
            data: hex::encode(cell_bytes),
        }))
    }

    /// Dispatch an incoming CircuitCell from `src`. Decodes, consults
    /// the CircuitManager for the appropriate action, and forwards or
    /// handles terminally.
    pub(super) async fn handle_circuit_cell(
        self: Arc<Self>,
        msg: crate::wire::CircuitCellMsg,
        src: &Arc<PeerConn>,
    ) {
        use crate::circuit::{Cell, CellCommand, CELL_SIZE, CircuitId};
        use crate::circuit_mgr::RelayAction;

        let raw = match hex::decode(&msg.data) {
            Ok(r) if r.len() == CELL_SIZE => r,
            _ => { debug!("circuit: malformed cell"); return; }
        };
        let mut cell_bytes = [0u8; CELL_SIZE];
        cell_bytes.copy_from_slice(&raw);
        let cell = match Cell::from_bytes(&cell_bytes) {
            Ok(c) => c,
            Err(e) => { debug!("circuit: parse: {}", e); return; }
        };
        let from_peer = src.info.node_id;

        match cell.command {
            CellCommand::Create => {
                // Peer is starting a circuit with us as guard-hop.
                //
                // Check the limit *first*. Everything after this line is an
                // ntor handshake — real elliptic-curve work, done because an
                // unauthenticated stranger asked. That asymmetry is the whole
                // attack: cheap to send, expensive to answer. Refusing after
                // the handshake would cost us exactly as much as complying.
                {
                    let ip = self.peers.read().await
                        .get(&from_peer).and_then(|p| p.remote_ip);
                    if let Some(ip) = ip {
                        if !self.dos.lock().unwrap().allow_circuit(ip) {
                            debug!("refusing CREATE from {} — circuit rate exceeded", ip);
                            return;
                        }
                    }
                }
                let client_msg_bytes = &cell.payload[..crate::ntor::CLIENT_HANDSHAKE_LEN];
                let mut cmsg = [0u8; crate::ntor::CLIENT_HANDSHAKE_LEN];
                cmsg.copy_from_slice(client_msg_bytes);

                let mut mgr = self.circuits.write().await;
                let my_id  = self.node_id();
                let my_pub = self.keypair.public_bytes();
                match mgr.handle_create(
                    from_peer, cell.circ_id,
                    &my_id, &my_pub, &self.keypair.secret,
                    &cmsg,
                ) {
                    Ok(reply_bytes) => {
                        drop(mgr);
                        let _ = self.send_circuit_cell(&from_peer, &reply_bytes).await;
                    }
                    Err(e) => warn!(
                        "handle_create from {}: {} — dropping (no CREATED sent). \
                         Usually means the client's ntor used a static key that \
                         doesn't match ours: check that the consensus entry for \
                         this relay carries our current static_pub.",
                        hex::encode(&from_peer[..6]), e),
                }
            }

            CellCommand::Created => {
                // Reply to a circuit we originated (we are client).
                // If instead this is for a circuit we're extending on
                // behalf of another client, wrap as EXTENDED2 and send
                // back on the previous hop.
                let server_reply_bytes = &cell.payload[..crate::ntor::SERVER_HANDSHAKE_LEN];
                let mut reply = [0u8; crate::ntor::SERVER_HANDSHAKE_LEN];
                reply.copy_from_slice(server_reply_bytes);

                let mut mgr = self.circuits.write().await;
                // Check: is this circuit one we originated directly?
                if mgr.origin_on(cell.circ_id, &from_peer) {
                    if let Err(e) = mgr.handle_created(cell.circ_id, &reply) {
                        debug!("handle_created (origin): {}", e);
                    }
                    return;
                }
                // Otherwise: maybe we're extending on behalf of a client.
                match mgr.handle_created_from_next(from_peer, cell.circ_id, &reply) {
                    Ok((prev_peer, bytes)) => {
                        let queued = mgr.send_cell(&prev_peer, &bytes);
                        drop(mgr);
                        if !queued { let _ = self.send_circuit_cell(&prev_peer, &bytes).await; }
                    }
                    Err(e) => debug!("handle_created_from_next: {}", e),
                }
            }

            CellCommand::Relay | CellCommand::RelayEarly => {
                // Forward direction from client OR backward direction
                // from next hop. Disambiguate by which table the
                // circuit is in.
                let mgr_read = self.circuits.read().await;
                let is_origin   = mgr_read.origin_on(cell.circ_id, &from_peer);
                let is_relay_fw = mgr_read.relays.contains_key(&(from_peer, cell.circ_id));
                let is_relay_bw = mgr_read.relay_by_next
                    .contains_key(&(from_peer, cell.circ_id));
                drop(mgr_read);

                if is_origin {
                    let mut mgr = self.circuits.write().await;
                    match mgr.handle_origin_relay(cell.circ_id, &cell.payload) {
                        Ok(None) => {} // EXTENDED2 consumed
                        Ok(Some((_hop, rc))) => {
                            use crate::circuit::RelayCommand;
                            // `_hop` is usize::MAX when the cell was
                            // recognized at the end-to-end layer (an HS
                            // rendezvous circuit), vs. a real hop index
                            // for ordinary relay-originated backward
                            // cells. The Data/End arms use this to route
                            // e2e traffic to the HS-serve / client-collect
                            // paths.
                            match rc.command {
                                // HS side: intro relay confirmed our ESTABLISH_INTRO
                                RelayCommand::IntroEstablished => {
                                    drop(mgr);
                                    debug!("intro point confirmed on circ {:?}", cell.circ_id);
                                    if let Some(tx) = self.intro_waiters.write().await
                                        .remove(&cell.circ_id)
                                    {
                                        let _ = tx.send(());
                                    }
                                }
                                // A directory answering on our circuit.
                                RelayCommand::HsDescStored | RelayCommand::HsDescData => {
                                    drop(mgr);
                                    self.hsdir_reply_chunk(cell.circ_id, &rc.data).await;
                                }
                                // Client side: RP confirmed our ESTABLISH_RENDEZVOUS
                                RelayCommand::RendezvousEstablished => {
                                    debug!("rendezvous established on circ {:?}", cell.circ_id);
                                }
                                // HS side: INTRODUCE2 received on our intro circuit
                                RelayCommand::Introduce2 => {
                                    drop(mgr);
                                    self.handle_introduce2(cell.circ_id, &rc.data).await;
                                }
                                // Client side: RP delivered RENDEZVOUS2 with HS's reply
                                RelayCommand::Rendezvous2 => {
                                    drop(mgr);
                                    self.handle_rendezvous2(cell.circ_id, &rc.data).await;
                                }
                                // Client side: intro acknowledged delivery
                                RelayCommand::IntroduceAck => {
                                    debug!("introduce1 delivered on circ {:?}", cell.circ_id);
                                }

                                // Stream-layer cells: route to the per-circuit
                                // StreamMux. Each stream_id within a circuit
                                // identifies one application-level connection.
                                RelayCommand::Resolved => {
                                    drop(mgr);
                                    self.deliver_resolved(cell.circ_id, rc.stream_id, &rc.data);
                                }
                                RelayCommand::Connected => {
                                    let streams = mgr.origins.get(&cell.circ_id)
                                        .map(|c| Arc::clone(&c.streams));
                                    drop(mgr);
                                    if let Some(m) = streams {
                                        let _ = m.with_stream(rc.stream_id, |s| {
                                            if let Err(e) = s.on_connected() {
                                                debug!("connected: {}", e);
                                            }
                                        }).await;
                                    }
                                }
                                RelayCommand::Data => {
                                    // End-to-end HS traffic path. On a
                                    // rendezvous circuit the cell was
                                    // recognized at the e2e layer
                                    // (hop_idx == usize::MAX). Two roles:
                                    //   * we are the CLIENT and have a
                                    //     response collector registered →
                                    //     push the chunk to hs_fetch.
                                    //   * we are the HS (e2e keys but no
                                    //     collector) → treat the DATA as
                                    //     a request and serve it.
                                    let is_e2e = _hop == usize::MAX;
                                    if is_e2e {
                                        let collector = self.hs_response_collectors
                                            .read().await
                                            .get(&cell.circ_id).cloned();
                                        drop(mgr);
                                        // A live stream (either role) takes
                                        // the data before fetch handling.
                                        if self.route_hs_stream_data(cell.circ_id, &rc.data).await {
                                            return;
                                        }
                                        if let Some(tx) = collector {
                                            // Client role: deliver to hs_fetch.
                                            let _ = tx.send(rc.data.clone());
                                        } else {
                                            // HS role: serve the request.
                                            Arc::clone(&self).serve_hs_request(
                                                cell.circ_id, rc.data.clone()).await;
                                        }
                                        return;
                                    }
                                    let streams = mgr.origins.get(&cell.circ_id)
                                        .map(|c| Arc::clone(&c.streams));
                                    // We also need to bump the
                                    // circuit-level delivered count.
                                    // Grab write access first so we
                                    // can check in the same critical
                                    // section — avoids a race where
                                    // two threads both think they
                                    // need to emit the sendme.
                                    let circ_sendme_due = mgr.origins
                                        .get_mut(&cell.circ_id)
                                        .map(|oc| {
                                            let due = oc.note_circ_delivered();
                                            if due { oc.reset_circ_delivered(); }
                                            due
                                        })
                                        .unwrap_or(false);
                                    drop(mgr);
                                    if let Some(m) = streams {
                                        // Deliver to the stream's reader. The
                                        // stream SENDME is sent by the reader
                                        // once it has consumed the cells
                                        // (ExitStreamReader), not here: acking
                                        // on arrival let the exit keep sending
                                        // into a full buffer.
                                        let _ = m.with_stream(rc.stream_id, |s| {
                                            s.on_data(&rc.data)
                                        }).await;
                                    }
                                    // Circuit-level SENDME. Uses
                                    // stream_id = 0 as the
                                    // circuit-level convention
                                    // (which is what send_origin_relay
                                    // stamps by default).
                                    if circ_sendme_due {
                                        // Echo the digest of the cell that
                                        // completed the window (prop 289).
                                        let _ = self.send_origin_relay(
                                            cell.circ_id,
                                            RelayCommand::SendMe,
                                            crate::circuit_mgr::SendmeAuth::body(rc.digest),
                                        ).await;
                                    }
                                }
                                RelayCommand::SendMe if _hop == usize::MAX => {
                                    // End to end on a rendezvous circuit: the
                                    // other side read a batch of a stream.
                                    drop(mgr);
                                    self.hs_stream_sendme(cell.circ_id).await;
                                }
                                RelayCommand::SendMe => {
                                    // stream_id == 0 is a circuit-
                                    // level SENDME, refilling the
                                    // circuit's outbound window.
                                    // stream_id != 0 refills a single
                                    // stream's window.
                                    if rc.stream_id == 0 {
                                        if let Some(oc) = mgr.origins
                                            .get_mut(&cell.circ_id)
                                        {
                                            if oc.sendme_auth.check(&rc.data) {
                                                oc.on_circ_sendme();
                                            } else {
                                                debug!("circuit SENDME doesn't match a cell we sent — ignored");
                                            }
                                        }
                                        drop(mgr);
                                    } else {
                                        let streams = mgr.origins.get(&cell.circ_id)
                                            .map(|c| Arc::clone(&c.streams));
                                        drop(mgr);
                                        if let Some(m) = streams {
                                            m.with_stream(rc.stream_id, |s| s.on_sendme()).await;
                                        }
                                    }
                                }
                                RelayCommand::End => {
                                    // e2e End on a rendezvous circuit:
                                    // the HS finished its response. Drop
                                    // the client collector so hs_fetch
                                    // sees the channel close.
                                    if _hop == usize::MAX {
                                        drop(mgr);
                                        // the other side closed its stream
                                        self.drop_hs_stream(cell.circ_id).await;
                                        self.hs_response_collectors
                                            .write().await
                                            .remove(&cell.circ_id);
                                        return;
                                    }
                                    let reason = rc.data.first().copied().unwrap_or(0);
                                    let streams = mgr.origins.get(&cell.circ_id)
                                        .map(|c| Arc::clone(&c.streams));
                                    drop(mgr);
                                    if let Some(m) = streams {
                                        m.with_stream(rc.stream_id, |s| {
                                            s.close(crate::stream::EndReason::from_byte(reason));
                                        }).await;
                                        // After both directions acked, clean up.
                                        // (For now, close on first END.)
                                        m.remove(rc.stream_id).await;
                                    }
                                }

                                _ => {
                                    if rc.command == RelayCommand::Drop {
                                        // Padding cell from a relay. Just
                                        // discard it. Notify the scheduler
                                        // that something arrived (it
                                        // counts as cell activity from
                                        // its perspective, even though
                                        // we generated it as padding).
                                        if let Some(oc) = mgr.origins.get(&cell.circ_id) {
                                            oc.padding_scheduler.on_padding_cell(
                                                std::time::Instant::now());
                                        }
                                        return;
                                    }
                                    debug!("origin cell cmd={:?} stream={}",
                                           rc.command, rc.stream_id);
                                }
                            }
                        }
                        Err(e) => debug!("origin relay: {}", e),
                    }
                    return;
                }

                if is_relay_bw {
                    // Backward cell: wrap and forward to previous peer.
                    let mut mgr = self.circuits.write().await;
                    if let Some((prev_peer, bytes)) = mgr.handle_backward_relay(
                        from_peer, cell.circ_id, cell.clone()
                    ) {
                        let queued = mgr.send_cell(&prev_peer, &bytes);
                        drop(mgr);
                        if !queued { let _ = self.send_circuit_cell(&prev_peer, &bytes).await; }
                    }
                    return;
                }

                if is_relay_fw {
                    let mut mgr = self.circuits.write().await;
                    let action  = mgr.handle_forward_relay(
                        from_peer, cell.circ_id, cell.clone(),
                    );
                    match action {
                        RelayAction::Handle(relay) => {
                            use crate::circuit::RelayCommand;
                            match relay.command {
                                RelayCommand::Extend2 => {
                                    let next = match crate::circuit::parse_extend2(&relay.data) {
                                        Ok((ls, _)) => ls,
                                        Err(e) => { debug!("parse extend2: {}", e); return; }
                                    };
                                    let next_cid = mgr.free_circ_id_on(&next.node_id);
                                    match mgr.begin_extend(
                                        from_peer, cell.circ_id,
                                        next.node_id, next_cid, &relay.data,
                                    ) {
                                        Ok(bytes) => {
                                            drop(mgr);
                                            // Dial the next hop if we aren't
                                            // linked to it. This is what makes
                                            // hop-by-hop extension real: the
                                            // client only ever connects to its
                                            // guard, and each relay opens the
                                            // link to the one after it. The
                                            // EXTEND2 cell carries the address,
                                            // so we have what we need.
                                            // Bind the check: a temporary
                                            // guard from an `if` condition
                                            // lives to the end of the whole
                                            // statement, so reading it inline
                                            // would hold the lock across the
                                            // dial below.
                                            let linked = self.peers.read().await
                                                .contains_key(&next.node_id);
                                            if !linked {
                                                if let Err(e) = self.extend_target_allowed(&next).await {
                                                    warn!("extend: refusing to dial {}:{}: {} \
                                                           — dropping", next.host, next.port, e);
                                                    return;
                                                }
                                                let host = next.host.clone();
                                                let port = next.port;
                                                // connect_boxed, not connect:
                                                // dialling from inside a cell
                                                // handler closes a type cycle
                                                // the compiler can't resolve.
                                                if let Err(e) = Arc::clone(&self)
                                                    .connect_boxed(host.clone(), port).await
                                                {
                                                    warn!("extend: dial {}:{} failed: {} \
                                                           — dropping (client will time out)",
                                                          host, port, e);
                                                    return;
                                                }
                                                let ok = self.peers.read().await
                                                    .contains_key(&next.node_id);
                                                if !ok {
                                                    warn!("extend: {}:{} answered with a \
                                                           different identity than the \
                                                           circuit asked for — dropping",
                                                          host, port);
                                                    return;
                                                }
                                            }
                                            let _ = self.send_circuit_cell(
                                                &next.node_id, &bytes).await;
                                        }
                                        Err(e) => warn!("begin_extend to {}: {}",
                                                        hex::encode(&next.node_id[..6]), e),
                                    }
                                }

                                // Someone's HS is declaring this circuit as its
                                // intro point. Record the auth key so we know
                                // how to forward INTRODUCE1 cells later.
                                RelayCommand::EstablishIntro => {
                                    match crate::rendezvous::EstablishIntro::decode(&relay.data) {
                                        Ok(msg) => {
                                            mgr.register_intro_relay(
                                                from_peer, cell.circ_id, msg.auth_key_pub);
                                            drop(mgr);
                                            self.send_intro_established(from_peer, cell.circ_id).await;
                                        }
                                        Err(e) => debug!("establish_intro: {}", e),
                                    }
                                }

                                // A service publishing, or a client fetching,
                                // a descriptor with us as the directory.
                                RelayCommand::HsDescStore => {
                                    drop(mgr);
                                    self.hsdir_store_chunk(from_peer, cell.circ_id, &relay.data).await;
                                }
                                RelayCommand::HsDescFetch => {
                                    drop(mgr);
                                    self.hsdir_fetch(from_peer, cell.circ_id, &relay.data).await;
                                }

                                // Client is asking us (as an RP) to hold their
                                // cookie and splice when HS arrives.
                                RelayCommand::EstablishRendezvous => {
                                    match crate::rendezvous::EstablishRendezvous::decode(&relay.data) {
                                        Ok(msg) => {
                                            mgr.register_rendezvous_cookie(
                                                msg.cookie, from_peer, cell.circ_id);
                                            drop(mgr);
                                            self.send_rendezvous_established(from_peer, cell.circ_id).await;
                                        }
                                        Err(e) => debug!("establish_rendezvous: {}", e),
                                    }
                                }

                                // Client sent INTRODUCE1 to us as intro relay.
                                // Look up which HS circuit this auth_key maps to
                                // and forward the blob as INTRODUCE2.
                                RelayCommand::Introduce1 => {
                                    match crate::rendezvous::Introduce::decode(&relay.data) {
                                        Ok(intro_msg) => {
                                            let target = mgr.find_intro_target(&intro_msg.auth_key_pub);
                                            drop(mgr);
                                            match target {
                                                Some((hs_peer, hs_cid)) => {
                                                    self.forward_introduce2(
                                                        hs_peer, hs_cid, &relay.data).await;
                                                    // ACK back to client on THEIR circuit
                                                    self.send_introduce_ack(from_peer, cell.circ_id).await;
                                                }
                                                None => {
                                                    // No separate HS circuit registered
                                                    // for this auth key. If the auth key is
                                                    // *our own* node static key, then we are
                                                    // the HS and the client's intro circuit
                                                    // terminates directly at us — handle the
                                                    // INTRODUCE1 as our own INTRODUCE2.
                                                    if intro_msg.auth_key_pub == self.keypair.public_bytes() {
                                                        self.handle_introduce2(cell.circ_id, &relay.data).await;
                                                        self.send_introduce_ack(from_peer, cell.circ_id).await;
                                                    } else {
                                                        debug!("introduce1: no matching intro for auth_key");
                                                    }
                                                }
                                            }
                                        }
                                        Err(e) => debug!("introduce1 decode: {}", e),
                                    }
                                }

                                // HS sent RENDEZVOUS1 to us as RP. Look up cookie,
                                // splice to the client's circuit as RENDEZVOUS2,
                                // then establish a durable data bridge so
                                // subsequent end-to-end DATA cells flow both ways.
                                RelayCommand::Rendezvous1 => {
                                    match crate::rendezvous::Rendezvous1::decode(&relay.data) {
                                        Ok(r1) => {
                                            let hs_leg = (from_peer, cell.circ_id);
                                            let target = mgr.consume_rendezvous_cookie(&r1.cookie);
                                            if let Some(client_leg) = target {
                                                // Pair the legs while we still hold
                                                // the write lock, before any DATA
                                                // can arrive.
                                                mgr.bridge_rendezvous(client_leg, hs_leg);
                                            }
                                            drop(mgr);
                                            match target {
                                                Some((client_peer, client_cid)) => {
                                                    self.splice_rendezvous2(
                                                        client_peer, client_cid,
                                                        &r1.server_y, &r1.auth).await;
                                                }
                                                None => {
                                                    debug!("rendezvous1: unknown cookie");
                                                }
                                            }
                                        }
                                        Err(e) => debug!("rendezvous1 decode: {}", e),
                                    }
                                }

                                // Exit side: a client injected a sealed
                                // com envelope through a circuit. We push
                                // it into the store-and-forward gossip as
                                // if it originated here — so the client's
                                // own guard never sees it emit com traffic.
                                RelayCommand::ComInject => {
                                    drop(mgr);
                                    match crate::com::ComEnvelope::from_compact(&relay.data) {
                                        Some(env) => self.inject_com_store(env).await,
                                        None => debug!("com inject: bad compact envelope"),
                                    }
                                }

                                // Exit side: client asked us to open a
                                // TCP connection to the named target. We
                                // parse the target, open TCP, record a
                                // stream in the relay-circuit mux, and
                                // kick off a forwarding task that pumps
                                // bytes between TCP and circuit.
                                RelayCommand::Resolve => {
                                    drop(mgr);
                                    self.handle_exit_resolve(
                                        from_peer, cell.circ_id,
                                        relay.stream_id, &relay.data,
                                    ).await;
                                }

                                RelayCommand::Begin => {
                                    drop(mgr);
                                    Arc::clone(&self).handle_exit_begin(
                                        from_peer, cell.circ_id,
                                        relay.stream_id,
                                        &relay.data,
                                    ).await;
                                }

                                // Exit side: DATA from client on an open
                                // stream — write to the TCP socket.
                                RelayCommand::Data => {
                                    drop(mgr);
                                    self.handle_exit_data(
                                        from_peer, cell.circ_id,
                                        relay.stream_id,
                                        &relay.data,
                                        relay.digest,
                                    ).await;
                                }

                                // Exit side: client closed a stream.
                                RelayCommand::End => {
                                    drop(mgr);
                                    self.handle_exit_end(
                                        from_peer, cell.circ_id,
                                        relay.stream_id,
                                    ).await;
                                }

                                // Exit side: client acknowledged our DATA.
                                RelayCommand::SendMe => {
                                    drop(mgr);
                                    self.handle_exit_sendme(
                                        from_peer, cell.circ_id,
                                        relay.stream_id,
                                        &relay.data,
                                    ).await;
                                }

                                other => {
                                    if other == RelayCommand::Drop {
                                        // Padding cell terminating at us.
                                        // Discard silently — that's the
                                        // whole point.
                                        return;
                                    }
                                    debug!("relay handle: unexpected cmd {:?}", other);
                                }
                            }
                        }
                        RelayAction::Forward(next_peer, bytes) => {
                            let queued = mgr.send_cell(&next_peer, &bytes);
                            drop(mgr);
                            if !queued { let _ = self.send_circuit_cell(&next_peer, &bytes).await; }
                        }
                        RelayAction::Drop => {}
                    }
                    return;
                }

                debug!("relay cell on unknown circuit id={:?}", cell.circ_id);
            }

            CellCommand::Destroy => {
                let mut mgr = self.circuits.write().await;
                // If this circuit is a bridged rendezvous leg, propagate
                // the teardown to its partner so the other side doesn't
                // linger with a half-open bridge.
                let partner = mgr.bridge_partner((from_peer, cell.circ_id));
                mgr.destroy(from_peer, cell.circ_id);
                drop(mgr);
                // a stream riding this circuit is gone with it
                self.drop_hs_stream(cell.circ_id).await;
                if let Some((pp, pc)) = partner {
                    use crate::circuit::{Cell, CellCommand as CC};
                    if let Ok(dcell) = Cell::with_payload(pc, CC::Destroy, &[0]) {
                        let _ = self.send_circuit_cell(&pp, &dcell.to_bytes()).await;
                    }
                }
            }

            _ => {
                debug!("circuit cell: unsupported cmd {:?}", cell.command);
            }
        }
    }

    // ── Rendezvous helpers ────────────────────────────────────────────
    //
    // These send single relay cells toward specific peers and circuits.
    // They share a pattern:
    //   1. Build a RelayCell with the desired command and data
    //   2. Stamp the backward digest at our hop state
    //   3. Layered-encrypt backward to the target
    //   4. Send the enclosing Cell over the peer connection

    /// Send RELAY_INTRO_ESTABLISHED backward on a relay circuit to
    /// confirm to the HS that we've registered as its intro point.
    pub(super) async fn send_intro_established(&self, to_peer: [u8; 32], cid: crate::circuit::CircuitId) {
        self.send_backward_relay(
            to_peer, cid,
            crate::circuit::RelayCommand::IntroEstablished,
            Vec::new(),
        ).await;
    }

    /// Send RELAY_RENDEZVOUS_ESTABLISHED backward on a relay circuit
    /// to confirm to the client we've registered their cookie.
    pub(super) async fn send_rendezvous_established(&self, to_peer: [u8; 32], cid: crate::circuit::CircuitId) {
        self.send_backward_relay(
            to_peer, cid,
            crate::circuit::RelayCommand::RendezvousEstablished,
            Vec::new(),
        ).await;
    }

    /// Send RELAY_INTRODUCE_ACK backward to a client after forwarding
    /// their INTRODUCE1 as INTRODUCE2 to the HS.
    pub(super) async fn send_introduce_ack(&self, to_peer: [u8; 32], cid: crate::circuit::CircuitId) {
        self.send_backward_relay(
            to_peer, cid,
            crate::circuit::RelayCommand::IntroduceAck,
            Vec::new(),
        ).await;
    }

    /// Forward an INTRODUCE1 body as INTRODUCE2 on the HS-facing
    /// circuit. We're acting as intro relay; the HS established the
    /// circuit ending at us and is now expecting INTRODUCE2 cells
    /// backward.
    pub(super) async fn forward_introduce2(
        &self,
        hs_peer: [u8; 32],
        hs_cid: crate::circuit::CircuitId,
        data: &[u8],
    ) {
        self.send_backward_relay(
            hs_peer, hs_cid,
            crate::circuit::RelayCommand::Introduce2,
            data.to_vec(),
        ).await;
    }

    /// Splice: send RELAY_RENDEZVOUS2(Y, AUTH) backward on the client's
    /// circuit. We're acting as RP; client built circuit to us and is
    /// blocked waiting for this cell.
    pub(super) async fn splice_rendezvous2(
        &self,
        client_peer: [u8; 32],
        client_cid: crate::circuit::CircuitId,
        server_y: &[u8; 32],
        auth: &[u8; crate::rendezvous::HS_AUTH_LEN],
    ) {
        let r2 = crate::rendezvous::Rendezvous2 {
            server_y: *server_y,
            auth:     *auth,
        };
        self.send_backward_relay(
            client_peer, client_cid,
            crate::circuit::RelayCommand::Rendezvous2,
            r2.encode(),
        ).await;
    }

    /// Internal: build a backward-direction relay cell on a relay
    /// circuit (we are mid-hop), stamp digest, encrypt our backward
    /// layer, wrap in a Cell, and send to the previous peer.
    pub(super) async fn send_backward_relay(
        &self,
        to_peer: [u8; 32],
        cid: crate::circuit::CircuitId,
        cmd: crate::circuit::RelayCommand,
        data: Vec<u8>,
    ) {
        use crate::circuit::{Cell, CellCommand, RelayCell, onion_encrypt_backward};
        let relay = match RelayCell::new(cmd, 0, data) {
            Ok(r) => r,
            Err(e) => { debug!("send_backward_relay: build: {}", e); return; }
        };

        let mut mgr = self.circuits.write().await;
        let Some(rc) = mgr.relays.get_mut(&(to_peer, cid)) else {
            debug!("send_backward_relay: no relay circuit for {:?}", cid);
            return;
        };

        let mut relay = relay;
        relay.stamp_digest(&mut rc.hop.backward_digest);
        let mut payload = relay.to_payload();
        onion_encrypt_backward(&mut rc.hop, &mut payload);
        let prev_peer    = rc.prev_peer;
        let prev_cid     = rc.prev_circ_id;
        let bytes = Cell { circ_id: prev_cid, command: CellCommand::Relay, payload }.to_bytes();
        let queued = mgr.send_cell(&prev_peer, &bytes);
        drop(mgr);
        if !queued { let _ = self.send_circuit_cell(&prev_peer, &bytes).await; }
    }

    /// Internal: same as send_backward_relay but preserves a stream_id
    /// on the relay cell. Used for exit-side responses (CONNECTED,
    /// DATA backward, END) that must carry the client's original
    /// stream_id so the origin can route to the right Stream.
    pub(super) async fn send_backward_relay_stream(
        &self,
        to_peer: [u8; 32],
        cid: crate::circuit::CircuitId,
        cmd: crate::circuit::RelayCommand,
        stream_id: u16,
        data: Vec<u8>,
    ) {
        use crate::circuit::{Cell, CellCommand, RelayCell, onion_encrypt_backward};
        let relay = match RelayCell::new(cmd, stream_id, data) {
            Ok(r) => r,
            Err(e) => { debug!("send_backward_relay_stream: build: {}", e); return; }
        };

        let mut mgr = self.circuits.write().await;
        let Some(rc) = mgr.relays.get_mut(&(to_peer, cid)) else {
            debug!("send_backward_relay_stream: no relay circuit");
            return;
        };

        let mut relay = relay;
        relay.stamp_digest(&mut rc.hop.backward_digest);
        rc.sendme_auth.note_sent(relay.command, relay.digest);
        let mut payload = relay.to_payload();
        onion_encrypt_backward(&mut rc.hop, &mut payload);
        let prev_peer = rc.prev_peer;
        let prev_cid  = rc.prev_circ_id;
        let bytes = Cell { circ_id: prev_cid, command: CellCommand::Relay, payload }.to_bytes();
        let queued = mgr.send_cell(&prev_peer, &bytes);
        drop(mgr);
        if !queued { let _ = self.send_circuit_cell(&prev_peer, &bytes).await; }
    }

    // ── Exit-side stream handlers ─────────────────────────────────────

    /// Exit handler: client sent RELAY_BEGIN("host:port\0") on a new
    /// stream. We parse the target, open a TCP connection, register
    /// the stream in the relay circuit's mux, reply with RELAY_CONNECTED,
    /// and spawn a bidirectional pump task that bridges the TCP socket
    /// to the circuit.
    ///
    /// On failure (bad target, connection refused, etc.) we send back
    /// RELAY_END with an appropriate reason.
    pub(super) async fn handle_exit_begin(
        self: Arc<Self>,
        from_peer: [u8; 32],
        cid: crate::circuit::CircuitId,
        stream_id: u16,
        data: &[u8],
    ) {
        // Parse null-terminated "host:port" target
        let end = data.iter().position(|b| *b == 0).unwrap_or(data.len());
        let target = match std::str::from_utf8(&data[..end]) {
            Ok(s) => s.to_string(),
            Err(_) => {
                self.send_exit_end(from_peer, cid, stream_id,
                    crate::stream::EndReason::Internal).await;
                return;
            }
        };

        // ── bw-test: intercept ────────────────────────────────────
        // Sentinel target used by the bandwidth scanner. Format:
        // "bw-test:<bytes>" e.g. "bw-test:1048576". The exit relay
        // generates that many bytes *locally* (no network egress)
        // and streams them back through the circuit. This produces
        // a clean throughput measurement of the circuit itself —
        // dominated by the slowest hop, by design — without
        // depending on an external server.
        //
        // Why this is safe to expose unconditionally:
        //   - The bytes generated are pseudorandom from a per-stream
        //     keyed PRF; no information about the relay leaks
        //   - The size is capped at MAX_BW_TEST_BYTES so a malicious
        //     client can't request 1 TB and OOM the relay
        //   - Generation is local — the exit policy doesn't need to
        //     evaluate it. Even non-EXIT relays can serve bw-test.
        if let Some(rest) = target.strip_prefix("bw-test:") {
            let bytes: usize = rest.parse().unwrap_or(0);
            const MAX_BW_TEST_BYTES: usize = 4 * 1024 * 1024;  // 4 MB cap
            let bytes = bytes.min(MAX_BW_TEST_BYTES);
            self.serve_bw_test(from_peer, cid, stream_id, bytes).await;
            return;
        }

        // Policy: pre-resolve check for IP literals + port blocklist.
        if self.exit_policy.read().unwrap().check_pre_resolve(&target) ==
            crate::exit_policy::Decision::Reject
        {
            debug!("exit policy rejected: {}", target);
            self.send_exit_end(from_peer, cid, stream_id,
                crate::stream::EndReason::ExitPolicy).await;
            return;
        }

        // Resolve and apply the policy to every address *before* connecting,
        // so nothing reaches a refused address (or this relay itself).
        let own: Vec<std::net::IpAddr> = self.host.parse().into_iter()
            .filter(|ip: &std::net::IpAddr| !ip.is_unspecified())
            .collect();
        let policy = self.exit_policy.read().unwrap().clone();
        let addrs = match policy.resolve_allowed(&target, &own).await {
            Ok(a) => a,
            Err(crate::exit_policy::ExitRefusal::Policy) => {
                debug!("exit policy rejected after resolve: {}", target);
                self.send_exit_end(from_peer, cid, stream_id,
                    crate::stream::EndReason::ExitPolicy).await;
                return;
            }
            Err(crate::exit_policy::ExitRefusal::Unresolvable) => {
                self.send_exit_end(from_peer, cid, stream_id,
                    crate::stream::EndReason::Unreachable).await;
                return;
            }
        };

        // Try to connect
        let tcp = match tokio::time::timeout(
            Duration::from_secs(15),
            tokio::net::TcpStream::connect(&addrs[..]),
        ).await {
            Ok(Ok(t))  => t,
            Ok(Err(e)) => {
                debug!("exit begin: connect {}: {}", target, e);
                self.send_exit_end(from_peer, cid, stream_id,
                    crate::stream::EndReason::Unreachable).await;
                return;
            }
            Err(_) => {
                self.send_exit_end(from_peer, cid, stream_id,
                    crate::stream::EndReason::Timeout).await;
                return;
            }
        };

        // Post-resolve check: DNS might have returned a private IP.
        if let Ok(peer) = tcp.peer_addr() {
            if self.exit_policy.read().unwrap().check_post_resolve(&peer) ==
                crate::exit_policy::Decision::Reject
            {
                debug!("exit policy rejected after resolve: {} -> {}",
                       target, peer);
                self.send_exit_end(from_peer, cid, stream_id,
                    crate::stream::EndReason::ExitPolicy).await;
                return;
            }
        }

        info!("exit: stream {} opened to {}", stream_id, target);

        // Register stream in the relay circuit's mux
        let streams = {
            let mgr = self.circuits.read().await;
            mgr.relays.get(&(from_peer, cid))
                .map(|rc| Arc::clone(&rc.exit_streams))
        };
        let Some(streams) = streams else {
            debug!("exit begin: relay circuit vanished");
            return;
        };
        let _rx = streams.accept_stream(stream_id, target).await;

        // Reply CONNECTED upstream
        self.send_exit_relay(
            from_peer, cid, crate::circuit::RelayCommand::Connected,
            stream_id, Vec::new(),
        ).await;

        // Split the TCP stream into read/write halves and spawn a pump.
        let (mut tcp_read, tcp_write) = tokio::io::split(tcp);
        let tcp_write = Arc::new(Mutex::new(tcp_write));

        // Store the write half on the node so handle_exit_data can reach it.
        self.exit_writers.write().await
            .insert((cid, stream_id), Arc::clone(&tcp_write));

        // Spawn reader task: TCP -> circuit (as DATA cells backward).
        let node = Arc::clone(&self);
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let mut buf = vec![0u8; crate::circuit::RELAY_DATA_MAX];
            loop {
                let n = match tcp_read.read(&mut buf).await {
                    Ok(0) => {
                        // EOF from target — close stream
                        node.send_exit_end(from_peer, cid, stream_id,
                            crate::stream::EndReason::Done).await;
                        break;
                    }
                    Ok(n) => n,
                    Err(_) => {
                        node.send_exit_end(from_peer, cid, stream_id,
                            crate::stream::EndReason::Unreachable).await;
                        break;
                    }
                };
                // Consume the relay circuit's backward-direction
                // window slot. If exhausted, the exit stalls on this
                // iteration until the client sends a circuit SENDME
                // (which we handle in handle_exit_sendme). We don't
                // block the TCP read — we just poll periodically until
                // a slot frees up. This means a slow client can
                // backpressure the exit's TCP reads, which is exactly
                // what flow control should do.
                // The stream's own window first: the client acknowledges
                // what its application has read, so a slow reader holds
                // the exit back instead of overflowing its buffer.
                loop {
                    match streams.with_stream(stream_id, |s| s.try_consume_window()).await {
                        Some(Ok(())) => break,
                        Some(Err(_)) => tokio::time::sleep(
                            std::time::Duration::from_millis(10)).await,
                        None => {
                            node.exit_writers.write().await.remove(&(cid, stream_id));
                            return;
                        }
                    }
                }
                loop {
                    let ok = {
                        let mut mgr = node.circuits.write().await;
                        mgr.relays.get_mut(&(from_peer, cid))
                            .map(|rc| rc.try_consume_circ_window())
                    };
                    match ok {
                        Some(Ok(())) => break,
                        Some(Err(_)) => {
                            // Window exhausted; wait briefly for a SENDME.
                            tokio::time::sleep(
                                std::time::Duration::from_millis(10)
                            ).await;
                        }
                        None => {
                            // Circuit went away underneath us.
                            return;
                        }
                    }
                }
                node.send_exit_relay(
                    from_peer, cid, crate::circuit::RelayCommand::Data,
                    stream_id, buf[..n].to_vec(),
                ).await;
            }
            // Clean up writer entry on exit
            node.exit_writers.write().await.remove(&(cid, stream_id));
        });
    }

    /// Serve a bw-test stream: emit `bytes` of pseudorandom data
    /// back through the circuit. Mirrors the structure of the
    /// regular exit-stream forward path (CONNECTED reply, then DATA
    /// chunks honoring circuit-window flow control), but the bytes
    /// come from a local PRF instead of a TCP socket.
    ///
    /// The bytes are pseudorandom (chacha-style stream from a
    /// per-stream key) rather than zeros so the throughput
    /// measurement isn't artificially boosted by compression
    /// anywhere in the path. It's *not* secret-quality randomness;
    /// callers should treat the data as "filler that happens to
    /// look like noise."
    pub(super) async fn serve_bw_test(
        self: Arc<Self>,
        from_peer: [u8; 32],
        cid: crate::circuit::CircuitId,
        stream_id: u16,
        bytes: usize,
    ) {
        // Register stream so DATA cells get demuxed correctly even
        // if the client sends one (we don't expect them to but the
        // circuit machinery wants the registration).
        let streams = {
            let mgr = self.circuits.read().await;
            mgr.relays.get(&(from_peer, cid))
                .map(|rc| Arc::clone(&rc.exit_streams))
        };
        let Some(streams) = streams else {
            debug!("bw-test: relay circuit vanished");
            return;
        };
        let _rx = streams.accept_stream(stream_id, "bw-test".into()).await;

        // Reply CONNECTED upstream so the client's stream transitions
        // from Connecting → Open and the ready-oneshot fires.
        self.send_exit_relay(
            from_peer, cid, crate::circuit::RelayCommand::Connected,
            stream_id, Vec::new(),
        ).await;

        // Spawn a generator task: emits chunks of pseudorandom data
        // until `bytes` are sent, then closes the stream cleanly.
        let node = Arc::clone(&self);
        tokio::spawn(async move {
            // Per-stream PRF state. We use a simple xorshift64 seeded
            // from (stream_id, cid bits, current time) — fine for
            // throughput measurement, not a cryptographic primitive.
            let seed = (stream_id as u64).wrapping_mul(0x9E3779B97F4A7C15)
                ^ (cid.0 as u64).wrapping_mul(0xBF58476D1CE4E5B9)
                ^ std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos() as u64)
                    .unwrap_or(0);
            let mut state = if seed == 0 { 1 } else { seed };

            let mut sent = 0usize;
            let chunk_size = crate::circuit::RELAY_DATA_MAX;

            while sent < bytes {
                let want = (bytes - sent).min(chunk_size);
                let mut buf = vec![0u8; want];
                // xorshift64 fill
                for i in 0..want {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    buf[i] = state as u8;
                }

                // Honor circuit window — same backpressure pattern as
                // the TCP forwarder. If the client doesn't drain, we
                // block here and the measurement reflects that
                // (correctly slow throughput).
                loop {
                    let ok = {
                        let mut mgr = node.circuits.write().await;
                        mgr.relays.get_mut(&(from_peer, cid))
                            .map(|rc| rc.try_consume_circ_window())
                    };
                    match ok {
                        Some(Ok(())) => break,
                        Some(Err(_)) => {
                            tokio::time::sleep(
                                std::time::Duration::from_millis(10)
                            ).await;
                        }
                        None => {
                            // Circuit destroyed; stop generating
                            return;
                        }
                    }
                }

                node.send_exit_relay(
                    from_peer, cid,
                    crate::circuit::RelayCommand::Data,
                    stream_id, buf,
                ).await;

                sent += want;
            }

            // All bytes sent; close stream cleanly so the client knows
            // we're done and can compute the final throughput.
            node.send_exit_end(from_peer, cid, stream_id,
                crate::stream::EndReason::Done).await;
        });
    }

    pub(super) async fn handle_exit_data(
        &self,
        from_peer: [u8; 32],
        cid: crate::circuit::CircuitId,
        stream_id: u16,
        data: &[u8],
        digest: u32,
    ) {
        use tokio::io::AsyncWriteExt;
        let writer = self.exit_writers.read().await
            .get(&(cid, stream_id)).cloned();
        if let Some(w) = writer {
            let mut w = w.lock().await;
            if let Err(e) = w.write_all(data).await {
                debug!("exit data: write: {}", e);
            } else {
                drop(w);
                // Acknowledge cells once they've reached the socket, so the
                // client's stream window refills (tor-spec §7.4). Without
                // this a client stopped after one window of upload.
                let streams = {
                    let mgr = self.circuits.read().await;
                    mgr.relays.get(&(from_peer, cid)).map(|rc| Arc::clone(&rc.exit_streams))
                };
                let due = match streams {
                    Some(m) => m.with_stream(stream_id, |s| s.note_delivered()).await.unwrap_or(false),
                    None => false,
                };
                if due {
                    self.send_backward_relay_stream(
                        from_peer, cid, crate::circuit::RelayCommand::SendMe,
                        stream_id, Vec::new()).await;
                }
            }
        }

        // Bump the relay circuit's delivered counter. When it crosses
        // the Prop-324 SENDME increment (congestion::CC_SENDME_INC),
        // emit a circuit-level SENDME back toward the client so its
        // Vegas controller frees a window of in-flight cells and folds
        // in the RTT sample. Without this the client's congestion
        // window would fill and `try_consume_circ_window` would stall.
        let circ_sendme_due = {
            let mut mgr = self.circuits.write().await;
            mgr.relays.get_mut(&(from_peer, cid))
                .map(|rc| {
                    let due = rc.note_circ_delivered();
                    if due { rc.reset_circ_delivered(); }
                    due
                })
                .unwrap_or(false)
        };
        if circ_sendme_due {
            // stream_id = 0 → circuit-level SENDME
            // Echo the digest of the cell that completed the window.
            self.send_backward_relay_stream(
                from_peer, cid,
                crate::circuit::RelayCommand::SendMe,
                0,              // stream_id = 0 for circuit-level
                crate::circuit_mgr::SendmeAuth::body(digest),
            ).await;
        }
    }

    pub(super) async fn handle_exit_end(
        &self,
        from_peer: [u8; 32],
        cid: crate::circuit::CircuitId,
        stream_id: u16,
    ) {
        // Drop the TCP write half — the reader task will see the
        // half-close and exit.
        self.exit_writers.write().await.remove(&(cid, stream_id));
        let streams = {
            let mgr = self.circuits.read().await;
            mgr.relays.get(&(from_peer, cid))
                .map(|rc| Arc::clone(&rc.exit_streams))
        };
        if let Some(m) = streams {
            m.remove(stream_id).await;
        }
    }

    pub(super) async fn handle_exit_sendme(
        &self,
        from_peer: [u8; 32],
        cid: crate::circuit::CircuitId,
        stream_id: u16,
        body: &[u8],
    ) {
        // stream_id = 0 is a circuit-level SENDME, refilling the
        // relay circuit's backward (exit→client) window, but only if it
        // echoes the digest of a cell we sent. stream_id != 0 refills
        // the stream's own window.
        if stream_id == 0 {
            let mut mgr = self.circuits.write().await;
            if let Some(rc) = mgr.relays.get_mut(&(from_peer, cid)) {
                if rc.sendme_auth.check(body) {
                    rc.on_circ_sendme();
                } else {
                    debug!("exit: circuit SENDME doesn't match a cell we sent — ignored");
                }
            }
        } else {
            let streams = {
                let mgr = self.circuits.read().await;
                mgr.relays.get(&(from_peer, cid))
                    .map(|rc| Arc::clone(&rc.exit_streams))
            };
            if let Some(m) = streams {
                m.with_stream(stream_id, |s| s.on_sendme()).await;
            }
        }
    }

    /// Shorthand for sending a single relay cell backward from the
    /// exit with a specified stream_id.
    pub(super) async fn send_exit_relay(
        &self,
        to_peer: [u8; 32],
        cid: crate::circuit::CircuitId,
        cmd: crate::circuit::RelayCommand,
        stream_id: u16,
        data: Vec<u8>,
    ) {
        self.send_backward_relay_stream(to_peer, cid, cmd, stream_id, data).await;
    }

    /// Send RELAY_END backward with the given reason byte.
    pub(super) async fn send_exit_end(
        &self,
        to_peer: [u8; 32],
        cid: crate::circuit::CircuitId,
        stream_id: u16,
        reason: crate::stream::EndReason,
    ) {
        self.send_backward_relay_stream(
            to_peer, cid,
            crate::circuit::RelayCommand::End,
            stream_id,
            vec![reason as u8],
        ).await;
    }

    /// HS side: we received INTRODUCE2 on one of our intro circuits.
    /// Decrypt the payload using our static HS key, extract the RP
    /// info, cookie, and client ephemeral X. Build a 3-hop circuit to
    /// the RP, run the e2e handshake, and send RENDEZVOUS1 carrying
    /// (cookie, Y, AUTH) through the RP circuit.
    ///
    /// If we don't yet have a connection to the RP, we note the
    /// intent and log — a real deployment would consult the consensus
    /// for path selection and pre-connect; here we rely on the HS
    /// operator to have pre-connected to candidate RPs.
    /// HS side: we received INTRODUCE2 on one of our intro circuits.
    /// Decrypt the payload using our static HS key, extract the RP
    /// info, cookie, and client ephemeral X. Run the e2e handshake to
    /// obtain Y and AUTH, then enqueue an `HsRendezvousIntent` for the
    /// background drainer to act on (build RP circuit, send RENDEZVOUS1).
    ///
    /// We enqueue rather than acting inline to avoid an async-recursion
    /// cycle (`build_circuit` requires `Arc<Self>`). The drainer runs
    /// from `run()` with a fresh Arc captured at startup.
    pub(super) async fn handle_introduce2(&self, _intro_cid: crate::circuit::CircuitId, data: &[u8]) {
        let intro = match crate::rendezvous::Introduce::decode(data) {
            Ok(i) => i,
            Err(e) => { debug!("introduce2 decode: {}", e); return; }
        };

        // The client encrypted to the key the descriptor advertised as
        // `intro_pub`, which is also the auth key it named. For a service
        // introduced at a relay that is the service's own introduction key.
        // Descriptors published before intro relays existed advertised this
        // node's static key instead; answer those too so clients holding one
        // aren't cut off mid-epoch.
        let (hs_b_sec, hs_b_pub) = match self.hs_intro_keys(&intro.auth_key_pub).await {
            Some(k) => k,
            None if intro.auth_key_pub == self.keypair.public_bytes() =>
                (self.keypair.secret.clone(), self.keypair.public_bytes()),
            None => {
                debug!("introduce2: no service here owns intro key {}",
                       hex::encode(&intro.auth_key_pub[..6]));
                return;
            }
        };

        let plain = match intro.open_at_hs(&hs_b_sec, &hs_b_pub) {
            Ok(p) => p,
            Err(e) => { debug!("introduce2 open (MAC/decrypt): {}", e); return; }
        };

        info!("HS: accepted INTRODUCE2, RP={}:{} cookie={}",
              plain.rp_host, plain.rp_port,
              hex::encode(&plain.cookie[..6]));

        let (e2e_keys, y_pub, auth) = crate::rendezvous::hs_finalize(
            &hs_b_sec, &hs_b_pub, &intro.client_ntor_x);

        let intent = HsRendezvousIntent {
            rp_node_id: plain.rp_node_id,
            cookie:     plain.cookie,
            server_y:   y_pub,
            auth,
            e2e_keys,
        };

        // Order by the work the client proved against our descriptor's seed
        // (prop 327): under flood, requests that paid more go first, and a
        // full queue only admits a request that outbids the cheapest one.
        // The seed names the service: each one draws its own, so a solution
        // scores only against the service whose descriptor carried it. That
        // also covers descriptors that still name this node's static key.
        let effort = match &plain.pow {
            Some(sol) => self.hs_pow_effort(sol).await,
            None => 0,
        };
        self.hs_last_intro_effort.store(effort, Ordering::Relaxed);
        let mut q = self.hs_pending_rendezvous.write().await;
        if !super::enqueue_by_effort(&mut q, effort, intent, super::HS_PENDING_CAP) {
            debug!("HS: rendezvous queue full of higher-effort requests, dropping intent");
        }
        // Ask for work while the queue is mostly full: one above the
        // cheapest request held, and nothing once it drains. The queue is
        // shared by every service on this node, so the ask is too. The next
        // descriptor each service publishes carries it.
        let want = if q.len() * 4 >= super::HS_PENDING_CAP * 3 {
            Some(q.back().map(|(e, _)| e.saturating_add(1))
                .unwrap_or(0).max(crate::pow_effort::DEFAULT_EFFORT))
        } else if q.len() * 4 <= super::HS_PENDING_CAP { Some(0) } else { None };
        drop(q);
        if let Some(want) = want {
            for id in self.hs_mgr.list().await {
                if let Some(s) = self.hs_mgr.get(&id).await {
                    s.pow_suggested.store(want, Ordering::Relaxed);
                }
            }
        }
    }

    /// Path for a service-side rendezvous circuit: two hops drawn from the
    /// consensus (neither this node nor the RP), then the RP.
    ///
    /// The RP's address and ntor key come from the signed consensus, not
    /// from the client's INTRODUCE2 or the peer table: an RP that isn't a
    /// listed relay is refused, so a client can't point the service at an
    /// arbitrary host.
    pub(super) async fn hs_rendezvous_path(
        &self,
        rp_node_id: &[u8; 32],
    ) -> Result<Vec<crate::circuit::LinkSpec>> {
        let consensus = match self.cached_consensus.read().await.clone() {
            Some(c) => c,
            None => self.hs_consensus.read().await.clone().ok_or_else(|| Error::Handshake(
                "no consensus to build a rendezvous path from".into()))?,
        };
        self.path_to_relay(&consensus, rp_node_id).await
    }

    /// Guard, middle (the build adds a vanguard there for HS circuits), and
    /// `rp_node_id` last. The target must be listed in `consensus`; its
    /// address and key come from there, never from whoever named it.
    pub(super) async fn path_to_relay(
        &self,
        consensus: &crate::directory::ConsensusDocument,
        rp_node_id: &[u8; 32],
    ) -> Result<Vec<crate::circuit::LinkSpec>> {
        let consensus = consensus.clone();
        let rp_hex = hex::encode(rp_node_id);
        let rp = consensus.peers.iter().find(|p| p.node_id_hex == rp_hex)
            .ok_or_else(|| Error::Handshake(format!(
                "rendezvous point {}… is not a consensus relay", &rp_hex[..12])))?;
        let rp_key: [u8; 32] = hex::decode(&rp.static_pub_hex).ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| Error::Handshake("rendezvous point has a malformed key".into()))?;
        let rp_spec = crate::circuit::LinkSpec {
            host: rp.host.clone(), port: rp.port, node_id: *rp_node_id, static_pub: rp_key,
        };
        let guard = self.entry_guard(&consensus, &[rp_hex.clone()]).await?;
        let excluded = [hex::encode(self.node_id()), rp_hex];
        let path = {
            let mut rng = OsRng;
            crate::path_select::select_path(&mut rng, &consensus, &excluded, Some(&guard))
                .map_err(|crate::path_select::PathError::InsufficientRelays(s)|
                    Error::Handshake(format!("rendezvous path: {s}")))?
        };
        let mut specs = path.to_link_specs()
            .map_err(|e| Error::Handshake(format!("rendezvous path: {e:?}")))?;
        specs.truncate(2);
        specs.push(rp_spec);
        Ok(specs)
    }

    /// Background loop: drain the HS pending-rendezvous queue. For
    /// each queued intent, build a circuit to the RP and send
    /// RENDEZVOUS1. On success, install the e2e keys on the built
    /// circuit.
    ///
    /// This is the owner of `Arc<Self>` that `build_circuit` needs
    /// — which is why we decouple it from the cell-dispatch path.
    ///
    /// Runs every 100 ms while the queue has entries, otherwise
    /// sleeps 1 s. Each intent gets one attempt; failure logs and
    /// drops. For production, add a retry counter and exponential
    /// backoff; for now a failed RP just means the client's cookie
    /// goes stale and they retry with a different RP.
    pub(super) async fn hs_rendezvous_drain_loop(self: Arc<Self>) {
        loop {
            let intent = {
                let mut q = self.hs_pending_rendezvous.write().await;
                q.pop_front().map(|(_, i)| i)
            };
            let Some(intent) = intent else {
                time::sleep(Duration::from_secs(1)).await;
                continue;
            };

            // A full service-side circuit (guard, layer-2 vanguard, RP), as
            // for intro circuits. The RP is the client's choice, so the
            // service must never dial it directly or reach it in one hop:
            // either would hand any client that runs its own RP the
            // service's address.
            let rp_path = match self.hs_rendezvous_path(&intent.rp_node_id).await {
                Ok(p) => p,
                Err(e) => {
                    debug!("hs drain: rendezvous path: {}", e);
                    continue;
                }
            };
            let node = Arc::clone(&self);
            // HS-side rendezvous circuit; `build_hs_circuit` puts a
            // layer-2 vanguard at hop 2. Padding scheduler is also
            // installed on every HS-side circuit at the operator-configured
            // rate (or NoPadding if not configured).
            let scheduler: Arc<dyn crate::padding::PaddingScheduler> =
                self.hs_padding_scheduler.read().await.clone()
                    .unwrap_or_else(|| Arc::new(crate::padding::NoPadding));
            let rp_cid = match Arc::clone(&node)
                .build_hs_circuit(rp_path).await
            {
                Ok(c) => {
                    // Install the padding scheduler now that the
                    // circuit's built. Scheduler swap-in is safe
                    // because the pump rechecks every 5s by default.
                    let mut mgr = self.circuits.write().await;
                    let _ = mgr.set_padding_scheduler(c, scheduler);
                    c
                }
                Err(e) => {
                    debug!("hs drain: build RP circuit: {}", e);
                    continue;
                }
            };

            // Send RENDEZVOUS1 through the circuit
            let r1 = crate::rendezvous::Rendezvous1 {
                cookie:   intent.cookie,
                server_y: intent.server_y,
                auth:     intent.auth,
            };
            if let Err(e) = self.send_origin_relay(
                rp_cid,
                crate::circuit::RelayCommand::Rendezvous1,
                r1.encode(),
            ).await {
                debug!("hs drain: send RENDEZVOUS1: {}", e);
                continue;
            }

            // Install e2e keys — future app-level cells on this circuit
            // use these keys end-to-end with the client.
            {
                let mut mgr = self.circuits.write().await;
                if let Some(oc) = mgr.origins.get_mut(&rp_cid) {
                    oc.e2e = Some(crate::circuit::HopState::from_e2e_keys(
                        &intent.e2e_keys, false));
                }
                mgr.e2e_keys.insert(rp_cid, intent.e2e_keys);
            }
            info!("HS: rendezvous completed, e2e keys installed on circ {:?}", rp_cid);
        }
    }

    /// Open a multiplexed stream on an existing circuit to `target`
    /// (host:port). Sends RELAY_BEGIN through the circuit and returns:
    ///   * `stream_id` — for subsequent `stream_write` / `stream_close` calls
    ///   * `rx` — channel that yields data received on this stream.
    ///     An empty yield (`rx.recv() -> None`) signals the stream closed.
    ///   * `ready` — oneshot that completes when RELAY_CONNECTED arrives
    ///     from the exit and the stream transitions to Open. Callers
    ///     must await this before calling `stream_write`, or writes
    ///     will fail with `"send in state Connecting"`.
    pub async fn stream_open(
        &self,
        cid: crate::circuit::CircuitId,
        target: &str,
    ) -> Result<(u16, tokio::sync::mpsc::Receiver<Vec<u8>>, tokio::sync::oneshot::Receiver<()>)> {
        let streams = {
            let mgr = self.circuits.read().await;
            mgr.origins.get(&cid)
                .map(|c| Arc::clone(&c.streams))
                .ok_or_else(|| Error::Handshake("stream_open: no circuit".into()))?
        };

        let (id, rx, ready) = streams.open_stream(target.to_string()).await;

        // BEGIN payload is a nul-terminated address string in ASCII.
        let mut begin_data = target.as_bytes().to_vec();
        begin_data.push(0);

        // Construct the relay cell manually to set stream_id.
        use crate::circuit::{RelayCell, RelayCommand, Cell, CellCommand};
        let mut relay = RelayCell::new(RelayCommand::Begin, id, begin_data)?;

        let mut mgr = self.circuits.write().await;
        let hops_len = mgr.origins.get(&cid)
            .map(|c| c.hops.len())
            .ok_or_else(|| Error::Handshake("stream_open: no circuit".into()))?;
        if hops_len == 0 {
            return Err(Error::Handshake("stream_open: circuit has no hops".into()));
        }
        let guard_peer = mgr.origins[&cid].peer;
        let target_hop = hops_len - 1;

        let oc      = mgr.origins.get_mut(&cid).unwrap();
        relay.stamp_digest(&mut oc.hops[target_hop].forward_digest);
        let mut payload = relay.to_payload();
        for i in (0..=target_hop).rev() {
            crate::circuit::onion_encrypt_forward(&mut oc.hops[i], &mut payload);
        }
        // Queue under the manager lock: see CellSink.
        let bytes = Cell { circ_id: cid, command: CellCommand::Relay, payload }.to_bytes();
        let queued = mgr.send_cell(&guard_peer, &bytes);
        drop(mgr);
        if !queued { self.send_circuit_cell(&guard_peer, &bytes).await?; }

        Ok((id, rx, ready))
    }

    /// Send DATA on an open stream. Enforces the per-stream send
    /// window; returns an error if the window is exhausted (caller
    /// should wait for a SENDME to arrive).
    pub async fn stream_write(
        &self,
        cid: crate::circuit::CircuitId,
        stream_id: u16,
        data: &[u8],
    ) -> Result<()> {
        use crate::circuit::{RELAY_DATA_MAX, RelayCommand};

        // Split into cell-sized chunks.
        for chunk in data.chunks(RELAY_DATA_MAX) {
            let streams = {
                let mgr = self.circuits.read().await;
                mgr.origins.get(&cid)
                    .map(|c| Arc::clone(&c.streams))
                    .ok_or_else(|| Error::Handshake("stream_write: no circuit".into()))?
            };

            // First consume a stream-level window slot. This fails
            // fast if the per-stream budget is exhausted.
            let ok = streams.with_stream(stream_id, |s| s.try_consume_window()).await;
            match ok {
                Some(Ok(())) => {}
                Some(Err(e)) => return Err(e),
                None => return Err(Error::Handshake("stream_write: unknown stream".into())),
            }

            // Then consume a circuit-level window slot. A depleted
            // circuit window means the circuit as a whole is
            // congested, not just this stream, so all sibling streams
            // are equally blocked. This prevents one greedy stream
            // from monopolizing the circuit's downstream capacity.
            let circ = {
                let mut mgr = self.circuits.write().await;
                let oc = mgr.origins.get_mut(&cid)
                    .ok_or_else(|| Error::Handshake("stream_write: circuit gone".into()))?;
                oc.try_consume_circ_window()
            };
            if let Err(e) = circ {
                // Nothing was sent, so the stream slot goes back; a caller
                // that retries must not lose window to the attempt.
                streams.with_stream(stream_id, |s| s.refund_window()).await;
                return Err(e);
            }

            self.send_stream_relay(cid, stream_id, RelayCommand::Data, chunk.to_vec()).await?;
        }
        Ok(())
    }

    /// Close a stream with the given reason.
    pub async fn stream_close(
        &self,
        cid: crate::circuit::CircuitId,
        stream_id: u16,
        reason: crate::stream::EndReason,
    ) -> Result<()> {
        use crate::circuit::RelayCommand;
        let reason_byte = reason as u8;
        self.send_stream_relay(cid, stream_id, RelayCommand::End, vec![reason_byte]).await?;

        let streams = {
            let mgr = self.circuits.read().await;
            mgr.origins.get(&cid).map(|c| Arc::clone(&c.streams))
        };
        if let Some(m) = streams {
            m.with_stream(stream_id, |s| s.close(reason)).await;
            m.remove(stream_id).await;
        }
        Ok(())
    }

    /// Internal: send a stream-scoped relay cell (carries stream_id).
    pub(super) async fn send_stream_relay(
        &self,
        cid: crate::circuit::CircuitId,
        stream_id: u16,
        cmd: crate::circuit::RelayCommand,
        data: Vec<u8>,
    ) -> Result<()> {
        use crate::circuit::{RelayCell, Cell, CellCommand, onion_encrypt_forward};

        let mut relay = RelayCell::new(cmd, stream_id, data)?;

        let mut mgr = self.circuits.write().await;
        let hops_len = mgr.origins.get(&cid)
            .map(|c| c.hops.len())
            .ok_or_else(|| Error::Handshake("send_stream_relay: no circuit".into()))?;
        if hops_len == 0 {
            return Err(Error::Handshake("send_stream_relay: no hops".into()));
        }
        let guard_peer = mgr.origins[&cid].peer;
        let target_hop = hops_len - 1;

        let oc = mgr.origins.get_mut(&cid).unwrap();
        relay.stamp_digest(&mut oc.hops[target_hop].forward_digest);
        oc.sendme_auth.note_sent(relay.command, relay.digest);
        let mut payload = relay.to_payload();
        for i in (0..=target_hop).rev() {
            onion_encrypt_forward(&mut oc.hops[i], &mut payload);
        }
        // Queue under the manager lock: see CellSink.
        let bytes = Cell { circ_id: cid, command: CellCommand::Relay, payload }.to_bytes();
        let queued = mgr.send_cell(&guard_peer, &bytes);
        drop(mgr);
        if queued { Ok(()) } else { self.send_circuit_cell(&guard_peer, &bytes).await }
    }

    /// Send an application-level relay cell along an origin circuit.
    /// Encrypts the cell through all hops and dispatches it over the
    /// connection to our guard peer.
    pub async fn send_origin_relay(
        &self,
        cid: crate::circuit::CircuitId,
        cmd: crate::circuit::RelayCommand,
        data: Vec<u8>,
    ) -> Result<()> {
        use crate::circuit::{RelayCell, Cell, CellCommand};
        let relay = RelayCell::new(cmd, 0, data)?;

        let mut mgr = self.circuits.write().await;
        let hops_len = mgr.origins.get(&cid)
            .map(|c| c.hops.len())
            .ok_or_else(|| Error::Handshake("send_origin_relay: unknown circuit".into()))?;
        if hops_len == 0 {
            return Err(Error::Handshake("send_origin_relay: no hops".into()));
        }
        let guard_peer = mgr.origins[&cid].peer;
        let payload    = {
            let oc = mgr.origins.get_mut(&cid).unwrap();
            oc.encrypt_outbound(hops_len - 1, relay)?
        };
        // Queue under the manager lock: see CellSink.
        let bytes = Cell { circ_id: cid, command: CellCommand::Relay, payload }.to_bytes();
        let queued = mgr.send_cell(&guard_peer, &bytes);
        drop(mgr);
        if queued { Ok(()) } else { self.send_circuit_cell(&guard_peer, &bytes).await }
    }

    /// Client side: we received RENDEZVOUS2 on our RP circuit. Match
    /// the cookie to the pending_rendezvous entry, verify the AUTH
    /// tag using the HS static key stashed at registration, and
    /// install the end-to-end keys for this circuit.
    ///
    /// This is the cryptographic moment at which the client becomes
    /// authenticated with the HS. A tampered or forged RENDEZVOUS2
    /// is rejected: the cookie is consumed (preventing retry) but no
    /// keys are installed, and the caller should tear down the circuit.
    pub(super) async fn handle_rendezvous2(&self, rp_cid: crate::circuit::CircuitId, data: &[u8]) {
        let r2 = match crate::rendezvous::Rendezvous2::decode(data) {
            Ok(r) => r,
            Err(e) => { debug!("rendezvous2 decode: {}", e); return; }
        };

        // Find pending entry by rp_cid (RENDEZVOUS2 carries no cookie
        // itself — the RP used it for splicing and stripped it).
        let mut mgr = self.circuits.write().await;
        let cookie = mgr.pending_rendezvous.iter()
            .find(|(_, (cid, _, _, _))| *cid == rp_cid)
            .map(|(c, _)| *c);
        let Some(cookie) = cookie else {
            debug!("rendezvous2: no pending entry for cid {:?}", rp_cid);
            return;
        };

        // complete_rendezvous uses the HS static key stored at
        // register_pending_rendezvous time. On AUTH failure the cookie
        // is still consumed (see the implementation); no keys installed.
        match mgr.complete_rendezvous(&cookie, &r2.server_y, &r2.auth) {
            Ok(cid) => {
                info!("HS rendezvous completed on circ {:?} (e2e keys installed)", cid);
                drop(mgr);
                // Signal any orchestrator (e.g. hs_fetch) awaiting this
                // circuit that the e2e keys are installed and the
                // circuit is ready for application traffic. Keyed by
                // the RP circuit id — the same id the waiter registered
                // under before sending INTRODUCE1.
                self.signal_rendezvous(cid, Ok(())).await;
            }
            Err(e) => {
                debug!("rendezvous2: auth verification failed: {}", e);
                // Tear down the circuit — the RP may be adversarial.
                let guard = mgr.origins.get(&rp_cid).map(|c| c.peer);
                mgr.origins.remove(&rp_cid);
                mgr.e2e_keys.remove(&rp_cid);
                drop(mgr);
                if let Some(g) = guard {
                    use crate::circuit::{Cell, CellCommand};
                    if let Ok(dcell) = Cell::with_payload(rp_cid, CellCommand::Destroy, &[0]) {
                        let _ = self.send_circuit_cell(&g, &dcell.to_bytes()).await;
                    }
                }
                // Wake the orchestrator with the failure so it doesn't
                // block until timeout. The cookie has already been
                // consumed inside complete_rendezvous, so no retry.
                self.signal_rendezvous(rp_cid, Err(Error::Handshake(
                    format!("rendezvous auth verification failed: {e}")))).await;
            }
        }
    }

    /// HS role: serve an end-to-end request that arrived on one of our
    /// rendezvous circuits. The request is a single line
    /// `"<METHOD> <path>"` (e.g. "GET /") sent by the client over the
    /// e2e DATA channel. We resolve which hidden service this circuit
    /// belongs to, look the path up in the local site store, and reply
    /// over the same e2e channel with a DATA cell carrying the response
    /// (a minimal `status\n\ncontent-type\n\n<body>` framing) followed
    /// by an END to signal completion.
    ///
    /// The reply travels back through `send_origin_relay`, which applies
    /// the installed e2e layer automatically, so the RP forwards it
    /// blindly and the client recovers it at its own e2e layer.
    pub(super) async fn serve_hs_request(
        self: Arc<Self>,
        rp_cid: crate::circuit::CircuitId,
        request: Vec<u8>,
    ) {
        use crate::circuit::RelayCommand;

        // Only serve if this circuit actually has e2e keys (it's one of
        // our rendezvous circuits). Otherwise ignore.
        {
            let mgr = self.circuits.read().await;
            if !mgr.e2e_keys.contains_key(&rp_cid) {
                debug!("serve_hs_request: circ {:?} has no e2e keys", rp_cid);
                return;
            }
        }

        // Stream request rather than a page fetch.
        if request.starts_with(super::hs_stream::STREAM_OPEN) {
            Arc::clone(&self).accept_hs_stream(rp_cid, &request).await;
            return;
        }

        let line = String::from_utf8_lossy(&request);
        let mut parts = line.split_whitespace();
        let _method = parts.next().unwrap_or("GET");
        let path    = parts.next().unwrap_or("/").to_string();

        // Determine which hidden service this rendezvous circuit serves.
        // We host possibly several; the store is keyed by hs_id. We
        // don't currently record hs_id per RP circuit, so serve from the
        // first (typically only) locally-hosted service. This is fine
        // for the common single-service node; a multi-service node would
        // thread the hs_id from handle_introduce2 into the intent and on
        // into the circuit. See note below.
        let hs_id = {
            let svcs = self.store.list_services().await;
            svcs.into_iter().next().map(|m| m.hs_id)
        };

        let (status, ctype, body): (u16, String, Vec<u8>) = match hs_id {
            Some(id) => match self.store.get_file(&id, &path).await {
                Some((s, ct, b)) => (s, ct, b),
                None => (404, "text/html".into(), b"<h1>Not found</h1>".to_vec()),
            },
            None => (503, "text/html".into(),
                     b"<h1>No hidden service hosted here</h1>".to_vec()),
        };

        // Frame: "<status>\n<content-type>\n\n<body-bytes>". Kept simple
        // and self-delimiting; the client splits on the blank line.
        let mut framed = format!("{status}\n{ctype}\n\n").into_bytes();
        framed.extend_from_slice(&body);

        // A single relay cell carries at most RELAY_DATA_MAX bytes, so
        // chunk the framed response across as many DATA cells as needed.
        // The client collector concatenates chunks until END, so any
        // split point is fine. Leave headroom below the hard limit for
        // safety.
        const CHUNK: usize = crate::circuit::RELAY_DATA_MAX;
        for piece in framed.chunks(CHUNK) {
            if let Err(e) = self.send_origin_relay(
                rp_cid, RelayCommand::Data, piece.to_vec()).await
            {
                debug!("serve_hs_request: send chunk: {}", e);
                return;
            }
        }
        let _ = self.send_origin_relay(
            rp_cid, RelayCommand::End,
            vec![crate::stream::EndReason::Done as u8]).await;
    }

    /// Fire the completion waiter registered for `rp_cid`, if any.
    /// Called from `handle_rendezvous2` on both the success and
    /// failure paths. Sending on a dropped receiver (orchestrator gave
    /// up / timed out) is a no-op. Removing the entry means a second,
    /// duplicate RENDEZVOUS2 for the same circuit can't re-fire a
    /// stale sender.
    pub(super) async fn signal_rendezvous(
        &self,
        rp_cid: crate::circuit::CircuitId,
        result: Result<()>,
    ) {
        if let Some(tx) = self.rendezvous_waiters.write().await.remove(&rp_cid) {
            let _ = tx.send(result);
        }
    }

    /// Register a completion waiter for the RP circuit `rp_cid` and
    /// return the receiver to await. Must be called *before* sending
    /// INTRODUCE1 so there's no window in which RENDEZVOUS2 could
    /// arrive and find no waiter registered. Any prior waiter for the
    /// same circuit is dropped (its receiver resolves to a canceled
    /// error), which is fine — only one fetch drives a given circuit.
    pub(super) async fn await_rendezvous(
        &self,
        rp_cid: crate::circuit::CircuitId,
    ) -> tokio::sync::oneshot::Receiver<Result<()>> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.rendezvous_waiters.write().await.insert(rp_cid, tx);
        rx
    }
}
