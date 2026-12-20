//! Link layer: listener, handshake, outbound connect, peer registration, message dispatch.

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
    // ── Server ────────────────────────────────────────────────────────

    pub async fn run(self: Arc<Self>) -> Result<()> {
        let client_only = self.client_only.load(std::sync::atomic::Ordering::Relaxed);
        let addr        = format!("{}:{}", self.host, self.port);

        // In client-only mode we don't bind a listener — the node
        // doesn't accept inbound connections. Outbound circuit
        // construction (build_circuit, connect, hs_fetch) all still
        // work because they go through the transport's dial path.
        let listener: Option<TcpListener> = if client_only {
            info!("ΦNET node in client-only mode (no listener)");
            info!("  node_id = {}…", &self.node_id_hex()[..16]);
            None
        } else {
            let l = TcpListener::bind(&addr).await?;
            info!("ΦNET node listening on {}", addr);
            info!("  node_id = {}…", &self.node_id_hex()[..16]);
            Some(l)
        };

        // Background tasks
        {
            let n = Arc::clone(&self);
            tokio::spawn(async move { n.guard_refresh_loop().await });
        }
        {
            let n = Arc::clone(&self);
            tokio::spawn(async move { n.hs_republish_loop().await });
        }
        {
            // Keep circuits warm so a fetch doesn't start with three
            // handshakes the user has to sit through.
            let n = Arc::clone(&self);
            tokio::spawn(async move { n.circuit_pool_loop().await });
        }
        {
            let n = Arc::clone(&self);
            tokio::spawn(async move { n.com_maintenance_loop().await });
        }
        {
            let n = Arc::clone(&self);
            tokio::spawn(async move {
                loop {
                    // Race sleep against shutdown so the task doesn't
                    // linger ~5 minutes after a shutdown signal.
                    tokio::select! {
                        _ = time::sleep(Duration::from_secs(300)) => {}
                        _ = n.shutdown.notified() => break,
                    }
                    if n.is_shutting_down() { break; }
                    n.dht.evict_expired();
                    let dropped = n.replay_cache.evict_expired();
                    if dropped > 0 {
                        debug!("replay: evicted {} expired entries", dropped);
                    }
                    // Idle circuit eviction: reclaim state from
                    // circuits that haven't been used in
                    // CIRCUIT_IDLE_TIMEOUT. Without this, a daemon
                    // running for weeks accumulates dead circuits
                    // forever (each one holds ~KB of key state +
                    // stream mux).
                    let (o, r) = {
                        let mut mgr = n.circuits.write().await;
                        mgr.evict_idle_circuits()
                    };
                    if o > 0 || r > 0 {
                        info!("evicted {} idle origin circuits and {} idle relay circuits",
                              o, r);
                    }
                }
                debug!("gc loop: shutting down");
            });
        }
        // Dead-peer reaper: a live link is audible every second (padding),
        // so a peer silent for STALE_PEER_SECS has vanished without a
        // clean TCP close. Evict it from the peer table + routing so it
        // stops being snapshotted into the consensus as a ghost.
        // Reaper loop: drop peers we haven't heard from in STALE_PEER_SECS.
        {
            let n = Arc::clone(&self);
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = time::sleep(Duration::from_secs(15)) => {}
                        _ = n.shutdown.notified() => break,
                    }
                    if n.is_shutting_down() { break; }
                    n.reap_dead_peers(crate::com::now_secs()).await;
                }
                debug!("reaper loop: shutting down");
            });
        }

        // Node-level keepalive — a safety net beside the per-peer 1 Hz padding
        // task spawned in register_peer.
        //
        // The per-peer padding task is the primary keepalive: it sends
        // Message::Padding at PADDING_RATE_HZ, and the receiver's read loop
        // calls touch() on receipt, refreshing last_seen so a live link is
        // never reaped. That has always been present. The ~90s reap/relink
        // churn was caused by a lock-order inversion in register_peer (holding
        // the async peers guard while taking the sync cert lock via node_id())
        // that could deadlock connection setup BEFORE the per-peer padding task
        // spawned — so links went silent and were reaped. That inversion is now
        // fixed (node_id() is hoisted out of the lock).
        //
        // This loop is kept as a low-frequency (30s) belt-and-suspenders sweep:
        // it snapshots the peer set (releasing the lock before sending, so it
        // cannot reintroduce the inversion) and pings any peer, covering the
        // case where a per-peer task ends unexpectedly. Removing it once the
        // per-peer keepalive is confirmed sufficient in production is safe.
        {
            let n = Arc::clone(&self);
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = time::sleep(Duration::from_secs(30)) => {}
                        _ = n.shutdown.notified() => break,
                    }
                    if n.is_shutting_down() { break; }
                    let peers: Vec<_> = {
                        let p = n.peers.read().await;
                        p.values().map(Arc::clone).collect()
                    };
                    for p in peers {
                        // Non-blocking: a congested link must not park the
                        // sweep for every other peer.
                        p.try_send_msg(&Message::Padding(crate::wire::Padding {
                            data: String::new(),
                        }));
                    }
                }
                debug!("keepalive loop: shutting down");
            });
        }
        {
            let n = Arc::clone(&self);
            tokio::spawn(async move { n.hs_rendezvous_drain_loop().await });
        }

        loop {
            // Select on accept vs shutdown so shutdown() causes a
            // clean return rather than an orphaned accept loop.
            // In client-only mode `listener` is None and we just
            // wait on shutdown — background tasks (consensus
            // refresh, guard rotation, etc) keep running.
            match &listener {
                Some(l) => {
                    tokio::select! {
                        accept_result = l.accept() => {
                            let (stream, addr) = accept_result?;
                            let node = Arc::clone(&self);
                            tokio::spawn(async move {
                                if let Err(e) = node.handle_incoming(stream, addr).await {
                                    debug!("incoming {}: {}", addr, e);
                                }
                            });
                        }
                        _ = self.shutdown.notified() => {
                            info!("ΦNET node on {} shutting down", addr);
                            return Ok(());
                        }
                    }
                }
                None => {
                    // Client-only: no listener. Just wait for shutdown.
                    self.shutdown.notified().await;
                    info!("ΦNET client shutting down");
                    return Ok(());
                }
            }
        }
    }

    /// Signal every background task to stop, so `run()` returns
    /// cleanly. Idempotent — calling twice is fine.
    ///
    /// After shutdown, the PhiNode is no longer usable for new
    /// work. Outstanding operations (pending handshakes, in-flight
    /// circuit-build ntor steps) complete or fail based on their
    /// own timeouts; this method doesn't block to drain them.
    pub fn shutdown(&self) {
        self.shutdown_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        // notify_waiters wakes every task currently awaiting notified().
        // Tasks that later call notified() will see shutdown_flag set.
        self.shutdown.notify_waiters();
    }

    /// True if `shutdown()` has been called. Background tasks check
    /// this in their loops to avoid racing past the shutdown signal.
    pub fn is_shutting_down(&self) -> bool {
        self.shutdown_flag.load(std::sync::atomic::Ordering::SeqCst)
    }

    // ── Handshake (responder) ─────────────────────────────────────────

    pub(super) async fn handle_incoming<S>(self: Arc<Self>, stream: S, addr: SocketAddr) -> Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        // Refuse before the handshake, not after. Everything below this line
        // costs CPU and memory that the peer hasn't earned yet, which is
        // precisely what makes flooding worthwhile.
        let peer_ip = addr.ip();
        if !self.dos.lock().unwrap().allow_connection(peer_ip) {
            debug!("refusing connection from {} — too many open", peer_ip);
            return Ok(());
        }
        // From here on the slot is held, so every exit path must release it.
        let _conn_slot = ConnSlot { node: Arc::clone(&self), ip: peer_ip };
        // Use tokio::io::split (works on any Unpin AsyncRead+AsyncWrite)
        // instead of TcpStream::into_split. The latter is only on
        // OwnedReadHalf/OwnedWriteHalf which are TCP-specific. Going
        // generic lets the same handler accept connections from
        // PlainTcp transport, obfs4 SOCKS5 streams, future TLS-wrapped
        // streams, etc — exactly what the Transport abstraction is for.
        let (r, w)  = tokio::io::split(stream);
        let mut rd  = BufReader::new(r);
        let mut wr  = BufWriter::new(w);

        // Step 1: send our ephemeral X25519 pub in the clear (inside a
        // PowChallenge). Only fixed-size random bytes cross the wire.
        let our_ephem = EphemeralKeypair::generate();
        wire::send_raw(&mut wr, &Message::PowChallenge(PowChallenge {
            challenge:    hex::encode(rand_bytes(32)),
            min_bits:     256,
            server_ephem: hex::encode(our_ephem.public_bytes()),
        })).await?;

        // Step 2: receive the initiator's ephemeral (cleartext ClientHello)
        // and derive the session key. Everything after this is encrypted.
        let ch = match time::timeout(HANDSHAKE_TIMEOUT, wire::recv_raw(&mut rd))
            .await.map_err(|_| Error::Handshake("timeout".into()))??
        {
            Message::ClientHello(c) => c,
            _ => return Err(Error::Handshake("expected CLIENT_HELLO".into())),
        };
        let ephem_peer: [u8; 32] = hex::decode(&ch.ephem_pub)
            .ok().and_then(|b| b.try_into().ok())
            .ok_or_else(|| Error::Handshake("bad client ephem_pub".into()))?;
        let shared  = our_ephem.dh(&PublicKey::from(ephem_peer));
        let session = Arc::new(Session::new(&shared, false));

        // Step 3: read the initiator's HANDSHAKE — now encrypted under
        // the session, so the certificate (and its bit-size) never
        // appears on the wire in the clear.
        let msg = time::timeout(HANDSHAKE_TIMEOUT,
                                wire::recv_session(&mut rd, &session))
            .await.map_err(|_| Error::Handshake("timeout".into()))??;
        let hs = match msg {
            Message::Handshake(h) => h,
            _ => return Err(Error::Handshake("expected HANDSHAKE".into())),
        };

        // The peer's identity: its signature over this connection's
        // ephemerals and its static key, with the key that hashes to its
        // node id. Without it the link key authenticates nobody.
        let peer_static = parse_key(&hs.static_pub)
            .ok_or_else(|| Error::Handshake("bad static_pub".into()))?;
        let t = crate::identity::link_transcript(crate::identity::Role::Initiator,
            &ephem_peer, &our_ephem.public_bytes(), &peer_static, hs.listen_port);
        let Some(peer_id) = crate::identity::verify_link(&hs.identity_pub, &hs.link_sig, &t) else {
            wire::send_session(&mut wr, &Message::Reject(Reject { reason: "bad identity signature".into() }), &session).await?;
            return Err(Error::Handshake("bad identity signature".into()));
        };
        let peer_identity = parse_key(&hs.identity_pub)
            .ok_or_else(|| Error::Handshake("bad identity_pub".into()))?;

        let peer_cert = PhiCert::from_wire(&hs.cert)
            .map_err(|e| Error::Handshake(format!("cert: {e}")))?;
        if !peer_cert.verify() {
            wire::send_session(&mut wr, &Message::Reject(Reject { reason: "invalid cert".into() }), &session).await?;
            return Err(Error::Handshake("invalid cert".into()));
        }
        if !verify_admission(&peer_cert, &peer_identity, &hs.admission_pow) {
            wire::send_session(&mut wr, &Message::Reject(Reject { reason: "invalid pow".into() }), &session).await?;
            return Err(Error::Handshake("invalid PoW".into()));
        }

        // Step 4: send our HANDSHAKE_ACK, also encrypted, signed the same way.
        let my_cert = self.cert.read().unwrap().clone();
        let our_t = crate::identity::link_transcript(crate::identity::Role::Responder,
            &ephem_peer, &our_ephem.public_bytes(), &self.keypair.public_bytes(), self.port);
        wire::send_session(&mut wr, &Message::HandshakeAck(HandshakeAck {
            cert:          my_cert.to_wire(),
            admission_pow: self.pow.clone(),
            ephem_pub:     String::new(), // ephemeral already exchanged in the clear
            mlkem_ct:      String::new(),
            static_pub:    hex::encode(self.keypair.public_bytes()),
            listen_port:   self.port,
            identity_pub:  hex::encode(self.identity_pub()),
            link_sig:      hex::encode(crate::identity::sign_link(&self.identity, &our_t)),
        }), &session).await?;

        let info = PeerInfo {
            node_id:    peer_id,
            host:       addr.ip().to_string(),
            port:       hs.listen_port,
            cert:       hs.cert,
            static_pub: hs.static_pub,
        };
        self.register_peer(info, session, rd, wr, Some(addr.ip())).await
    }

    // ── Connect (initiator) ───────────────────────────────────────────

    pub async fn connect(self: Arc<Self>, host: &str, port: u16) -> Result<()> {
        // Dial via the configured transport. Default is PlainTcp; an
        // operator running with obfs4 / meek / snowflake configured
        // gets the obfuscated bytes-on-wire here transparently.
        let stream = self.transport.dial(host, port).await
            .map_err(|e| Error::Handshake(format!("transport dial: {e}")))?;
        let (r, w)  = tokio::io::split(stream);
        let mut rd  = BufReader::new(r);
        let mut wr  = BufWriter::new(w);

        // Step 1: receive the responder's ephemeral (cleartext
        // PowChallenge) and derive the session key up front.
        let challenge = match wire::recv_raw(&mut rd).await? {
            Message::PowChallenge(c) => c,
            _ => return Err(Error::Handshake("expected POW_CHALLENGE".into())),
        };
        let server_ephem: [u8; 32] = hex::decode(&challenge.server_ephem)
            .ok().and_then(|b| b.try_into().ok())
            .ok_or_else(|| Error::Handshake("bad server ephem".into()))?;
        let our_ephem = EphemeralKeypair::generate();
        let shared    = our_ephem.dh(&PublicKey::from(server_ephem));
        let session   = Arc::new(Session::new(&shared, true));

        // Step 2: announce our ephemeral in the clear so the responder
        // derives the same key.
        wire::send_raw(&mut wr, &Message::ClientHello(wire::ClientHello {
            ephem_pub: hex::encode(our_ephem.public_bytes()),
        })).await?;

        // Step 3: send our HANDSHAKE encrypted under the session — the
        // certificate never crosses the wire in the clear.
        wire::send_session(&mut wr,
            &Message::Handshake(self.signed_handshake(&our_ephem.public_bytes(), &server_ephem)),
            &session).await?;

        // Step 4: read the encrypted HANDSHAKE_ACK.
        let msg = time::timeout(HANDSHAKE_TIMEOUT,
                                wire::recv_session(&mut rd, &session))
            .await.map_err(|_| Error::Handshake("timeout".into()))??;
        let ack = match msg {
            Message::HandshakeAck(a) => a,
            Message::Reject(r)       => return Err(Error::Handshake(r.reason)),
            _ => return Err(Error::Handshake("expected ACK".into())),
        };

        let peer_id = self.check_ack(&ack, &our_ephem.public_bytes(), &server_ephem)?;
        let info      = PeerInfo {
            node_id:    peer_id,
            host:       host.to_string(),
            port,
            cert:       ack.cert,
            static_pub: ack.static_pub,
        };
        self.register_peer(info, session, rd, wr, None).await
    }

    /// Lightweight reachability + identity probe. Dials `host:port`, completes
    /// the handshake, and returns the node_id that actually answers there —
    /// then drops the connection (no peer registered). Used to verify a
    /// consensus/genesis candidate is a real, reachable relay whose advertised
    /// address hosts the advertised identity. NAT'd clients (no inbound
    /// reachability) time out and fail; ghosts (dead identity) answer with a
    /// different node_id (or nothing) and are rejected by the caller.
    pub async fn probe_relay(&self, host: &str, port: u16) -> Option<[u8; 32]> {
        let stream = match time::timeout(
            Duration::from_secs(6), self.transport.dial(host, port)).await {
            Ok(Ok(s)) => s,
            _ => return None,
        };
        let (r, w) = tokio::io::split(stream);
        let mut rd = BufReader::new(r);
        let mut wr = BufWriter::new(w);

        // Step 1: responder ephemeral → session key.
        let challenge = match wire::recv_raw(&mut rd).await {
            Ok(Message::PowChallenge(c)) => c,
            _ => return None,
        };
        let server_ephem: [u8; 32] = hex::decode(&challenge.server_ephem).ok()
            .and_then(|b| b.try_into().ok())?;
        let our_ephem = EphemeralKeypair::generate();
        let shared    = our_ephem.dh(&PublicKey::from(server_ephem));
        let session   = Arc::new(Session::new(&shared, true));

        // Step 2: announce our ephemeral.
        if wire::send_raw(&mut wr, &Message::ClientHello(wire::ClientHello {
            ephem_pub: hex::encode(our_ephem.public_bytes()),
        })).await.is_err() { return None; }

        // Step 3: send our handshake.
        if wire::send_session(&mut wr,
            &Message::Handshake(self.signed_handshake(&our_ephem.public_bytes(), &server_ephem)),
            &session).await.is_err() { return None; }

        // Step 4: read ACK → the identity actually answering at this address.
        let msg = time::timeout(HANDSHAKE_TIMEOUT,
                                wire::recv_session(&mut rd, &session)).await.ok()?.ok()?;
        let ack = match msg { Message::HandshakeAck(a) => a, _ => return None };
        // Only a signature by the identity key proves who answered.
        self.check_ack(&ack, &our_ephem.public_bytes(), &server_ephem).ok()
        // rd/wr dropped here — probe connection closed, nothing registered.
    }

    /// Verify current peers are reachable relays answering with their
    /// advertised identity. Returns only peers that pass the probe — used by
    /// `gen-genesis` so NAT'd clients and stale ghosts never enter a genesis.
    pub async fn verified_relays(self: &Arc<Self>) -> Vec<crate::dht::PeerInfo> {
        let candidates = self.all_peers().await;
        let mut ok = Vec::new();
        for p in candidates {
            if let Some(answered) = self.probe_relay(&p.host, p.port).await {
                if answered == p.node_id {
                    ok.push(p);
                }
            }
        }
        ok
    }

    /// Our HANDSHAKE, signed over this connection's ephemerals.
    fn signed_handshake(&self, our_ephem: &[u8; 32], server_ephem: &[u8; 32]) -> Handshake {
        let cert = self.cert.read().unwrap().clone();
        let t = crate::identity::link_transcript(crate::identity::Role::Initiator,
            our_ephem, server_ephem, &self.keypair.public_bytes(), self.port);
        Handshake {
            version:       PROTOCOL_VERSION,
            cert:          cert.to_wire(),
            admission_pow: self.pow.clone(),
            ephem_pub:     String::new(), // ephemeral already exchanged in the clear
            mlkem_pub:     String::new(),
            static_pub:    hex::encode(self.keypair.public_bytes()),
            listen_port:   self.port,
            identity_pub:  hex::encode(self.identity_pub()),
            link_sig:      hex::encode(crate::identity::sign_link(&self.identity, &t)),
        }
    }

    /// Check the responder's HANDSHAKE_ACK: its identity signature over
    /// this connection, its cert, and its admission proof. Returns the
    /// responder's node id, which only its identity key can produce.
    fn check_ack(
        &self,
        ack: &HandshakeAck,
        our_ephem: &[u8; 32],
        server_ephem: &[u8; 32],
    ) -> Result<[u8; 32]> {
        let static_pub = parse_key(&ack.static_pub)
            .ok_or_else(|| Error::Handshake("bad static_pub".into()))?;
        let t = crate::identity::link_transcript(crate::identity::Role::Responder,
            our_ephem, server_ephem, &static_pub, ack.listen_port);
        let id = crate::identity::verify_link(&ack.identity_pub, &ack.link_sig, &t)
            .ok_or_else(|| Error::Handshake("bad identity signature".into()))?;
        let identity = parse_key(&ack.identity_pub)
            .ok_or_else(|| Error::Handshake("bad identity_pub".into()))?;
        let cert = PhiCert::from_wire(&ack.cert)?;
        if !cert.verify() {
            return Err(Error::Handshake("invalid cert".into()));
        }
        if !verify_admission(&cert, &identity, &ack.admission_pow) {
            return Err(Error::Handshake("invalid PoW".into()));
        }
        Ok(id)
    }

    // ── Peer registration ─────────────────────────────────────────────

    pub(super) async fn register_peer<R, W>(
        self: Arc<Self>,
        info: PeerInfo,
        session: Arc<Session>,
        reader: BufReader<R>,
        writer: BufWriter<W>,
        // The socket this peer connected from, for inbound links. `None`
        // when we dialled out — we chose that peer, so there's nothing to
        // rate limit.
        remote_ip: Option<std::net::IpAddr>,
    ) -> Result<()>
    where
        R: tokio::io::AsyncRead + Unpin + Send + 'static,
        W: tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        // Reject connections to ourselves
        if info.node_id == self.node_id() {
            debug!("Rejected self-connection from {}:{}", info.host, info.port);
            return Err(Error::Handshake("self-connection rejected".into()));
        }

        // Reject already-connected peers — but only if the existing entry is
        // actually ALIVE. First connection wins among live links, which is the
        // simple, stable rule the long-running version used.
        //
        // The liveness check matters because peer cleanup is a spawned task and
        // therefore not instantaneous: a link can be dead while its entry is
        // still in the map. Rejecting a fresh connection on the strength of
        // that corpse closed the new socket microseconds after the handshake
        // (the sub-millisecond connect/disconnect pairs in the logs) and left
        // the node with no link to that peer until the next relink attempt,
        // which raced the same way — pinning nodes at one or two peers. A
        // closed sender means the writer task is gone, so the entry is dead and
        // must not block its own replacement.
        // The check and the insert MUST be one critical section — see below.

        let (tx, rx) = mpsc::channel::<crate::wire::Message>(256);
        let queues = Arc::new(CellQueues::new());
        let peer = Arc::new(PeerConn {
            info: info.clone(),
            sender: tx,
            session: Arc::clone(&session),
            last_seen: AtomicU64::new(crate::com::now_secs()),
            remote_ip,
            opened: crate::com::now_secs(),
            queues: Arc::clone(&queues),
            tasks: std::sync::Mutex::new(Vec::new()),
        });

        // Only consensus-listed relays enter the DHT routing table.
        //
        // The routing table is gossiped: entries are handed to other nodes in
        // DhtFound replies, so anything admitted here spreads across the
        // network. A client's address must never spread — the whole guard model
        // rests on the client's address being known to its guard and to no one
        // else. Admitting every connected node broke that: a laptop or phone
        // that dialled one relay would appear, with its real IP, in the routing
        // tables of relays it had never contacted.
        //
        // Holding a link to someone does not make them a relay; the consensus
        // decides that. Clients still connect, build circuits, and fetch hidden
        // services exactly as before — they simply are not advertised as
        // network infrastructure, which is what they aren't.
        //
        // Resolved BEFORE the peers critical section below. This takes the
        // consensus lock, and it used to sit between the duplicate check and
        // the insert — turning what looked like an atomic operation into a
        // race window of unbounded length (however long the consensus lock is
        // held, which during a refresh is not short).
        let is_relay = self.is_consensus_relay(&info.node_id).await;

        // Duplicate resolution: check and insert under ONE write guard.
        //
        // Splitting them let two concurrent registrations for the same peer
        // (crossed dials, or the guard-maintenance dial and the link-
        // maintenance dial colliding in the same tick) both observe "no
        // entry", both proceed, and the second insert silently displace the
        // first. Nothing closed the displaced connection, so it became an
        // orphan: a live socket owned by no map entry, still sending 1 Hz
        // padding. The remote never saw it go silent, so it never reaped its
        // side and rejected our every subsequent redial as a duplicate, while
        // this side reported the peer as missing. Observed directly as four
        // established :7700 sockets against three map entries, and as
        // register/disconnect pairs ~1ms apart repeating on the 60s
        // maintenance cadence indefinitely.
        //
        // Liveness is judged on `last_seen`, not `sender.is_closed()`. A
        // closed sender only means the writer task errored, which a half-open
        // socket never does — so a peer that vanished without a TCP close
        // looked connected forever and blocked its own replacement.
        let displaced = {
            let now       = crate::com::now_secs();
            let mut peers = self.peers.write().await;
            match peers.get(&info.node_id) {
                // A young live link: lowest session id wins, the same choice
                // at both ends. Idleness is not used here, because a young
                // link is silent until the other end registers it.
                // See CROSSED_DIAL_SECS.
                Some(existing)
                    if !existing.sender.is_closed()
                       && now.saturating_sub(existing.opened) <= CROSSED_DIAL_SECS
                       && session.id() < existing.session.id() =>
                {
                    peers.insert(info.node_id, Arc::clone(&peer))
                }
                Some(existing)
                    if !existing.sender.is_closed()
                       && (now.saturating_sub(existing.opened) <= CROSSED_DIAL_SECS
                           || existing.idle_secs(now) <= DUP_LIVE_SECS) =>
                {
                    // Logged at info!, not debug!. This branch is the other
                    // half of every flap: the rejecting side said nothing
                    // while the dialing side logged a connect/disconnect
                    // pair, which made a two-sided disagreement look
                    // one-sided and sent diagnosis in the wrong direction.
                    info!("duplicate link to {}… — keeping existing (idle {}s)",
                          &hex::encode(info.node_id)[..12], existing.idle_secs(now));
                    return Ok(());
                }
                _ => peers.insert(info.node_id, Arc::clone(&peer)),
            }
        };
        // Never leave an orphan pumping padding down a forgotten socket.
        if let Some(old) = displaced {
            info!("replaced link to {}… (stale, or lost the duplicate tie-break)", &hex::encode(info.node_id)[..12]);
            old.close();
        }

        if is_relay {
            self.routing.add_peer(info.clone());
        } else {
            debug!("not adding {}… to routing: not a consensus relay (client link)",
                   &hex::encode(info.node_id)[..12]);
        }

        // Send our descriptor; it is signed by our identity key, so the peer
        // (and anyone it gossips it to) can check it.
        if let Some(d) = self.my_descriptor() {
            let _ = peer.send_msg(&Message::RelayDesc(d)).await;
        }
        // Remember the peer's static key so we can seal com messages to
        // it later, including after it disconnects.
        if let Some(pk) = hex::decode(&info.static_pub).ok()
            .and_then(|v| <[u8; 32]>::try_from(v).ok())
        {
            self.com_contacts.write().await.insert(info.node_id, pk);
        }
        info!("Peer {}…  @{}:{}", &hex::encode(info.node_id)[..12], info.host, info.port);

        // Persistent guard tracking: every outbound-initiated successful
        // connection is a candidate for becoming a guard, and any
        // connection to an already-chosen guard should be marked.
        self.guard_mgr.add_candidate(&info.node_id, &info.host, info.port);
        self.guard_mgr.mark_success(&info.node_id);
        self.guard_mgr.save_best_effort();

        // Writer task.
        //
        // Two sources: control frames (handshakes, com, padding) go straight
        // out, and circuit cells are chosen by the scheduler. Control is
        // checked first because it's low-volume and latency-sensitive —
        // and because a busy relay must never be too loaded to answer a
        // handshake. Circuit cells then leave quietest-first rather than in
        // arrival order.
        let wq = Arc::clone(&queues);
        let wsession = Arc::clone(&session);
        let wh = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let mut wr = writer;
            let mut rx = rx;
            loop {
                // Control first. Every frame is sealed here, in the one task
                // that writes, so seal order is wire order for all traffic.
                match rx.try_recv() {
                    Ok(msg) => {
                        let frame = match crate::wire::frame_message(&wsession, &msg) {
                            Ok(f) => f,
                            Err(e) => { debug!("framing control message: {}", e); continue; }
                        };
                        if wr.write_all(&frame).await.is_err() { break; }
                        if wr.flush().await.is_err()           { break; }
                        continue;
                    }
                    Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => break,
                    Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {}
                }
                // Then whichever circuit the scheduler picks, sealed here too.
                if let Some((_cid, msg)) = wq.pop_next() {
                    let frame = match crate::wire::frame_message(&wsession, &msg) {
                        Ok(f) => f,
                        Err(e) => { debug!("framing circuit cell: {}", e); continue; }
                    };
                    if wr.write_all(&frame).await.is_err() { break; }
                    if wr.flush().await.is_err()           { break; }
                    continue;
                }
                // Nothing to send: sleep until either side has work. Both
                // arms are cancel-safe, so losing the race can't drop a frame
                // — it stays queued and we come back for it.
                tokio::select! {
                    r = rx.recv() => match r {
                        Some(msg) => {
                            let frame = match crate::wire::frame_message(&wsession, &msg) {
                                Ok(f) => f,
                                Err(e) => { debug!("framing control message: {}", e); continue; }
                            };
                            if wr.write_all(&frame).await.is_err() { break; }
                            if wr.flush().await.is_err()           { break; }
                        }
                        None => break,
                    },
                    _ = wq.wait() => {}
                }
            }
        });
        peer.attach_task(wh);

        // Padding task
        if PADDING_RATE_HZ > 0.0 {
            let p = Arc::clone(&peer);
            let ph = tokio::spawn(async move {
                let interval = Duration::from_secs_f64(1.0 / PADDING_RATE_HZ);
                loop {
                    time::sleep(interval).await;
                    // Exit when the link dies. Ignoring the error here meant
                    // this task looped forever holding an Arc<PeerConn>, so
                    // the PeerConn was never dropped — one leaked task per
                    // dead peer, each waking at 1 Hz for the life of the
                    // daemon.
                    // Non-blocking. A full queue means this link is already
                    // backed up, and adding padding to a backlog helps nobody;
                    // skip this tick and try again in a second. Exit only when
                    // the link is actually gone.
                    if p.is_closed() { break; }
                    p.try_send_msg(&Message::Padding(Padding {
                        data: hex::encode(TrafficPadder::dummy_cell()),
                    }));
                }
            });
            peer.attach_task(ph);
        }

        // Reader task
        let node    = Arc::clone(&self);
        let peer_id = info.node_id;
        let sess    = Arc::clone(&session);
        let me_conn = Arc::clone(&peer);
        // Extra handle: `peer` and `me_conn` are both moved into the reader
        // closure, so keep one outside to register the task for close().
        let peer_h  = Arc::clone(&peer);
        self.link_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let link_guard = LinkCountGuard(Arc::clone(&self.link_count));
        let rh = tokio::spawn(async move {
            let _link_guard = link_guard;   // decrements on exit OR abort
            let mut rd = reader;
            loop {
                match wire::recv_session(&mut rd, &sess).await {
                    Ok(msg)            => { peer.touch(); Arc::clone(&node).dispatch(msg, &peer).await },
                    Err(Error::Closed) => break,
                    Err(e)             => { debug!("peer: {}", e); break; }
                }
            }
            // Remove ONLY if the map still holds *this* connection.
            //
            // Removing by node_id alone raced with reconnection: a dying link's
            // cleanup task is spawned, not immediate, so a relink could complete
            // and register a fresh connection first — and then this cleanup
            // would delete the NEW, live entry, leaving the node with no link
            // and the peer seeing a connect immediately followed by a
            // disconnect. The mirror case is just as bad: if cleanup had not yet
            // run, register_peer saw a stale entry, rejected the incoming
            // connection as a duplicate, and closed it microseconds after the
            // handshake — the sub-millisecond connect/disconnect pairs in the
            // logs, repeating every few seconds and pinning nodes at one peer.
            // Comparing by pointer identity makes cleanup idempotent and
            // order-independent: a superseded connection can never evict its
            // successor.
            {
                let mut peers = node.peers.write().await;
                let is_current = peers.get(&peer_id)
                    .map(|p| Arc::ptr_eq(p, &me_conn))
                    .unwrap_or(false);
                if is_current {
                    peers.remove(&peer_id);
                }
            }
            info!("Peer {}… disconnected", &hex::encode(peer_id)[..12]);
            // Tear down the REST of the link, not just the map entry.
            //
            // A reader exit only drops the read half. The writer task still
            // holds the write half and the padding task still runs, so the
            // socket stays open and this node keeps padding a peer it no
            // longer has an entry for. The remote therefore never sees the
            // link go silent, never reaps it, and rejects every redial as a
            // duplicate — the same standoff as a displaced connection, but
            // arriving from the opposite direction and invisible to the
            // links/peers counter, since the reader (what that counts) is
            // exactly the task that already died.
            //
            // Safe to call from inside the reader task: abort takes effect at
            // the next await point and there are none after this line.
            me_conn.close();
        });
        peer_h.attach_task(rh);

        Ok(())
    }

    // ── Dispatch ──────────────────────────────────────────────────────

    pub(super) async fn dispatch(self: Arc<Self>, msg: Message, src: &Arc<PeerConn>) {
        match msg {
            Message::Onion(o)       => self.handle_onion(o).await,
            Message::CircuitCell(c)  => self.handle_circuit_cell(c, src).await,
            Message::DhtFind(f)     => self.handle_dht_find(f, src).await,
            Message::DhtFound(f)    => self.handle_dht_found(f).await,
            Message::DhtStore(s)    => {
                // Same refresh-vs-replay problem as HsRegister below: a value
                // stored under DHT_VALUE_TTL must be re-put periodically to
                // survive, but the default 24h replay TTL would reject every
                // re-put for the rest of the day once the value first landed.
                // Cap the replay entry to the value's own lifetime, and fold a
                // digest of the value into the id so a genuinely changed value
                // for the same key is treated as new rather than suppressed.
                let vdigest = {
                    use std::hash::{Hash, Hasher};
                    let mut h = std::collections::hash_map::DefaultHasher::new();
                    s.value.to_string().hash(&mut h);
                    h.finish()
                };
                let rid = format!("dht:{}:{:016x}", s.key, vdigest);
                let ttl = crate::dht::DHT_VALUE_TTL.as_secs();
                let guard_fresh = self.replay_cache.mark_with_ttl(&rid, ttl);
                // Advisory guard, same reasoning as HsRegister: the persisted
                // replay guard can outlive the in-memory value across a restart,
                // so only treat a non-fresh guard as a replay when we still hold
                // the value. Otherwise re-store — recovering a value we lost to
                // a restart is the desired behaviour.
                if !guard_fresh && self.dht.get(&s.key).is_some() {
                    debug!("dht store: replay rejected {}", &rid[..24.min(rid.len())]);
                } else {
                    self.dht.put(s.key, s.value)
                }
            }
            Message::RelayDesc(d)   => {
                // Self-certifying: the node id must hash from the key that
                // signed it, so this is checked the same way whoever relayed it.
                let id = d.node_id_hex.clone();
                if self.accept_descriptor(d.clone()) {
                    debug!("accepted descriptor for {} (family={:?})",
                           &id[..12.min(id.len())], d.family);
                    // Gossip onward — but only because accept_descriptor said
                    // this was NEW or CHANGED. A descriptor carries its own
                    // proof, so passing it on can't launder a forgery: the next
                    // relay checks the same pin we did. The new/changed check is
                    // what makes the gossip terminate; re-broadcasting every
                    // descriptor on every receipt (the old behaviour) flooded
                    // the mesh continuously, since a descriptor is also sent on
                    // every new link and every reconnect restarted the flood.
                    // Non-blocking: this runs inside the reader loop, so a
                    // blocking send here stalls THIS peer's liveness on the
                    // congestion of some OTHER peer. Gossip repeats; a
                    // wrongly-reaped link costs far more than a dropped
                    // descriptor.
                    for p in self.peer_conns().await {
                        if p.info.node_id != src.info.node_id {
                            p.try_send_msg(&Message::RelayDesc(d.clone()));
                        }
                    }
                }
            }
            Message::DhtFetch(f)    => self.handle_dht_fetch(f, src).await,
            Message::HsRegister(r)  => {
                // Verify the descriptor was signed by its claimed HS
                // identity before caching it. An attacker who controls
                // an HSDir or who gossips descriptors can't redirect
                // clients to attacker-controlled intros because the
                // binding hs_id → identity_pub → signature is enforced.
                //
                // Descriptors without signatures (identity_pub or sig
                // fields empty) are rejected — v1 of the network
                // requires signed descriptors.
                if let Err(e) = crate::hs_desc::verify_sealed(&r.descriptor) {
                    self.hs_rx.fetch_add(1, Ordering::Relaxed);
                    self.hs_rx_verify_fail.fetch_add(1, Ordering::Relaxed);
                    debug!("hs register: reject invalid descriptor at {}: {}",
                           &r.descriptor.blinded_pub[..12.min(r.descriptor.blinded_pub.len())], e);
                    return;
                }
                self.hs_rx.fetch_add(1, Ordering::Relaxed);
                // No replay gate here — and that is deliberate.
                //
                // HS descriptors are periodically REFRESHED: the publisher
                // re-broadcasts every DHT_VALUE_TTL/3 (~20 min) specifically so
                // the stored entry never lapses, and dht::put refreshes the
                // entry's timestamp on every store. So a repeated descriptor is
                // not an attack to suppress — it is the mechanism the whole
                // system depends on. Suppressing it (as a replay cache does)
                // means the stored value's TTL is never reset and the entry
                // lapses on schedule, producing a periodic hole where a
                // responsible node briefly holds nothing. This was observed as
                // replay=1, stored=0 on a node that still showed dht_keys=1:
                // the refresh was dropped, so its TTL was never reset.
                //
                // Authenticity is already established by verify_descriptor
                // above: the signature binds hs_id -> identity_pub, the epoch
                // must be within ±1 of now, and the blinded key must match the
                // scalar-mul derivation. A "replayed" descriptor is therefore
                // either current and valid (re-storing it is idempotent and
                // refreshes the TTL — exactly what we want) or stale/forged
                // (rejected by verify_descriptor, never reaching here). Replay
                // protection is the right tool for non-idempotent, action-
                // triggering messages; for a self-authenticating record that
                // must be refreshed to survive, it is the wrong tool and was
                // the cause of dht_keys lapsing on responsible nodes.
                //
                // Detect whether this is genuinely new/changed before storing,
                // so we can decide whether to gossip it onward (below). A
                // refresh of a descriptor we already hold unchanged must NOT be
                // re-gossiped, or every 20-minute republish would trigger each
                // node to re-broadcast to all peers, who re-broadcast again — an
                // exponential flood every cycle. New or changed => propagate;
                // identical refresh => store (to reset TTL) but stay quiet.
                let is_new_or_changed = match self.dht.get_hs(&r.descriptor.blinded_pub) {
                    Some(existing) => existing.sig != r.descriptor.sig
                        || existing.epoch != r.descriptor.epoch,
                    None => true,
                };
                self.dht.put_hs(&r.descriptor);
                self.hs_rx_stored.fetch_add(1, Ordering::Relaxed);

                // Gossip onward across a partial mesh. On a fleet that isn't
                // fully connected, the publisher can only reach responsible
                // nodes it happens to be linked to at publish time; the rest
                // never receive the descriptor (observed as dht_keys=1 on one
                // responsible node and 0 on the others). Forwarding a
                // first-seen descriptor to our own peers lets it reach
                // responsible nodes the origin couldn't, in one hop. Safe for
                // the same reason RelayDesc gossip is: every receiver re-runs
                // verify_descriptor, so forwarding can't launder a forgery. The
                // is_new_or_changed guard terminates the gossip — identical
                // refreshes are not re-sent, so there is no broadcast storm.
                if is_new_or_changed {
                    for p in self.peer_conns().await {
                        if p.info.node_id != src.info.node_id {
                            let _ = p.send_msg(&Message::HsRegister(
                                crate::wire::HsRegister { descriptor: r.descriptor.clone() }
                            )).await;
                        }
                    }
                }
            }
            Message::HsLookup(l)    => self.handle_hs_lookup(l, src).await,
            Message::HsFound(f)     => self.handle_hs_found(f).await,
            Message::BoardPost(p)   => self.handle_board_post(p, src).await,
            Message::BoardFetch(f)  => self.handle_board_fetch(f, src).await,
            Message::Padding(_)     => {} // cover traffic, discard
            Message::Com(env)       => self.handle_com(env).await,
            Message::ComStore(env)  => self.handle_com_store(env, src).await,
            Message::ComGroupStore(env) => self.handle_com_group_store(env, src).await,
            Message::ComFetch(f)    => self.handle_com_fetch(f, src).await,
            Message::ComMail(m)     => self.handle_com_mail(m).await,
            _                       => {}
        }
    }
}

/// A 32-byte key from hex.
fn parse_key(h: &str) -> Option<[u8; 32]> {
    hex::decode(h).ok()?.try_into().ok()
}
