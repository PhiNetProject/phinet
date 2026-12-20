//! Hidden-service and rendezvous API.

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
    // ── Hidden service / rendezvous API ───────────────────────────────

    /// Send ESTABLISH_INTRO as a hidden service operator on an already
    /// built circuit. The circuit's terminal hop becomes an intro
    /// point for this HS. Returns the auth_key_pub the HS will publish
    /// in its descriptor for clients to reference.
    pub async fn establish_intro_on(
        &self,
        cid: crate::circuit::CircuitId,
        auth_key_pub: [u8; 32],
    ) -> Result<()> {
        use crate::circuit::{RelayCell, RelayCommand, Cell, CellCommand};
        use crate::rendezvous::EstablishIntro;

        let msg = EstablishIntro {
            auth_key_pub,
            // Empty sig for now: in production the HS signs the circuit
            // digest with its long-term HS identity key.
            sig: [0u8; 32],
        };
        let relay = RelayCell::new(
            RelayCommand::EstablishIntro, 0, msg.encode())?;

        let mut mgr = self.circuits.write().await;
        let hops_len = mgr.origins.get(&cid)
            .map(|c| c.hops.len())
            .ok_or_else(|| Error::Handshake("establish_intro: unknown circuit".into()))?;
        if hops_len == 0 {
            return Err(Error::Handshake("establish_intro: circuit has no hops".into()));
        }

        let guard_peer = mgr.origins[&cid].peer;
        let payload    = {
            let oc = mgr.origins.get_mut(&cid).unwrap();
            oc.encrypt_outbound(hops_len - 1, relay)?
        };
        // Remember this circuit is now an intro for us
        mgr.register_intro_circuit(cid, auth_key_pub);
        // Queue under the manager lock: see CellSink.
        let bytes = Cell { circ_id: cid, command: CellCommand::Relay, payload }.to_bytes();
        let queued = mgr.send_cell(&guard_peer, &bytes);
        drop(mgr);
        if queued { Ok(()) } else { self.send_circuit_cell(&guard_peer, &bytes).await }
    }

    /// Client: send ESTABLISH_RENDEZVOUS on an existing built circuit
    /// to an RP. The cookie is generated fresh; a StaticSecret is
    /// created for the e2e handshake. `hs_static_pub` comes from the
    /// HS descriptor and is stored so `handle_rendezvous2` can verify
    /// AUTH when the HS's reply arrives.
    pub async fn establish_rendezvous_on(
        &self,
        cid: crate::circuit::CircuitId,
        hs_static_pub: [u8; 32],
    ) -> Result<[u8; 20]> {
        use crate::circuit::{RelayCell, RelayCommand, Cell, CellCommand};
        use crate::rendezvous::{EstablishRendezvous, fresh_cookie};
        use x25519_dalek::StaticSecret;

        let cookie = fresh_cookie();

        let client_sk = StaticSecret::random_from_rng(OsRng);
        let client_x  = *PublicKey::from(&client_sk).as_bytes();

        let relay = RelayCell::new(
            RelayCommand::EstablishRendezvous, 0,
            EstablishRendezvous { cookie }.encode())?;

        let mut mgr = self.circuits.write().await;
        let hops_len   = mgr.origins.get(&cid)
            .map(|c| c.hops.len())
            .ok_or_else(|| Error::Handshake("establish_rendezvous: unknown circuit".into()))?;
        if hops_len == 0 {
            return Err(Error::Handshake("establish_rendezvous: no hops".into()));
        }
        let guard_peer = mgr.origins[&cid].peer;
        let payload    = {
            let oc = mgr.origins.get_mut(&cid).unwrap();
            oc.encrypt_outbound(hops_len - 1, relay)?
        };
        mgr.register_pending_rendezvous(cookie, cid, client_sk, client_x, hs_static_pub);
        // Queue under the manager lock: see CellSink.
        let bytes = Cell { circ_id: cid, command: CellCommand::Relay, payload }.to_bytes();
        let queued = mgr.send_cell(&guard_peer, &bytes);
        drop(mgr);
        if !queued { self.send_circuit_cell(&guard_peer, &bytes).await?; }
        Ok(cookie)
    }

    /// Client: send INTRODUCE1 to the HS via an intro circuit we've
    /// built. `intro_cid` is the circuit whose terminal hop is the
    /// intro point. The plaintext contains our RP selection.
    pub async fn send_introduce1(
        &self,
        intro_cid: crate::circuit::CircuitId,
        hs_static_pub: &[u8; 32],
        auth_key_pub:  &[u8; 32],
        rp_node_id:    [u8; 32],
        rp_host:       String,
        rp_port:       u16,
        cookie:        [u8; 20],
        pow:           Option<crate::pow_effort::PowSolution>,
    ) -> Result<()> {
        use crate::circuit::{RelayCell, RelayCommand, Cell, CellCommand};
        use crate::rendezvous::{Introduce, IntroducePlaintext};

        let plaintext = IntroducePlaintext { rp_node_id, rp_host, rp_port, cookie, pow };

        // CRITICAL: use the same client ephemeral stashed in
        // pending_rendezvous — the one we'll later use to verify
        // AUTH in handle_rendezvous2. Generating a fresh ephemeral
        // here would cause the HS's AUTH (computed over the X
        // embedded in INTRODUCE) to not match what the client
        // recomputes (from its stashed X).
        let client_sk = {
            let mgr = self.circuits.read().await;
            let entry = mgr.pending_rendezvous.get(&cookie)
                .ok_or_else(|| Error::Handshake(
                    "send_introduce1: no pending_rendezvous for this cookie \
                     — call establish_rendezvous_on first".into()))?;
            entry.1.clone()
        };

        let (intro, _client_sk) = Introduce::build_for_hs_with_ephemeral(
            hs_static_pub, auth_key_pub, &plaintext, client_sk);

        let relay = RelayCell::new(
            RelayCommand::Introduce1, 0, intro.encode())?;

        let mut mgr = self.circuits.write().await;
        let hops_len = mgr.origins.get(&intro_cid)
            .map(|c| c.hops.len())
            .ok_or_else(|| Error::Handshake("introduce1: unknown circuit".into()))?;
        if hops_len == 0 {
            return Err(Error::Handshake("introduce1: no hops".into()));
        }
        let guard_peer = mgr.origins[&intro_cid].peer;
        let payload    = {
            let oc = mgr.origins.get_mut(&intro_cid).unwrap();
            oc.encrypt_outbound(hops_len - 1, relay)?
        };
        // Queue under the manager lock: see CellSink.
        let bytes = Cell { circ_id: intro_cid, command: CellCommand::Relay, payload }.to_bytes();
        let queued = mgr.send_cell(&guard_peer, &bytes);
        drop(mgr);
        if queued { Ok(()) } else { self.send_circuit_cell(&guard_peer, &bytes).await }
    }

    /// Client: drive a full rendezvous to a hidden service and return
    /// the RP origin-circuit id with end-to-end keys installed, ready
    /// for the stream layer to carry application traffic.
    ///
    /// This is the orchestration that ties the three low-level
    /// primitives together:
    ///
    ///   1. **Resolve** the descriptor to an intro point
    ///      (`resolve_hs_descriptor`) — handles both public and
    ///      client-authorized services. Returns `NotAuthorized` if the
    ///      service is client-auth and none of `client_secrets` match.
    ///   2. **Build the RP circuit** — a normal 3-hop circuit selected
    ///      from `consensus`. Its terminal hop is the rendezvous point.
    ///   3. **Build the intro circuit** — a second, node-disjoint 3-hop
    ///      circuit whose terminal hop we extend to the intro point.
    ///   4. `establish_rendezvous_on(rp_cid, hs_static_pub)` — send
    ///      ESTABLISH_RENDEZVOUS on the RP circuit, stashing the client
    ///      ephemeral + HS static key so the reply can be verified.
    ///      Returns the cookie.
    ///   5. **Register a completion waiter** for `rp_cid` *before*
    ///      introducing, closing the race where RENDEZVOUS2 could beat
    ///      the waiter into the map.
    ///   6. `send_introduce1(...)` on the intro circuit — tells the HS
    ///      our chosen RP + cookie. The HS then builds its own circuit
    ///      to the RP and sends RENDEZVOUS1, which the RP splices into
    ///      RENDEZVOUS2 back to us.
    ///   7. **Await completion** — the handle loop processes the
    ///      inbound RENDEZVOUS2, `handle_rendezvous2` installs the e2e
    ///      keys and fires the waiter. We time out if the HS never
    ///      answers (offline, unreachable RP, or authorization
    ///      mismatch on its side).
    ///
    /// On success the caller can `stream_open`/`stream_write` on the
    /// returned circuit; those cells travel end-to-end under the
    /// installed `e2e_keys`. On any failure the RP circuit is torn
    /// down before returning.
    ///
    /// `rp_static_pub` for the RP hop is taken from the RP circuit's
    /// terminal LinkSpec — the same relay the HS will dial — so the HS
    /// can complete its half of the ntor with the RP.
    pub async fn hs_fetch(
        self: Arc<Self>,
        descriptor: &crate::wire::HsDescriptor,
        client_secrets: &[x25519_dalek::StaticSecret],
        consensus: &crate::directory::ConsensusDocument,
        path: &str,
    ) -> Result<HsFetchResponse> {
        let rp_cid = Arc::clone(&self).hs_rendezvous(descriptor, client_secrets, consensus).await?;
        // ── 8. Send request + collect the e2e response ────────
        Arc::clone(&self).hs_fetch_request(rp_cid, path).await
            .map_err(|e| {
                // Best-effort teardown on request failure.
                let n = Arc::clone(&self);
                tokio::spawn(async move { let _ = n.destroy_circuit(rp_cid).await; });
                e
            })
    }

    /// Steps 1–7 of a client connection to a hidden service: resolve the
    /// descriptor, build RP and intro circuits, introduce, and wait for
    /// RENDEZVOUS2. On success the returned RP circuit has end-to-end keys
    /// installed and is ready for application data (`hs_fetch` sends one
    /// GET over it; `hs_connect` opens a long-lived stream).
    pub async fn hs_rendezvous(
        self: Arc<Self>,
        descriptor: &crate::wire::HsDescriptor,
        client_secrets: &[x25519_dalek::StaticSecret],
        consensus: &crate::directory::ConsensusDocument,
    ) -> Result<crate::circuit::CircuitId> {
        use crate::path_select::{select_path, SelectedPath};

        // ── 1. Resolve descriptor → intro point ───────────────────────
        let resolved = Self::resolve_hs_descriptor(descriptor, client_secrets)?
            .ok_or_else(|| Error::Handshake(
                "hs_fetch: not authorized for this client-auth service".into()))?;

        // HS static X25519 key: what the client uses to (a) encrypt
        // INTRODUCE1 to the HS and (b) verify the HS's AUTH tag on
        // RENDEZVOUS2 (see `client_finalize` via `complete_rendezvous`).
        //
        // NOTE on the key model: `handle_introduce2` on the HS side
        // opens INTRODUCE2 and runs `hs_finalize` using the *node's
        // connection static key* (`self.keypair`), NOT the descriptor's
        // Ed25519 `hs_id` and NOT the per-HS `intro_pub`. So the value
        // the client must supply here is the X25519 static_pub of the
        // relay that terminates the intro circuit — i.e. the node
        // hosting the intro point. In the current single-tier design
        // that relay is the HS node itself. We therefore take it from
        // the resolved intro point (`intro_pub`), which for a
        // public/self-hosted service equals that node's static key.
        //
        // If the descriptor model is ever split so `intro_pub` is a
        // dedicated per-intro key distinct from the HS node's static
        // key, this is the single line that must change (the descriptor
        // would need to publish the HS node static key separately, and
        // `handle_introduce2` keyed to match).
        let hs_static_pub: [u8; 32] = resolved.intro_pub;

        let self_id = hex::encode(self.node_id());
        let mut rng = OsRng;
        let hs_hex = hex::encode(resolved.intro_node_id);

        // ── 2. Build the RP circuit ───────────────────────────────────
        // The terminal hop becomes the rendezvous point; remember its
        // identity so we can name it in INTRODUCE1.
        //
        // The RP must not be the service's own node: the HS would then be
        // asked to rendezvous with itself and the handshake never
        // completes (it surfaces as "timed out waiting for RENDEZVOUS2").
        // Excluding it outright can't work on a network this small — with
        // three relays, dropping one leaves too few for a three-hop path —
        // so redraw until the terminal lands elsewhere. Selection is
        // in-memory, so rerolling here is far cheaper than discovering the
        // collision after a 15s wire timeout.
        // A rendezvous circuit is generic — the rendezvous point is our own
        // choice — so it may already be built and waiting. That's the
        // difference between a fetch that starts now and one that starts
        // after three handshakes across the internet.
        let (rp_cid, rp_hops) = self.rp_circuit(consensus, &hs_hex).await
            .map_err(|e| Error::Handshake(format!("hs_fetch: build RP circuit: {e}")))?;
        let rp_terminal = rp_hops.last().cloned()
            .ok_or_else(|| Error::Handshake("hs_fetch: empty RP path".into()))?;

        // From here on any early return must tear down the RP circuit.
        let teardown = |node: Arc<Self>, cid| async move {
            let _ = node.destroy_circuit(cid).await;
        };

        // ── 3. Build the intro circuit ────────────────────────────────
        // Prefer node-disjointness: a relay serving as both the RP and our
        // intro-circuit guard could correlate both ends of the rendezvous.
        // That needs two full disjoint paths (6 distinct relays for 3 hops
        // each). On a small network there aren't enough, so rather than
        // failing outright we retry allowing overlap — the rendezvous still
        // works, but a relay appearing in both circuits weakens the
        // unlinkability this design aims for. The real fix is more relays.
        // The intro circuit's terminal hop is replaced below with the HS
        // node itself, so the hops leading up to it must not *be* that node
        // — a relay asked to extend to itself just times out ("EXTEND to
        // hop 2 timed out"). `ok` enforces that, and is also why we redraw
        // rather than exclude: on a three-relay network the HS is in every
        // possible path, and only the draws that place it last are usable.
        // Both circuits enter through our guard, as every circuit does; the
        // disjointness wanted here is past the guard. The guard can't be the
        // intro relay, since the path's last hop is replaced by it.
        let guard = match self.entry_guard(consensus, &[hs_hex.clone()]).await {
            Ok(g) => g,
            Err(e) => {
                teardown(Arc::clone(&self), rp_cid).await;
                return Err(Error::Handshake(format!("hs_fetch: intro circuit: {e}")));
            }
        };
        let mut excluded = vec![self_id.clone()];
        excluded.extend(rp_hops.iter().skip(1).map(|h| hex::encode(h.node_id)));
        let ok = |p: &SelectedPath| {
            let n = p.hops.len();
            n > 0 && p.hops[..n - 1].iter().all(|h| h.node_id_hex != hs_hex)
        };
        let disjoint = (0..24)
            .filter_map(|_| select_path(&mut rng, consensus, &excluded, Some(&guard)).ok())
            .find(|p| ok(p));
        let intro_path = match disjoint {
            Some(p) => p,
            None => {
                warn!("hs_fetch: not enough relays for a node-disjoint intro \
                       circuit ({} in consensus); falling back to an \
                       overlapping path — RP and intro circuits may share a \
                       relay, which weakens correlation resistance",
                      consensus.peers.len());
                let overlapping = (0..24)
                    .filter_map(|_| select_path(&mut rng, consensus, &[self_id.clone()], Some(&guard)).ok())
                    .find(|p| ok(p));
                match overlapping {
                    Some(p) => p,
                    None => {
                        teardown(Arc::clone(&self), rp_cid).await;
                        return Err(Error::Handshake(
                            "hs_fetch: intro path selection: no path avoids \
                             routing through the service's own relay — the \
                             network needs more relays".into()));
                    }
                }
            }
        };
        let mut intro_specs = match intro_path.to_link_specs() {
            Ok(s) => s,
            Err(e) => {
                teardown(Arc::clone(&self), rp_cid).await;
                return Err(Error::Handshake(format!("hs_fetch: intro link specs: {e:?}")));
            }
        };
        // The intro circuit must terminate *at the HS's intro point*
        // (the HS node itself, in the single-tier design). Replace the
        // selected terminal hop with a LinkSpec fully describing that
        // node: its real node_id (needed to route the ntor extend), its
        // static key (== intro_pub, what we encrypt INTRODUCE1 to and
        // what the extend's ntor validates), and its host/port. Without
        // a node_id we can't build the hop, so require it.
        if resolved.intro_node_id == [0u8; 32] {
            teardown(Arc::clone(&self), rp_cid).await;
            return Err(Error::Handshake(
                "hs_fetch: descriptor lacks intro_node_id; cannot target HS".into()));
        }
        let intro_host = resolved.intro_host.clone()
            .unwrap_or_else(|| intro_specs.last().map(|l| l.host.clone()).unwrap_or_default());
        let intro_port = resolved.intro_port
            .unwrap_or_else(|| intro_specs.last().map(|l| l.port).unwrap_or(0));
        // The terminal hop's ntor key is the relay's own, from the signed
        // consensus. `intro_pub` is the service's introduction key, which a
        // relay doesn't hold. Only a legacy descriptor, whose intro point was
        // the service's own node and isn't listed, falls back to it.
        let listed = consensus.peers.iter()
            .find(|p| p.node_id_hex == hs_hex)
            .and_then(|p| {
                let k: [u8; 32] = hex::decode(&p.static_pub_hex).ok()?.try_into().ok()?;
                Some((k, p.host.clone(), p.port))
            });
        if let Some(last) = intro_specs.last_mut() {
            last.node_id = resolved.intro_node_id;
            match listed {
                Some((key, host, port)) => {
                    last.static_pub = key;
                    last.host       = host;
                    last.port       = port;
                }
                None => {
                    last.static_pub = resolved.intro_pub;
                    last.host       = intro_host;
                    last.port       = intro_port;
                }
            }
        }
        let intro_cid = match Arc::clone(&self).build_hs_circuit(intro_specs).await {
            Ok(c) => c,
            Err(e) => {
                teardown(Arc::clone(&self), rp_cid).await;
                return Err(Error::Handshake(format!("hs_fetch: build intro circuit: {e}")));
            }
        };

        // ── 4. ESTABLISH_RENDEZVOUS on the RP circuit ─────────────────
        let cookie = match self.establish_rendezvous_on(rp_cid, hs_static_pub).await {
            Ok(c) => c,
            Err(e) => {
                teardown(Arc::clone(&self), intro_cid).await;
                teardown(Arc::clone(&self), rp_cid).await;
                return Err(Error::Handshake(format!("hs_fetch: establish_rendezvous: {e}")));
            }
        };

        // ── 5. Register the completion waiter BEFORE introducing ──────
        // Must precede send_introduce1: once the HS has the cookie it
        // can drive RENDEZVOUS1 → RENDEZVOUS2 arbitrarily fast, and the
        // handle loop's handle_rendezvous2 must find a waiter to fire.
        let ready = self.await_rendezvous(rp_cid).await;

        // ── 6. INTRODUCE1 on the intro circuit ────────────────────────
        // auth_key_pub is the per-intro key the HS published; for a
        // public descriptor it's the same as the resolved intro_pub.
        let auth_key_pub = resolved.intro_pub;
        // Do the work the service asks for (prop 327). Effort 0, the normal
        // case, costs nothing. The search is bounded so a slow device gives
        // up and introduces without it rather than hanging.
        let pow = match resolved.pow.clone() {
            Some(p) if p.suggested_effort > 0 => {
                let effort = p.suggested_effort;
                tokio::task::spawn_blocking(move || crate::pow_effort::solve(
                    &p, effort, Some((effort as u64).saturating_mul(64))))
                    .await.ok().flatten()
            }
            _ => None,
        };
        if let Err(e) = self.send_introduce1(
            intro_cid,
            &hs_static_pub,
            &auth_key_pub,
            rp_terminal.node_id,
            rp_terminal.host.clone(),
            rp_terminal.port,
            cookie,
            pow,
        ).await {
            // Drop the waiter we just registered so it can't leak.
            self.rendezvous_waiters.write().await.remove(&rp_cid);
            teardown(Arc::clone(&self), intro_cid).await;
            teardown(Arc::clone(&self), rp_cid).await;
            return Err(Error::Handshake(format!("hs_fetch: send_introduce1: {e}")));
        }

        // The intro circuit's job is done the moment INTRODUCE1 is
        // acknowledged; the actual data path is the RP circuit. Tear
        // the intro circuit down to avoid leaving it lingering as a
        // correlation handle. (Do this after the send so the ACK can
        // still be matched; a best-effort destroy is fine.)
        teardown(Arc::clone(&self), intro_cid).await;

        // ── 7. Await RENDEZVOUS2 completion (with timeout) ────────────
        const RENDEZVOUS_TIMEOUT: Duration = Duration::from_secs(30);
        match time::timeout(RENDEZVOUS_TIMEOUT, ready).await {
            Ok(Ok(Ok(()))) => {
                // e2e keys installed on rp_cid by handle_rendezvous2.
                info!("hs_rendezvous: complete, circuit {:?} ready", rp_cid);
                Ok(rp_cid)
            }
            Ok(Ok(Err(e))) => {
                // handle_rendezvous2 already tore down rp_cid on the
                // auth-failure path; don't double-destroy.
                Err(e)
            }
            Ok(Err(_canceled)) => {
                // Sender dropped without sending — should not happen,
                // but treat as failure and clean up.
                teardown(Arc::clone(&self), rp_cid).await;
                Err(Error::Handshake("hs_fetch: rendezvous waiter canceled".into()))
            }
            Err(_elapsed) => {
                // Timed out: HS never answered. Remove the waiter and
                // tear the RP circuit down.
                self.rendezvous_waiters.write().await.remove(&rp_cid);
                teardown(Arc::clone(&self), rp_cid).await;
                Err(Error::Handshake(
                    "hs_fetch: timed out waiting for RENDEZVOUS2".into()))
            }
        }
    }

    /// Client side: over an already-established rendezvous circuit
    /// (e2e keys installed), send a request line and collect the HS's
    /// response. Registers a collector for `rp_cid`, sends
    /// `"GET <path>"` as an e2e DATA cell, then reads response chunks
    /// until the HS sends END (collector channel closes) or a timeout
    /// elapses. Parses the minimal `status\ncontent-type\n\n<body>`
    /// framing produced by `serve_hs_request`.
    pub(super) async fn hs_fetch_request(
        self: Arc<Self>,
        rp_cid: crate::circuit::CircuitId,
        path: &str,
    ) -> Result<HsFetchResponse> {
        use crate::circuit::RelayCommand;

        // Register the response collector before sending, so no chunk
        // can race ahead of the collector being in place.
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        self.hs_response_collectors.write().await.insert(rp_cid, tx);

        // Send the request line over the e2e channel.
        let req = format!("GET {path}");
        if let Err(e) = self.send_origin_relay(
            rp_cid, RelayCommand::Data, req.into_bytes()).await
        {
            self.hs_response_collectors.write().await.remove(&rp_cid);
            return Err(Error::Handshake(format!("hs_fetch_request: send: {e}")));
        }

        // Collect chunks until the channel closes (END) or we time out.
        const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);
        let mut buf = Vec::new();
        let collect = async {
            while let Some(chunk) = rx.recv().await {
                buf.extend_from_slice(&chunk);
            }
            buf
        };
        let body_bytes = match time::timeout(RESPONSE_TIMEOUT, collect).await {
            Ok(b) => b,
            Err(_elapsed) => {
                self.hs_response_collectors.write().await.remove(&rp_cid);
                return Err(Error::Handshake(
                    "hs_fetch_request: timed out reading response".into()));
            }
        };
        // Collector is removed by the END handler; ensure it's gone.
        self.hs_response_collectors.write().await.remove(&rp_cid);

        // Parse "status\ncontent-type\n\n<body>".
        parse_hs_response(&body_bytes)
            .ok_or_else(|| Error::Handshake(
                "hs_fetch_request: malformed HS response framing".into()))
    }

    /// Broadcast a hidden-service descriptor to all connected peers and store in DHT.
    /// Sign and publish an HS descriptor. The descriptor is signed
    /// under the given HS identity's epoch-blinded subkey before
    /// being cached locally and broadcast to peers via HsRegister.
    /// Peers verify the signature before caching (see HsRegister
    /// dispatch in `handle`), so an attacker can't forge descriptors
    /// for an hs_id they don't control.
    pub async fn broadcast_hs(
        self: &Arc<Self>,
        descriptor: crate::wire::HsDescriptor,
        identity:   &crate::hs_identity::HsIdentity,
    ) {
        // Stash the endpoint that was published so the periodic
        // republishing loop can reconstruct it next epoch without
        // the operator having to re-invoke hs_register.
        if let Some(hs) = self.hs_mgr.get(&descriptor.hs_id).await {
            let host = descriptor.intro_host.clone().unwrap_or_default();
            let port = descriptor.intro_port.unwrap_or(0);
            *hs.published_endpoint.write().await = Some((host, port));
        }

        let epoch = crate::hs_identity::current_epoch();
        let signed = crate::hs_identity::sign_descriptor(identity, descriptor, epoch);
        // Directories get the sealed form only: indexed by the blinded key,
        // readable only with the address.
        let sealed = match crate::hs_desc::seal(identity, &signed) {
            Ok(s) => s,
            Err(e) => { warn!("hs publish: sealing failed: {e}"); return; }
        };
        self.dht.put_hs(&sealed);

        // Through circuits, so no directory sees which node publishes.
        if let Some(n) = self.upload_sealed_via_circuits(&signed.hs_id, &sealed).await {
            info!("hs publish {}: {} directory(ies) accepted it via circuits",
                  &signed.hs_id[..12.min(signed.hs_id.len())], n);
            return;
        }
        // No consensus to build circuits from: our own links are all there is.
        warn!("hs publish: no consensus for circuits, publishing over direct links");
        self.note_direct_hsdir_use();

        // Publish to the relays the ring makes responsible, not to everyone.
        // Handing every relay every descriptor is O(network) per republish,
        // and it tells each of them the complete list of services that exist
        // — a census, published by the thing whose job is hiding who talks to
        // whom.
        let hs_id = signed.hs_id.clone();
        let responsible = self.responsible_hsdirs_for(&hs_id).await;
        // Build the target list inside a tight scope so the peers read guard is
        // released BEFORE any send. Holding it across send_msg().await deadlocks:
        // send_msg blocks when a peer's queue is full, tokio's RwLock is
        // write-preferring, so a queued peer-teardown writer then blocks every
        // subsequent reader while the writer waits on this parked loop. The
        // republish task simply stops — no panic, no log, daemon otherwise
        // healthy — and every stored descriptor lapses one DHT_VALUE_TTL later,
        // leaving dht_keys=0 fleet-wide.
        let targets: Vec<Arc<PeerConn>> = {
            let peers = self.peers.read().await;
            match &responsible {
                Some(dirs) if !dirs.is_empty() => {
                    let want: Vec<_> = peers.iter()
                        .filter(|(id, _)| dirs.contains(&hex::encode(id)))
                        .map(|(_, p)| Arc::clone(p))
                        .collect();
                    // A descriptor nobody holds is a site nobody can reach, so if
                    // we aren't linked to any responsible relay, publish widely
                    // rather than publish into the void.
                    if want.is_empty() {
                        debug!("hs publish {}: not linked to a responsible HSDir, \
                                publishing to all peers", &hs_id[..12.min(hs_id.len())]);
                        peers.values().map(Arc::clone).collect()
                    } else {
                        debug!("hs publish {}: to {} responsible HSDir(s)",
                               &hs_id[..12.min(hs_id.len())], want.len());
                        want
                    }
                }
                _ => peers.values().map(Arc::clone).collect(),
            }
        };
        info!("hs publish {}: sending to {} directory peer(s)",
              &hs_id[..12.min(hs_id.len())], targets.len());
        for p in targets {
            let _ = p.send_msg(&Message::HsRegister(crate::wire::HsRegister {
                descriptor: sealed.clone(),
            })).await;
        }
    }

    /// Periodically re-sign and re-publish descriptors for every HS
    /// this node hosts. Descriptors are signed for the current epoch
    /// and clients accept signatures within ±1 epoch of their local
    /// clock, so a republish every ~12 hours keeps every HS
    /// reachable indefinitely. Without this loop, a hidden service
    /// stops being reachable ~48 hours after the daemon starts as
    /// the originally-signed descriptor falls outside the acceptance
    /// window.
    ///
    /// Runs forever. Spawned from `run()`. Never panics: all errors
    /// are logged and ignored.
    pub(super) async fn hs_republish_loop(self: Arc<Self>) {
        // Two clocks constrain this, and the shorter one wins:
        //
        //  * descriptors are *signed* per epoch, so they must be reissued
        //    within half an epoch to stay inside clients' ±1 window;
        //  * descriptors are *stored* in the DHT under DHT_VALUE_TTL, which
        //    is far shorter — an hour against a day.
        //
        // Only honouring the epoch meant every hidden service dropped out of
        // the DHT one hour after it registered and stayed unreachable for the
        // remaining eleven, which looked exactly like "the site randomly
        // stops existing". Refresh at a third of the TTL so a couple of
        // missed passes still can't let an entry lapse.
        let interval = std::cmp::min(
            Duration::from_secs(crate::hs_identity::EPOCH_SECS / 2),
            crate::dht::DHT_VALUE_TTL / 3,
        );
        loop {
            tokio::select! {
                _ = tokio::time::sleep(interval) => {}
                _ = self.shutdown.notified() => break,
            }
            if self.is_shutting_down() { break; }
            self.republish_all_hs_once().await;
        }
        debug!("hs_republish_loop: shutting down");
    }

    /// Iterate every registered HS and re-sign + re-broadcast its
    /// descriptor. Public so tests can invoke a single republish pass
    /// directly instead of waiting 12 hours for the loop to fire.
    ///
    /// Skips services that have never been published (no intro point
    /// yet): publishing is what first stands one up, and that happens on
    /// registration. A service whose intro circuit has died gets a new one
    /// here, which needs the cached consensus.
    pub async fn republish_all_hs_once(self: &Arc<Self>) {
        let consensus = self.cached_consensus.read().await.clone();
        for hs_id in self.hs_mgr.list().await {
            let Some(hs) = self.hs_mgr.get(&hs_id).await else { continue };
            if hs.intro_point.read().await.is_none() {
                debug!("hs republish: skip {} (never published)", hs_id);
                continue;
            }
            if let Err(e) = self.publish_hs(&hs, consensus.as_ref()).await {
                warn!("hs republish {}: {}", &hs_id[..12.min(hs_id.len())], e);
            }
        }
    }

    /// The introduction key pair of the local service whose `intro_pub` is
    /// `auth_key_pub`, if there is one.
    /// The local service whose introduction key is `auth_key_pub`.
    /// The effort a client's solution proves against whichever local
    /// service issued its seed, or 0 when none did.
    pub(super) async fn hs_pow_effort(&self, sol: &crate::pow_effort::PowSolution) -> u32 {
        for id in self.hs_mgr.list().await {
            if let Some(hs) = self.hs_mgr.get(&id).await {
                let e = hs.pow_effort_of(sol);
                if e > 0 { return e; }
            }
        }
        0
    }

    pub(super) async fn hs_intro_keys(
        &self,
        auth_key_pub: &[u8; 32],
    ) -> Option<(x25519_dalek::StaticSecret, [u8; 32])> {
        for id in self.hs_mgr.list().await {
            if let Some(hs) = self.hs_mgr.get(&id).await {
                if hs.intro_pub.as_bytes() == auth_key_pub {
                    return Some((hs.intro_secret().clone(), *hs.intro_pub.as_bytes()));
                }
            }
        }
        None
    }

    /// Stand up an introduction point for `hs` at a relay.
    ///
    /// Builds a service-side circuit (guard, layer-2 vanguard, intro relay)
    /// to a relay drawn from the consensus, never this node, sends
    /// ESTABLISH_INTRO naming the service's introduction key, and waits for
    /// the relay to confirm. Clients then reach the service only through
    /// that relay, which forwards INTRODUCE1 down this circuit without
    /// learning where it ends (rend-spec-v3 §3.1).
    pub async fn establish_intro_point(
        self: &Arc<Self>,
        hs: &crate::hidden_service::HiddenService,
        consensus: &crate::directory::ConsensusDocument,
    ) -> Result<crate::hidden_service::IntroPoint> {
        use crate::path_select::select_path;
        const ATTEMPTS: usize = 3;
        const CONFIRM_TIMEOUT: Duration = Duration::from_secs(15);

        let self_hex = hex::encode(self.node_id());
        let auth_key = *hs.intro_pub.as_bytes();
        let mut last_err = String::from("no attempt made");
        for attempt in 1..=ATTEMPTS {
            // Excluding this node from every position keeps the service off
            // its own intro path, so the intro relay is never the service.
            let guard = self.entry_guard(consensus, &[]).await?;
            let path = {
                let mut rng = OsRng;
                match select_path(&mut rng, consensus, &[self_hex.clone()], Some(&guard)) {
                    Ok(p) => p,
                    Err(crate::path_select::PathError::InsufficientRelays(s)) =>
                        return Err(Error::Handshake(format!(
                            "intro point: not enough relays: {s}"))),
                }
            };
            let specs = path.to_link_specs()
                .map_err(|e| Error::Handshake(format!("intro point: link specs: {e:?}")))?;
            let relay = specs.last().cloned()
                .ok_or_else(|| Error::Handshake("intro point: empty path".into()))?;

            let cid = match Arc::clone(self).build_hs_circuit(specs).await {
                Ok(c) => c,
                Err(e) => {
                    last_err = format!("build circuit: {e}");
                    debug!("intro point attempt {attempt}/{ATTEMPTS}: {last_err}");
                    continue;
                }
            };
            // Register before sending so a fast confirmation can't be missed.
            let (tx, rx) = tokio::sync::oneshot::channel();
            self.intro_waiters.write().await.insert(cid, tx);
            let confirmed = match self.establish_intro_on(cid, auth_key).await {
                Ok(()) => matches!(time::timeout(CONFIRM_TIMEOUT, rx).await, Ok(Ok(()))),
                Err(e) => { last_err = format!("establish_intro: {e}"); false }
            };
            self.intro_waiters.write().await.remove(&cid);
            if confirmed {
                info!("HS {}: intro point at relay {}",
                      &hs.hs_id[..12.min(hs.hs_id.len())],
                      &hex::encode(relay.node_id)[..12]);
                return Ok(crate::hidden_service::IntroPoint {
                    cid, node_id: relay.node_id, host: relay.host, port: relay.port,
                });
            }
            if last_err == "no attempt made" { last_err = "relay did not confirm".into(); }
            debug!("intro point attempt {attempt}/{ATTEMPTS}: {last_err}");
            let _ = self.destroy_circuit(cid).await;
        }
        Err(Error::Handshake(format!("intro point: {last_err}")))
    }

    /// Sign and publish `hs`'s descriptor, standing up an intro point first
    /// if it has none or its circuit has died.
    ///
    /// `consensus` is only needed to build a new intro circuit; a service
    /// whose intro point is alive republishes without one. Returns the
    /// descriptor as published (before signing).
    pub async fn publish_hs(
        self: &Arc<Self>,
        hs: &Arc<crate::hidden_service::HiddenService>,
        consensus: Option<&crate::directory::ConsensusDocument>,
    ) -> Result<crate::wire::HsDescriptor> {
        if let Some(c) = consensus {
            *self.hs_consensus.write().await = Some(c.clone());
        }
        let current = hs.intro_point.read().await.clone();
        let alive = match &current {
            Some(ip) => self.circuits.read().await.origins.contains_key(&ip.cid),
            None => false,
        };
        let ip = match current {
            Some(ip) if alive => {
                // Every hop evicts circuits idle for CIRCUIT_IDLE_TIMEOUT, and
                // an intro circuit is silent between introductions. Republish
                // runs well inside that window, so a DROP here keeps the intro
                // relay from forgetting us.
                let _ = self.send_origin_relay(
                    ip.cid, crate::circuit::RelayCommand::Drop, Vec::new()).await;
                ip
            }
            _ => {
                let consensus = consensus.ok_or_else(|| Error::Handshake(
                    "publish: no consensus to choose an intro relay from".into()))?;
                let ip = self.establish_intro_point(hs, consensus).await?;
                *hs.intro_point.write().await = Some(ip.clone());
                ip
            }
        };

        let mut client_pubs: Vec<[u8; 32]> = Vec::new();
        for h in self.store.list_authorized_clients(&hs.hs_id).await {
            let k = hex::decode(&h).ok().and_then(|v| v.try_into().ok())
                .ok_or_else(|| Error::Crypto(format!(
                    "publish: malformed client pubkey in store: {h}")))?;
            client_pubs.push(k);
        }
        let desc = hs.descriptor_for_intro(&ip, &client_pubs)?;
        self.broadcast_hs(desc.clone(), &hs.identity).await;
        Ok(desc)
    }

    pub async fn bootstrap(self: Arc<Self>, peers: Vec<(String, u16)>) {
        for (host, port) in peers {
            let node = Arc::clone(&self);
            let h    = host.clone();
            tokio::spawn(async move {
                info!("Bootstrap {}:{}", h, port);
                if let Err(e) = Arc::clone(&node).connect(&h, port).await {
                    warn!("Bootstrap {}:{}: {}", h, port, e);
                } else {
                    let my_id = node.node_id_hex();
                    for p in node.peer_conns().await {
                        let _ = p.send_msg(&Message::DhtFind(DhtFind {
                            req_id: hex::encode(rand_bytes(8)),
                            target: my_id.clone(),
                        })).await;
                    }
                }
            });
        }
    }
}
