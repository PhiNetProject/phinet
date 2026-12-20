// phinet-core/src/node.rs
//! ΦNET Node — the full async network entity.

use crate::{
    board::MessageBoard,
    cert::PhiCert,
    crypto::StaticKeypair,
    dht::{DhtStore, PeerInfo, RoutingTable},
    error::{Error, Result},
    hidden_service::HsManager,
    pow::{solve_admission, AdmissionPoW},
    session::Session,
    store::SiteStore,
    wire::Message,
};
use rand::{rngs::OsRng, RngCore};
use std::{
    collections::HashMap,
    sync::{Arc, RwLock, atomic::{AtomicU64, Ordering}},
    time::Duration,
};
use tokio::sync::{mpsc, Mutex, RwLock as ARwLock};
use tracing::warn;

pub const PROTOCOL_VERSION: u32    = 2;
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
pub const ROTATE_INTERVAL:   Duration = Duration::from_secs(3600);
pub const PADDING_RATE_HZ:   f64      = 1.0;
/// A peer that sends nothing (not even padding) for this many seconds is
/// treated as dead and reaped. Padding is 1 Hz, so 30s is ~30 missed
/// cells — comfortably past any transient hiccup, well under the minutes
/// a half-open TCP link would otherwise linger.
pub const STALE_PEER_SECS:   u64      = 90;

/// How long an existing link may have been silent before a *duplicate*
/// registration is allowed to replace it.
///
/// Deliberately far shorter than `STALE_PEER_SECS`, and deliberately not
/// `sender.is_closed()`. A closed sender only means the writer task errored,
/// which a half-open socket never does — so a peer that vanished without a
/// TCP close looked permanently "connected" and every reconnection attempt
/// was rejected as a duplicate, for the ~90s until the reaper caught it or
/// forever if the reaper never ran. Padding is 1 Hz, so silence past a few
/// seconds already means the link is not carrying anything.
pub const DUP_LIVE_SECS:     u64      = 5;

/// While a link is younger than this, duplicates for the same peer are
/// resolved by session id (lowest wins) instead of by "first registered" or
/// by idleness.
///
/// Both ends must keep the same socket. Each end registers a socket when its
/// own side of the handshake finishes, and the two ends can do that seconds
/// apart (the initiator waits up to HANDSHAKE_TIMEOUT for the ACK). "First
/// registered wins" let each end keep a different socket and close the one
/// the other end kept, leaving no link. The idle check made it worse: a link
/// whose other end had not registered yet received nothing, looked stale
/// after DUP_LIVE_SECS, and was swapped for a socket the other end had
/// already closed. The session id is the same at both ends of a socket, so
/// both ends converge on the same one whatever order registrations arrive in.
///
/// Two handshake timeouts cover the widest gap between the two ends
/// registering one socket. Older links are never replaced by a live
/// duplicate, so an established link is not torn down by a stray redial.
pub const CROSSED_DIAL_SECS: u64      = 2 * HANDSHAKE_TIMEOUT.as_secs();

// ── Peer connection ───────────────────────────────────────────────────

/// Decrements the live-link counter when the task owning a link's read half
/// ends — including when that task is aborted by `PeerConn::close`, since
/// dropping a future drops its locals.
///
/// The counter exists because the peer map cannot show this class of bug. It
/// is keyed by node_id, so a displaced-but-still-running connection is
/// invisible in it: the map says one link while two sockets are open. That
/// gap was only ever visible from outside, by counting established sockets
/// with `ss` and comparing against the `peers` command. Now the daemon can
/// see it itself — `links` in the status reply should always equal `peers`,
/// and a persistent excess means an orphan.
pub(super) struct LinkCountGuard(pub(super) Arc<std::sync::atomic::AtomicUsize>);

impl Drop for LinkCountGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Releases a connection slot when the connection task ends — however it
/// ends. A limit that only decrements on the happy path is a limit that
/// eventually refuses everyone.
struct ConnSlot {
    node: Arc<PhiNode>,
    ip:   std::net::IpAddr,
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        self.node.dos.lock().unwrap().release_connection(self.ip);
    }
}

/// Per-circuit send queues for one peer link, and the policy that picks
/// between them.
///
/// The queues exist because scheduling needs somewhere to choose *from*. With
/// a single channel there's nothing to decide: cells leave in the order they
/// arrived, which silently prefers whoever sends most.
pub struct CellQueues {
    inner:  std::sync::Mutex<CellQueuesInner>,
    notify: tokio::sync::Notify,
}

struct CellQueuesInner {
    /// Unsealed messages. They must stay unsealed until the writer takes
    /// them: the link session seals with a monotonic nonce counter, so the
    /// order frames are *sealed* in is the order the receiver will try to
    /// open them in. Sealing at enqueue and then reordering hands the peer
    /// frames whose nonces run backwards, and it drops every one of them.
    ///
    /// So the scheduler reorders messages; sealing happens once, at the
    /// write, in whatever order the scheduler settled on.
    q:     HashMap<u32, std::collections::VecDeque<Message>>,
    sched: crate::circuit_sched::EwmaScheduler,
}

impl Default for CellQueues {
    fn default() -> Self { Self::new() }
}

impl PhiNode {
    /// Drop a link's queue from the circuit manager, unless a newer link to
    /// the same peer has already replaced it.
    pub(crate) async fn forget_link(&self, id: &[u8; 32], queues: &Arc<CellQueues>) {
        let mut mgr = self.circuits.write().await;
        let same = mgr.links.get(id)
            .map(|l| Arc::as_ptr(l) as *const () == Arc::as_ptr(queues) as *const ())
            .unwrap_or(false);
        if same { mgr.links.remove(id); }
    }
}

impl crate::circuit_mgr::CellSink for CellQueues {
    fn push_cell(&self, circ_id: u32, cell: &[u8; crate::circuit::CELL_SIZE]) {
        self.push(circ_id, Message::CircuitCell(crate::wire::CircuitCellMsg {
            data: hex::encode(cell),
        }));
    }
}

impl CellQueues {
    pub fn new() -> Self {
        Self {
            inner: std::sync::Mutex::new(CellQueuesInner {
                q: HashMap::new(),
                sched: crate::circuit_sched::EwmaScheduler::new(),
            }),
            notify: tokio::sync::Notify::new(),
        }
    }

    /// Queue a message for a circuit. Sealed later, by the writer.
    pub fn push(&self, cid: u32, msg: Message) {
        {
            let mut g = self.inner.lock().unwrap();
            g.q.entry(cid).or_default().push_back(msg);
        }
        self.notify.notify_one();
    }

    /// Take the next frame: the quietest circuit that has something waiting.
    ///
    /// Within a circuit the queue is strictly FIFO — cells on a circuit are a
    /// stream, and reordering them makes the far end decrypt garbage. Only
    /// the choice *between* circuits is scheduled.
    pub fn pop_next(&self) -> Option<(u32, Message)> {
        let mut g = self.inner.lock().unwrap();
        let ready: Vec<u32> = g.q.iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, _)| *k)
            .collect();
        if ready.is_empty() { return None; }
        let now = std::time::Instant::now();
        let cid = g.sched.next(&ready, now)?;
        let msg = g.q.get_mut(&cid).and_then(|v| v.pop_front())?;
        g.sched.note_sent(cid, 1, now);
        if g.q.get(&cid).map(|v| v.is_empty()).unwrap_or(false) {
            g.q.remove(&cid);
        }
        Some((cid, msg))
    }

    pub async fn wait(&self) { self.notify.notified().await; }

    pub fn forget(&self, cid: u32) {
        let mut g = self.inner.lock().unwrap();
        g.q.remove(&cid);
        g.sched.forget(cid);
    }
}

pub struct PeerConn {
    pub info:    PeerInfo,
    /// Unsealed messages for the writer task, which seals each one as it
    /// writes it so the nonce order on the wire always matches the seal
    /// order (the peer requires strictly increasing nonces).
    sender:      mpsc::Sender<crate::wire::Message>,
    pub session: Arc<Session>,
    /// Unix seconds of the last cell received from this peer. Because
    /// peers exchange padding at `PADDING_RATE_HZ`, a live link refreshes
    /// this every second; a peer that vanishes (e.g. hard power-off,
    /// where TCP never signals close) goes silent and is reaped by the
    /// liveness loop. Without this a dead half-open link lingers in the
    /// peer table and pollutes the consensus snapshot as a ghost.
    last_seen:   AtomicU64,
    /// The address this peer actually connected from, as opposed to the one
    /// it advertises in `info.host`. Rate limiting has to use the real
    /// socket: a flooder can put anything it likes in its own peer info.
    /// `None` for links we dialled out to, which we chose and don't limit.
    pub remote_ip: Option<std::net::IpAddr>,
    /// Unix seconds when this link was registered.
    pub opened:  u64,
    /// Circuit cells waiting to go out on this link, scheduled rather than
    /// queued FIFO. See `circuit_sched`.
    pub queues: Arc<CellQueues>,
    /// Handles for the reader/writer/padding tasks that own this link's
    /// socket halves.
    ///
    /// Without these there is no way to close a link. Removing the entry from
    /// `Node.peers` is bookkeeping only: the reader still holds the read half,
    /// the writer still holds the write half and the receiver, and the padding
    /// task holds an `Arc<PeerConn>` and loops forever ignoring send errors —
    /// so the socket stays open and 1 Hz padding keeps flowing to a peer we no
    /// longer believe we are connected to. The remote therefore never sees the
    /// link go silent, never reaps it, and rejects every redial we make as a
    /// duplicate. See `close`.
    tasks: std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl PeerConn {
    /// Register a task that owns part of this link, so `close` can stop it.
    pub fn attach_task(&self, h: tokio::task::JoinHandle<()>) {
        self.tasks.lock().unwrap().push(h);
    }

    /// Move the task handles out of this PeerConn.
    ///
    /// Used where a PeerConn is rebuilt around the same socket (cert
    /// rotation): the handles must travel with the link, or the new entry
    /// cannot close it and the old Arc takes the only means of doing so
    /// with it when it drops.
    pub fn take_tasks(&self) -> Vec<tokio::task::JoinHandle<()>> {
        std::mem::take(&mut *self.tasks.lock().unwrap())
    }

    /// Tear the link down for real.
    ///
    /// Aborting the reader and writer drops the socket halves, which closes
    /// the TCP connection, which makes the peer see EOF and drop its own
    /// entry. Anything that evicts a peer from the map must call this, or it
    /// leaves an orphan: a live socket owned by no map entry, still padding,
    /// keeping the remote convinced of a link this side has forgotten.
    pub fn close(&self) {
        for h in self.tasks.lock().unwrap().drain(..) {
            h.abort();
        }
    }
    /// Mark the peer as heard-from just now.
    pub fn touch(&self) {
        self.last_seen.store(crate::com::now_secs(), Ordering::Relaxed);
    }
    /// Seconds since we last received anything from this peer.
    pub fn idle_secs(&self, now: u64) -> u64 {
        now.saturating_sub(self.last_seen.load(Ordering::Relaxed))
    }
    pub async fn send_msg(&self, msg: &Message) -> Result<()> {
        // Serialize + fragment into fixed-size link cells (see
        // wire::LINK_CELL). The read side is wire::recv_session, which
        // reassembles symmetrically. All cells of this message are one
        // contiguous buffer so they can't interleave with another
        // message's cells on the connection writer.
        // Sealing (which assigns the nonce) happens in the writer task, not
        // here: sealing here and enqueueing after let two concurrent senders
        // put frames on the wire out of nonce order, and the peer dropped the
        // link with an authentication failure.
        self.sender.send(msg.clone()).await.map_err(|_| Error::Closed)
    }

    /// Best-effort send: drop the frame if this link's queue is full rather
    /// than parking the caller.
    ///
    /// `send_msg` awaits on a bounded (256) channel, and `dispatch` is awaited
    /// inline in the reader loop — so a broadcast that blocks on ONE congested
    /// link stalls the reader for a DIFFERENT peer. That peer's `last_seen`
    /// then stops advancing even though it is sending normally, and the reaper
    /// kills a perfectly healthy link at `STALE_PEER_SECS`. Observed as a node
    /// reporting `idle 3s`–`idle 5s` on 1 Hz padding links and reaping two
    /// peers every couple of minutes while those peers saw nothing wrong.
    ///
    /// Everything that fans out across peers — padding, keepalives, descriptor
    /// gossip — is replaceable and repeats on a timer. A stalled reader is not.
    /// Returns false if the frame was dropped or the link is closed.
    /// True once the writer task is gone — the link is unusable.
    pub fn is_closed(&self) -> bool { self.sender.is_closed() }

    pub fn try_send_msg(&self, msg: &Message) -> bool {
        self.sender.try_send(msg.clone()).is_ok()
    }

    /// Send a circuit cell, scheduled against this link's other circuits.
    ///
    /// Unlike `send_msg`, this doesn't go straight to the writer: it joins
    /// its circuit's queue and leaves when the scheduler picks it. A circuit
    /// that has been quiet goes ahead of one that has been flooding, so a
    /// page load doesn't wait behind a download's backlog.
    pub fn send_circuit_msg(&self, cid: u32, msg: Message) -> Result<()> {
        self.queues.push(cid, msg);
        Ok(())
    }
}

// ── Node ──────────────────────────────────────────────────────────────

/// HS-side pending rendezvous action. Queued by `handle_introduce2`
/// after successful decrypt + AUTH derivation; drained by
/// `hs_rendezvous_drainer` which builds the RP circuit and sends
/// RENDEZVOUS1 through it.
struct HsRendezvousIntent {
    rp_node_id: [u8; 32],
    cookie:     [u8; 20],
    server_y:   [u8; 32],
    auth:       [u8; crate::rendezvous::HS_AUTH_LEN],
    e2e_keys:   crate::rendezvous::E2EKeys,
}

/// Most introductions a service holds waiting for a rendezvous circuit.
pub(crate) const HS_PENDING_CAP: usize = 64;

/// Queue a pending rendezvous by the effort its client proved (prop 327):
/// highest effort first, arrival order among equals. When full, a request
/// only gets in by outbidding the cheapest one held. Returns whether it
/// was queued.
pub(crate) fn enqueue_by_effort<T>(
    q: &mut std::collections::VecDeque<(u32, T)>, effort: u32, item: T, cap: usize,
) -> bool {
    if q.len() >= cap {
        match q.back() {
            Some((low, _)) if effort > *low => { q.pop_back(); }
            _ => return false,
        }
    }
    let at = q.iter().position(|(e, _)| *e < effort).unwrap_or(q.len());
    q.insert(at, (effort, item));
    true
}

/// Result of resolving an HsDescriptor to a usable intro point.
/// For public services this trivially mirrors the descriptor's
/// public fields; for client-authorized services the contents
/// were decrypted from the descriptor's `ClientAuthBlock`.
#[derive(Debug, Clone)]
pub struct ResolvedIntro {
    pub intro_pub:  [u8; 32],
    pub intro_host: Option<String>,
    pub intro_port: Option<u16>,
    /// Node ID (32 bytes) of the intro-terminating relay (the HS node in
    /// the single-tier design). Zero if the descriptor didn't carry one
    /// (legacy), in which case `hs_fetch` cannot target the terminal hop
    /// precisely and returns an error.
    pub intro_node_id: [u8; 32],
    /// The service's PoW parameters from the descriptor, if any.
    pub pow: Option<crate::pow_effort::PowParams>,
}

/// The response an `hs_fetch` returns to its caller: the HTTP-ish
/// status, content type, and raw body bytes served by the hidden
/// service over the end-to-end rendezvous channel.
#[derive(Debug, Clone)]
pub struct HsFetchResponse {
    pub status:       u16,
    pub content_type: String,
    pub body:         Vec<u8>,
}

/// Parse the minimal `status\ncontent-type\n\n<body>` framing that
/// `serve_hs_request` produces. Returns `None` if the framing is
/// malformed (missing header lines or the blank-line separator).
fn parse_hs_response(bytes: &[u8]) -> Option<HsFetchResponse> {
    // Find the blank-line separator ("\n\n").
    let sep = bytes.windows(2).position(|w| w == b"\n\n")?;
    let header = std::str::from_utf8(&bytes[..sep]).ok()?;
    let body   = bytes[sep + 2..].to_vec();
    let mut lines = header.splitn(2, '\n');
    let status: u16 = lines.next()?.trim().parse().ok()?;
    let content_type = lines.next().unwrap_or("application/octet-stream").trim().to_string();
    Some(HsFetchResponse { status, content_type, body })
}

pub struct PhiNode {
    pub host:    String,
    pub port:    u16,
    pub cert:    RwLock<PhiCert>,
    pub keypair: StaticKeypair,
    pub pow:     AdmissionPoW,

    pub routing: RoutingTable,
    pub dht:     DhtStore,
    pub board:   MessageBoard,
    pub hs_mgr:  HsManager,
    pub store:   Arc<SiteStore>,

    peers:  ARwLock<HashMap<[u8; 32], Arc<PeerConn>>>,
    /// Clean circuits built ahead of demand. See `circuit_pool`.
    pool:   std::sync::Mutex<crate::circuit_pool::CircuitPool>,
    /// Operator family label, reported to the bandwidth scanner and thence
    /// into the consensus. Empty means unaffiliated. See `path_select`.
    family_key: std::sync::RwLock<Option<ed25519_dalek::SigningKey>>,
    /// Observed circuit build times, which set the build timeout. See
    /// `circuit_timing`.
    build_times: std::sync::Mutex<crate::circuit_timing::BuildTimes>,
    /// Per-guard circuit outcomes, to catch a guard steering us onto paths
    /// it controls. See `path_bias`.
    path_bias: std::sync::Mutex<crate::path_bias::PathBias>,
    /// Per-address circuit/connection limits. Off unless the operator turns
    /// it on. See `dos`.
    dos: std::sync::Mutex<crate::dos::DosGuard>,
    /// This node's Ed25519 identity key. The node id is a hash of its
    /// public half; links and relay descriptors are signed with it. See
    /// `identity`.
    identity: ed25519_dalek::SigningKey,
    /// Verified descriptors, by node id hex.
    descriptors: std::sync::RwLock<HashMap<String, crate::relay_desc::RelayDescriptor>>,
    /// The bounded set of guards this client is ever willing to use, and
    /// where it's persisted. See `guard_sample`.
    guard_sample: std::sync::RwLock<crate::guard_sample::SampledSet>,
    guard_sample_path: std::sync::RwLock<Option<std::path::PathBuf>>,
    guards: ARwLock<Vec<PeerInfo>>,

    /// Persistent guard tracking. Survives daemon restarts to prevent
    /// the first-hop rotation attack.
    pub guard_mgr: Arc<crate::guards::GuardManager>,

    /// Layer-2 vanguard set for HS-related circuits. Used as the
    /// second hop of any circuit built via `build_hs_circuit`. See
    /// `vanguards.rs` for the threat model. Persistent across daemon
    /// restarts.
    pub vanguards: Arc<crate::vanguards::Vanguards>,

    /// Operator-configured padding scheduler for HS-side circuits.
    /// `None` means use `NoPadding` (no traffic generated). Set via
    /// `set_hs_padding_scheduler` from daemon startup or runtime.
    /// Applies to circuits built via the HS rendezvous drain
    /// (`drain_hs_pending_rendezvous`); doesn't affect general
    /// `build_circuit` calls.
    pub hs_padding_scheduler: ARwLock<Option<Arc<dyn crate::padding::PaddingScheduler>>>,

    /// Per-node state machine for multi-hop circuits (CREATE/EXTEND2/RELAY).
    /// Shared across all peer connections so a RelayCircuit on one
    /// incoming conn can forward to a different outgoing conn.
    pub circuits: ARwLock<crate::circuit_mgr::CircuitManager>,

    /// HS-side pending rendezvous intents. Each entry is an
    /// INTRODUCE2 we've decrypted and ready to act on. A background
    /// task drains these, builds circuits to the named RPs, and sends
    /// RENDEZVOUS1. Queue is bounded to prevent OOM from a flood of
    /// introductions.
    hs_pending_rendezvous: ARwLock<std::collections::VecDeque<(u32, HsRendezvousIntent)>>,

    /// Client-side rendezvous completion waiters. Keyed by the RP
    /// origin-circuit id. When `hs_fetch` (or any caller) drives a
    /// rendezvous, it registers a oneshot here before sending
    /// INTRODUCE1, then awaits it. `handle_rendezvous2` fires the
    /// matching sender once it has either installed the e2e keys
    /// (`Ok`) or rejected a forged/failed RENDEZVOUS2 (`Err`). This is
    /// the bridge between the async handle-loop (which processes the
    /// inbound RENDEZVOUS2 cell) and the orchestration future that
    /// initiated the fetch — without it, `hs_fetch` has no way to know
    /// the handshake finished and would have to poll `e2e_keys`.
    rendezvous_waiters: ARwLock<HashMap<
        crate::circuit::CircuitId,
        tokio::sync::oneshot::Sender<Result<()>>,
    >>,

    /// The consensus this node last published a hidden service against.
    /// Service-side circuits (intro and rendezvous) are built from the
    /// cached signed consensus when there is one, else from this.
    pub(crate) hs_consensus: ARwLock<Option<crate::directory::ConsensusDocument>>,

    /// Service-side waiters for INTRO_ESTABLISHED, keyed by the intro
    /// circuit. Publishing waits on this so a descriptor never names an
    /// intro relay that hasn't agreed to forward for us.
    intro_waiters: ARwLock<HashMap<
        crate::circuit::CircuitId,
        tokio::sync::oneshot::Sender<()>,
    >>,

    /// Client-side waiters for active HS descriptor lookups, keyed by the
    /// lookup req_id. `lookup_hs_descriptor` registers one, broadcasts an
    /// HsLookup to peers, and awaits the first HsFound that carries a
    /// descriptor. Needed because `get_hs` is a purely local cache read —
    /// descriptors are only stored on the node that published them, so a
    /// client must ask the network before it can rendezvous.
    hs_lookup_waiters: ARwLock<HashMap<
        String,
        tokio::sync::oneshot::Sender<Option<crate::wire::SealedHsDescriptor>>,
    >>,

    /// Client-side collectors for end-to-end HS responses. Keyed by the
    /// RP origin CircuitId. After `hs_fetch` sends its request over the
    /// e2e channel it registers an mpsc sender here; the origin
    /// dispatch pushes each inbound e2e DATA chunk into it and signals
    /// end-of-response by dropping the sender (on END) so the collector
    /// sees the channel close. Separate from the stream mux because e2e
    /// HS responses aren't tied to an exit TCP stream.
    hs_response_collectors: ARwLock<HashMap<
        crate::circuit::CircuitId,
        tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    >>,

    /// Live hidden-service streams (both roles), keyed by the rendezvous
    /// circuit carrying them. Inbound e2e DATA on such a circuit is
    /// delivered here instead of to a fetch collector. See `hs_stream`.
    hs_streams: ARwLock<HashMap<
        crate::circuit::CircuitId,
        hs_stream::HsStreamEntry,
    >>,

    /// Hidden-service side: acceptors for streams, by virtual port.
    hs_stream_listeners: ARwLock<HashMap<
        u16,
        tokio::sync::mpsc::UnboundedSender<hs_stream::HsStream>,
    >>,


    /// Persistent replay cache for gossip messages (DHT stores, HS
    /// descriptors, board posts). Entries have a TTL so the cache
    /// stays bounded across long-running nodes.
    pub replay_cache: Arc<crate::replay::ReplayCache>,

    // HsRegister receive-path instrumentation. Counts, since startup, how many
    // inbound HS descriptors reached each decision point. Diagnoses the case
    // where an origin is linked to a responsible node yet that node's dht_keys
    // stays 0: distinguishes "descriptor never arrived" (rx stays 0) from
    // "arrived but failed signature/blinding verification" (verify_failed) from
    // "arrived, verified, dropped as replay" (replay_rejected) from "stored"
    // (stored). Read via the hs_rxstats control command.
    pub hs_rx:            AtomicU64,
    pub hs_rx_verify_fail: AtomicU64,
    pub hs_rx_replay:     AtomicU64,
    pub hs_rx_stored:     AtomicU64,
    /// Descriptor uploads arriving at us as a directory, by circuit,
    /// reassembled per (previous peer, circuit).
    hsdir_uploads: std::sync::Mutex<HashMap<([u8; 32], crate::circuit::CircuitId), Vec<u8>>>,
    /// Our directory circuits awaiting a reply: buffer and waiter.
    hsdir_waiters: std::sync::Mutex<HashMap<crate::circuit::CircuitId,
        (Vec<u8>, tokio::sync::oneshot::Sender<Vec<u8>>)>>,
    /// Publishes and lookups that went over our own links because there
    /// was no consensus to build circuits from.
    pub hsdir_direct:     AtomicU64,
    /// Effort proven by the last INTRODUCE2 this node's services received.
    pub hs_last_intro_effort: std::sync::atomic::AtomicU32,

    /// Exit-side TCP write halves, keyed by (circ_id, stream_id). When
    /// we accept a BEGIN from a client and open a TCP connection, the
    /// write half goes here so subsequent DATA cells can be pumped
    /// into the socket. Read half is owned by a spawned task.
    exit_writers: ARwLock<HashMap<
        (crate::circuit::CircuitId, u16),
        Arc<Mutex<tokio::io::WriteHalf<tokio::net::TcpStream>>>
    >>,

    /// Exit policy: rules for which destinations this node will
    /// open TCP connections to when acting as an exit. Default
    /// blocks private ranges, loopback, and common abuse ports.
    /// Wrapped in RwLock so operators (and integration tests) can
    /// adjust the policy at runtime without restarting.
    pub exit_policy: RwLock<crate::exit_policy::ExitPolicy>,
    /// This node's TLS certificate and dialling config: every link runs
    /// inside TLS, as Tor's do.
    pub(crate) link_tls: crate::link_tls::LinkTls,
    /// Exit circuits kept per stream-isolation key.
    pub(crate) exit_circuits: exit_stream::ExitCircuits,
    /// Clients waiting on RELAY_RESOLVED, by circuit and stream id.
    pub(crate) resolve_waiters: exit_stream::ResolveWaiters,

    pub high_security: bool,

    /// Triggered by `shutdown()`. Background loops observe this via
    /// `shutdown.notified()` and exit cleanly. The accept loop in
    /// `run()` selects on this too, so a shutdown signal causes
    /// `run()` to return `Ok(())` rather than hang forever.
    ///
    /// Using `Notify` (not `oneshot`) so multiple tasks can observe
    /// the same signal — notify_waiters wakes all current waiters.
    shutdown: Arc<tokio::sync::Notify>,

    /// Set once the node has started shutting down. Background tasks
    /// check this on each loop iteration to avoid racing past the
    /// shutdown signal. Without this flag, a task that's mid-sleep
    /// when `shutdown()` is called could wake up and do one more
    /// iteration before seeing the Notify.
    shutdown_flag: Arc<std::sync::atomic::AtomicBool>,
    /// Number of link read-tasks currently alive. See `LinkCountGuard`.
    pub(super) link_count: Arc<std::sync::atomic::AtomicUsize>,

    /// Pluggable transport for peer-to-peer connections. Default
    /// is `PlainTcp`. Operators in censored regions can swap in a
    /// `SubprocessTransport` wrapping obfs4proxy/meek-client/snowflake-client
    /// to disguise ΦNET traffic.
    ///
    /// **Currently used for outbound `connect()` only.** The accept
    /// loop in `run()` still binds a raw TCP listener — relays accept
    /// connections from many transports, and which one a peer dialed
    /// in on isn't visible here (the obfs is on the wire below us).
    /// Replacing the listener with `transport.listen()` is a
    /// straightforward extension when needed.
    /// connections from many transports, and which one a peer dialed
    /// in on isn't visible here (the obfs is on the wire below us).
    /// Replacing the listener with `transport.listen()` is a
    /// straightforward extension when needed.
    pub transport: Arc<dyn crate::transport::Transport>,

    /// Client-only mode: this node consumes the network but doesn't
    /// participate as a relay. In this mode the accept loop in
    /// `run()` doesn't bind a listener at all, so no one can dial
    /// in. Outbound circuit-build still works.
    ///
    /// Default: false (participate as a relay).
    pub client_only: std::sync::atomic::AtomicBool,
    /// Isolated test network: with no signed consensus, build circuits from
    /// an unsigned stand-in made of the connected peers. Off by default and
    /// never set alongside trusted authorities; see `circuit_consensus`.
    pub unsigned_testnet: std::sync::atomic::AtomicBool,

    /// Trusted directory-authority Ed25519 public keys. Used by
    /// `verify_consensus` to decide which signatures count toward
    /// the threshold. Empty by default (operator must populate
    /// either via daemon flags or by loading from a trust file).
    pub trusted_authorities: tokio::sync::RwLock<Vec<[u8; 32]>>,

    /// Most recently fetched-and-verified consensus document. Set
    /// by `consensus_fetch_loop` (or a manual `consensus_load`
    /// control command). Path selection consults this for
    /// authoritative bandwidth weights and flag info.
    pub cached_consensus: tokio::sync::RwLock<Option<crate::directory::ConsensusDocument>>,
    /// End-to-end "com" message store (received + sent), grouped into
    /// per-peer conversation threads.
    pub com_inbox: ARwLock<crate::com::Inbox>,
    /// Store-and-forward mailbox: sealed envelopes this node holds on
    /// behalf of (possibly offline) recipients until they pull them.
    pub com_mailbox: ARwLock<crate::com::Mailbox>,
    /// Learned com contacts: node id → static X25519 key. Populated from
    /// authenticated peers and from senders of opened messages, so we
    /// can seal a reply to someone even after they go offline.
    pub com_contacts: ARwLock<std::collections::HashMap<[u8; 32], [u8; 32]>>,
    /// Groups and channels we're a member of, keyed by group id.
    pub com_groups: ARwLock<std::collections::HashMap<[u8; 16], crate::com::Group>>,
}

impl PhiNode {
    pub fn new(host: &str, port: u16, cert: PhiCert, store: Arc<SiteStore>) -> Arc<Self> {
        Self::new_with_keypair(host, port, cert, store, StaticKeypair::generate())
    }

    /// Build a node with persisted static and identity keys. Relays must
    /// use this: the identity key *is* the node id, and the consensus lists
    /// both it and the static key.
    pub fn new_with_identity(
        host: &str, port: u16, cert: PhiCert, store: Arc<SiteStore>,
        keypair: StaticKeypair, identity: ed25519_dalek::SigningKey,
    ) -> Arc<Self> {
        Self::build(host, port, cert, store, keypair, identity)
    }

    /// Build a node with a caller-supplied static keypair. Relays must pass
    /// a *persisted* key: the consensus publishes this key as the relay's
    /// `B`, so regenerating it on restart invalidates the published entry
    /// and every client CREATE fails the ntor handshake.
    pub fn new_with_keypair(
        host: &str, port: u16, cert: PhiCert, store: Arc<SiteStore>,
        keypair: StaticKeypair,
    ) -> Arc<Self> {
        let identity = ed25519_dalek::SigningKey::generate(&mut OsRng);
        Self::build(host, port, cert, store, keypair, identity)
    }

    fn build(
        host: &str, port: u16, cert: PhiCert, store: Arc<SiteStore>,
        keypair: StaticKeypair, identity: ed25519_dalek::SigningKey,
    ) -> Arc<Self> {
        let identity_pub = identity.verifying_key().to_bytes();
        let node_id = crate::identity::node_id(&identity_pub);
        let pow     = solve_admission(&cert, &identity_pub).expect("admission PoW failed");
        Arc::new(PhiNode {
            host:    host.to_string(),
            port,
            cert:    RwLock::new(cert),
            keypair,
            pow,
            routing: RoutingTable::new(node_id),
            dht:     DhtStore::new(),
            board:   {
                let dir = dirs::home_dir()
                    .unwrap_or_else(|| std::path::PathBuf::from("."))
                    .join(".phinet");
                let path = dir.join("board.log");
                MessageBoard::open(path).unwrap_or_else(|e| {
                    warn!("board: persistence disabled: {}", e);
                    MessageBoard::new()
                })
            },
            hs_mgr:  HsManager::new(store.clone()),
            store,
            peers:         ARwLock::new(HashMap::new()),
            pool:          std::sync::Mutex::new(crate::circuit_pool::CircuitPool::new()),
            family_key:    std::sync::RwLock::new(None),
            build_times:   std::sync::Mutex::new(crate::circuit_timing::BuildTimes::new()),
            path_bias:     std::sync::Mutex::new(crate::path_bias::PathBias::new()),
            dos:           std::sync::Mutex::new(crate::dos::DosGuard::new()),
            identity,
            descriptors:   std::sync::RwLock::new(HashMap::new()),
            guard_sample:  std::sync::RwLock::new(crate::guard_sample::SampledSet::new()),
            guard_sample_path: std::sync::RwLock::new(None),
            guards:        ARwLock::new(Vec::new()),
            guard_mgr: {
                let dir = node_state_dir();
                let path = dir.join("guards.json");
                Arc::new(crate::guards::GuardManager::open(path).unwrap_or_else(|e| {
                    warn!("guards: persistence disabled: {}", e);
                    crate::guards::GuardManager::open(
                        std::path::PathBuf::from("/tmp/phinet_guards.json")
                    ).unwrap()
                }))
            },
            vanguards: {
                let dir = node_state_dir();
                let path = dir.join("vanguards.json");
                Arc::new(crate::vanguards::Vanguards::open(path).unwrap_or_else(|e| {
                    warn!("vanguards: persistence disabled: {}", e);
                    crate::vanguards::Vanguards::open(
                        std::path::PathBuf::from("/tmp/phinet_vanguards.json")
                    ).unwrap()
                }))
            },
            hs_padding_scheduler: ARwLock::new(None),
            circuits:      ARwLock::new(crate::circuit_mgr::CircuitManager::new()),
            hs_pending_rendezvous: ARwLock::new(std::collections::VecDeque::new()),
            rendezvous_waiters:    ARwLock::new(HashMap::new()),
            intro_waiters:         ARwLock::new(HashMap::new()),
            hs_consensus:          ARwLock::new(None),
            hs_lookup_waiters:     ARwLock::new(HashMap::new()),
            hs_response_collectors: ARwLock::new(HashMap::new()),
            hs_streams:            ARwLock::new(HashMap::new()),
            hs_stream_listeners:   ARwLock::new(HashMap::new()),
            hs_rx:             AtomicU64::new(0),
            hs_rx_verify_fail: AtomicU64::new(0),
            hs_rx_replay:      AtomicU64::new(0),
            hs_rx_stored:      AtomicU64::new(0),
            hsdir_uploads:     std::sync::Mutex::new(HashMap::new()),
            hsdir_waiters:     std::sync::Mutex::new(HashMap::new()),
            hsdir_direct:      AtomicU64::new(0),
            hs_last_intro_effort: std::sync::atomic::AtomicU32::new(0),
            replay_cache: {
                let dir = dirs::home_dir()
                    .unwrap_or_else(|| std::path::PathBuf::from("."))
                    .join(".phinet");
                let path = dir.join("replay.log");
                // 24-hour TTL: long enough that legitimate delayed
                // messages still dedupe, short enough that the cache
                // doesn't grow unbounded.
                Arc::new(crate::replay::ReplayCache::open(path, 24 * 3600).unwrap_or_else(|e| {
                    warn!("replay: persistence disabled: {}", e);
                    crate::replay::ReplayCache::open(
                        std::path::PathBuf::from("/tmp/phinet_replay.log"),
                        24 * 3600,
                    ).unwrap()
                }))
            },
            exit_writers:  ARwLock::new(HashMap::new()),
            exit_policy:   RwLock::new(crate::exit_policy::ExitPolicy::default()),
            exit_circuits: Default::default(),
            link_tls: crate::link_tls::LinkTls::new().expect("link TLS certificate"),
            resolve_waiters: Default::default(),
            high_security: false,
            shutdown:      Arc::new(tokio::sync::Notify::new()),
            shutdown_flag: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            link_count:    Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            transport: Arc::new(crate::transport::PlainTcp),
            client_only:         std::sync::atomic::AtomicBool::new(false),
            unsigned_testnet:    std::sync::atomic::AtomicBool::new(false),
            trusted_authorities: tokio::sync::RwLock::new(Vec::new()),
            cached_consensus:    tokio::sync::RwLock::new(None),
            com_inbox:           ARwLock::new(crate::com::Inbox::new()),
            com_mailbox:         ARwLock::new(crate::com::Mailbox::new(24 * 3600)),
            com_contacts:        ARwLock::new(std::collections::HashMap::new()),
            com_groups:          ARwLock::new(std::collections::HashMap::new()),
        })
    }

    pub fn node_id(&self) -> [u8; 32]  {
        crate::identity::node_id(&self.identity_pub())
    }
    /// This node's Ed25519 identity public key.
    pub fn identity_pub(&self) -> [u8; 32] { self.identity.verifying_key().to_bytes() }
    pub fn node_id_hex(&self) -> String { hex::encode(self.node_id()) }

    /// Current depth of the HS-side pending-rendezvous queue. Used by
    /// integration tests to confirm INTRODUCE2 decryption and intent
    /// enqueueing succeeded.
    pub async fn hs_rendezvous_pending_len(&self) -> usize {
        self.hs_pending_rendezvous.read().await.len()
    }

    /// Current public x25519 static key for this node. Needed by
    /// rendezvous clients that are told about us via a descriptor.
    pub fn static_pub(&self) -> [u8; 32] {
        self.keypair.public_bytes()
    }

    /// Snapshot of currently-connected peers' PeerInfo. Used primarily
    /// for diagnostics, CLI status output, and integration tests.
    pub async fn peers_snapshot(&self) -> Vec<crate::dht::PeerInfo> {
        self.peers.read().await.values()
            .map(|p| p.info.clone())
            .collect()
    }

}

// ── Implementation modules ────────────────────────────────────────────
//
// `PhiNode`'s methods were one 5,600-line `impl` block in a single 7,000-line
// file holding the peer table, DHT, circuits, hidden services, com and every
// maintenance loop at once. Almost every hard bug in this code has been an
// interaction *between* those concerns — a lock taken in one while another held
// it, two subsystems disagreeing about the same state — and a single file gives
// you no boundary at which to notice.
//
// Rust allows inherent `impl` blocks for a type in any module of the defining
// crate, and a child module can see its parent's private fields, so this is a
// pure regrouping: no visibility changes, no API changes, the same methods on
// the same type. Split along the lines Tor uses (link layer, circuits,
// directory, hidden services, maintenance) so the seams sit where the
// subsystems actually meet.

/// Where a node keeps its guard and vanguard state: `~/.phinet`.
///
/// Test builds give every node its own temporary directory instead, so
/// tests running in parallel cannot overwrite each other's guard sets, and
/// `cargo test` on a relay never touches that relay's real guard file.
#[cfg(not(test))]
fn node_state_dir() -> std::path::PathBuf {
    dirs::home_dir().unwrap_or_else(|| std::path::PathBuf::from(".")).join(".phinet")
}

#[cfg(test)]
fn node_state_dir() -> std::path::PathBuf {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("phinet-test-{}-{n}", std::process::id()));
    let _ = std::fs::create_dir_all(&d);
    d
}

mod link;      // listener, handshake, connect, peer registration, dispatch
mod com;       // end-to-end messaging and groups
mod circuit;   // onion, circuit cells, rendezvous plumbing, exit streams
mod dht;       // DHT lookups, HS descriptor lookup, board
mod api;       // public node API and circuit-building API
mod hs;        // hidden-service / rendezvous API
pub mod hs_stream; // long-lived bidirectional streams to hidden services
pub mod exit_stream; // streams to the internet through exit relays
mod hsdir_circ;  // descriptor publish and fetch through circuits
mod maint;     // background maintenance loops


fn rand_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    OsRng.fill_bytes(&mut v);
    v
}



// ── Tests ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod descriptor_tests {
    use super::*;
    use crate::cert::{PhiCert, CertBits};
    use crate::hidden_service::HiddenService;
    use crate::hs_identity::{current_epoch, sign_descriptor};
    use x25519_dalek::{StaticSecret, PublicKey as XPub};

    #[test]
    fn resolve_public_descriptor_returns_plaintext_intro() {
        let cert = PhiCert::generate(CertBits::B256).unwrap();
        let hs = HiddenService::new(&cert, "svc-pub");
        let unsigned = hs.descriptor(Some("intro.host"), Some(7700));
        let signed = sign_descriptor(&hs.identity, unsigned, current_epoch());

        // No client secrets needed for a public descriptor
        let resolved = PhiNode::resolve_hs_descriptor(&signed, &[])
            .expect("resolve should succeed")
            .expect("public descriptor should resolve");
        assert_eq!(resolved.intro_host.as_deref(), Some("intro.host"));
        assert_eq!(resolved.intro_port, Some(7700));
        // intro_pub should match the HS's intro key
        let expected: [u8; 32] = *hs.intro_pub.as_bytes();
        assert_eq!(resolved.intro_pub, expected);
    }

    #[test]
    fn resolve_authed_descriptor_with_correct_secret() {
        let cert = PhiCert::generate(CertBits::B256).unwrap();
        let hs = HiddenService::new(&cert, "svc-priv");

        let alice_sec = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let alice_pub = *XPub::from(&alice_sec).as_bytes();

        let unsigned = hs.descriptor_with_client_auth(
            Some("intro.host"), Some(8800),
            &[alice_pub],
        ).expect("build authed");
        let signed = sign_descriptor(&hs.identity, unsigned, current_epoch());

        let resolved = PhiNode::resolve_hs_descriptor(&signed, &[alice_sec])
            .expect("resolve")
            .expect("alice should be authorized");
        assert_eq!(resolved.intro_host.as_deref(), Some("intro.host"));
        assert_eq!(resolved.intro_port, Some(8800));
        let expected: [u8; 32] = *hs.intro_pub.as_bytes();
        assert_eq!(resolved.intro_pub, expected);
    }

    /// An intro point at a relay survives client-auth encryption: an
    /// authorized client recovers the relay's node id, and nothing about
    /// the intro point is left in the clear.
    #[test]
    fn authed_descriptor_for_intro_relay_hides_and_carries_relay() {
        let cert = PhiCert::generate(CertBits::B256).unwrap();
        let hs = HiddenService::new(&cert, "svc-priv-relay");
        let alice_sec = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let alice_pub = *XPub::from(&alice_sec).as_bytes();
        let ip = crate::hidden_service::IntroPoint {
            cid: crate::circuit::CircuitId(7), node_id: [0x5a; 32],
            host: "relay.example".into(), port: 9001,
        };
        let unsigned = hs.descriptor_for_intro(&ip, &[alice_pub]).expect("build");
        assert!(unsigned.intro_pub.is_empty() && unsigned.intro_node_id.is_empty()
                && unsigned.intro_host.is_none() && unsigned.intro_port.is_none());
        let signed = sign_descriptor(&hs.identity, unsigned, current_epoch());
        let r = PhiNode::resolve_hs_descriptor(&signed, &[alice_sec])
            .expect("resolve").expect("alice is authorized");
        assert_eq!(r.intro_node_id, [0x5a; 32]);
        assert_eq!(r.intro_host.as_deref(), Some("relay.example"));
        assert_eq!(r.intro_port, Some(9001));
        assert_eq!(r.intro_pub, *hs.intro_pub.as_bytes());
    }

    #[test]
    fn resolve_authed_descriptor_unauthorized_client() {
        let cert = PhiCert::generate(CertBits::B256).unwrap();
        let hs = HiddenService::new(&cert, "svc-priv");

        let alice_sec = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let alice_pub = *XPub::from(&alice_sec).as_bytes();
        let eve_sec = StaticSecret::random_from_rng(rand::rngs::OsRng);

        let unsigned = hs.descriptor_with_client_auth(
            Some("intro.host"), Some(8800),
            &[alice_pub],   // only alice authorized
        ).unwrap();
        let signed = sign_descriptor(&hs.identity, unsigned, current_epoch());

        // Eve tries her own secret — must get None (not error)
        let r = PhiNode::resolve_hs_descriptor(&signed, &[eve_sec])
            .expect("resolve should not error on unauthorized");
        assert!(r.is_none(),
            "unauthorized client should get None, not an error");
    }

    #[test]
    fn resolve_authed_descriptor_tries_multiple_secrets() {
        // Caller might have several authorized-client identities (e.g.
        // for different hidden services). resolve_hs_descriptor tries
        // each in turn; only one needs to match.
        let cert = PhiCert::generate(CertBits::B256).unwrap();
        let hs = HiddenService::new(&cert, "svc-priv");

        // Three secrets — only the third is authorized
        let unrelated_a = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let unrelated_b = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let alice_sec = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let alice_pub = *XPub::from(&alice_sec).as_bytes();

        let unsigned = hs.descriptor_with_client_auth(
            Some("intro.host"), Some(8800),
            &[alice_pub],
        ).unwrap();
        let signed = sign_descriptor(&hs.identity, unsigned, current_epoch());

        let resolved = PhiNode::resolve_hs_descriptor(
            &signed, &[unrelated_a, unrelated_b, alice_sec],
        ).expect("resolve").expect("alice authorized");
        // Successfully recovered intro_pub
        assert_eq!(resolved.intro_pub, *hs.intro_pub.as_bytes());
    }

    #[test]
    fn resolve_rejects_unsigned_descriptor() {
        // Resolve must verify signature first regardless of auth model.
        // A descriptor with no signature must be rejected.
        let cert = PhiCert::generate(CertBits::B256).unwrap();
        let hs = HiddenService::new(&cert, "svc");
        let unsigned = hs.descriptor(Some("h"), Some(1));
        // Don't sign it — sig field stays empty

        let r = PhiNode::resolve_hs_descriptor(&unsigned, &[]);
        assert!(r.is_err(),
            "unsigned descriptor must fail signature check");
    }

    #[test]
    fn resolve_rejects_tampered_descriptor() {
        let cert = PhiCert::generate(CertBits::B256).unwrap();
        let hs = HiddenService::new(&cert, "svc");
        let unsigned = hs.descriptor(Some("h"), Some(1));
        let mut signed = sign_descriptor(&hs.identity, unsigned, current_epoch());

        // Tamper: change intro_host. Sig was over original.
        signed.intro_host = Some("attacker.example".into());

        let r = PhiNode::resolve_hs_descriptor(&signed, &[]);
        assert!(r.is_err(),
            "tampered descriptor must fail signature");
    }
}

#[cfg(test)]
mod handshake_tests {
    use super::*;
    use crate::cert::{CertBits, PhiCert};
    use crate::store::SiteStore;
    use std::sync::Arc;


    fn node(port: u16) -> Arc<PhiNode> {
        let cert = PhiCert::generate(CertBits::B256).expect("gen cert");
        PhiNode::new("127.0.0.1", port, cert, Arc::new(SiteStore::new_test()))
    }

    /// Two real nodes complete the ephemeral-DH-then-encrypted-cert
    /// handshake over a loopback TCP connection and register each other
    /// as peers. Registration only happens after each side successfully
    /// decrypts the other's encrypted HANDSHAKE / HANDSHAKE_ACK, so this
    /// passing proves the cert exchange is carried (and correctly
    /// round-tripped) under the session key rather than in the clear.
    #[tokio::test]
    async fn encrypted_handshake_two_nodes_register_each_other() {
        let a = node(7001);
        let b = node(7002);
        let a_id = a.node_id();
        let b_id = b.node_id();
        assert_ne!(a_id, b_id);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let baddr = listener.local_addr().unwrap();

        let b_srv = Arc::clone(&b);
        let accept = tokio::spawn(async move {
            let (stream, addr) = listener.accept().await.unwrap();
            b_srv.handle_incoming(stream, addr).await
        });

        Arc::clone(&a)
            .connect(&baddr.ip().to_string(), baddr.port())
            .await
            .expect("initiator handshake should succeed");
        accept.await.unwrap().expect("responder handshake should succeed");

        // Let the spawned reader/writer tasks settle.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        assert!(a.peers.read().await.contains_key(&b_id),
            "initiator should have registered the responder");
        assert!(b.peers.read().await.contains_key(&a_id),
            "responder should have registered the initiator");
    }

    /// End-to-end: A connects to B, then sends B an encrypted com
    /// message. B's inbox should contain the decrypted body attributed
    /// to A, and A's own outgoing thread should mirror it.
    #[tokio::test]
    async fn com_message_delivers_over_phinet_link() {
        let a = node(7011);
        let b = node(7012);
        let a_id = a.node_id();
        let b_id = b.node_id();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let baddr = listener.local_addr().unwrap();
        let b_srv = Arc::clone(&b);
        let accept = tokio::spawn(async move {
            let (stream, addr) = listener.accept().await.unwrap();
            b_srv.handle_incoming(stream, addr).await
        });
        Arc::clone(&a).connect(&baddr.ip().to_string(), baddr.port()).await.unwrap();
        accept.await.unwrap().unwrap();

        // A → B.
        Arc::clone(&a).com_send_to(b_id, "hello over phinet").await
            .expect("send should succeed");

        // Wait for B's reader task to dispatch + store.
        let mut got = None;
        for _ in 0..40 {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            let conv = b.com_conversation(&a_id).await;
            if let Some(m) = conv.first() { got = Some(m.clone()); break; }
        }
        let (outgoing, _ts, body, _mid) = got.expect("B should have received the message");
        assert!(!outgoing, "B's copy is incoming");
        assert_eq!(body, "hello over phinet");

        // A's own thread mirrors the sent message.
        let a_conv = a.com_conversation(&b_id).await;
        assert_eq!(a_conv.len(), 1);
        assert!(a_conv[0].0, "A's copy is outgoing");
        assert_eq!(a_conv[0].2, "hello over phinet");
    }

    /// Connect `a` (initiator) to `b` (responder) over loopback and
    /// return once both have registered each other.
    async fn link(a: &Arc<PhiNode>, b: &Arc<PhiNode>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let baddr = listener.local_addr().unwrap();
        let b_srv = Arc::clone(b);
        let accept = tokio::spawn(async move {
            let (s, addr) = listener.accept().await.unwrap();
            b_srv.handle_incoming(s, addr).await
        });
        Arc::clone(a).connect(&baddr.ip().to_string(), baddr.port()).await.unwrap();
        accept.await.unwrap().unwrap();
    }

    /// Offline delivery: A sends to B while B is offline. A relay R holds
    /// the sealed mail; when B connects to R and pulls, it arrives.
    #[tokio::test]
    async fn com_offline_delivery_via_mailbox() {
        let a = node(7021); // sender
        let r = node(7022); // relay / mailbox
        let b = node(7023); // recipient, initially offline
        let a_id  = a.node_id();
        let b_id  = b.node_id();
        let b_pub = b.static_pub();

        // A ↔ R only. B is not connected to anything yet.
        link(&a, &r).await;

        // A sends to (offline) B; the ComStore gossip lands in R's mailbox.
        Arc::clone(&a).com_send(b_id, b_pub, "offline hi").await.unwrap();

        let mut held = 0;
        for _ in 0..60 {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            held = r.com_mailbox.read().await.len();
            if held > 0 { break; }
        }
        assert!(held >= 1, "relay should hold mail for offline B");

        // B comes online, connects to R, and pulls its mail.
        link(&b, &r).await;
        Arc::clone(&b).com_pull().await;

        let mut got = None;
        for _ in 0..60 {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            let conv = b.com_conversation(&a_id).await;
            if let Some(m) = conv.first() { got = Some(m.clone()); break; }
        }
        let (outgoing, _ts, body, _mid) = got.expect("B should receive offline mail");
        assert!(!outgoing, "B's copy is incoming");
        assert_eq!(body, "offline hi");
    }

    /// Groups: A creates a group, invites B (key delivered inside a
    /// sealed 1:1 invite), then posts to the group; B — now a member —
    /// receives and decrypts the group message.
    #[tokio::test]
    async fn com_group_message_reaches_invited_member() {
        let a = node(7031);
        let b = node(7032);
        let b_id = b.node_id();
        link(&a, &b).await;
        // A learns B's key from the link (contacts), so it can invite.

        let g = Arc::clone(&a).com_create_group("crew", false).await;
        let gid = g.group_id;
        let thread = PhiNode::group_thread_id(&gid);

        Arc::clone(&a).com_invite_to_group(gid, b_id).await
            .expect("invite should send");

        // Wait for B to join the group (invite arrives via gossip).
        let mut joined = false;
        for _ in 0..60 {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            if b.com_groups.read().await.contains_key(&gid) { joined = true; break; }
        }
        assert!(joined, "B should have joined the group from the invite");

        // A posts to the group.
        Arc::clone(&a).com_send_group(gid, "hello crew").await.unwrap();

        // B receives + decrypts it in the group thread.
        let mut got = None;
        for _ in 0..60 {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            let conv = b.com_conversation(&thread).await;
            if let Some(m) = conv.first() { got = Some(m.clone()); break; }
        }
        let (_out, _ts, body, _mid) = got.expect("B should receive the group message");
        assert_eq!(body, "hello crew");
    }

    /// Circuit-injected (sender-anonymous) delivery: A builds a circuit
    /// to B and injects a sealed envelope for C at the exit. We drive the
    /// circuit path directly (not the gossip fallback) to prove the exit
    /// injects it into store-and-forward.
    #[tokio::test]
    async fn com_circuit_injection_reaches_exit() {
        use crate::circuit::RelayCommand;
        let a = node(7041); // origin
        let b = node(7042); // relay / exit
        let c = node(7043); // recipient (only its key is needed here)
        let c_pub = c.static_pub();
        link(&a, &b).await;

        let ts    = crate::com::now_secs();
        let epoch = crate::com::current_epoch();
        let env = crate::com::seal(&a.keypair.secret, a.node_id(), a.static_pub(),
                                   c_pub, epoch, ts, b"anon hi");
        let compact = env.to_compact().expect("compact");
        assert!(compact.len() <= crate::circuit::RELAY_DATA_MAX);

        // Build a real 1-hop circuit A→B and inject over it.
        let path = a.com_circuit_path(1).await;
        assert_eq!(path.len(), 1, "A should have exactly B as a peer");
        let cid = Arc::clone(&a).build_circuit(path).await.expect("circuit build");
        a.send_origin_relay(cid, RelayCommand::ComInject, compact).await
            .expect("circuit inject");

        // The exit (B) should have injected the envelope into its mailbox
        // under C's blinded address — proving delivery entered the network
        // at B, not from A's own link as a ComStore.
        let addr = crate::com::blinded_addr(&c_pub, epoch);
        let mut held = 0;
        for _ in 0..80 {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            held = b.com_mailbox.read().await.peek(&addr).len();
            if held > 0 { break; }
        }
        assert!(held >= 1, "exit should have injected the envelope into its mailbox");
    }

    /// Many tasks sending on one circuit at once: every cell still reaches
    /// the exit in the order it was encrypted, so nothing is lost. Each hop's
    /// cipher advances per cell, so one swapped pair would garble the rest.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_senders_on_one_circuit_stay_in_order() {
        let a = node(7995);
        let b = node(7996);
        *b.exit_policy.write().unwrap() = crate::exit_policy::ExitPolicy::permissive();
        link(&a, &b).await;
        const TASKS: usize = 16;
        const EACH: usize = 20 * 496;
        let (port, server) = sink_then_source(TASKS * EACH, 0).await;
        let path = a.com_circuit_path(1).await;
        let cid = Arc::clone(&a).build_circuit(path).await.unwrap();
        let s = a.open_exit_stream(cid, &format!("127.0.0.3:{port}")).await.unwrap();
        let (_r, w) = s.split();
        let tasks: Vec<_> = (0..TASKS).map(|_| {
            let w = w.clone();
            tokio::spawn(async move { w.send(&vec![1u8; EACH]).await.unwrap() })
        }).collect();
        for t in tasks { t.await.unwrap(); }
        let got = tokio::time::timeout(Duration::from_secs(30), server).await
            .expect("the exit stopped receiving").unwrap();
        assert_eq!(got, TASKS * EACH, "cells were lost on the way");
    }

    /// A node dialling a peer opens with a TLS ClientHello, and a node
    /// accepting a link says nothing in the clear before it: no protocol
    /// banner for a censor to match.
    #[tokio::test]
    async fn links_are_tls_from_the_first_byte() {
        use tokio::io::AsyncReadExt;
        let a = node(7990);
        let tap = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tap.local_addr().unwrap().port();
        let dial = tokio::spawn({
            let a = Arc::clone(&a);
            async move { let _ = a.connect("127.0.0.1", port).await; }
        });
        let (mut s, _) = tap.accept().await.unwrap();
        let mut first = [0u8; 3];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut first)).await
            .expect("the dialler sent nothing").unwrap();
        assert_eq!(first[..2], [0x16, 0x03], "a TLS handshake record");
        dial.abort();

        let b = node(7991);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let srv = tokio::spawn({
            let b = Arc::clone(&b);
            async move { let (s, peer) = l.accept().await.unwrap(); let _ = b.handle_incoming(s, peer).await; }
        });
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 1];
        let got = tokio::time::timeout(Duration::from_millis(1500), c.read(&mut buf)).await;
        assert!(got.is_err(), "the accepting side spoke before any ClientHello");
        srv.abort();
    }

    /// A TCP service at 127.0.0.3 (not the relays' own 127.0.0.1) that
    /// takes `up` bytes, then sends `down` bytes and closes.
    async fn sink_then_source(up: usize, down: usize) -> (u16, tokio::task::JoinHandle<usize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.3:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let h = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut got = 0usize;
            let mut buf = vec![0u8; 16 * 1024];
            while got < up {
                match s.read(&mut buf).await { Ok(0) | Err(_) => break, Ok(n) => got += n }
            }
            let data: Vec<u8> = (0..down).map(|i| (i % 251) as u8).collect();
            let _ = s.write_all(&data).await;
            let _ = s.shutdown().await;
            got
        });
        (port, h)
    }

    async fn read_all(r: &mut exit_stream::ExitStreamReader, want: usize) -> Vec<u8> {
        let mut out = Vec::new();
        while out.len() < want {
            match tokio::time::timeout(Duration::from_secs(30), r.recv()).await {
                Ok(Some(c)) => out.extend_from_slice(&c),
                _ => break,
            }
        }
        out
    }

    /// More than a stream window (500 cells) each way: the exit acknowledges
    /// uploaded cells, and the client acknowledges what its application has
    /// read, so neither side stalls and nothing is dropped while a reader is
    /// slow.
    #[tokio::test]
    async fn exit_streams_move_more_than_a_window_each_way() {
        let a = node(7970);
        let b = node(7971);
        *b.exit_policy.write().unwrap() = crate::exit_policy::ExitPolicy::permissive();
        link(&a, &b).await;
        const UP: usize = 600 * 496;
        const DOWN: usize = 800 * 496;
        let (port, server) = sink_then_source(UP, DOWN).await;
        let path = a.com_circuit_path(1).await;
        let cid = Arc::clone(&a).build_circuit(path).await.unwrap();
        let s = a.open_exit_stream(cid, &format!("127.0.0.3:{port}")).await.unwrap();
        let (mut r, w) = s.split();
        tokio::time::timeout(Duration::from_secs(60), w.send(&vec![7u8; UP])).await
            .expect("upload stalled").unwrap();
        assert_eq!(tokio::time::timeout(Duration::from_secs(30), server).await.unwrap().unwrap(), UP);
        // Let the download pile up before reading any of it.
        tokio::time::sleep(Duration::from_millis(800)).await;
        let got = read_all(&mut r, DOWN).await;
        assert_eq!(got.len(), DOWN, "download stopped short");
        assert!(got.iter().enumerate().all(|(i, b)| *b == (i % 251) as u8), "download corrupted");
    }

    /// The exit answers a lookup with public addresses only: a name that
    /// resolves to loopback gets no answer, so an exit can't be used to map
    /// its own network.
    #[tokio::test]
    async fn exits_resolve_names_but_never_answer_with_private_addresses() {
        let a = node(7985);
        let b = node(7986);
        link(&a, &b).await;
        let path = a.com_circuit_path(1).await;
        let cid = Arc::clone(&a).build_circuit(path).await.unwrap();
        let got = a.resolve_on(cid, "8.8.8.8").await.unwrap();
        assert_eq!(got, vec!["8.8.8.8".parse::<std::net::IpAddr>().unwrap()]);
        assert!(a.resolve_on(cid, "localhost").await.is_err());
        assert!(a.resolve_on(cid, "10.1.2.3").await.is_err());
    }

    /// Streams with one isolation key share a circuit; another key gets its
    /// own, so an exit can't tie the two together.
    #[tokio::test]
    async fn exit_circuits_are_kept_per_isolation_key() {
        let client = node(7975);
        let relays: Vec<Arc<PhiNode>> = (0..4).map(|i| node(7976 + i)).collect();
        for r in &relays {
            *r.exit_policy.write().unwrap() = crate::exit_policy::ExitPolicy::permissive();
        }
        let mut all = vec![Arc::clone(&client)];
        all.extend(relays.iter().cloned());
        full_mesh(&all).await;
        let mut consensus = consensus_of(&relays);
        for p in &mut consensus.peers { p.exit_policy_summary = "default".into(); }
        *client.cached_consensus.write().await = Some(consensus);

        let mut cids = Vec::new();
        for key in ["app-a", "app-a", "app-b"] {
            let (port, server) = sink_then_source(5, 3).await;
            let mut s = None;
            for _ in 0..4 {
                if let Ok(x) = client.exit_connect("127.0.0.3", port, key).await { s = Some(x); break; }
            }
            let (mut r, w) = s.expect("exit stream").split();
            w.send(b"hello").await.unwrap();
            assert_eq!(read_all(&mut r, 3).await, [0, 1, 2]);
            let _ = server.await;
            cids.push(client.exit_circuits.lock().unwrap()[key].cid);
        }
        assert_eq!(cids[0], cids[1], "same key, same circuit");
        assert_ne!(cids[0], cids[2], "another key gets its own circuit");
        // Port 25 is outside every exit's default policy.
        assert!(client.exit_connect("127.0.0.3", 25, "app-c").await.is_err());
    }

    /// Consensus-driven topology: a node that has a consensus listing a
    /// relay it never bootstrapped to should *dial that relay itself* as
    /// a guard. This is the piece that turns a bootstrap star into a
    /// mesh — nodes connect to relays learned from the consensus, not
    /// only whoever they were hand-pointed at.
    #[tokio::test]
    async fn dials_a_guard_from_the_consensus() {
        use crate::directory::{ConsensusDocument, PeerEntry};
        // Start from a clean guard file so add_candidate has room.
        if let Some(h) = dirs::home_dir() {
            let _ = std::fs::remove_file(h.join(".phinet/guards.json"));
        }
        let a = node(7051);   // has the consensus, will dial
        let b = node(7052);   // the relay listed in it

        // B listens persistently.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let baddr = listener.local_addr().unwrap();
        let b_srv = Arc::clone(&b);
        tokio::spawn(async move {
            loop {
                let (s, addr) = match listener.accept().await { Ok(x) => x, Err(_) => break };
                let b2 = Arc::clone(&b_srv);
                tokio::spawn(async move { let _ = b2.handle_incoming(s, addr).await; });
            }
        });

        // A's consensus lists B — but A never bootstrapped to it.
        let doc = ConsensusDocument {
            network_id:  "phinet-mainnet".into(),
            shared_random: String::new(),
            srv_commitments: Vec::new(),
            valid_after: 1,
            valid_until: 4_102_444_800,
            peers: vec![PeerEntry {
                node_id_hex:    hex::encode(b.node_id()),
                host:           baddr.ip().to_string(),
                port:           baddr.port(),
                static_pub_hex: hex::encode(b.static_pub()),
                flags: 0, bandwidth_kbs: 1000, exit_policy_summary: "default".into(),
 family: String::new(),
            }],
            signatures: vec![],
        };
        *a.cached_consensus.write().await = Some(doc);
        assert!(a.peers.read().await.is_empty(), "A starts with no peers");

        // Run guard maintenance — A should dial B from the consensus.
        a.maintain_guards_from_consensus().await;

        let b_id = b.node_id();
        let mut linked = false;
        for _ in 0..40 {
            if a.peers.read().await.contains_key(&b_id) { linked = true; break; }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(linked, "A should have dialed its consensus guard B and linked");
        assert!(a.guard_mgr.is_guard(&b_id), "B should be pinned as a guard");
    }

    /// Anonymity-preserving contact model: you can only message someone
    /// whose address you were given. A node NOT in peers/contacts does
    /// not resolve — even if it's in the consensus — until you add it by
    /// address.
    #[tokio::test]
    async fn com_messages_only_known_contacts() {
        let a = node(7061);
        let b = node(7062);
        let b_id  = b.node_id();
        let b_pub = b.static_pub();

        // Unknown recipient: no resolution, no roster to fall back to.
        assert_eq!(a.com_resolve_pub(&b_id).await, None,
                   "an unknown node must not resolve");

        // B shares its address out of band; A adds it.
        let addr = b.com_my_address();
        let (nid, spk) = crate::com::address_decode(&addr).expect("valid address");
        assert_eq!(nid, b_id);
        assert_eq!(spk, b_pub);
        a.com_add_contact(nid, spk).await;

        // Now — and only now — A can resolve B.
        assert_eq!(a.com_resolve_pub(&b_id).await, Some(b_pub),
                   "after adding by address, the contact resolves");
    }

    /// A peer that goes silent (its 1 Hz padding stops) is reaped from
    /// the peer table + routing, so a vanished node can't linger as a
    /// consensus ghost.
    #[tokio::test]
    async fn reaps_a_silent_peer() {
        let a = node(7071);
        let b = node(7072);
        link(&a, &b).await;
        let b_id = b.node_id();
        assert!(a.peers.read().await.contains_key(&b_id), "linked");

        // Freshly linked → not stale → kept.
        let now = crate::com::now_secs();
        assert!(a.reap_dead_peers(now).await.is_empty());
        assert!(a.peers.read().await.contains_key(&b_id), "fresh peer kept");

        // Past the stale window → silent → reaped.
        let evicted = a.reap_dead_peers(now + STALE_PEER_SECS + 100).await;
        assert!(evicted.contains(&b_id), "silent peer reaped");
        assert!(!a.peers.read().await.contains_key(&b_id), "removed from peer table");
        assert!(a.routing.all_peers().iter().all(|p| p.node_id != b_id),
                "removed from routing");
    }

    /// A pinned guard that has fallen out of the consensus is retired,
    /// so a node stops forever redialing a relay whose identity no
    /// longer exists (the stale-guards.json ghost).
    #[tokio::test]
    async fn new_identity_keeps_guards_and_clears_circuits() {
        // "New identity" must give the user fresh circuits WITHOUT rotating
        // guards. Rotating them would hand this client's address to another
        // relay on every click — turning a privacy control into a
        // deanonymisation gadget. Only the entry point (which already knows
        // where we are) stays; everything downstream is rebuilt.
        if let Some(h) = dirs::home_dir() {
            let _ = std::fs::remove_file(h.join(".phinet/guards.json"));
        }
        let a = node(7091);
        let g = [0x5Au8; 32];
        a.guard_mgr.add_candidate(&g, "127.0.0.1", 1);
        assert!(a.guard_mgr.is_guard(&g), "guard pinned before new_identity");

        a.new_identity().await;

        assert!(a.guard_mgr.is_guard(&g),
                "new_identity must NOT rotate guards — that is the leak it used to cause");
        assert!(a.circuits.read().await.origins.is_empty(),
                "new_identity must clear origin circuits");
    }

    #[tokio::test]
    async fn retires_guards_not_in_consensus() {
        use crate::directory::{ConsensusDocument, PeerEntry};
        if let Some(h) = dirs::home_dir() {
            let _ = std::fs::remove_file(h.join(".phinet/guards.json"));
        }
        let a = node(7081);
        // A stale guard from a "previous session" — unreachable, fast-refused.
        let ghost = [0xABu8; 32];
        a.guard_mgr.add_candidate(&ghost, "127.0.0.1", 1);
        assert!(a.guard_mgr.is_guard(&ghost), "ghost pinned");

        // Current consensus lists a different node (also fast-refused).
        let real = [0xCDu8; 32];
        let doc = ConsensusDocument {
            network_id: "phinet-mainnet".into(),
            shared_random: String::new(),
            srv_commitments: Vec::new(),
            valid_after: 1, valid_until: 4_102_444_800,
            peers: vec![PeerEntry {
                node_id_hex:    hex::encode(real),
                host:           "127.0.0.1".into(),
                port:           1,
                static_pub_hex: hex::encode([9u8; 32]),
                flags: 0, bandwidth_kbs: 1000, exit_policy_summary: "default".into(),
 family: String::new(),
            }],
            signatures: vec![],
        };
        *a.cached_consensus.write().await = Some(doc);

        a.maintain_guards_from_consensus().await;

        assert!(!a.guard_mgr.is_guard(&ghost),
                "stale guard not in consensus should be retired");
    }

    // ── Full end-to-end hidden-service GET over rendezvous ────────────

    /// Mesh every node in `nodes` with every other over loopback, so
    /// any node can serve as any hop of a circuit (build_hs_circuit
    /// requires all hops to be pre-connected peers).
    async fn full_mesh(nodes: &[Arc<PhiNode>]) {
        for i in 0..nodes.len() {
            for j in (i + 1)..nodes.len() {
                link(&nodes[i], &nodes[j]).await;
            }
        }
    }

    /// Build a consensus document listing the given relay nodes, all
    /// flagged usable for every hop position so path selection has a
    /// full set to choose from.
    fn consensus_of(relays: &[Arc<PhiNode>]) -> crate::directory::ConsensusDocument {
        use crate::directory::{ConsensusDocument, PeerEntry, PeerFlags};
        let flags = (PeerFlags::STABLE | PeerFlags::FAST | PeerFlags::GUARD
                     | PeerFlags::EXIT | PeerFlags::RUNNING | PeerFlags::VALID).bits();
        // Path selection prefers relays in distinct /16 subnets, so give
        // each consensus entry a cosmetically-distinct host. Circuit
        // building routes by node_id via the peer table (not by this
        // host), so distinct IPs here only affect diversity scoring, not
        // actual connectivity — the nodes are still reached over their
        // real loopback links.
        let peers = relays.iter().enumerate().map(|(i, n)| PeerEntry {
            node_id_hex:    hex::encode(n.node_id()),
            host:           format!("10.{}.0.1", i),
            port:           n.port,
            static_pub_hex: hex::encode(n.static_pub()),
            flags,
            bandwidth_kbs:  1000,
            exit_policy_summary: String::new(),
            family: String::new(),
        }).collect();
        ConsensusDocument {
            network_id: "phinet-test".into(),
            shared_random: String::new(),
            srv_commitments: Vec::new(),
            valid_after: 0,
            valid_until: u64::MAX,
            peers,
            signatures: Vec::new(),
        }
    }

    /// The whole pipeline: an HS hosts a one-page site; a client with no
    /// prior knowledge but the signed descriptor runs `hs_fetch`, which
    /// resolves the intro point, builds RP + intro circuits through a
    /// relay mesh, completes the rendezvous handshake, bridges the two
    /// legs at the RP, sends a GET over the end-to-end channel, and
    /// recovers the exact bytes the HS served. Exercises every piece
    /// added in this work: e2e layer, RP data bridge, HS serve path,
    /// and client collect path.
    #[tokio::test]
    async fn hs_fetch_end_to_end_get() {
        // 6 relays give two node-disjoint 3-hop paths (RP + intro) with
        // room to spare; the intro path's terminal hop is then swapped
        // for the HS node itself.
        let client = node(7200);
        let hs     = node(7201);
        let relays: Vec<Arc<PhiNode>> = (0..6).map(|i| node(7210 + i)).collect();

        // Mesh everyone: client, hs, and all relays.
        let mut all = vec![Arc::clone(&client), Arc::clone(&hs)];
        all.extend(relays.iter().cloned());
        full_mesh(&all).await;

        // Spawn the HS rendezvous drain loop (normally started by run()).
        {
            let n = Arc::clone(&hs);
            tokio::spawn(async move { n.hs_rendezvous_drain_loop().await });
        }

        // HS hosts a site with one page.
        let svc = hs.register_hs("testsite").await;
        let hs_id = svc.hs_id.clone();
        hs.store.create_service(&hs_id, "testsite", "00").await.unwrap();
        hs.store.put_file(&hs_id, "/index.html", b"hello from phinet HS").await.unwrap();

        // Build the descriptor the way the daemon does: advertise the
        // HS *node* static key as intro_pub and the HS node id so the
        // client can target the terminal intro hop at the HS.
        let mut desc = svc.descriptor(Some(&hs.host), Some(hs.port));
        desc.intro_pub     = hex::encode(hs.static_pub());
        desc.intro_node_id = hex::encode(hs.node_id());
        let desc = crate::hs_identity::sign_descriptor(
            &svc.identity, desc, crate::hs_identity::current_epoch());

        // Publish it into the client's DHT (in production this arrives
        // via HsRegister gossip; here we inject directly for determinism).
        client.dht.put_hs(&crate::hs_desc::seal(&svc.identity, &desc).unwrap());

        // Client resolves + fetches "/".
        let consensus = consensus_of(&relays);
        *hs.hs_consensus.write().await = Some(consensus.clone());
        let resp = Arc::clone(&client)
            .hs_fetch(&desc, &[], &consensus, "/")
            .await
            .expect("hs_fetch should complete end-to-end");

        assert_eq!(resp.status, 200, "expected 200 OK from HS");
        assert_eq!(resp.body, b"hello from phinet HS",
            "client must recover the exact bytes the HS served");
    }

    /// A published descriptor must name an ordinary relay as the intro
    /// point, never the service's own node, address or static key — those
    /// are what a client (or any HSDir) would otherwise learn about where
    /// the service runs. And a client holding only that descriptor must
    /// still reach the service: INTRODUCE1 goes to the relay, which forwards
    /// it down the service's own circuit as INTRODUCE2.
    #[tokio::test]
    async fn published_descriptor_names_a_relay_not_the_service() {
        let client = node(7600);
        let hs     = node(7601);
        let relays: Vec<Arc<PhiNode>> = (0..6).map(|i| node(7610 + i)).collect();

        let mut all = vec![Arc::clone(&client), Arc::clone(&hs)];
        all.extend(relays.iter().cloned());
        full_mesh(&all).await;
        {
            let n = Arc::clone(&hs);
            tokio::spawn(async move { n.hs_rendezvous_drain_loop().await });
        }

        let svc = hs.register_hs("introsite").await;
        let hs_id = svc.hs_id.clone();
        hs.store.create_service(&hs_id, "introsite", "00").await.unwrap();
        hs.store.put_file(&hs_id, "/index.html", b"via an intro relay").await.unwrap();

        let consensus = consensus_of(&relays);
        let desc = hs.publish_hs(&svc, Some(&consensus)).await
            .expect("publishing should stand up an intro point");

        let hs_node_hex = hex::encode(hs.node_id());
        assert_ne!(desc.intro_node_id, hs_node_hex,
            "descriptor must not name the service's own node as intro point");
        assert!(consensus.peers.iter().any(|p| p.node_id_hex == desc.intro_node_id),
            "intro point must be a relay listed in the consensus");
        assert_ne!(desc.intro_pub, hex::encode(hs.static_pub()),
            "descriptor must not carry the service node's static key");
        assert_ne!(desc.intro_port, Some(hs.port),
            "descriptor must not carry the service node's listening port");

        // Republishing keeps the same relay while its circuit is alive, and
        // still never names the service.
        hs.republish_all_hs_once().await;
        let pk = crate::hs_identity::parse_hs_id(&hs_id).unwrap();
        let key = crate::hs_desc::index(&pk, crate::hs_identity::current_epoch()).unwrap();
        let stored = hs.dht.get_hs(&key).expect("republish stores the descriptor");
        let stored = crate::hs_desc::open(&stored, &pk).unwrap();
        assert_eq!(stored.intro_node_id, desc.intro_node_id);

        let signed = crate::hs_identity::sign_descriptor(
            &svc.identity, desc, crate::hs_identity::current_epoch());
        client.dht.put_hs(&crate::hs_desc::seal(&svc.identity, &signed).unwrap());
        let resp = Arc::clone(&client)
            .hs_fetch(&signed, &[], &consensus, "/")
            .await
            .expect("hs_fetch through the intro relay should complete");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"via an intro relay");
    }

    /// The service reaches the client's rendezvous point through a full
    /// circuit, never directly or in one hop: the RP is the client's choice,
    /// so a client running its own RP would otherwise learn the service's
    /// address. And an RP that isn't a consensus relay is refused outright.
    #[tokio::test]
    async fn service_reaches_rendezvous_over_three_hops() {
        let client = node(7620);
        let hs     = node(7621);
        let relays: Vec<Arc<PhiNode>> = (0..6).map(|i| node(7630 + i)).collect();
        let mut all = vec![Arc::clone(&client), Arc::clone(&hs)];
        all.extend(relays.iter().cloned());
        full_mesh(&all).await;
        {
            let n = Arc::clone(&hs);
            tokio::spawn(async move { n.hs_rendezvous_drain_loop().await });
        }
        let svc = hs.register_hs("rpsite").await;
        hs.store.create_service(&svc.hs_id, "rpsite", "00").await.unwrap();
        hs.store.put_file(&svc.hs_id, "/index.html", b"three hops").await.unwrap();
        let consensus = consensus_of(&relays);
        let desc = hs.publish_hs(&svc, Some(&consensus)).await.expect("publish");
        let signed = crate::hs_identity::sign_descriptor(
            &svc.identity, desc, crate::hs_identity::current_epoch());

        let resp = Arc::clone(&client).hs_fetch(&signed, &[], &consensus, "/").await
            .expect("fetch");
        assert_eq!(resp.body, b"three hops");

        let mgr = hs.circuits.read().await;
        let rend: Vec<usize> = mgr.origins.values()
            .filter(|c| c.e2e.is_some()).map(|c| c.hops.len()).collect();
        assert!(!rend.is_empty(), "the service should hold a rendezvous circuit");
        assert!(rend.iter().all(|&n| n == 3),
            "service-side rendezvous circuits must be 3 hops, got {rend:?}");
        drop(mgr);

        let err = hs.hs_rendezvous_path(&[0xee; 32]).await
            .expect_err("an RP outside the consensus must be refused");
        assert!(err.to_string().contains("not a consensus relay"), "{err}");
    }

    /// With no signed consensus, circuits must not be built from the peer
    /// table: that "consensus" lists whatever connected, with self-claimed
    /// keys and every flag. Only a node explicitly started as an isolated
    /// test network may do so.
    #[tokio::test]
    async fn no_unsigned_consensus_outside_a_testnet() {
        let me = node(7640);
        let others: Vec<Arc<PhiNode>> = (0..3).map(|i| node(7641 + i)).collect();
        for o in &others { link(&me, o).await; }
        assert!(me.cached_consensus.read().await.is_none());

        let err = me.circuit_consensus().await
            .expect_err("no signed consensus and not a testnet: must refuse");
        assert!(err.contains("no signed consensus"), "{err}");

        me.unsigned_testnet.store(true, std::sync::atomic::Ordering::Relaxed);
        let c = me.circuit_consensus().await.expect("testnet may use its peers");
        assert_eq!(c.peers.len(), 4, "its three peers and itself");
        assert!(c.signatures.is_empty());
    }

    /// A directory holding a service's descriptor can't tell which service
    /// it is or read where it introduces; a client that knows the address
    /// finds and opens it through that directory.
    #[tokio::test]
    async fn directories_hold_descriptors_they_cannot_read_or_attribute() {
        let hs = node(7730);
        let dir = node(7731);
        let client = node(7732);
        link(&hs, &dir).await;
        link(&client, &dir).await;

        let svc = hs.register_hs("sealed").await;
        let mut desc = svc.descriptor(Some("203.0.113.40"), Some(7740));
        desc.intro_pub = hex::encode([0x42u8; 32]);
        desc.intro_node_id = hex::encode([0x24u8; 32]);
        hs.broadcast_hs(desc, &svc.identity).await;

        let mut stored = None;
        for _ in 0..50 {
            if let Some(k) = dir.dht.keys().into_iter().find(|k| k.starts_with("hs:")) {
                stored = dir.dht.get_hs(&k[3..]);
                if stored.is_some() { break; }
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let stored = stored.expect("directory stores the descriptor");
        let held = serde_json::to_string(&stored).unwrap();
        let pk = svc.identity.public_key();
        for leak in [svc.hs_id.clone(), hex::encode(pk), "203.0.113.40".to_string(),
                     hex::encode([0x24u8; 32]), "sealed".to_string()] {
            assert!(!held.contains(&leak), "directory can read or attribute: {leak}");
        }

        let got = client.lookup_hs_descriptor(&svc.hs_id).await
            .expect("client with the address resolves it via the directory");
        assert_eq!(got.intro_node_id, hex::encode([0x24u8; 32]));
        assert_eq!(got.intro_host.as_deref(), Some("203.0.113.40"));
        assert!(client.lookup_hs_descriptor("not-an-address").await.is_none());
    }

    /// With a consensus, a service publishes and a client fetches its
    /// descriptor through circuits: neither talks to a directory directly.
    #[tokio::test]
    async fn descriptors_are_published_and_fetched_through_circuits() {
        let hs = node(7900);
        let relays: Vec<Arc<PhiNode>> = (0..6).map(|i| node(7910 + i)).collect();
        let mut all = vec![Arc::clone(&hs)];
        all.extend(relays.iter().cloned());
        full_mesh(&all).await;
        let consensus = consensus_of(&relays);
        for n in &all { *n.cached_consensus.write().await = Some(consensus.clone()); }

        let svc = hs.register_hs("viacircuits").await;
        let mut desc = svc.descriptor(Some("203.0.113.50"), Some(7750));
        desc.intro_pub = hex::encode([0x51u8; 32]);
        desc.intro_node_id = hex::encode(relays[0].node_id());
        hs.broadcast_hs(desc, &svc.identity).await;
        assert_eq!(hs.hsdir_direct.load(std::sync::atomic::Ordering::Relaxed), 0,
                   "the service published over its own links");

        let pk = svc.identity.public_key();
        let key = crate::hs_desc::index(&pk, crate::hs_identity::current_epoch()).unwrap();
        let dirs = hs.responsible_hsdirs_for(&svc.hs_id).await.expect("a ring");
        assert!(relays.iter().any(|r| dirs.contains(&hex::encode(r.node_id()))
                                    && r.dht.get_hs(&key).is_some()),
                "a responsible directory holds the descriptor");

        // A client that joins afterwards has nothing cached and must ask.
        let client = node(7901);
        for r in &relays { link(&client, r).await; }
        *client.cached_consensus.write().await = Some(consensus.clone());
        assert!(client.dht.get_hs(&key).is_none());
        let mut got = None;
        for _ in 0..3 {
            got = client.lookup_hs_descriptor(&svc.hs_id).await;
            if got.is_some() { break; }
        }
        let got = got.expect("client resolves the descriptor through a circuit");
        assert_eq!(got.intro_node_id, hex::encode(relays[0].node_id()));
        assert_eq!(client.hsdir_direct.load(std::sync::atomic::Ordering::Relaxed), 0,
                   "the client asked over its own links");
    }

    /// The old stateless onion message is ignored: anyone could send one
    /// to make a node peel it with its static key, forward to a host of
    /// the sender's choice, or post to the board, all outside circuits.
    #[tokio::test]
    async fn legacy_onion_messages_are_ignored() {
        let a = node(7920);
        let b = node(7921);
        link(&a, &b).await;
        // The board persists on disk, so use a channel no earlier run used.
        let channel = format!("legacy-{}", hex::encode(rand::random::<[u8; 8]>()));
        let post = crate::wire::BoardPost {
            msg_id: "m1".into(), channel: channel.clone(), text: "via onion".into(),
            ts: 1, ephem_pub: String::new(), mac: String::new(), cluster: None,
        };
        let payload = serde_json::to_vec(&Message::BoardPost(post)).unwrap();
        let hop = crate::onion::Hop {
            host: b.host.clone(), port: b.port, static_pub: hex::encode(b.static_pub()),
        };
        let oc = crate::onion::build(&[hop], &payload).unwrap();
        let conn = a.peers.read().await.get(&b.node_id()).cloned().unwrap();
        conn.send_msg(&Message::Onion(crate::wire::Onion { cell: oc.cell })).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let got = b.board.get(&channel, 10);
        assert!(got.is_empty(), "legacy onion path still delivers: {got:?}");
    }

    #[test]
    fn introductions_queue_by_effort_and_a_full_queue_takes_only_higher_bids() {
        let mut q = std::collections::VecDeque::new();
        for (e, tag) in [(0, "a"), (50, "b"), (0, "c"), (50, "d"), (10, "e")] {
            assert!(enqueue_by_effort(&mut q, e, tag, 5));
        }
        let order: Vec<&str> = q.iter().map(|(_, t)| *t).collect();
        assert_eq!(order, ["b", "d", "e", "a", "c"], "effort first, then arrival");
        assert!(!enqueue_by_effort(&mut q, 0, "f", 5), "full: a free request waits outside");
        assert!(enqueue_by_effort(&mut q, 20, "g", 5), "full: outbidding the cheapest gets in");
        assert_eq!(q.len(), 5);
        assert!(q.iter().all(|(_, t)| *t != "c"), "the newest cheapest request was displaced");
    }

    /// A client does the work a service's descriptor asks for, and the
    /// service sees the effort in INTRODUCE2.
    #[tokio::test]
    async fn clients_pay_the_effort_the_descriptor_asks_for() {
        use std::sync::atomic::Ordering;
        let (client, hs, desc, consensus) = stream_setup(7940).await;
        let svc = hs.hs_mgr.get(&desc.hs_id).await.unwrap();
        svc.pow_suggested.store(300, Ordering::Relaxed);
        let mut d = desc.clone();
        d.pow = Some(svc.pow_params());
        let d = crate::hs_identity::sign_descriptor(
            &svc.identity, d, crate::hs_identity::current_epoch());
        let mut ok = false;
        for _ in 0..4 {
            if Arc::clone(&client).hs_fetch(&d, &[], &consensus, "/").await.is_ok() { ok = true; break; }
        }
        assert!(ok, "fetch through the service");
        assert_eq!(hs.hs_last_intro_effort.load(Ordering::Relaxed), 300);
    }

    /// A client-only node announces nothing to the authorities; a relay
    /// re-sends its descriptor to its peers, who keep the newer copy.
    #[tokio::test]
    async fn relays_republish_descriptors_and_clients_publish_none() {
        use std::sync::atomic::Ordering;
        let relay = node(7950);
        let peer = node(7951);
        let client = node(7952);
        client.client_only.store(true, Ordering::Relaxed);
        assert!(client.my_descriptor().is_none());
        assert!(relay.my_descriptor().is_some());

        for n in [&relay, &peer] {
            let n = Arc::clone(n);
            tokio::spawn(async move { let _ = n.run().await; });
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        Arc::clone(&relay).connect("127.0.0.1", 7951).await.unwrap();
        let held = |n: &Arc<PhiNode>, id: &str| n.known_descriptors().into_iter()
            .find(|d| d.node_id_hex == id).map(|d| d.published);
        let id = relay.node_id_hex();
        for _ in 0..50 {
            if held(&peer, &id).is_some() { break; }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let first = held(&peer, &id).expect("descriptor sent on the new link");
        tokio::time::sleep(Duration::from_millis(1100)).await;
        relay.republish_descriptor().await;
        for _ in 0..50 {
            if held(&peer, &id) > Some(first) { break; }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(held(&peer, &id) > Some(first), "republished descriptor reached the peer");
        assert!(held(&relay, &id).is_some(), "a relay holds its own descriptor too");
    }

    /// The testnet consensus lists this node with its own link key, as a
    /// signed one would. A client whose relay is a service's intro point
    /// needs that entry to build the intro hop with the right ntor key.
    #[tokio::test]
    async fn testnet_consensus_lists_this_node_with_its_real_key() {
        let me = node(7645);
        let others: Vec<Arc<PhiNode>> = (0..3).map(|i| node(7646 + i)).collect();
        for o in &others { link(&me, o).await; }
        me.unsigned_testnet.store(true, std::sync::atomic::Ordering::Relaxed);
        let c = me.circuit_consensus().await.unwrap();
        let mine = c.peers.iter().find(|p| p.node_id_hex == hex::encode(me.node_id()))
            .expect("this node must be listed");
        assert_eq!(mine.static_pub_hex, hex::encode(me.keypair.public_bytes()));
        assert_eq!(mine.port, me.port);
    }

    /// Every circuit enters through the same primary guard. Drawing a fresh
    /// entry per circuit means every relay eventually learns the client's
    /// address, which is the thing guards exist to bound.
    #[tokio::test]
    async fn circuits_enter_through_the_primary_guard() {
        let client = node(7650);
        let relays: Vec<Arc<PhiNode>> = (0..5).map(|i| node(7651 + i)).collect();
        let mut all = vec![Arc::clone(&client)];
        all.extend(relays.iter().cloned());
        full_mesh(&all).await;
        let consensus = consensus_of(&relays);

        let mut entries = std::collections::HashSet::new();
        for _ in 0..6 {
            let c = client.build_pool_circuit(&consensus, None).await.expect("build");
            entries.insert(hex::encode(c.path[0].node_id));
        }
        assert_eq!(entries.len(), 1, "all circuits must share one entry guard: {entries:?}");
        let live: Vec<String> = consensus.peers.iter().map(|p| p.node_id_hex.clone()).collect();
        let primary = client.guard_sample.read().unwrap().primary(&live);
        assert_eq!(Some(entries.iter().next().unwrap()), primary.first(),
            "the entry must be the first primary guard");

        // With every primary ruled out, fail rather than draw a new relay.
        let err = client.entry_guard(&consensus, &primary).await
            .expect_err("no usable primary: must refuse, not fall back");
        assert!(err.to_string().contains("no usable primary guard"), "{err}");
    }

    /// An exit must not even open a TCP connection to a private or loopback
    /// address, including one hidden behind a hostname. Checking after
    /// connect still lets the SYN and handshake reach the private service.
    #[tokio::test]
    async fn exit_never_connects_to_private_addresses() {
        let exit = node(7660);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        {
            let hits = Arc::clone(&hits);
            tokio::spawn(async move {
                while listener.accept().await.is_ok() {
                    hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            });
        }
        for target in [format!("localhost:{port}"), format!("127.0.0.1:{port}")] {
            let mut data = target.clone().into_bytes();
            data.push(0);
            Arc::clone(&exit).handle_exit_begin(
                [9u8; 32], crate::circuit::CircuitId(1), 1, &data).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0,
            "the exit reached a loopback listener before refusing");
    }

    /// A relay extends only to consensus relays at public addresses, unless
    /// it is an isolated testnet.
    #[tokio::test]
    async fn extend_targets_must_be_public_consensus_relays() {
        use crate::directory::{ConsensusDocument, PeerEntry, PeerFlags};
        let relay = node(7661);
        let listed = |id: u8, host: &str| PeerEntry {
            node_id_hex: hex::encode([id; 32]), host: host.into(), port: 9001,
            static_pub_hex: "00".repeat(32), flags: PeerFlags::RUNNING.bits(),
            bandwidth_kbs: 1, exit_policy_summary: String::new(), family: String::new(),
        };
        *relay.cached_consensus.write().await = Some(ConsensusDocument {
            network_id: "t".into(), shared_random: String::new(), srv_commitments: vec![],
            valid_after: 0, valid_until: u64::MAX, signatures: vec![],
            peers: vec![listed(1, "9.9.9.9"), listed(2, "127.0.0.1"), listed(3, "10.1.2.3")],
        });
        let spec = |id: u8, host: &str| crate::circuit::LinkSpec {
            host: host.into(), port: 9001, node_id: [id; 32], static_pub: [0; 32],
        };
        assert!(relay.extend_target_allowed(&spec(1, "9.9.9.9")).await.is_ok());
        assert!(relay.extend_target_allowed(&spec(2, "127.0.0.1")).await.is_err(),
            "loopback target must be refused");
        assert!(relay.extend_target_allowed(&spec(3, "10.1.2.3")).await.is_err(),
            "private target must be refused");
        assert!(relay.extend_target_allowed(&spec(4, "9.9.9.9")).await.is_err(),
            "unlisted node must be refused");
        relay.unsigned_testnet.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(relay.extend_target_allowed(&spec(2, "127.0.0.1")).await.is_ok(),
            "an isolated testnet runs on private addresses");
    }

    /// A layer-2 vanguard is reached through the guard. The client has no
    /// direct link to it and mustn't need one; the old check treated "not
    /// linked" as "unreachable", so vanguards were almost never used.
    #[tokio::test]
    async fn vanguard_is_used_without_a_direct_link() {
        let client = node(7670);
        let relays: Vec<Arc<PhiNode>> = (0..5).map(|i| node(7671 + i)).collect();
        full_mesh(&relays).await;
        link(&client, &relays[0]).await;   // the client's only link: its guard
        let consensus = consensus_of(&relays);
        let specs = |i: usize| {
            let p = &consensus.peers[i];
            crate::circuit::LinkSpec {
                host: p.host.clone(), port: p.port,
                node_id: hex::decode(&p.node_id_hex).unwrap().try_into().unwrap(),
                static_pub: hex::decode(&p.static_pub_hex).unwrap().try_into().unwrap(),
            }
        };
        let id_of = |n: &Arc<PhiNode>| hex::encode(n.node_id());
        let idx = |n: &Arc<PhiNode>| consensus.peers.iter()
            .position(|p| p.node_id_hex == id_of(n)).unwrap();
        let (g, m, t, v) = (idx(&relays[0]), idx(&relays[1]), idx(&relays[2]), idx(&relays[3]));
        client.populate_vanguard(&specs(v));

        Arc::clone(&client).build_hs_circuit(vec![specs(g), specs(m), specs(t)]).await
            .expect("circuit through the vanguard");
        let vg = client.vanguards.list().into_iter()
            .find(|e| e.node_id_hex == id_of(&relays[3])).expect("vanguard kept");
        assert_eq!(vg.unreachable_since, 0, "vanguard wrongly marked unreachable");
        assert!(vg.last_used > 0, "vanguard should have carried hop 2");
        assert!(!client.peers.read().await.contains_key(&relays[3].node_id()),
            "the client must not link to its vanguard directly");
    }

    /// Hidden-service circuits get setup padding by default, and the
    /// padding cells reach the far end of the circuit and are dropped.
    #[tokio::test]
    async fn hs_circuits_get_setup_padding_by_default() {
        let client = node(7930);
        let relays: Vec<Arc<PhiNode>> = (0..4).map(|i| node(7931 + i)).collect();
        full_mesh(&relays).await;
        link(&client, &relays[0]).await;
        let consensus = consensus_of(&relays);
        let spec = |n: &Arc<PhiNode>| {
            let p = consensus.peers.iter().find(|p| p.node_id_hex == hex::encode(n.node_id())).unwrap();
            crate::circuit::LinkSpec {
                host: p.host.clone(), port: p.port, node_id: n.node_id(),
                static_pub: hex::decode(&p.static_pub_hex).unwrap().try_into().unwrap(),
            }
        };
        let cid = Arc::clone(&client)
            .build_hs_circuit(vec![spec(&relays[0]), spec(&relays[1]), spec(&relays[2])]).await
            .expect("hs circuit");
        let name = client.circuits.read().await.origins.get(&cid)
            .map(|c| c.padding_scheduler.name().to_string()).unwrap();
        assert_eq!(name, "hs-setup");
        // Within a few seconds the scheduler has spent its cells and the
        // circuit still works.
        tokio::time::sleep(std::time::Duration::from_secs(4)).await;
        let done = client.circuits.read().await.origins.get(&cid)
            .map(|c| c.padding_scheduler.should_pad_now(std::time::Instant::now())).unwrap();
        assert_eq!(done, crate::padding::PadDecision::Never, "setup padding was sent");
    }

    /// Nothing a node sends in public lets someone else become it. An
    /// attacker who copies a relay's cert, admission proof, identity key and
    /// static key (all of which cross the wire) but signs with its own key
    /// is refused. Before identities were keys, cert + proof was the whole
    /// identity, so this registered the attacker under the victim's node id.
    #[tokio::test]
    async fn copying_a_relays_public_handshake_doesnt_make_you_that_relay() {
        use crate::wire::{self, ClientHello, Handshake, Message};
        let victim = node(7680);
        let target = node(7681);
        let attacker_key = ed25519_dalek::SigningKey::generate(&mut OsRng);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::clone(&target);
        let accept = tokio::spawn(async move {
            let (sock, a) = listener.accept().await.unwrap();
            srv.handle_incoming(sock, a).await
        });

        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let stream = crate::link_tls::LinkTls::new().unwrap().connect(stream).await.unwrap();
        let (r, w) = tokio::io::split(stream);
        let mut rd = tokio::io::BufReader::new(r);
        let mut wr = tokio::io::BufWriter::new(w);
        let Message::PowChallenge(ch) = wire::recv_raw(&mut rd).await.unwrap() else { panic!() };
        let server_ephem: [u8; 32] = hex::decode(&ch.server_ephem).unwrap().try_into().unwrap();
        let eph = crate::session::EphemeralKeypair::generate();
        let shared = eph.dh(&x25519_dalek::PublicKey::from(server_ephem));
        let session = Arc::new(crate::session::Session::new(&shared, true));
        wire::send_raw(&mut wr, &Message::ClientHello(ClientHello {
            ephem_pub: hex::encode(eph.public_bytes()),
        })).await.unwrap();

        // Everything the victim publishes, signed by someone else.
        let t = crate::identity::link_transcript(crate::identity::Role::Initiator,
            &eph.public_bytes(), &server_ephem, &victim.static_pub(), victim.port);
        let forged = Handshake {
            version:       PROTOCOL_VERSION,
            cert:          victim.cert.read().unwrap().to_wire(),
            admission_pow: victim.pow.clone(),
            ephem_pub:     String::new(),
            mlkem_pub:     String::new(),
            static_pub:    hex::encode(victim.static_pub()),
            listen_port:   victim.port,
            identity_pub:  hex::encode(victim.identity_pub()),
            link_sig:      hex::encode(crate::identity::sign_link(&attacker_key, &t)),
        };
        wire::send_session(&mut wr, &Message::Handshake(forged), &session).await.unwrap();

        let res = accept.await.unwrap();
        assert!(res.is_err(), "the forged handshake must be refused");
        assert!(!target.peers.read().await.contains_key(&victim.node_id()),
            "the attacker must not be registered under the victim's node id");
    }

    /// The admission proof is bound to the identity key: one node's proof
    /// doesn't admit another.
    #[test]
    fn admission_proof_is_bound_to_the_identity() {
        let n = node(7682);
        let cert = n.cert.read().unwrap().clone();
        assert!(crate::pow::verify_admission(&cert, &n.identity_pub(), &n.pow));
        let other = ed25519_dalek::SigningKey::generate(&mut OsRng).verifying_key().to_bytes();
        assert!(!crate::pow::verify_admission(&cert, &other, &n.pow));
    }

    /// A node id is the hash of the identity key, and links register peers
    /// under it.
    #[tokio::test]
    async fn links_register_peers_by_identity_key() {
        let a = node(7683);
        let b = node(7684);
        link(&a, &b).await;
        assert_eq!(b.node_id(), crate::identity::node_id(&b.identity_pub()));
        assert!(a.peers.read().await.contains_key(&b.node_id()));
        assert!(b.peers.read().await.contains_key(&a.node_id()));
    }

    /// A response larger than a single relay cell (RELAY_DATA_MAX = 496
    /// bytes) must be chunked by the HS and reassembled by the client.
    /// We serve a body well over that limit and check every byte comes
    /// back intact — exercising the multi-cell path that a one-cell GET
    /// doesn't.
    #[tokio::test]
    async fn hs_fetch_end_to_end_large_body_chunked() {
        let client = node(7240);
        let hs     = node(7241);
        let relays: Vec<Arc<PhiNode>> = (0..6).map(|i| node(7250 + i)).collect();

        let mut all = vec![Arc::clone(&client), Arc::clone(&hs)];
        all.extend(relays.iter().cloned());
        full_mesh(&all).await;

        {
            let n = Arc::clone(&hs);
            tokio::spawn(async move { n.hs_rendezvous_drain_loop().await });
        }

        let svc = hs.register_hs("bigsite").await;
        let hs_id = svc.hs_id.clone();
        hs.store.create_service(&hs_id, "bigsite", "00").await.unwrap();
        // ~5 KB body → spans ~11 relay cells after framing.
        let big: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        hs.store.put_file(&hs_id, "/big.bin", &big).await.unwrap();

        let mut desc = svc.descriptor(Some(&hs.host), Some(hs.port));
        desc.intro_pub     = hex::encode(hs.static_pub());
        desc.intro_node_id = hex::encode(hs.node_id());
        let desc = crate::hs_identity::sign_descriptor(
            &svc.identity, desc, crate::hs_identity::current_epoch());
        client.dht.put_hs(&crate::hs_desc::seal(&svc.identity, &desc).unwrap());

        let consensus = consensus_of(&relays);
        *hs.hs_consensus.write().await = Some(consensus.clone());
        let resp = match Arc::clone(&client)
            .hs_fetch(&desc, &[], &consensus, "/big.bin")
            .await {
            Ok(r) => r,
            Err(e) => panic!("hs_fetch(large) failed: {e}"),
        };

        assert_eq!(resp.status, 200, "large fetch should be 200");
        assert_eq!(resp.body.len(), big.len(),
            "reassembled body length must match ({} vs {})", resp.body.len(), big.len());
        assert_eq!(resp.body, big,
            "every chunk must reassemble in order, byte-for-byte");
    }

    /// Descriptor gossip must terminate. A relay re-signs its descriptor with
    /// a fresh `published` time on every new link, so several versions of it
    /// circulate at once. Only a strictly newer version is news: an older or
    /// repeated one must be neither stored (it would overwrite the newer) nor
    /// re-gossiped (two versions chasing each other flooded every node with
    /// thousands of descriptors per second).
    #[tokio::test]
    async fn only_newer_relay_descriptors_are_news() {
        let a = node(7411);
        let k = ed25519_dalek::SigningKey::generate(&mut OsRng);
        let x_id = crate::identity::node_id(&k.verifying_key().to_bytes());
        let now = crate::com::now_secs();
        let desc = |published: u64| crate::relay_desc::build(
            &k, hex::encode(x_id), "10.9.0.1".into(), 7700, hex::encode([5u8; 32]),
            None, "default".into(), published);
        let stored = |a: &Arc<PhiNode>| a.known_descriptors().into_iter()
            .find(|d| d.node_id_hex == hex::encode(x_id)).map(|d| d.published);

        assert!(a.accept_descriptor(desc(now - 10)), "first sighting is news");
        assert!(!a.accept_descriptor(desc(now - 20)), "an older version is not news");
        assert_eq!(stored(&a), Some(now - 10), "and must not overwrite the newer one");
        assert!(!a.accept_descriptor(desc(now - 10)), "a repeat is not news");
        assert!(a.accept_descriptor(desc(now)), "a newer version is news");
        assert!(!a.accept_descriptor(desc(now - 10)), "the superseded version stays dead");
        assert_eq!(stored(&a), Some(now));
    }

    /// Concurrent senders on one link must reach the wire in the order their
    /// frames were sealed: the peer decrypts with a strictly increasing nonce
    /// counter, and one frame out of order fails authentication and kills the
    /// link. Gossip bursts (a new node joining) are exactly such concurrency.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_senders_keep_link_nonces_in_order() {
        use crate::wire::{Message, Padding};
        let a = node(7401);
        let b = node(7402);
        link(&a, &b).await;
        let (a_id, b_id) = (a.node_id(), b.node_id());
        let conn = a.peers.read().await.get(&b_id).cloned().expect("a linked to b");
        let mut tasks = vec![];
        for t in 0..8u32 {
            let c = Arc::clone(&conn);
            tasks.push(tokio::spawn(async move {
                for k in 0..300u32 {
                    let m = Message::Padding(Padding { data: format!("{t}-{k}") });
                    if k % 3 == 0 {
                        c.try_send_msg(&m);
                    } else {
                        let _ = c.send_msg(&m).await;
                    }
                    if k % 7 == 0 {
                        let _ = c.send_circuit_msg(t, m.clone());
                    }
                    if k % 50 == 0 {
                        tokio::task::yield_now().await;
                    }
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!conn.is_closed(), "sender's link must survive concurrent sends");
        assert!(b.peers.read().await.contains_key(&a_id),
                "receiver must not drop the link on an authentication failure");
    }

    // ── Bidirectional hidden-service streams ──────────────────────────

    /// Client, HS and six relays, meshed; the HS has a published-style
    /// descriptor (and a one-page site, so GET can be checked alongside).
    async fn stream_setup(base: u16) -> (Arc<PhiNode>, Arc<PhiNode>, crate::wire::HsDescriptor,
                                         crate::directory::ConsensusDocument) {
        let client = node(base);
        let hs     = node(base + 1);
        let relays: Vec<Arc<PhiNode>> = (0..6).map(|i| node(base + 10 + i)).collect();
        let mut all = vec![Arc::clone(&client), Arc::clone(&hs)];
        all.extend(relays.iter().cloned());
        full_mesh(&all).await;
        {
            let n = Arc::clone(&hs);
            tokio::spawn(async move { n.hs_rendezvous_drain_loop().await });
        }
        let svc = hs.register_hs("streamsvc").await;
        hs.store.create_service(&svc.hs_id, "streamsvc", "00").await.unwrap();
        hs.store.put_file(&svc.hs_id, "/index.html", b"page").await.unwrap();
        let mut desc = svc.descriptor(Some(&hs.host), Some(hs.port));
        desc.intro_pub     = hex::encode(hs.static_pub());
        desc.intro_node_id = hex::encode(hs.node_id());
        let desc = crate::hs_identity::sign_descriptor(
            &svc.identity, desc, crate::hs_identity::current_epoch());
        client.dht.put_hs(&crate::hs_desc::seal(&svc.identity, &desc).unwrap());
        let consensus = consensus_of(&relays);
        *hs.hs_consensus.write().await = Some(consensus.clone());
        (client, hs, desc, consensus)
    }

    /// Retries a rendezvous the way the daemon does: a random path draw on a
    /// small network can make a relay extend to itself, which just times
    /// out. A refusal from the service is an answer, not retried.
    async fn connect_retry(client: &Arc<PhiNode>, desc: &crate::wire::HsDescriptor,
                           consensus: &crate::directory::ConsensusDocument, port: u16)
                           -> Result<hs_stream::HsStream> {
        let mut last = None;
        for _ in 0..4 {
            match Arc::clone(client).hs_connect(desc, &[], consensus, port).await {
                Ok(s) => return Ok(s),
                Err(e) if e.to_string().contains("refused") => return Err(e),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap())
    }

    async fn fetch_retry(client: &Arc<PhiNode>, desc: &crate::wire::HsDescriptor,
                         consensus: &crate::directory::ConsensusDocument, path: &str)
                         -> Result<HsFetchResponse> {
        let mut last = None;
        for _ in 0..4 {
            match Arc::clone(client).hs_fetch(desc, &[], consensus, path).await {
                Ok(r) => return Ok(r),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap())
    }

    /// Reads from `r` until `n` bytes have arrived (or the stream closes).
    async fn read_n(r: &mut hs_stream::HsStreamReader, n: usize) -> Vec<u8> {
        let mut v = Vec::new();
        while v.len() < n {
            match tokio::time::timeout(Duration::from_secs(20), r.recv()).await {
                Ok(Some(c)) => v.extend_from_slice(&c),
                _ => break,
            }
        }
        v
    }

    /// Full duplex over a rendezvous: the service speaks first, the client
    /// sends a payload spanning many cells and gets it echoed back intact,
    /// both directions at once, then the client closes and the service sees
    /// end-of-stream.
    #[tokio::test]
    async fn hs_stream_full_duplex_echo_and_close() {
        let (client, hs, desc, consensus) = stream_setup(7300).await;
        let mut incoming = hs.listen_hs_streams(37372).await;
        let server = tokio::spawn(async move {
            let s = incoming.recv().await.expect("stream accepted");
            let (mut r, w) = s.split();
            w.send(b"hello from service").await.unwrap();
            let mut total = 0usize;
            while let Some(chunk) = r.recv().await {
                total += chunk.len();
                w.send(&chunk).await.unwrap();
            }
            total // returns when the client closes
        });

        let s = connect_retry(&client, &desc, &consensus, 37372).await
            .expect("hs_connect should open a stream");
        let (mut r, w) = s.split();
        assert_eq!(read_n(&mut r, 18).await, b"hello from service", "service spoke first");

        // 40 KB each way: ~83 cells, far beyond one relay cell
        let blob: Vec<u8> = (0..40_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let w2 = w.clone();
        let b2 = blob.clone();
        let sender = tokio::spawn(async move { w2.send(&b2).await.unwrap() });
        let echoed = read_n(&mut r, blob.len()).await;
        sender.await.unwrap();
        assert_eq!(echoed.len(), blob.len(), "every byte echoed back");
        assert_eq!(echoed, blob, "in order, byte for byte");
        assert_eq!(client.hs_stream_count().await, 1);

        w.close().await;
        let total = tokio::time::timeout(Duration::from_secs(20), server).await
            .expect("service saw the close").unwrap();
        assert_eq!(total, blob.len());
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(client.hs_stream_count().await, 0);
        assert_eq!(hs.hs_stream_count().await, 0, "service side released too");
    }

    /// A sender is held at its window while nobody reads, then everything
    /// arrives intact once the reader catches up: the receive side is
    /// bounded instead of buffering whatever the peer sends.
    #[tokio::test]
    async fn hs_stream_sender_waits_for_a_slow_reader() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (client, hs, desc, consensus) = stream_setup(7390).await;
        let mut incoming = hs.listen_hs_streams(8).await;
        let blob: Vec<u8> = (0..1200 * 496).map(|i| (i % 251) as u8).collect();
        let done = Arc::new(AtomicBool::new(false));
        let (b2, d2) = (blob.clone(), Arc::clone(&done));
        let server = tokio::spawn(async move {
            let s = incoming.recv().await.expect("stream accepted");
            s.send(&b2).await.expect("send completes once the reader reads");
            d2.store(true, Ordering::SeqCst);
            s
        });
        let s = connect_retry(&client, &desc, &consensus, 8).await.unwrap();
        let (mut r, _w) = s.split();
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert!(!done.load(Ordering::SeqCst),
            "the sender ran past its window while nothing was read");
        let got = read_n(&mut r, blob.len()).await;
        assert_eq!(got.len(), blob.len(), "every byte arrived");
        assert_eq!(got, blob, "in order, byte for byte");
        let _s = tokio::time::timeout(Duration::from_secs(30), server).await
            .expect("sender finished").unwrap();
    }

    /// The service ending the stream closes the client's reader.
    #[tokio::test]
    async fn hs_stream_service_close_reaches_client() {
        let (client, hs, desc, consensus) = stream_setup(7330).await;
        let mut incoming = hs.listen_hs_streams(5).await;
        tokio::spawn(async move {
            let s = incoming.recv().await.unwrap();
            s.send(b"bye").await.unwrap();
            s.close().await;
        });
        let s = connect_retry(&client, &desc, &consensus, 5).await.unwrap();
        let (mut r, _w) = s.split();
        assert_eq!(read_n(&mut r, 3).await, b"bye");
        let end = tokio::time::timeout(Duration::from_secs(20), r.recv()).await
            .expect("close should arrive, not hang");
        assert!(end.is_none(), "reader sees end-of-stream");
    }

    /// A port with no listener is refused, and page fetches keep working on
    /// the same service while a stream is open.
    #[tokio::test]
    async fn hs_stream_refuses_unknown_port_and_coexists_with_get() {
        let (client, hs, desc, consensus) = stream_setup(7360).await;
        let err = connect_retry(&client, &desc, &consensus, 9999).await
            .err().expect("no listener on 9999");
        assert!(err.to_string().contains("refused"), "{err}");
        let mut incoming = hs.listen_hs_streams(1).await;
        let s = connect_retry(&client, &desc, &consensus, 1).await.unwrap();
        let _srv = incoming.recv().await.unwrap();
        let page = fetch_retry(&client, &desc, &consensus, "/").await.unwrap();
        assert_eq!(page.body, b"page");
        s.send(b"still alive").await.expect("stream unaffected by the fetch");
    }

    /// Two peers dialling each other at the same moment must converge on
    /// exactly one link, with no orphaned socket left behind.
    ///
    /// This is the bug that produced register/disconnect pairs ~1ms apart
    /// repeating on the 60s maintenance cadence, and four established :7700
    /// sockets against three peer-map entries on a production relay. The
    /// duplicate check ran under a read guard, the insert under a write guard
    /// taken 40 lines later, with an await on the consensus lock in between —
    /// so two concurrent registrations both saw "no entry", both inserted, and
    /// the second silently displaced the first. The displaced connection was
    /// never closed: its reader, writer and padding tasks kept a live socket
    /// open that no map entry owned, so the remote kept seeing padding, never
    /// reaped its side, and rejected every redial as a duplicate.
    ///
    /// The assertion that matters is the socket count, not the peer count: a
    /// peer count of one was always true, even while the orphan was running.
    #[tokio::test]
    async fn crossed_dials_leave_no_orphan_socket() {
        let a = node(7061);
        let b = node(7062);

        let la = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lb = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let aaddr = la.local_addr().unwrap();
        let baddr = lb.local_addr().unwrap();

        // Both sides accept twice: crossed dials plus the duplicate each
        // side then makes. An accept that is never used is itself a leak.
        for (l, n) in [(la, Arc::clone(&a)), (lb, Arc::clone(&b))] {
            tokio::spawn(async move {
                loop {
                    match l.accept().await {
                        Ok((s, addr)) => {
                            let n = Arc::clone(&n);
                            tokio::spawn(async move { let _ = n.handle_incoming(s, addr).await; });
                        }
                        Err(_) => break,
                    }
                }
            });
        }

        // Dial simultaneously, in both directions, twice over — the same
        // shape as the guard-maintenance dial and the link-maintenance dial
        // colliding within one tick.
        let bhost = baddr.ip().to_string();
        let ahost = aaddr.ip().to_string();
        let mut dials = Vec::new();
        for _ in 0..2 {
            let (n, h, p) = (Arc::clone(&a), bhost.clone(), baddr.port());
            dials.push(tokio::spawn(async move { n.connect(&h, p).await }));
            let (n, h, p) = (Arc::clone(&b), ahost.clone(), aaddr.port());
            dials.push(tokio::spawn(async move { n.connect(&h, p).await }));
        }
        for d in dials { let _ = d.await; }

        tokio::time::sleep(Duration::from_millis(400)).await;

        // Exactly one peer each way, and it is the same link both ends agree on.
        assert_eq!(a.all_peers().await.len(), 1,
                   "A must hold exactly one link to B after crossed dials");
        assert_eq!(b.all_peers().await.len(), 1,
                   "B must hold exactly one link to A after crossed dials");

        // The assertion that actually catches the bug. The peer map cannot
        // show an orphan — it is keyed by node_id, so a displaced-but-running
        // connection is invisible in it. The live link count can: it counts
        // sockets, not identities.
        assert_eq!(a.live_link_count(), 1,
                   "A has {} live links but 1 peer — a displaced connection is \
                    still running on a socket no map entry owns",
                   a.live_link_count());
        assert_eq!(b.live_link_count(), 1,
                   "B has {} live links but 1 peer — a displaced connection is \
                    still running on a socket no map entry owns",
                   b.live_link_count());
    }

    /// A link evicted from the peer map must actually be torn down.
    ///
    /// Eviction used to be bookkeeping only — the reader, writer and padding
    /// tasks kept the socket open and kept padding a peer this side had
    /// forgotten, so the remote never saw silence and never reaped its side.
    #[tokio::test]
    async fn reaping_closes_the_socket() {
        let a = node(7063);
        let b = node(7064);

        let lb = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let baddr = lb.local_addr().unwrap();
        {
            let n = Arc::clone(&b);
            tokio::spawn(async move {
                if let Ok((s, addr)) = lb.accept().await {
                    let _ = n.handle_incoming(s, addr).await;
                }
            });
        }
        Arc::clone(&a).connect(&baddr.ip().to_string(), baddr.port()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(a.all_peers().await.len(), 1, "precondition: A is linked to B");

        // Force the reap.
        let now = crate::com::now_secs() + STALE_PEER_SECS + 10;
        let reaped = a.reap_dead_peers(now).await;
        assert_eq!(reaped.len(), 1, "the silent peer must be reaped");

        // B must observe the close, not keep believing in a link A has
        // dropped. Without close() this side of the assertion never fires.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(b.all_peers().await.len(), 0,
                   "B must see the socket close and drop its own entry");
    }

    /// A reader exiting must tear down the whole link, not just the map entry.
    ///
    /// The half-open case specifically: the read direction dies while the
    /// write direction stays perfectly writable. The writer and padding tasks
    /// own the write half, so if they survive a reader exit the socket stays
    /// open and this node keeps padding a peer it has no entry for. The remote
    /// never sees silence, never reaps, and rejects every redial as a
    /// duplicate. The links/peers counter cannot see it either, because the
    /// reader is exactly the task that already died.
    ///
    /// Two independent duplex streams give the asymmetry a real socket close
    /// cannot: dropping the far end of the READ duplex EOFs the reader while
    /// the WRITE duplex remains open and drained.
    #[tokio::test]
    async fn reader_exit_closes_the_write_side_too() {
        use tokio::io::{AsyncWriteExt, BufReader, BufWriter};

        let n = node(7067);
        let peer_cert = PhiCert::generate(CertBits::B256).expect("gen cert");
        let shared = [7u8; 32];

        let (mut far_write, near_read)  = tokio::io::duplex(8192);  // peer → us
        let (near_write, mut far_read)  = tokio::io::duplex(8192);  // us → peer

        let info = crate::dht::PeerInfo {
            node_id:    peer_cert.node_id(),
            host:       "203.0.113.9".into(),
            port:       7700,
            cert:       peer_cert.to_wire(),
            static_pub: hex::encode([9u8; 32]),
        };
        Arc::clone(&n).register_peer(
            info.clone(),
            Arc::new(Session::new(&shared, false)),
            BufReader::new(near_read),
            BufWriter::new(near_write),
            None,
        ).await.unwrap();

        // Keep the write direction drained and open, so nothing the writer
        // does can fail for lack of a reader.
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let mut buf = [0u8; 4096];
            while far_read.read(&mut buf).await.map(|k| k > 0).unwrap_or(false) {}
        });

        let conn = n.peers.read().await.values().next().cloned().unwrap();
        assert_eq!(n.live_link_count(), 1, "precondition: one live link");

        // EOF the read direction only. The write direction stays open.
        far_write.shutdown().await.ok();

        tokio::time::sleep(Duration::from_millis(500)).await;

        assert_eq!(n.all_peers().await.len(), 0, "the entry must be dropped on EOF");
        assert_eq!(n.live_link_count(), 0, "the reader must be gone");
        // The assertion that catches the bug: a surviving writer keeps the
        // socket open and keeps padding a peer this node has forgotten.
        assert!(conn.is_closed(),
                "writer task survived the reader exit — the link is only half \
                 torn down and this node is still padding a forgotten peer");
    }
}
