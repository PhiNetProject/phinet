// phinet-core/src/node/exit_stream.rs
//! Byte streams to the ordinary internet through an exit relay.
//!
//! A stream is a RELAY_BEGIN on a circuit whose last hop is the exit; the
//! exit connects to `host:port` and the two directions are pumped as DATA
//! cells (tor-spec §6). This module wraps that in a reader and a writer that
//! do the stream-level flow control the cells need:
//!
//! * the reader sends a stream SENDME for every `STREAM_SENDME_INC` cells
//!   the application has *consumed*, so a slow application holds the exit
//!   back instead of overflowing the client's buffer;
//! * the writer waits for the window to reopen instead of failing when it
//!   has sent a full window that the exit hasn't acknowledged yet.
//!
//! Which circuit a stream rides is decided by `exit_connect`: circuits are
//! kept per isolation key (Tor's IsolateSOCKSAuth and IsolateClientAddr)
//! and stop taking new streams after `MAX_CIRCUIT_DIRTINESS`.

use super::PhiNode;
use crate::circuit::{CircuitId, RelayCommand, RELAY_DATA_MAX};
use crate::stream::{EndReason, STREAM_SENDME_INC};
use crate::{Error, Result};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tracing::debug;

/// How long a circuit takes new streams after its first one (Tor's
/// MaxCircuitDirtiness). Streams already on it keep running.
pub const MAX_CIRCUIT_DIRTINESS: Duration = Duration::from_secs(10 * 60);

/// How long to wait for CONNECTED from the exit.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a writer waits for its window to reopen before giving up.
pub const WINDOW_WAIT: Duration = Duration::from_secs(60);

/// One stream through an exit.
pub struct ExitStream {
    pub reader: ExitStreamReader,
    pub writer: ExitStreamWriter,
}

pub struct ExitStreamReader {
    node: Arc<PhiNode>,
    cid: CircuitId,
    id: u16,
    rx: mpsc::Receiver<Vec<u8>>,
    consumed: i32,
}

#[derive(Clone)]
pub struct ExitStreamWriter {
    node: Arc<PhiNode>,
    cid: CircuitId,
    id: u16,
}

impl ExitStream {
    pub fn split(self) -> (ExitStreamReader, ExitStreamWriter) { (self.reader, self.writer) }
}

impl ExitStreamReader {
    /// Next chunk from the exit; `None` once the stream has closed.
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        let chunk = self.rx.recv().await?;
        self.consumed += 1;
        if self.consumed >= STREAM_SENDME_INC {
            self.consumed = 0;
            let _ = self.node.send_stream_relay(
                self.cid, self.id, RelayCommand::SendMe, Vec::new()).await;
        }
        Some(chunk)
    }
}

impl ExitStreamWriter {
    /// Send bytes, waiting while the stream or circuit window is full.
    pub async fn send(&self, bytes: &[u8]) -> Result<()> {
        for chunk in bytes.chunks(RELAY_DATA_MAX) {
            let deadline = Instant::now() + WINDOW_WAIT;
            loop {
                match self.node.stream_write(self.cid, self.id, chunk).await {
                    Ok(()) => break,
                    Err(e) => {
                        let msg = e.to_string();
                        let full = msg.contains("window exhausted") || msg.contains("window full");
                        if !full || Instant::now() >= deadline { return Err(e); }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
        }
        Ok(())
    }

    pub async fn close(&self) {
        let _ = self.node.stream_close(self.cid, self.id, EndReason::Done).await;
    }
}

/// A circuit kept for one isolation key.
#[derive(Clone, Debug)]
pub(crate) struct ExitCircuit {
    pub cid: CircuitId,
    pub exit_policy_summary: String,
    pub first_used: Instant,
}

pub(crate) type ExitCircuits = std::sync::Mutex<HashMap<String, ExitCircuit>>;

impl PhiNode {
    /// Open a stream to `target` ("host:port") on an existing circuit and
    /// wait for the exit to connect.
    pub async fn open_exit_stream(self: &Arc<Self>, cid: CircuitId, target: &str) -> Result<ExitStream> {
        let (id, rx, ready) = self.stream_open(cid, target).await?;
        match tokio::time::timeout(CONNECT_TIMEOUT, ready).await {
            Ok(Ok(())) => Ok(ExitStream {
                reader: ExitStreamReader { node: Arc::clone(self), cid, id, rx, consumed: 0 },
                writer: ExitStreamWriter { node: Arc::clone(self), cid, id },
            }),
            // The exit ended the stream before connecting: policy, an
            // unresolvable name or a refused connection.
            Ok(Err(_)) => Err(Error::Handshake(format!("exit refused {target}"))),
            Err(_) => {
                let _ = self.stream_close(cid, id, EndReason::Timeout).await;
                Err(Error::Handshake(format!("exit timed out connecting to {target}")))
            }
        }
    }

    /// Open a stream to `host:port` through an exit, on the circuit kept for
    /// `isolation`, building one when there's none that may carry it.
    ///
    /// Streams with different isolation keys never share a circuit, so two
    /// applications (or two SOCKS identities) can't be linked by the exit
    /// seeing them arrive together.
    pub async fn exit_connect(self: &Arc<Self>, host: &str, port: u16, isolation: &str) -> Result<ExitStream> {
        let target = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else { format!("{host}:{port}") };
        let mut last = Error::Handshake("no circuit".into());
        for _ in 0..2 {
            let cid = self.exit_circuit_for(isolation, port).await?;
            match self.open_exit_stream(cid, &target).await {
                Ok(s) => return Ok(s),
                Err(e) => {
                    // A refusal is the exit's answer about the target, not a
                    // broken circuit; the other failures get a fresh one.
                    if e.to_string().contains("refused") { return Err(e); }
                    debug!("exit stream to {target} failed ({e}); trying a new circuit");
                    self.exit_circuits.lock().unwrap().remove(isolation);
                    last = e;
                }
            }
        }
        Err(last)
    }

    async fn exit_circuit_for(self: &Arc<Self>, isolation: &str, port: u16) -> Result<CircuitId> {
        let reuse = {
            let map = self.exit_circuits.lock().unwrap();
            map.get(isolation).filter(|c| c.first_used.elapsed() < MAX_CIRCUIT_DIRTINESS
                && crate::exit_policy::summary_allows(&c.exit_policy_summary, port)).cloned()
        };
        if let Some(c) = reuse {
            if self.circuits.read().await.origins.contains_key(&c.cid) { return Ok(c.cid); }
        }
        let consensus = self.circuit_consensus().await.map_err(Error::Handshake)?;
        let guard = self.entry_guard(&consensus, &[]).await?;
        let me = hex::encode(self.node_id());
        let path = {
            let mut rng = rand::thread_rng();
            let mut chosen = None;
            for _ in 0..24 {
                let p = crate::path_select::select_path(&mut rng, &consensus, &[me.clone()], Some(&guard))
                    .map_err(|crate::path_select::PathError::InsufficientRelays(s)| Error::Handshake(s))?;
                let exit = p.hops.last().map(|h| h.node_id_hex.clone()).unwrap_or_default();
                let summary = consensus.peers.iter().find(|q| q.node_id_hex == exit)
                    .map(|q| q.exit_policy_summary.clone()).unwrap_or_default();
                if crate::exit_policy::summary_allows(&summary, port) { chosen = Some((p, summary)); break; }
            }
            chosen.ok_or_else(|| Error::Handshake(format!("no exit relay accepts port {port}")))?
        };
        let specs = path.0.to_link_specs()
            .map_err(|e| Error::Handshake(format!("exit circuit: link specs: {e:?}")))?;
        let cid = Arc::clone(self).build_circuit(specs).await?;
        self.exit_circuits.lock().unwrap().insert(isolation.to_string(), ExitCircuit {
            cid, exit_policy_summary: path.1, first_used: Instant::now(),
        });
        Ok(cid)
    }
}

// ── RESOLVE (tor-spec §6.4) ───────────────────────────────────────────

/// How long a client waits for RESOLVED.
pub const RESOLVE_TIMEOUT: Duration = Duration::from_secs(20);

const ANSWER_V4: u8 = 4;
const ANSWER_V6: u8 = 6;
const ANSWER_ERR_TRANSIENT: u8 = 0xF0;
const ANSWER_ERR: u8 = 0xF1;

pub(crate) type ResolveWaiters =
    std::sync::Mutex<HashMap<(CircuitId, u16), tokio::sync::oneshot::Sender<Vec<u8>>>>;

/// RESOLVED body: `type, len, value, ttl(4)` per answer.
pub fn encode_resolved(addrs: &[std::net::IpAddr], err: Option<u8>) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(e) = err {
        out.extend_from_slice(&[e, 0]);
        out.extend_from_slice(&0u32.to_be_bytes());
        return out;
    }
    for a in addrs {
        match a {
            std::net::IpAddr::V4(v) => { out.extend_from_slice(&[ANSWER_V4, 4]); out.extend_from_slice(&v.octets()); }
            std::net::IpAddr::V6(v) => { out.extend_from_slice(&[ANSWER_V6, 16]); out.extend_from_slice(&v.octets()); }
        }
        out.extend_from_slice(&60u32.to_be_bytes());
    }
    out
}

/// The addresses in a RESOLVED body; an error answer or garbage gives none.
pub fn decode_resolved(mut b: &[u8]) -> Vec<std::net::IpAddr> {
    let mut out = Vec::new();
    while b.len() >= 2 {
        let (t, l) = (b[0], b[1] as usize);
        if b.len() < 2 + l + 4 { break; }
        let v = &b[2..2 + l];
        match (t, l) {
            (ANSWER_V4, 4) => out.push(std::net::IpAddr::from(<[u8; 4]>::try_from(v).unwrap())),
            (ANSWER_V6, 16) => out.push(std::net::IpAddr::from(<[u8; 16]>::try_from(v).unwrap())),
            _ => {}
        }
        b = &b[2 + l + 4..];
    }
    out
}

impl PhiNode {
    /// Exit side: look a name up for the client and answer with its public
    /// addresses. Private and reserved addresses, and this relay's own, are
    /// left out of the answer: an exit that answered with them would map its
    /// own network for anyone who asked.
    pub(super) async fn handle_exit_resolve(
        &self,
        from_peer: [u8; 32],
        cid: CircuitId,
        stream_id: u16,
        data: &[u8],
    ) {
        let end = data.iter().position(|b| *b == 0).unwrap_or(data.len());
        let host = String::from_utf8_lossy(&data[..end]).to_string();
        let own: Vec<std::net::IpAddr> = self.host.parse().into_iter().collect();
        let body = if host.is_empty() || host.ends_with(".in-addr.arpa") || host.ends_with(".ip6.arpa") {
            encode_resolved(&[], Some(ANSWER_ERR))
        } else {
            match tokio::time::timeout(Duration::from_secs(10),
                tokio::net::lookup_host(format!("{host}:0"))).await
            {
                Ok(Ok(it)) => {
                    let mut addrs: Vec<std::net::IpAddr> = it.map(|a| a.ip())
                        .filter(|ip| !crate::exit_policy::is_private(ip) && !own.contains(ip))
                        .collect();
                    addrs.dedup();
                    if addrs.is_empty() { encode_resolved(&[], Some(ANSWER_ERR)) }
                    else { encode_resolved(&addrs, None) }
                }
                Ok(Err(_)) => encode_resolved(&[], Some(ANSWER_ERR)),
                Err(_) => encode_resolved(&[], Some(ANSWER_ERR_TRANSIENT)),
            }
        };
        self.send_exit_relay(from_peer, cid, RelayCommand::Resolved, stream_id, body).await;
    }

    pub(super) fn deliver_resolved(&self, cid: CircuitId, stream_id: u16, data: &[u8]) {
        if let Some(tx) = self.resolve_waiters.lock().unwrap().remove(&(cid, stream_id)) {
            let _ = tx.send(data.to_vec());
        }
    }

    /// Look `host` up at an exit, on the circuit kept for `isolation`, so
    /// the name never reaches this machine's own resolver.
    pub async fn exit_resolve(self: &Arc<Self>, host: &str, isolation: &str) -> Result<Vec<std::net::IpAddr>> {
        let cid = self.exit_circuit_for(isolation, 443).await?;
        self.resolve_on(cid, host).await
    }

    /// Look `host` up at the last hop of circuit `cid`.
    pub async fn resolve_on(self: &Arc<Self>, cid: CircuitId, host: &str) -> Result<Vec<std::net::IpAddr>> {
        let id = {
            let mgr = self.circuits.read().await;
            mgr.origins.get(&cid).map(|c| c.streams.fresh_id())
                .ok_or_else(|| Error::Handshake("resolve: circuit gone".into()))?
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.resolve_waiters.lock().unwrap().insert((cid, id), tx);
        let mut q = host.as_bytes().to_vec();
        q.push(0);
        if let Err(e) = self.send_stream_relay(cid, id, RelayCommand::Resolve, q).await {
            self.resolve_waiters.lock().unwrap().remove(&(cid, id));
            return Err(e);
        }
        let body = tokio::time::timeout(RESOLVE_TIMEOUT, rx).await;
        self.resolve_waiters.lock().unwrap().remove(&(cid, id));
        match body {
            Ok(Ok(b)) => {
                let addrs = decode_resolved(&b);
                if addrs.is_empty() { Err(Error::Handshake(format!("exit could not resolve {host}"))) }
                else { Ok(addrs) }
            }
            _ => Err(Error::Handshake(format!("resolve of {host} timed out"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn resolved_answers_round_trip() {
        let a: Vec<std::net::IpAddr> = vec!["93.184.216.34".parse().unwrap(), "2606:2800:220:1::1".parse().unwrap()];
        assert_eq!(decode_resolved(&encode_resolved(&a, None)), a);
        assert!(decode_resolved(&encode_resolved(&[], Some(ANSWER_ERR))).is_empty());
        assert!(decode_resolved(&[4, 4, 1, 2]).is_empty(), "truncated answer");
    }
}
