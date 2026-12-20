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
