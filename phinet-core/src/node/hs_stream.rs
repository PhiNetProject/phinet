// phinet-core/src/node/hs_stream.rs
//! Long-lived, bidirectional byte streams to hidden services.
//!
//! `hs_fetch` carries one request and one response over a rendezvous
//! circuit. A stream reuses the same rendezvous (`hs_rendezvous`) but keeps
//! the circuit open as a full-duplex pipe, so protocols with their own
//! framing (a cryptocurrency's peer protocol, a chat session, ...) can run
//! over a hidden service.
//!
//! Wire protocol on the end-to-end layer of the RP circuit:
//!
//! ```text
//!   client                                   hidden service
//!   DATA "OPEN <port>"          ──────────▶  listener for <port>?
//!                               ◀──────────  DATA "PHINET-STREAM-OK"   (yes)
//!                               ◀──────────  END                        (no)
//!   DATA <bytes> ...            ◀────────▶   DATA <bytes> ...
//!   END (either side)                        stream closed both ways
//! ```
//!
//! `<port>` is a virtual port, like Tor's HiddenServicePort: it selects
//! which local listener on the service node receives the stream. A circuit
//! DESTROY anywhere on the path also closes the stream.
//!
//! Flow control: end-to-end cells are not windowed (as for `hs_fetch`), so
//! a sender is not slowed by a slow receiver; per-stream buffering is
//! unbounded. Suitable for low-volume protocols.

use super::PhiNode;
use crate::circuit::{CircuitId, RelayCommand, RELAY_DATA_MAX};
use crate::{Error, Result};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{debug, info};

/// First DATA cell of a stream request: `OPEN <virtual port>`.
pub const STREAM_OPEN: &[u8] = b"OPEN ";
/// The service's acceptance, sent as its own DATA cell before any payload.
pub const STREAM_OK: &[u8] = b"PHINET-STREAM-OK";
/// How long a client waits for acceptance after the rendezvous.
pub const STREAM_ACCEPT_TIMEOUT: Duration = Duration::from_secs(30);

/// One end of a hidden-service stream.
pub struct HsStream {
    pub cid: CircuitId,
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    node: Arc<PhiNode>,
}

/// Receiving half of a split stream.
pub struct HsStreamReader {
    pub cid: CircuitId,
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
}

/// Sending half of a split stream (cloneable).
#[derive(Clone)]
pub struct HsStreamWriter {
    pub cid: CircuitId,
    node: Arc<PhiNode>,
}

impl HsStream {
    /// Next chunk from the other side; None once the stream has closed.
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        self.rx.recv().await
    }
    pub async fn send(&self, bytes: &[u8]) -> Result<()> {
        send_chunks(&self.node, self.cid, bytes).await
    }
    pub fn split(self) -> (HsStreamReader, HsStreamWriter) {
        (HsStreamReader { cid: self.cid, rx: self.rx }, HsStreamWriter { cid: self.cid, node: self.node })
    }
    pub async fn close(self) {
        close(&self.node, self.cid).await
    }
}

impl HsStreamReader {
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        self.rx.recv().await
    }
}

impl HsStreamWriter {
    pub async fn send(&self, bytes: &[u8]) -> Result<()> {
        send_chunks(&self.node, self.cid, bytes).await
    }
    /// Ends the stream for both sides and tears the circuit down.
    pub async fn close(&self) {
        close(&self.node, self.cid).await
    }
}

async fn send_chunks(node: &Arc<PhiNode>, cid: CircuitId, bytes: &[u8]) -> Result<()> {
    if !node.hs_streams.read().await.contains_key(&cid) {
        return Err(Error::Handshake("hs stream: closed".into()));
    }
    for piece in bytes.chunks(RELAY_DATA_MAX) {
        node.send_origin_relay(cid, RelayCommand::Data, piece.to_vec()).await?;
    }
    Ok(())
}

async fn close(node: &Arc<PhiNode>, cid: CircuitId) {
    if node.hs_streams.write().await.remove(&cid).is_some() {
        let _ = node.send_origin_relay(cid, RelayCommand::End, vec![crate::stream::EndReason::Done as u8]).await;
        let _ = node.destroy_circuit(cid).await;
    }
}

impl PhiNode {
    /// Accept streams opened to virtual `port` of the hidden service(s)
    /// this node hosts. Replaces any previous listener for that port.
    pub async fn listen_hs_streams(&self, port: u16) -> mpsc::UnboundedReceiver<HsStream> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.hs_stream_listeners.write().await.insert(port, tx);
        rx
    }

    /// Stop accepting streams on `port`.
    pub async fn unlisten_hs_streams(&self, port: u16) {
        self.hs_stream_listeners.write().await.remove(&port);
    }

    /// Opens a stream to virtual `port` of the hidden service described by
    /// `descriptor`. Fails if the rendezvous fails, or the service has no
    /// listener on that port.
    pub async fn hs_connect(
        self: Arc<Self>,
        descriptor: &crate::wire::HsDescriptor,
        client_secrets: &[x25519_dalek::StaticSecret],
        consensus: &crate::directory::ConsensusDocument,
        port: u16,
    ) -> Result<HsStream> {
        let cid = Arc::clone(&self).hs_rendezvous(descriptor, client_secrets, consensus).await?;
        let (tx, mut rx) = mpsc::unbounded_channel();
        // register before sending OPEN, so the acceptance cannot race ahead
        self.hs_streams.write().await.insert(cid, tx);
        let mut req = STREAM_OPEN.to_vec();
        req.extend_from_slice(port.to_string().as_bytes());
        if let Err(e) = self.send_origin_relay(cid, RelayCommand::Data, req).await {
            close(&self, cid).await;
            return Err(Error::Handshake(format!("hs_connect: send OPEN: {e}")));
        }
        match tokio::time::timeout(STREAM_ACCEPT_TIMEOUT, rx.recv()).await {
            Ok(Some(first)) if first == STREAM_OK => {
                info!("hs_connect: stream open on circuit {:?} (port {port})", cid);
                Ok(HsStream { cid, rx, node: self })
            }
            Ok(Some(_)) => {
                close(&self, cid).await;
                Err(Error::Handshake("hs_connect: unexpected reply to OPEN".into()))
            }
            Ok(None) => {
                let _ = self.destroy_circuit(cid).await;
                Err(Error::Handshake(format!("hs_connect: service refused port {port} (no listener)")))
            }
            Err(_) => {
                close(&self, cid).await;
                Err(Error::Handshake("hs_connect: timed out waiting for acceptance".into()))
            }
        }
    }

    /// Hidden-service side: an `OPEN <port>` request on an established
    /// rendezvous circuit. Accepts it if a listener exists, else ends it.
    pub(super) async fn accept_hs_stream(self: Arc<Self>, cid: CircuitId, request: &[u8]) {
        let port = std::str::from_utf8(&request[STREAM_OPEN.len()..]).ok().and_then(|p| p.trim().parse::<u16>().ok());
        let listener = match port {
            Some(p) => self.hs_stream_listeners.read().await.get(&p).cloned(),
            None => None,
        };
        let Some(listener) = listener else {
            debug!("hs stream: refused {:?} (port {:?} has no listener)", cid, port);
            let _ = self.send_origin_relay(cid, RelayCommand::End, vec![crate::stream::EndReason::Done as u8]).await;
            return;
        };
        let (tx, rx) = mpsc::unbounded_channel();
        self.hs_streams.write().await.insert(cid, tx);
        if self.send_origin_relay(cid, RelayCommand::Data, STREAM_OK.to_vec()).await.is_err() {
            self.hs_streams.write().await.remove(&cid);
            return;
        }
        let stream = HsStream { cid, rx, node: Arc::clone(&self) };
        if listener.send(stream).is_err() {
            // listener went away between lookup and handoff
            close(&self, cid).await;
        }
    }

    /// Delivers end-to-end DATA to a live stream. Returns false if `cid`
    /// carries no stream (so the caller handles it as fetch traffic).
    pub(super) async fn route_hs_stream_data(&self, cid: CircuitId, data: &[u8]) -> bool {
        let tx = self.hs_streams.read().await.get(&cid).cloned();
        match tx {
            Some(tx) => {
                let _ = tx.send(data.to_vec());
                true
            }
            None => false,
        }
    }

    /// The other side ended the stream, or the circuit died: closes the
    /// local receiver. Returns whether a stream existed.
    pub(super) async fn drop_hs_stream(&self, cid: CircuitId) -> bool {
        self.hs_streams.write().await.remove(&cid).is_some()
    }

    /// Number of open streams (diagnostics).
    pub async fn hs_stream_count(&self) -> usize {
        self.hs_streams.read().await.len()
    }
}
