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
//! Flow control (tor-spec §7.4, end to end): each side may have
//! `STREAM_WINDOW_START` cells unacknowledged. The reader sends an
//! end-to-end SENDME for every `STREAM_SENDME_INC` cells its application
//! has consumed, which reopens the sender's window. The receive buffer
//! holds at most a full window (`HS_STREAM_BUFFER`); a peer that sends past
//! its window has the stream closed on it. A slow reader therefore slows
//! the sender instead of growing memory without bound.

use super::PhiNode;
use crate::circuit::{CircuitId, RelayCommand, RELAY_DATA_MAX};
use crate::stream::{STREAM_SENDME_INC, STREAM_WINDOW_START};
use crate::{Error, Result};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Semaphore};
use tracing::{debug, info};

/// First DATA cell of a stream request: `OPEN <virtual port>`.
pub const STREAM_OPEN: &[u8] = b"OPEN ";
/// The service's acceptance, sent as its own DATA cell before any payload.
pub const STREAM_OK: &[u8] = b"PHINET-STREAM-OK";
/// How long a client waits for acceptance after the rendezvous.
pub const STREAM_ACCEPT_TIMEOUT: Duration = Duration::from_secs(30);

/// Cells a stream's receive buffer holds: the most a peer's window can
/// ever allow it to have in flight (the window caps at twice its start).
pub const HS_STREAM_BUFFER: usize = (STREAM_WINDOW_START * 2) as usize;

/// How long a sender waits for its window to reopen.
pub const HS_WINDOW_WAIT: Duration = Duration::from_secs(60);

/// What the node keeps for a live stream: where inbound cells go, and the
/// sender's window, shared with every writer clone.
#[derive(Clone)]
pub(crate) struct HsStreamEntry {
    tx: mpsc::Sender<Vec<u8>>,
    window: Arc<Semaphore>,
}

fn new_entry() -> (HsStreamEntry, mpsc::Receiver<Vec<u8>>) {
    let (tx, rx) = mpsc::channel(HS_STREAM_BUFFER);
    (HsStreamEntry { tx, window: Arc::new(Semaphore::new(STREAM_WINDOW_START as usize)) }, rx)
}

/// One end of a hidden-service stream.
pub struct HsStream {
    pub cid: CircuitId,
    reader: HsStreamReader,
    writer: HsStreamWriter,
}

/// Receiving half of a split stream.
pub struct HsStreamReader {
    pub cid: CircuitId,
    rx: mpsc::Receiver<Vec<u8>>,
    node: Arc<PhiNode>,
    consumed: i32,
}

/// Sending half of a split stream (cloneable).
#[derive(Clone)]
pub struct HsStreamWriter {
    pub cid: CircuitId,
    node: Arc<PhiNode>,
    window: Arc<Semaphore>,
}

impl HsStream {
    fn new(node: Arc<PhiNode>, cid: CircuitId, rx: mpsc::Receiver<Vec<u8>>, window: Arc<Semaphore>) -> Self {
        HsStream {
            cid,
            reader: HsStreamReader { cid, rx, node: Arc::clone(&node), consumed: 0 },
            writer: HsStreamWriter { cid, node, window },
        }
    }
    /// Next chunk from the other side; None once the stream has closed.
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        self.reader.recv().await
    }
    pub async fn send(&self, bytes: &[u8]) -> Result<()> {
        self.writer.send(bytes).await
    }
    pub fn split(self) -> (HsStreamReader, HsStreamWriter) {
        (self.reader, self.writer)
    }
    pub async fn close(self) {
        close(&self.writer.node, self.cid).await
    }
}

impl HsStreamReader {
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        let chunk = self.rx.recv().await?;
        // Acknowledge what the application has taken, so the other side's
        // window reopens only as fast as this side reads.
        self.consumed += 1;
        if self.consumed >= STREAM_SENDME_INC {
            self.consumed = 0;
            let _ = self.node.send_origin_relay(self.cid, RelayCommand::SendMe, Vec::new()).await;
        }
        Some(chunk)
    }
}

impl HsStreamWriter {
    /// Sends `bytes`, waiting while the window is closed.
    pub async fn send(&self, bytes: &[u8]) -> Result<()> {
        if !self.node.hs_streams.read().await.contains_key(&self.cid) {
            return Err(Error::Handshake("hs stream: closed".into()));
        }
        for piece in bytes.chunks(RELAY_DATA_MAX) {
            match tokio::time::timeout(HS_WINDOW_WAIT, self.window.acquire()).await {
                Ok(Ok(p)) => p.forget(),
                Ok(Err(_)) => return Err(Error::Handshake("hs stream: closed".into())),
                Err(_) => return Err(Error::Handshake(
                    "hs stream: the other side stopped acknowledging".into())),
            }
            self.node.send_origin_relay(self.cid, RelayCommand::Data, piece.to_vec()).await?;
        }
        Ok(())
    }
    /// Ends the stream for both sides and tears the circuit down.
    pub async fn close(&self) {
        close(&self.node, self.cid).await
    }
}

async fn close(node: &Arc<PhiNode>, cid: CircuitId) {
    // Take the entry out first: `destroy_circuit` locks the map again.
    let entry = node.hs_streams.write().await.remove(&cid);
    if let Some(e) = entry {
        e.window.close();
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
        let (entry, mut rx) = new_entry();
        let window = Arc::clone(&entry.window);
        // register before sending OPEN, so the acceptance cannot race ahead
        self.hs_streams.write().await.insert(cid, entry);
        let mut req = STREAM_OPEN.to_vec();
        req.extend_from_slice(port.to_string().as_bytes());
        if let Err(e) = self.send_origin_relay(cid, RelayCommand::Data, req).await {
            close(&self, cid).await;
            return Err(Error::Handshake(format!("hs_connect: send OPEN: {e}")));
        }
        match tokio::time::timeout(STREAM_ACCEPT_TIMEOUT, rx.recv()).await {
            Ok(Some(first)) if first == STREAM_OK => {
                info!("hs_connect: stream open on circuit {:?} (port {port})", cid);
                Ok(HsStream::new(self, cid, rx, window))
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
        let (entry, rx) = new_entry();
        let window = Arc::clone(&entry.window);
        self.hs_streams.write().await.insert(cid, entry);
        if self.send_origin_relay(cid, RelayCommand::Data, STREAM_OK.to_vec()).await.is_err() {
            self.hs_streams.write().await.remove(&cid);
            return;
        }
        let stream = HsStream::new(Arc::clone(&self), cid, rx, window);
        if listener.send(stream).is_err() {
            // listener went away between lookup and handoff
            close(&self, cid).await;
        }
    }

    /// Delivers end-to-end DATA to a live stream. Returns false if `cid`
    /// carries no stream (so the caller handles it as fetch traffic).
    ///
    /// A peer that sends more than its window allows fills the buffer; the
    /// stream is closed on it rather than buffered without bound.
    pub(super) async fn route_hs_stream_data(self: &Arc<Self>, cid: CircuitId, data: &[u8]) -> bool {
        let entry = self.hs_streams.read().await.get(&cid).cloned();
        match entry {
            Some(e) => {
                if let Err(mpsc::error::TrySendError::Full(_)) = e.tx.try_send(data.to_vec()) {
                    debug!("hs stream {:?}: peer sent past its window; closing", cid);
                    close(self, cid).await;
                }
                true
            }
            None => false,
        }
    }

    /// An end-to-end SENDME: the other side has read another batch, so our
    /// window reopens by that much (capped, as for every window).
    pub(super) async fn hs_stream_sendme(&self, cid: CircuitId) {
        if let Some(e) = self.hs_streams.read().await.get(&cid) {
            let room = (STREAM_WINDOW_START * 2) as usize - e.window.available_permits().min((STREAM_WINDOW_START * 2) as usize);
            e.window.add_permits((STREAM_SENDME_INC as usize).min(room));
        }
    }

    /// The other side ended the stream, or the circuit died: closes the
    /// local receiver. Returns whether a stream existed.
    pub(super) async fn drop_hs_stream(&self, cid: CircuitId) -> bool {
        let entry = self.hs_streams.write().await.remove(&cid);
        match entry {
            Some(e) => { e.window.close(); true }
            None => false,
        }
    }

    /// Number of open streams (diagnostics).
    pub async fn hs_stream_count(&self) -> usize {
        self.hs_streams.read().await.len()
    }
}
