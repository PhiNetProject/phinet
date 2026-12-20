// phinet-core/src/node/hsdir_circ.rs
//! Descriptor publish and fetch through circuits (rend-spec-v3 §2.2).
//!
//! A service never hands its descriptor to a directory over its own link,
//! and a client never asks for one over its own: either would tell that
//! directory which IP is behind (or visiting) the blinded key. Both build a
//! three-hop circuit (guard, vanguard, the directory) and exchange
//! `HsDescStore`/`HsDescStored` or `HsDescFetch`/`HsDescData` relay cells.
//! The directory side stores what arrives with `accept_sealed_descriptor`,
//! the same check and gossip as a descriptor that arrives by link.
//!
//! Only when there is no consensus to build circuits from (a node with too
//! few peers) do publish and lookup fall back to direct links, and that
//! fallback is counted and logged.

use super::*;
use crate::circuit::{CircuitId, RelayCommand, RELAY_DATA_MAX};
use crate::wire::SealedHsDescriptor;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::time;
use tracing::debug;

/// How many responsible directories a lookup tries, one after another.
const FETCH_TRIES: usize = 3;
/// Largest reassembled descriptor exchange a node accepts.
const MAX_EXCHANGE: usize = crate::hs_desc::MAX_BODY_HEX + 4096;

/// Split `bytes` into relay-cell chunks: a flag byte (1 on the last) then data.
pub(super) fn chunks(bytes: &[u8]) -> Vec<Vec<u8>> {
    let step = RELAY_DATA_MAX - 1;
    let mut out: Vec<Vec<u8>> = bytes.chunks(step)
        .map(|c| { let mut v = vec![0u8]; v.extend_from_slice(c); v })
        .collect();
    if out.is_empty() { out.push(vec![0u8]); }
    out.last_mut().unwrap()[0] = 1;
    out
}

impl PhiNode {
    /// Store a sealed descriptor that reached us as a directory, by link
    /// (`from` is the sending peer, who isn't gossiped back to) or by
    /// circuit (`from` is `None`). Returns whether it was accepted.
    pub(super) async fn accept_sealed_descriptor(
        &self,
        desc: SealedHsDescriptor,
        from: Option<[u8; 32]>,
    ) -> bool {
        // Check the blinded key's signature and the period before caching.
        // A directory can't read the descriptor, but it can refuse one
        // that wasn't signed by the key it is indexed under.
        if let Err(e) = crate::hs_desc::verify_sealed(&desc) {
            self.hs_rx.fetch_add(1, Ordering::Relaxed);
            self.hs_rx_verify_fail.fetch_add(1, Ordering::Relaxed);
            debug!("hs register: reject invalid descriptor at {}: {}",
                   &desc.blinded_pub[..12.min(desc.blinded_pub.len())], e);
            return false;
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
        // Authenticity is already established by verify_sealed
        // above: the signature binds hs_id -> identity_pub, the epoch
        // must be within ±1 of now, and the blinded key must match the
        // scalar-mul derivation. A "replayed" descriptor is therefore
        // either current and valid (re-storing it is idempotent and
        // refreshes the TTL — exactly what we want) or stale/forged
        // (rejected by verify_sealed, never reaching here). Replay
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
        let is_new_or_changed = match self.dht.get_hs(&desc.blinded_pub) {
            Some(existing) => existing.sig != desc.sig
                || existing.epoch != desc.epoch,
            None => true,
        };
        self.dht.put_hs(&desc);
        self.hs_rx_stored.fetch_add(1, Ordering::Relaxed);

        // Gossip onward across a partial mesh. On a fleet that isn't
        // fully connected, the publisher can only reach responsible
        // nodes it happens to be linked to at publish time; the rest
        // never receive the descriptor (observed as dht_keys=1 on one
        // responsible node and 0 on the others). Forwarding a
        // first-seen descriptor to our own peers lets it reach
        // responsible nodes the origin couldn't, in one hop. Safe for
        // the same reason RelayDesc gossip is: every receiver re-runs
        // verify_sealed, so forwarding can't launder a forgery. The
        // is_new_or_changed guard terminates the gossip — identical
        // refreshes are not re-sent, so there is no broadcast storm.
        if is_new_or_changed {
            for p in self.peer_conns().await {
                if Some(p.info.node_id) != from {
                    let _ = p.send_msg(&Message::HsRegister(
                        crate::wire::HsRegister { descriptor: desc.clone() }
                    )).await;
                }
            }
        }
        true
    }

    /// Directory side: a chunk of `HsDescStore` arrived at the end of a
    /// circuit. Reassemble, accept, and answer `HsDescStored` with one
    /// byte: 1 accepted, 0 refused.
    pub(super) async fn hsdir_store_chunk(&self, from_peer: [u8; 32], cid: CircuitId, data: &[u8]) {
        let Some((&flag, bytes)) = data.split_first() else { return };
        let done = {
            let mut up = self.hsdir_uploads.lock().unwrap();
            let buf = up.entry((from_peer, cid)).or_default();
            if buf.len() + bytes.len() > MAX_EXCHANGE {
                up.remove(&(from_peer, cid));
                return;
            }
            buf.extend_from_slice(bytes);
            if flag == 1 { up.remove(&(from_peer, cid)) } else { None }
        };
        let Some(buf) = done else { return };
        let ok = match serde_json::from_slice::<SealedHsDescriptor>(&buf) {
            Ok(d) => self.accept_sealed_descriptor(d, None).await,
            Err(_) => false,
        };
        self.send_backward_relay(from_peer, cid, RelayCommand::HsDescStored,
                                 vec![1, ok as u8]).await;
    }

    /// Directory side: answer `HsDescFetch` (flag byte, 32-byte blinded key) with
    /// the descriptor we hold, in `HsDescData` chunks; an empty last chunk
    /// means we have none.
    pub(super) async fn hsdir_fetch(&self, from_peer: [u8; 32], cid: CircuitId, data: &[u8]) {
        // One chunk: flag byte, then the key.
        let Some(key) = data.get(1..33) else { return };
        let found = self.dht.get_hs(&hex::encode(key))
            .and_then(|d| serde_json::to_vec(&d).ok())
            .unwrap_or_default();
        for c in chunks(&found) {
            self.send_backward_relay(from_peer, cid, RelayCommand::HsDescData, c).await;
        }
    }

    /// Origin side: a reply chunk on one of our directory circuits.
    pub(super) async fn hsdir_reply_chunk(&self, cid: CircuitId, data: &[u8]) {
        let Some((&flag, bytes)) = data.split_first() else { return };
        let mut w = self.hsdir_waiters.lock().unwrap();
        let Some((buf, _)) = w.get_mut(&cid) else { return };
        if buf.len() + bytes.len() > MAX_EXCHANGE {
            w.remove(&cid);
            return;
        }
        buf.extend_from_slice(bytes);
        if flag == 1 {
            if let Some((buf, tx)) = w.remove(&cid) { let _ = tx.send(buf); }
        }
    }

    /// Build a circuit to directory `dir`, send `cmd` with `payload`, and
    /// return the reassembled reply. The circuit is torn down afterwards.
    async fn hsdir_exchange(
        self: &Arc<Self>,
        consensus: &crate::directory::ConsensusDocument,
        dir: [u8; 32],
        cmd: RelayCommand,
        payload: &[u8],
    ) -> Result<Vec<u8>> {
        let specs = self.path_to_relay(consensus, &dir).await?;
        let cid = Arc::clone(self).build_hs_circuit(specs).await?;
        let rx = {
            let (tx, rx) = tokio::sync::oneshot::channel();
            self.hsdir_waiters.lock().unwrap().insert(cid, (Vec::new(), tx));
            rx
        };
        let mut res = Ok(());
        for c in chunks(payload) {
            if let Err(e) = self.send_origin_relay(cid, cmd, c).await { res = Err(e); break; }
        }
        let out = match res {
            Ok(()) => match time::timeout(Duration::from_secs(15), rx).await {
                Ok(Ok(v)) => Ok(v),
                _ => Err(Error::Handshake("directory did not answer".into())),
            },
            Err(e) => Err(e),
        };
        self.hsdir_waiters.lock().unwrap().remove(&cid);
        let _ = self.destroy_circuit(cid).await;
        out
    }

    /// The directories responsible for `hs_id` this period, from the
    /// consensus circuits are built from. `None` when there is none.
    async fn circuit_hsdirs(&self, hs_id: &str)
        -> Option<(crate::directory::ConsensusDocument, Vec<[u8; 32]>)>
    {
        let consensus = self.circuit_consensus().await.ok()?;
        let dirs = self.responsible_hsdirs_for(hs_id).await?;
        let dirs: Vec<[u8; 32]> = dirs.iter()
            .filter_map(|h| hex::decode(h).ok()?.try_into().ok())
            .collect();
        (!dirs.is_empty()).then_some((consensus, dirs))
    }

    /// Publish `sealed` to every responsible directory through circuits.
    /// Returns `None` if there is no consensus to build circuits from
    /// (the caller then publishes by link), else how many accepted it.
    pub(super) async fn upload_sealed_via_circuits(
        self: &Arc<Self>,
        hs_id: &str,
        sealed: &SealedHsDescriptor,
    ) -> Option<usize> {
        let (consensus, dirs) = self.circuit_hsdirs(hs_id).await?;
        let body = serde_json::to_vec(sealed).ok()?;
        let me = self.node_id();
        let mut jobs = Vec::new();
        for dir in dirs {
            if dir == me { continue; } // already stored locally
            let node = Arc::clone(self);
            let (c, b) = (consensus.clone(), body.clone());
            jobs.push(tokio::spawn(async move {
                node.hsdir_exchange(&c, dir, RelayCommand::HsDescStore, &b).await
                    .map(|r| r.first() == Some(&1))
                    .unwrap_or(false)
            }));
        }
        let mut ok = 0;
        for j in jobs { if j.await.unwrap_or(false) { ok += 1; } }
        Some(ok)
    }

    /// Fetch the sealed descriptor at `key` through circuits to the
    /// directories responsible for `hs_id`. `None` inside means no
    /// directory had it; outer `None` means there was no consensus.
    pub(super) async fn fetch_sealed_via_circuits(
        self: &Arc<Self>,
        hs_id: &str,
        key: &str,
    ) -> Option<Option<SealedHsDescriptor>> {
        let (consensus, mut dirs) = self.circuit_hsdirs(hs_id).await?;
        let key_bytes = hex::decode(key).ok()?;
        {
            use rand::seq::SliceRandom;
            dirs.shuffle(&mut rand::thread_rng());
        }
        let me = self.node_id();
        for dir in dirs.into_iter().filter(|d| *d != me).take(FETCH_TRIES) {
            match self.hsdir_exchange(&consensus, dir, RelayCommand::HsDescFetch, &key_bytes).await {
                Ok(bytes) if !bytes.is_empty() => {
                    if let Ok(d) = serde_json::from_slice::<SealedHsDescriptor>(&bytes) {
                        if d.blinded_pub == key && crate::hs_desc::verify_sealed(&d).is_ok() {
                            self.dht.put_hs(&d);
                            return Some(Some(d));
                        }
                    }
                }
                Ok(_) => {}
                Err(e) => debug!("hsdir fetch via {}: {e}", hex::encode(&dir[..6])),
            }
        }
        Some(None)
    }

    /// Count a publish or lookup that had to go over our own links.
    pub(super) fn note_direct_hsdir_use(&self) {
        self.hsdir_direct.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn chunks_mark_only_the_last_and_reassemble() {
        let data: Vec<u8> = (0..2000u32).map(|i| i as u8).collect();
        let c = chunks(&data);
        assert!(c.iter().all(|x| x.len() <= RELAY_DATA_MAX));
        assert!(c[..c.len() - 1].iter().all(|x| x[0] == 0));
        assert_eq!(c.last().unwrap()[0], 1);
        let back: Vec<u8> = c.iter().flat_map(|x| x[1..].to_vec()).collect();
        assert_eq!(back, data);
        assert_eq!(chunks(&[]), vec![vec![1u8]]);
    }
}
