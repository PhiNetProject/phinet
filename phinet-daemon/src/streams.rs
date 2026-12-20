//! Hidden-service streams for local applications.
//!
//! * `run_socks`: a SOCKS5 proxy on localhost. CONNECT to
//!   `<hs_id>.phinet:<port>` opens a stream to virtual port `<port>`
//!   of that hidden service. Nothing else is accepted: IP addresses and
//!   other domain names are refused, so an application pointed at this
//!   proxy cannot leak a clearnet connection through it.
//! * `run_forward`: streams arriving at virtual port `vport` of the hidden
//!   service(s) this node hosts are connected to a local TCP service (the
//!   counterpart of Tor's HiddenServicePort).

use phinet_core::directory::ConsensusDocument;
use phinet_core::node::hs_stream::{HsStream, HsStreamReader, HsStreamWriter};
use phinet_core::node::PhiNode;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info, warn};

/// Rendezvous attempts per connection: a random path draw on a small
/// network can collide with the service's own node (see hs_fetch).
pub const CONNECT_ATTEMPTS: u32 = 4;

/// The consensus a client builds circuits from: the verified cached one,
/// or on a `--testnet` node a stand-in built from connected peers.
pub async fn client_consensus(node: &Arc<PhiNode>) -> Result<ConsensusDocument, String> {
    node.circuit_consensus().await
}

/// `<address>.phinet` → the service's address, lowercased. Only
/// addresses whose checksum and version check out (`hs_identity::parse_hs_id`).
pub fn parse_phinet_host(host: &str) -> Option<String> {
    let id = host.strip_suffix(".phinet")?.to_ascii_lowercase();
    phinet_core::hs_identity::parse_hs_id(&id)?;
    Some(id)
}

/// Opens a stream to `port` of hidden service `hs_id`.
pub async fn connect_hs(node: &Arc<PhiNode>, hs_id: &str, port: u16) -> Result<HsStream, String> {
    let desc = node.lookup_hs_descriptor(hs_id).await.ok_or_else(|| format!("no descriptor for {hs_id}"))?;
    let consensus = client_consensus(node).await?;
    let mut last = String::new();
    for attempt in 1..=CONNECT_ATTEMPTS {
        match Arc::clone(node).hs_connect(&desc, &[], &consensus, port).await {
            Ok(s) => return Ok(s),
            Err(e) => {
                let e = e.to_string();
                if e.contains("refused") {
                    return Err(e);
                }
                warn!("hs connect {}…:{port} attempt {attempt}/{CONNECT_ATTEMPTS}: {e}", &hs_id[..12]);
                last = e;
            }
        }
    }
    Err(last)
}

/// Copies bytes both ways until either side closes, then closes both.
pub async fn pump(tcp: TcpStream, stream: HsStream) {
    let (tr, tw) = tcp.into_split();
    let (sr, sw) = stream.split();
    let up = tokio::spawn(tcp_to_stream(tr, sw.clone()));
    let down = tokio::spawn(stream_to_tcp(sr, tw));
    // whichever direction finishes first ends the connection
    tokio::select! {
        _ = up => {}
        _ = down => {}
    }
    sw.close().await;
}

async fn tcp_to_stream(mut r: OwnedReadHalf, w: HsStreamWriter) {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if w.send(&buf[..n]).await.is_err() {
                    break;
                }
            }
        }
    }
}

async fn stream_to_tcp(mut r: HsStreamReader, mut w: OwnedWriteHalf) {
    while let Some(chunk) = r.recv().await {
        if w.write_all(&chunk).await.is_err() {
            break;
        }
    }
    let _ = w.shutdown().await;
}

// ── SOCKS5 (RFC 1928), CONNECT only, no authentication ───────────────

const REP_OK: u8 = 0x00;
const REP_FAILURE: u8 = 0x01;
const REP_NOT_ALLOWED: u8 = 0x02;
const REP_HOST_UNREACHABLE: u8 = 0x04;
const REP_CONN_REFUSED: u8 = 0x05;
const REP_CMD_UNSUPPORTED: u8 = 0x07;
const REP_ATYP_UNSUPPORTED: u8 = 0x08;

async fn reply(s: &mut TcpStream, code: u8) -> std::io::Result<()> {
    s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

/// Reads the SOCKS5 greeting and CONNECT request. Returns (host, port), or
/// None after replying with an error.
async fn socks_request(s: &mut TcpStream) -> std::io::Result<Option<(String, u16)>> {
    let mut h = [0u8; 2];
    s.read_exact(&mut h).await?;
    if h[0] != 5 {
        return Ok(None);
    }
    let mut methods = vec![0u8; h[1] as usize];
    s.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        s.write_all(&[5, 0xff]).await?; // no acceptable method
        return Ok(None);
    }
    s.write_all(&[5, 0]).await?;
    let mut r = [0u8; 4];
    s.read_exact(&mut r).await?;
    if r[0] != 5 {
        return Ok(None);
    }
    let host = match r[3] {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a).await?;
            None
        }
        4 => {
            let mut a = [0u8; 16];
            s.read_exact(&mut a).await?;
            None
        }
        3 => {
            let mut n = [0u8; 1];
            s.read_exact(&mut n).await?;
            let mut d = vec![0u8; n[0] as usize];
            s.read_exact(&mut d).await?;
            Some(String::from_utf8_lossy(&d).to_string())
        }
        _ => {
            reply(s, REP_ATYP_UNSUPPORTED).await?;
            return Ok(None);
        }
    };
    let mut p = [0u8; 2];
    s.read_exact(&mut p).await?;
    let port = u16::from_be_bytes(p);
    if r[1] != 1 {
        reply(s, REP_CMD_UNSUPPORTED).await?;
        return Ok(None);
    }
    match host {
        Some(h) => Ok(Some((h, port))),
        None => {
            // raw IPs would be a clearnet connection: never
            reply(s, REP_NOT_ALLOWED).await?;
            Ok(None)
        }
    }
}

async fn socks_conn(node: Arc<PhiNode>, mut s: TcpStream) -> std::io::Result<()> {
    let Some((host, port)) = socks_request(&mut s).await? else { return Ok(()) };
    let Some(hs_id) = parse_phinet_host(&host) else {
        debug!("socks: refusing non-.phinet host {host}");
        return reply(&mut s, REP_NOT_ALLOWED).await;
    };
    match connect_hs(&node, &hs_id, port).await {
        Ok(stream) => {
            reply(&mut s, REP_OK).await?;
            pump(s, stream).await;
        }
        Err(e) => {
            info!("socks: {}…:{port}: {e}", &hs_id[..12]);
            let code = if e.contains("refused") {
                REP_CONN_REFUSED
            } else if e.contains("no descriptor") {
                REP_HOST_UNREACHABLE
            } else {
                REP_FAILURE
            };
            reply(&mut s, code).await?;
        }
    }
    Ok(())
}

pub async fn run_socks(node: Arc<PhiNode>, addr: SocketAddr) -> std::io::Result<()> {
    let l = TcpListener::bind(addr).await?;
    info!("SOCKS5 for .phinet streams on {}", l.local_addr()?);
    loop {
        let (s, _) = l.accept().await?;
        let n = Arc::clone(&node);
        tokio::spawn(async move {
            if let Err(e) = socks_conn(n, s).await {
                debug!("socks: {e}");
            }
        });
    }
}

/// Connects streams for virtual port `vport` to `target`.
pub async fn run_forward(node: Arc<PhiNode>, vport: u16, target: SocketAddr) {
    let mut incoming = node.listen_hs_streams(vport).await;
    info!("hidden-service port {vport} → {target}");
    while let Some(stream) = incoming.recv().await {
        tokio::spawn(async move {
            match TcpStream::connect(target).await {
                Ok(tcp) => pump(tcp, stream).await,
                Err(e) => {
                    warn!("hs forward {vport} → {target}: {e}");
                    stream.close().await;
                }
            }
        });
    }
}

/// Parses `VPORT=HOST:PORT`.
pub fn parse_forward(s: &str) -> Option<(u16, SocketAddr)> {
    let (v, t) = s.split_once('=')?;
    Some((v.parse().ok()?, t.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_hosts_and_forwards() {
        let pk = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]).verifying_key().to_bytes();
        let id = phinet_core::hs_identity::derive_hs_id(&pk);
        assert_eq!(parse_phinet_host(&format!("{id}.phinet")).as_deref(), Some(id.as_str()));
        assert_eq!(parse_phinet_host(&format!("{}.phinet", id.to_uppercase())).as_deref(), Some(id.as_str()));
        assert_eq!(parse_phinet_host(&format!("{}.phinet", &id[..55])), None);
        assert_eq!(parse_phinet_host("example.com"), None);
        assert_eq!(parse_phinet_host("abc.phinet"), None);
        assert_eq!(parse_phinet_host(&format!("{id}.phinet.evil.com")), None);
        // One changed character breaks the checksum.
        let typo = format!("{}{}", if id.starts_with('a') { "b" } else { "a" }, &id[1..]);
        assert_eq!(parse_phinet_host(&format!("{typo}.phinet")), None);
        // Old hex ids are gone.
        assert_eq!(parse_phinet_host(&format!("{}.phinet", "ab".repeat(32))), None);
        assert_eq!(parse_forward("37372=127.0.0.1:37380"), Some((37372, "127.0.0.1:37380".parse().unwrap())));
        assert_eq!(parse_forward("x=127.0.0.1:1"), None);
        assert_eq!(parse_forward("1=nohost"), None);
    }
}
