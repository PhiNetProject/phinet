//! Hidden-service streams for local applications.
//!
//! * `run_socks`: a SOCKS5 proxy on localhost. CONNECT to
//!   `<address>.phinet:<port>` opens a stream to virtual port `<port>`
//!   of that hidden service. Any other name or address goes out through
//!   an exit relay on a 3-hop circuit, as in Tor; nothing is ever
//!   connected directly from this machine, and a malformed `.phinet`
//!   name is refused rather than sent to an exit. Streams are isolated by
//!   the application's address and its SOCKS username and password
//!   (Tor's IsolateClientAddr and IsolateSOCKSAuth): a different
//!   username gets a different circuit.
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

/// A SOCKS request: where to, and the isolation key from the client's
/// username and password ("" when it sent none).
struct SocksRequest {
    cmd: u8,
    host: String,
    port: u16,
    auth: String,
}

/// Tor's SOCKS extension: resolve a name through the network.
const CMD_RESOLVE: u8 = 0xF0;

/// Reads the SOCKS5 greeting, optional username/password (RFC 1929) and
/// CONNECT request. Returns None after replying with an error.
async fn socks_request(s: &mut TcpStream) -> std::io::Result<Option<SocksRequest>> {
    let mut h = [0u8; 2];
    s.read_exact(&mut h).await?;
    if h[0] != 5 {
        return Ok(None);
    }
    let mut methods = vec![0u8; h[1] as usize];
    s.read_exact(&mut methods).await?;
    // Prefer username/password when offered: it carries no secret here,
    // only the application's choice of circuit.
    let mut auth = String::new();
    if methods.contains(&2) {
        s.write_all(&[5, 2]).await?;
        let mut v = [0u8; 2];
        s.read_exact(&mut v).await?;
        let mut user = vec![0u8; v[1] as usize];
        s.read_exact(&mut user).await?;
        let mut pl = [0u8; 1];
        s.read_exact(&mut pl).await?;
        let mut pass = vec![0u8; pl[0] as usize];
        s.read_exact(&mut pass).await?;
        s.write_all(&[1, 0]).await?;
        auth = format!("{}:{}", hex::encode(&user), hex::encode(&pass));
    } else if methods.contains(&0) {
        s.write_all(&[5, 0]).await?;
    } else {
        s.write_all(&[5, 0xff]).await?; // no acceptable method
        return Ok(None);
    }
    let mut r = [0u8; 4];
    s.read_exact(&mut r).await?;
    if r[0] != 5 {
        return Ok(None);
    }
    let host = match r[3] {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a).await?;
            Some(std::net::Ipv4Addr::from(a).to_string())
        }
        4 => {
            let mut a = [0u8; 16];
            s.read_exact(&mut a).await?;
            Some(std::net::Ipv6Addr::from(a).to_string())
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
    if r[1] != 1 && r[1] != CMD_RESOLVE {
        reply(s, REP_CMD_UNSUPPORTED).await?;
        return Ok(None);
    }
    match host {
        Some(host) => Ok(Some(SocksRequest { cmd: r[1], host, port, auth })),
        None => {
            reply(s, REP_FAILURE).await?;
            Ok(None)
        }
    }
}

/// Where a SOCKS name goes.
#[derive(Debug, PartialEq)]
enum Route {
    HiddenService(String),
    Exit,
    /// A `.phinet` name that doesn't parse: refused here, because sending it
    /// to an exit would publish the name the user meant to keep inside.
    Refuse,
}

fn route(host: &str) -> Route {
    let lower = host.to_ascii_lowercase();
    if lower.ends_with(".phinet") || lower == "phinet" {
        return parse_phinet_host(&lower).map_or(Route::Refuse, Route::HiddenService);
    }
    Route::Exit
}

async fn socks_conn(node: Arc<PhiNode>, mut s: TcpStream) -> std::io::Result<()> {
    let app = s.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
    let Some(req) = socks_request(&mut s).await? else { return Ok(()) };
    let port = req.port;
    if req.cmd == CMD_RESOLVE {
        if route(&req.host) != Route::Exit {
            return reply(&mut s, REP_NOT_ALLOWED).await;
        }
        let isolation = format!("{app}|{}", req.auth);
        return match node.exit_resolve(&req.host, &isolation).await {
            Ok(addrs) => {
                let mut out = vec![5, REP_OK, 0];
                match addrs[0] {
                    std::net::IpAddr::V4(v) => { out.push(1); out.extend_from_slice(&v.octets()); }
                    std::net::IpAddr::V6(v) => { out.push(4); out.extend_from_slice(&v.octets()); }
                }
                out.extend_from_slice(&[0, 0]);
                s.write_all(&out).await
            }
            Err(e) => {
                debug!("socks: resolve: {e}");
                reply(&mut s, REP_HOST_UNREACHABLE).await
            }
        };
    }
    match route(&req.host) {
        Route::Refuse => {
            debug!("socks: refusing malformed .phinet name");
            reply(&mut s, REP_NOT_ALLOWED).await
        }
        Route::HiddenService(hs_id) => match connect_hs(&node, &hs_id, port).await {
            Ok(stream) => {
                reply(&mut s, REP_OK).await?;
                pump(s, stream).await;
                Ok(())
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
                reply(&mut s, code).await
            }
        },
        Route::Exit => {
            let isolation = format!("{app}|{}", req.auth);
            match node.exit_connect(&req.host, port, &isolation).await {
                Ok(stream) => {
                    reply(&mut s, REP_OK).await?;
                    pump_exit(s, stream).await;
                    Ok(())
                }
                Err(e) => {
                    let e = e.to_string();
                    debug!("socks: exit stream to port {port}: {e}");
                    let code = if e.contains("no exit relay accepts") {
                        REP_NOT_ALLOWED
                    } else if e.contains("refused") {
                        REP_HOST_UNREACHABLE
                    } else {
                        REP_FAILURE
                    };
                    reply(&mut s, code).await
                }
            }
        }
    }
}

/// Copies bytes both ways between an application and an exit stream.
async fn pump_exit(tcp: TcpStream, stream: phinet_core::node::exit_stream::ExitStream) {
    let (mut tr, mut tw) = tcp.into_split();
    let (mut sr, sw) = stream.split();
    let w2 = sw.clone();
    let up = tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match tr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => if w2.send(&buf[..n]).await.is_err() { break },
            }
        }
    });
    let down = tokio::spawn(async move {
        while let Some(chunk) = sr.recv().await {
            if tw.write_all(&chunk).await.is_err() { break; }
        }
        let _ = tw.shutdown().await;
    });
    tokio::select! { _ = up => {} _ = down => {} }
    sw.close().await;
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

    /// The username and password become the isolation key, and an IP
    /// literal is accepted (it leaves through an exit).
    #[tokio::test]
    async fn socks_auth_names_the_isolation_key() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut c = TcpStream::connect(addr).await.unwrap();
            c.write_all(&[5, 2, 0, 2]).await.unwrap();
            let mut m = [0u8; 2]; c.read_exact(&mut m).await.unwrap();
            assert_eq!(m, [5, 2], "username/password chosen when offered");
            c.write_all(&[1, 3, b'a', b'p', b'p', 2, b'p', b'w']).await.unwrap();
            let mut ok = [0u8; 2]; c.read_exact(&mut ok).await.unwrap();
            assert_eq!(ok, [1, 0]);
            c.write_all(&[5, 1, 0, 1, 93, 184, 216, 34, 1, 187]).await.unwrap();
            c
        });
        let (mut s, _) = l.accept().await.unwrap();
        let req = socks_request(&mut s).await.unwrap().unwrap();
        assert_eq!((req.host.as_str(), req.port), ("93.184.216.34", 443));
        assert_eq!(req.auth, format!("{}:{}", hex::encode("app"), hex::encode("pw")));
        drop(client.await.unwrap());
    }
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
        // Names leave through an exit; a malformed .phinet name never does.
        assert_eq!(route(&format!("{id}.phinet")), Route::HiddenService(id.clone()));
        assert_eq!(route("example.com"), Route::Exit);
        assert_eq!(route("93.184.216.34"), Route::Exit);
        assert_eq!(route("abc.phinet"), Route::Refuse);
        assert_eq!(route(&format!("{}.PHINET", "ab".repeat(32))), Route::Refuse);
        assert_eq!(parse_forward("37372=127.0.0.1:37380"), Some((37372, "127.0.0.1:37380".parse().unwrap())));
        assert_eq!(parse_forward("x=127.0.0.1:1"), None);
        assert_eq!(parse_forward("1=nohost"), None);
    }
}
