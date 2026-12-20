# Hidden-service streams, and two link-layer fixes

## New: bidirectional streams to hidden services

- `phinet-core/src/node/hs_stream.rs`: `hs_connect` reuses the rendezvous of
  `hs_fetch` (now split out as `hs_rendezvous`) and sends `OPEN <port>`
  instead of `GET <path>`. The service replies `PHINET-STREAM-OK` (or END if
  no listener), after which DATA flows both ways until either side sends END
  or the circuit is destroyed.
- `node/circuit.rs`: e2e DATA on a circuit carrying a stream goes to the
  stream; `OPEN` requests go to the acceptor; END and DESTROY close streams.
  `hs_fetch` behaviour is unchanged.
- `phinet-daemon/src/streams.rs`: `--socks-port` (SOCKS5, .phinet only) and
  `--hs-forward VPORT=HOST:PORT`. See USAGE.md.
- Tests: three end-to-end stream tests over an 8-node rendezvous (40 KB
  full-duplex echo, service-side close, unknown port refused alongside a page
  fetch), SOCKS/forward parser tests, and a real 8-daemon run (200 KB echo
  through SOCKS byte-for-byte; IP and clearnet names refused).

## Fix: link frames could reach the wire out of nonce order

`PeerConn::send_msg` / `try_send_msg` sealed a frame (assigning its nonce)
and only then queued it for the writer task. Two tasks sending at once could
queue frames n and n+1 in the opposite order, and the writer sealed circuit
cells itself in between. The peer requires strictly increasing nonces, so it
failed authentication and dropped the link. This happened whenever gossip
bursts (a node joining) met other traffic: in an 8-daemon network every node
lost every link at the moment the 8th node joined.

Now the link channel carries unsealed messages and the writer seals every
frame as it writes it, so seal order is wire order.
Test: `concurrent_senders_keep_link_nonces_in_order` (8 tasks, 2,400 sends,
multi-threaded runtime): failed 3/3 before, passes after.

## Fix: relay-descriptor gossip never terminated

`accept_descriptor` treated a descriptor as news if its signature differed
from the stored one. `my_descriptor()` re-signs with a fresh `published` on
every new link, so several versions of each descriptor circulate; an older
version arriving after a newer one counted as "changed", overwrote it, and
was re-gossiped, and the versions chased each other indefinitely: about
5,000 descriptors per second per node in an 8-daemon network (55 MB of logs
in minutes), enough to starve circuit building.

Now only a strictly newer `published` is stored and forwarded.
Test: `only_newer_relay_descriptors_are_news`: failed before, passes after.
In the 8-daemon run, logs went from 55 MB to a few KB.

## Test isolation

Test nodes used the real `~/.phinet/guards.json`; parallel tests overwrote
each other's guard sets (`new_identity_keeps_guards_and_clears_circuits`
failed intermittently), and `cargo test` on a relay would clobber that
relay's guard file. Under `cfg(test)` each node now gets its own temporary
state directory; production paths are unchanged.

## Not changed (found, still open)

- `crossed_dials_leave_no_orphan_socket` fails on the original code too
  (two nodes dialing each other at once keep two links). Untouched.
- On a freshly started network, the first rendezvous attempts sometimes time
  out building circuits ("CREATE/EXTEND timed out") before a retry succeeds;
  the daemon's 4-attempt retry absorbs it. Not investigated further.
