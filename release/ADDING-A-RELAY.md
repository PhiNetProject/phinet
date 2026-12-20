# Adding a relay to ΦNET

Steps to bring a fresh VPS into the network cleanly, matching the existing
three. Written against the current daemon flags — verified by reading
`phinet-daemon/src/main.rs`, not from memory.

## Before the box: the one flag that matters most for you

Every relay you add is **yours**, and that creates a specific anonymity
problem: if path selection can pick two of your nodes for one circuit, the
"three independent hops" guarantee collapses — you can see both ends. The
`--family-key` flag prevents it. All of your relays share one family key file,
each relay's descriptor carries a certificate from that key, and the daemon
then refuses to use two family members in the same circuit.

**Use the same family key file on every node, including the existing three.**
Adding a relay without it is worse than not adding it, because it inflates the
apparent relay count while quietly enabling self-correlation.

The first relay started with `--family-key /var/lib/phinet/.phinet/family.key`
creates the file (mode 0600). Copy that file to the same path on every other
relay. Treat it like an identity key: anyone holding it can put a relay in
your family.

## 1. System prep (as root)

```bash
adduser --system --group --home /var/lib/phinet phinet
apt update && apt install -y ca-certificates
# If this box will transcode or serve HS video later, also: apt install -y ffmpeg
```

## 2. Install the binary

Build once on a trusted machine (`cargo build --release`), then copy
`phinet-daemon` to each box — don't build on the VPS, both to keep the toolchain
off it and to guarantee every node runs byte-identical code (which matters for
the consensus byte-match).

```bash
scp target/release/phinet-daemon root@NEWBOX:/usr/local/bin/
ssh root@NEWBOX 'chmod 755 /usr/local/bin/phinet-daemon'
```

## 3. The systemd unit

Bootstrap off relays that are already in the network — your existing three —
and trust the same three authorities. The new node fetches the signed
consensus from them, verifies it, and starts building circuits. Identity is
generated automatically on first start under `/var/lib/phinet/.phinet/`.

```ini
# /etc/systemd/system/phinet.service
[Unit]
Description=PhiNet relay
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=phinet
Group=phinet
Environment=HOME=/var/lib/phinet
ExecStart=/usr/local/bin/phinet-daemon \
  --host 0.0.0.0 --port 7700 \
  --bootstrap phinetproject.com:7700 \
  --bootstrap lobarcs.com:7700 \
  --bootstrap libraryofaletheia.com:7700 \
  --consensus-url http://phinetproject.com/phinet/consensus.json \
  --consensus-url http://lobarcs.com/phinet/consensus.json \
  --trusted-authority 901e2740560270bb128b5c4d0cb8666a2cc525f87a9b75fb31bc8d94f2332ce8 \
  --trusted-authority af1aebff73f4bc25cb593481c78ca0b80f4c016237a1c896eff3656995f2cf3c \
  --trusted-authority 7c30f0d91e8cb9263d13425e662f646fe50beaebceb84e1f3cc0fa525a6dc512 \
  --family-key /var/lib/phinet/.phinet/family.key \
  --dos-protection on
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
```

Notes on the flags:

- **`--family-key`** — the same key file on all nodes. This is the important
  one; see above. (`--family <label>` is gone: anyone could copy a label.)
- **`--consensus-url`** (repeatable) — where to fetch the signed consensus.
  Any host can serve it because only the authorities can sign it, so a mirror
  needs no trust. Listing two means one being down costs a round trip, not the
  node's ability to start. This box is *not* an authority, so it only reads.
- **`--trusted-authority`** ×3 — the keys whose signatures make a consensus
  valid. Same three everywhere. A relay that trusts different authorities than
  the rest of the network will reject the consensus and never build circuits.
- **`--dos-protection on`** — per-address circuit and connection limits. On by default now; `--dos-protection off` turns them off.
- **No authority flags** — a plain relay never runs vote/merge/combine. Those
  stay on your three authority boxes only. Don't add the bwscanner timers here.

A new relay doesn't need adding to a genesis file. It signs a descriptor (address, ntor key, family, exit policy) and sends it to its peers when a link comes up and again every 12 hours; the descriptor spreads to the authorities' daemons, and each authority's next scan measures every relay that announced itself. The relay is listed once more than half of the authorities have reached it. Client-only nodes (`--client-only`) send no descriptor.

A new relay is RUNNING, FAST and usable as a middle hop once the authorities reach it, but it only becomes STABLE and GUARD after it has stayed up as long as the network's median relay (capped at 5 days for STABLE and 8 days for GUARD) with at least 98% weighted uptime. Each authority keeps that history in `relay_history.json` next to its identity.

## 4. Start and verify

```bash
systemctl daemon-reload
systemctl enable --now phinet
journalctl -u phinet -f
```

Watch for, in order:

1. `identity created` / loaded — the node has its keypair.
2. `consensus loaded from … — N relay(s)` — it fetched and *verified* the
   consensus. If this never appears, the authority keys or the URL are wrong.
3. `peers: N` climbing — it's connecting to the network.

Then confirm from the box itself via the control socket:

```bash
COOKIE=$(sudo -u phinet cat /var/lib/phinet/.phinet/control.cookie)
printf '{"cmd":"whoami","cookie":"%s"}\n' "$COOKIE" | nc 127.0.0.1 7799 | jq '{node: .node_id_hex[0:16], peers, family: .family}'
```

`family` should show the same family id on every relay. `peers` should be non-zero within a minute.

## 5. Getting the guard flag

A relay only becomes usable as a *guard* — the stable first hop — after the
network has observed it staying up long enough. There's nothing to configure:
keep it running, and the authorities' bandwidth scanner will mark it stable
over the next day or so. The single most useful thing you can do for the
network's health is **leave new relays up**; churn is what keeps a small
network from having enough guards.

## Two honest gaps

**Bandwidth limiting isn't implemented.** The current daemon has no
`--rate` / `--bandwidth` flag, so a metered box (e.g. the 1984 Iceland slice
with 1 TB/month) can't be told to stay under its cap from config. Until that
flag exists, the options are: cap it at the OS level (a `tc` egress rate on
the interface), or watch usage and accept the provider's overage/throttle
policy. This is worth adding to the daemon — a `--max-advertised-bandwidth`
that both rate-limits and lowers what the node advertises, so it doesn't
attract more traffic than the cap allows.

**Family only helps if it's everywhere.** The existing three nodes need the
same `--family-key` file added to their units and a restart, or the new relay can still
be paired with an un-familied old one in a circuit. Do this as part of the
next redeploy.

## Diversity checklist (the actual goal)

Adding relays helps only insofar as they're independent. For each new box, aim
to differ from what you already have on:

- **Provider / ASN** — a different hosting company, not another slice on one
  you already use.
- **Jurisdiction** — you're currently Texas/Texas/Canada; Europe and a
  non-EU/US jurisdiction (Iceland, etc.) are the high-value adds.
- **Uptime** — a stable box that stays up becomes a guard; a flaky one is
  near-useless. Prioritise reliability over specs.
