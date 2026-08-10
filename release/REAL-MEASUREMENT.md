# Real measurement + adding Amsterdam to the consensus

Corrected after reading the deployed vote wrapper. Two separate problems, and
the fix for each is different from a first guess.

## The design you're working within (don't fight it)

The deployed `phinet-vote` wrapper measures the relays in the **currently served
consensus** — a fixed list every authority fetches identically:

    curl .../consensus.json -o current.json
    phinet-bwscanner scan --consensus current.json ...

The comment in it states the reason: every authority measures the identical
list, so votes don't diverge and combine byte-matches. New relays are added
**deliberately, via a genesis refresh** — not by each authority discovering
peers on its own, which would make the three measure different sets and break
agreement.

This is correct, and it means: **do not** make the scanner union its daemon's
live descriptors. That was my first instinct and it's wrong here — it would
reintroduce exactly the divergence this design prevents. The scanner stays as
it is, reading `consensus.peers`.

## Problem 1 — simulated bandwidth

The deployed wrapper has `--simulate` **hardcoded on line 12**. That's why no
unit-file or env change found it. It's a bootstrap-era copy from when the
network was too small to measure through.

### Fix: one flag, in place

```bash
# on each authority — turn off simulation without touching anything else
sudo sed -i 's/--simulate/--daemon-control 127.0.0.1:7799/' /usr/local/bin/phinet-vote
grep -n daemon-control /usr/local/bin/phinet-vote   # confirm line 12 changed
```

This works with the **current** daemon (the one that implements `bw_measure`),
so it pairs with the daemon redeploy. Measuring needs the scanner's daemon to be
connected to every relay in the list — true on a small all-to-all network, but
confirm with `whoami` before relying on it.

If a cycle misbehaves, put `--simulate` back to return to the known-good path.

## Problem 2 — Amsterdam isn't in the consensus

The scanner measures the served consensus, which has 3 relays. Amsterdam has
propagated its descriptor to the daemons (whoami shows 4) but was never added to
the served list, so it's never measured, never voted in.

### Fix: a genesis refresh, run once from a current-build box

`gen-genesis` asks a daemon for its `verified_relays` (peers probed reachable,
with real static_pub and signed family), builds a fresh consensus document
containing all of them, and that becomes the new shared `current.json` /
served consensus. All three then measure the identical, larger list.

**Requires the current daemon build** (`verified_relays`, `static_pub` in
whoami), so run it *after* the daemon redeploy, from one authority:

```bash
sudo -u phinet env HOME=/var/lib/phinet phinet-bwscanner gen-genesis \
  --daemon-control 127.0.0.1:7799 \
  --advertise-host phinetproject.com \
  --network-id phinet-mainnet \
  --out /var/lib/phinet/.phinet/genesis-new.json
```

Inspect it — it should list 4 relays including Amsterdam
(`129.121.109.164`/noshcrew) with real static_pub keys:

```bash
jq '{n:(.peers|length), hosts:[.peers[].host]}' /var/lib/phinet/.phinet/genesis-new.json
```

Then adopt it as the served consensus so the vote cycle measures the new set.
The exact adoption step depends on how the served consensus is seeded on your
leader — likely copying it into place and letting the next combine sign it.
**Confirm that path before running it in anger** rather than guessing, since the
served consensus is what the whole network reads.

## Correct order

1. Redeploy the current daemon to all three authorities (brings `bw_measure`
   real path, `verified_relays`, blinding, PoW 327, `--family`).
2. Flip `--simulate` → `--daemon-control` on all three (Problem 1).
3. Run one genesis refresh from a current-build authority to add Amsterdam
   (Problem 2), and adopt the result as the served consensus.
4. Watch a vote→merge→combine cycle: expect "scanning 4 relays", real varying
   bw_kbs, and the published consensus growing to 4.

SRV is untouched throughout — commit/reveal rides in the vote regardless of
transport or list size.
