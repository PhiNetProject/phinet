// phinet-bwscanner/src/flags.rs
//! # Relay flags from history (dir-spec §3.4.2)
//!
//! A relay used to get GUARD, STABLE, FAST and EXIT the first time a scan
//! reached it. That let anyone who stood up a relay become a guard for
//! every client that picked it the same day, which is the attack guard
//! thresholds exist to slow down. Each authority now keeps a short history
//! per relay and applies Tor's rules, with thresholds taken from the
//! network itself so a fresh network still has guards:
//!
//! - **Fast:** among the fastest 7/8 of reachable relays, or at least
//!   100 KB/s.
//! - **Stable:** current uptime run at least the median run of reachable
//!   relays, or at least 5 days (Tor uses weighted MTBF; the run is the
//!   unweighted version of it).
//! - **Guard:** Fast and Stable, weighted fractional uptime (WFU) at least
//!   98%, known for at least the median known time of reachable relays or
//!   8 days, and bandwidth at least the median of fast relays or 2 MB/s.
//! - **Exit:** the relay's exit policy summary isn't empty.
//!
//! Votes are merged by majority per flag, so authorities whose histories
//! differ slightly still produce one consensus.

use phinet_core::directory::{PeerEntry, PeerFlags};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

const DAY: u64 = 86_400;
/// WFU decays by this factor every 12 hours, as Tor's does.
const WFU_DECAY_PER_12H: f64 = 0.95;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct RelayHistory {
    /// When this authority first reached the relay.
    pub first_seen: u64,
    /// Start of the current reachable run, if the relay is up.
    pub up_since:   Option<u64>,
    /// Decayed seconds observed up, and observed at all.
    pub wfu_up:     f64,
    pub wfu_total:  f64,
    pub last_scan:  u64,
}

impl RelayHistory {
    pub fn wfu(&self) -> f64 {
        if self.wfu_total <= 0.0 { 0.0 } else { self.wfu_up / self.wfu_total }
    }
    pub fn known_for(&self, now: u64) -> u64 { now.saturating_sub(self.first_seen) }
    pub fn run_length(&self, now: u64) -> u64 {
        self.up_since.map_or(0, |s| now.saturating_sub(s))
    }
}

/// Per-relay history, kept by one authority across scans.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HistoryStore {
    pub relays: HashMap<String, RelayHistory>,
}

impl HistoryStore {
    pub fn load(path: &std::path::Path) -> Self {
        std::fs::read_to_string(path).ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &std::path::Path) -> std::io::Result<()> {
        if let Some(d) = path.parent() { std::fs::create_dir_all(d)?; }
        std::fs::write(path, serde_json::to_vec_pretty(self).unwrap_or_default())
    }

    /// Fold in one scan result. The time since the last scan counts as up
    /// or down according to this result.
    pub fn observe(&mut self, id: &str, reachable: bool, now: u64) {
        let h = self.relays.entry(id.to_string()).or_insert_with(|| RelayHistory {
            first_seen: now, last_scan: now, ..Default::default()
        });
        if !reachable && h.wfu_total == 0.0 && h.up_since.is_none() && h.first_seen == now {
            // Never reached yet: not known.
            self.relays.remove(id);
            return;
        }
        let dt = now.saturating_sub(h.last_scan).max(1) as f64;
        let decay = WFU_DECAY_PER_12H.powf(dt / (12.0 * 3600.0));
        h.wfu_up *= decay;
        h.wfu_total *= decay;
        h.wfu_total += dt;
        if reachable {
            h.wfu_up += dt;
            h.up_since.get_or_insert(now);
        } else {
            h.up_since = None;
        }
        h.last_scan = now;
    }

    /// Forget relays not seen for 30 days, so the file doesn't grow forever.
    pub fn prune(&mut self, now: u64) {
        self.relays.retain(|_, h| now.saturating_sub(h.last_scan) < 30 * DAY);
    }
}

fn median(mut v: Vec<u64>) -> u64 {
    if v.is_empty() { return 0; }
    v.sort_unstable();
    v[(v.len() - 1) / 2]
}

/// The flags each relay gets this scan. `bw` holds measured bandwidth in
/// KB/s for reachable relays only.
pub fn assign(
    relays: &[PeerEntry],
    bw: &HashMap<String, u32>,
    history: &HistoryStore,
    now: u64,
) -> HashMap<String, u32> {
    let up: Vec<&PeerEntry> = relays.iter().filter(|p| bw.contains_key(&p.node_id_hex)).collect();
    let hist = |id: &str| history.relays.get(id).cloned().unwrap_or_default();

    // Fast: top 7/8 by bandwidth, or 100 KB/s.
    let mut bws: Vec<u32> = up.iter().map(|p| bw[&p.node_id_hex]).collect();
    bws.sort_unstable();
    let fast_cut = bws.get(bws.len() / 8).copied().unwrap_or(0);
    let is_fast = |b: u32| b > 0 && (b >= fast_cut || b >= 100);

    let run_median = median(up.iter().map(|p| hist(&p.node_id_hex).run_length(now)).collect());
    let known_median = median(up.iter().map(|p| hist(&p.node_id_hex).known_for(now)).collect());
    let fast_bw_median = median(up.iter()
        .map(|p| bw[&p.node_id_hex] as u64).filter(|b| is_fast(*b as u32)).collect());

    let mut out = HashMap::new();
    for p in relays {
        let mut f = PeerFlags::from_bits_truncate(p.flags);
        let Some(&b) = bw.get(&p.node_id_hex) else {
            f.remove(PeerFlags::RUNNING | PeerFlags::GUARD | PeerFlags::EXIT);
            out.insert(p.node_id_hex.clone(), f.bits());
            continue;
        };
        let h = hist(&p.node_id_hex);
        f.remove(PeerFlags::FAST | PeerFlags::STABLE | PeerFlags::GUARD | PeerFlags::EXIT);
        f |= PeerFlags::RUNNING | PeerFlags::VALID;

        let fast = is_fast(b);
        let stable = h.run_length(now) >= run_median.min(5 * DAY);
        let guard = fast && stable
            && h.wfu() >= 0.98
            && h.known_for(now) >= known_median.min(8 * DAY)
            && (b as u64 >= fast_bw_median || b >= 2000);
        if fast { f |= PeerFlags::FAST; }
        if stable { f |= PeerFlags::STABLE; }
        if guard { f |= PeerFlags::GUARD; }
        if !p.exit_policy_summary.is_empty() { f |= PeerFlags::EXIT; }
        out.insert(p.node_id_hex.clone(), f.bits());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn relay(id: &str, exit: bool) -> PeerEntry {
        PeerEntry {
            node_id_hex: id.into(), host: "203.0.113.1".into(), port: 7700,
            static_pub_hex: "00".repeat(32), flags: 0, bandwidth_kbs: 0,
            exit_policy_summary: if exit { "default".into() } else { String::new() },
            family: String::new(),
        }
    }

    fn has(flags: u32, f: PeerFlags) -> bool { flags & f.bits() != 0 }

    /// Scan `ids` every hour for `hours`, all reachable.
    fn run_hours(h: &mut HistoryStore, ids: &[&str], start: u64, hours: u64) {
        for i in 0..=hours {
            for id in ids { h.observe(id, true, start + i * 3600); }
        }
    }

    #[test]
    fn a_new_relay_is_not_a_guard_on_its_first_scan() {
        let t0 = 1_000_000;
        let mut h = HistoryStore::default();
        let old = ["a", "b", "c", "d"];
        run_hours(&mut h, &old, t0, 24 * 10);
        let now = t0 + 24 * 10 * 3600;
        h.observe("new", true, now);
        let relays: Vec<PeerEntry> = ["a", "b", "c", "d", "new"].iter().map(|i| relay(i, true)).collect();
        let bw: HashMap<String, u32> = relays.iter().map(|r| (r.node_id_hex.clone(), 5000)).collect();
        let f = assign(&relays, &bw, &h, now);
        assert!(has(f["a"], PeerFlags::GUARD), "a long-known relay is a guard");
        assert!(!has(f["new"], PeerFlags::GUARD), "a relay first seen now must not be a guard");
        assert!(!has(f["new"], PeerFlags::STABLE));
        assert!(has(f["new"], PeerFlags::FAST) && has(f["new"], PeerFlags::RUNNING));
    }

    #[test]
    fn a_fresh_network_still_has_guards() {
        let mut h = HistoryStore::default();
        let ids = ["a", "b", "c", "d", "e"];
        for id in ids { h.observe(id, true, 500); }
        let relays: Vec<PeerEntry> = ids.iter().map(|i| relay(i, true)).collect();
        let bw: HashMap<String, u32> = ids.iter().enumerate()
            .map(|(i, id)| (id.to_string(), 1000 + i as u32 * 100)).collect();
        let f = assign(&relays, &bw, &h, 500);
        let guards = ids.iter().filter(|i| has(f[**i], PeerFlags::GUARD)).count();
        assert!(guards >= 2, "medians start at zero, so a new network gets guards ({guards})");
        assert!(ids.iter().all(|i| has(f[*i], PeerFlags::STABLE)));
    }

    #[test]
    fn a_relay_that_keeps_dropping_out_loses_guard() {
        let t0 = 2_000_000;
        let mut h = HistoryStore::default();
        let ids = ["a", "b", "c", "flaky"];
        for i in 0..=(24 * 10u64) {
            let now = t0 + i * 3600;
            for id in &ids[..3] { h.observe(id, true, now); }
            h.observe("flaky", i % 10 != 0, now); // down one scan in ten
        }
        let now = t0 + 24 * 10 * 3600;
        let relays: Vec<PeerEntry> = ids.iter().map(|i| relay(i, true)).collect();
        let bw: HashMap<String, u32> = ids.iter().map(|i| (i.to_string(), 5000)).collect();
        let f = assign(&relays, &bw, &h, now);
        assert!(h.relays["flaky"].wfu() < 0.98);
        assert!(!has(f["flaky"], PeerFlags::GUARD));
        assert!(has(f["a"], PeerFlags::GUARD));
    }

    #[test]
    fn exit_follows_the_exit_policy_and_unreachable_loses_running() {
        let mut h = HistoryStore::default();
        for id in ["x", "n", "gone"] { h.observe(id, true, 10); }
        let relays = vec![relay("x", true), relay("n", false), relay("gone", true)];
        let bw: HashMap<String, u32> = [("x", 500), ("n", 500)].iter()
            .map(|(k, v)| (k.to_string(), *v)).collect();
        let f = assign(&relays, &bw, &h, 10);
        assert!(has(f["x"], PeerFlags::EXIT));
        assert!(!has(f["n"], PeerFlags::EXIT), "no exit policy, no EXIT");
        assert!(!has(f["gone"], PeerFlags::RUNNING) && !has(f["gone"], PeerFlags::GUARD));
    }

    #[test]
    fn history_round_trips_through_its_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay_history.json");
        let mut h = HistoryStore::default();
        h.observe("a", true, 100);
        h.observe("a", true, 3700);
        h.save(&path).unwrap();
        assert_eq!(HistoryStore::load(&path).relays, h.relays);
    }
}
