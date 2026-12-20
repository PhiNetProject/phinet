//! # Effort-based introduction defence
//!
//! A hidden service under flood has to decide which introduction requests to
//! serve. The obvious answer is a proof-of-work gate: publish a difficulty,
//! serve anyone who clears it, drop the rest.
//!
//! That answer has a hole, and it's the reason Tor's proposal 327 exists.
//!
//! ## Why a difficulty threshold fails
//!
//! A single threshold is a binary gate, so the only question it asks is
//! whether a client can afford the work *at all*. An attacker with more CPU
//! than your legitimate users simply pays it — and having paid, is
//! indistinguishable from them. The service is back to serving requests in
//! arrival order, which the attacker dominates by volume.
//!
//! Raising the difficulty under load doesn't fix it either. It raises the
//! floor for everyone, and the attacker — who by assumption has more compute
//! — is the participant best able to keep clearing it. Push it high enough to
//! exclude them and you've excluded every phone and laptop first. The
//! defence's own knob is more painful for the people it's protecting.
//!
//! ## What effort changes
//!
//! Instead of asking "did you pay enough", ask "how much did you pay", and
//! serve the highest bidders first.
//!
//! The client picks its own effort, does that much work, and says what it
//! spent. The service verifies the claim and puts the request in a queue
//! ordered by verified effort. Nothing is rejected for being too cheap —
//! low-effort requests are served when there's capacity, which under normal
//! load means immediately.
//!
//! The difference under attack is qualitative rather than incremental. A
//! flood no longer displaces legitimate clients; it competes with them. An
//! attacker wanting to keep a user out has to outspend *that user's*
//! effort, continuously, for as long as they want them excluded — and doing
//! so for every user at once costs the sum of everyone's effort, rather than
//! a threshold crossed once. Meanwhile a user who genuinely needs to get
//! through can spend a few more seconds and move up the queue, which is
//! exactly the option a binary gate denies them.
//!
//! ## Effort is verifiable, not asserted
//!
//! A claimed effort that isn't checked would be free to inflate. The
//! construction ties them together: effort `E` means the hash must be below
//! `MAX/E`, so producing a solution at claimed effort `E` requires about `E`
//! attempts. Claiming more than you did is the same as not having a valid
//! solution.
//!
//! This is why effort is a divisor rather than a bit count. Leading-zero
//! counting can only express powers of two — effort 8 or 16, nothing between
//! — and the queue needs a continuum to order by.
//!
//! ## What this does not solve
//!
//! Work is still work: a client with no CPU to spare is at the bottom of the
//! queue, and on a busy service that means waiting. The defence redistributes
//! scarcity rather than removing it.
//!
//! It also doesn't stop an attacker who simply has more compute than every
//! legitimate user combined. Nothing here does. What it changes is the
//! *shape* of that requirement — from "outrun the threshold once" to
//! "outspend everyone, continuously".
//!
//! ## Deliberately not Equi-X
//!
//! Tor uses Equi-X, chosen because it's asymmetric: cheap to verify,
//! memory-hard to solve, which blunts the advantage of GPUs and dedicated
//! hardware. SHA-256 is the opposite — trivially parallel, exactly where
//! purpose-built hardware wins hardest.
//!
//! This keeps SHA-256 because swapping the hash is an independent change,
//! and doing both at once would mean shipping two unverified things
//! together. The queue is the structural fix and works with any hash; the
//! hash choice determines how lopsided the compute race is, and should be
//! revisited. Recording that plainly rather than implying parity with Tor.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BinaryHeap;

/// Effort a client spends when it has no reason to spend more.
///
/// Low enough to be imperceptible on a phone, high enough that flooding at
/// this level costs something.
pub const DEFAULT_EFFORT: u32 = 1_000;

/// Refuse claims beyond this. A client that spends more is not helped by the
/// service believing it, and an unbounded claim invites overflow arithmetic
/// in the comparison.
pub const MAX_EFFORT: u32 = 10_000_000;

/// How long a challenge stays valid.
///
/// The seed travels in the service's descriptor, which is republished every
/// 20 minutes and cached by clients, so it has to outlive a descriptor; Tor
/// rotates its seed about every two hours for the same reason. Short enough
/// that solutions can't be stockpiled long in advance of an attack.
pub const CHALLENGE_LIFETIME_SECS: u64 = 2 * 3600;

/// A service's advertised introduction parameters.
///
/// `suggested_effort` is guidance, not a threshold: it reflects what's
/// currently winning queue positions, so a client knows what it takes to be
/// served promptly. A client may spend less and still be served — later.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PowParams {
    pub seed_hex: String,
    pub suggested_effort: u32,
    pub issued_at: u64,
}

/// A client's solved introduction request.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PowSolution {
    pub seed_hex: String,
    /// Effort the client claims. Verified, not trusted: a solution only
    /// validates at the effort it was actually computed for.
    pub effort: u32,
    pub nonce: u64,
}

/// Does this hash represent `effort` worth of work?
///
/// The target is `u64::MAX / effort`, so the chance of any single attempt
/// passing is `1/effort` and producing one takes about `effort` tries. Effort
/// is therefore a direct, checkable statement about expected work — and
/// unlike a leading-zero count it varies continuously, which is what lets the
/// queue order by it.
fn meets_effort(hash: &[u8], effort: u32) -> bool {
    if effort == 0 { return true; }
    let mut lead = [0u8; 8];
    lead.copy_from_slice(&hash[..8]);
    let v = u64::from_be_bytes(lead);
    v <= u64::MAX / effort as u64
}

fn hash_attempt(seed: &[u8], effort: u32, nonce: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"phinet-pow-v1");
    h.update(seed);
    // The claimed effort is inside the hash. Without it, one solution would
    // be valid at every effort at or below the one it was found for, and a
    // client could solve cheaply then claim the maximum.
    h.update(effort.to_be_bytes());
    h.update(nonce.to_be_bytes());
    h.finalize().into()
}

impl PowParams {
    pub fn new(suggested_effort: u32, now: u64) -> Self {
        use rand::RngCore;
        let mut seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);
        Self { seed_hex: hex::encode(seed), suggested_effort, issued_at: now }
    }

    pub fn is_fresh(&self, now: u64) -> bool {
        now.saturating_sub(self.issued_at) < CHALLENGE_LIFETIME_SECS
    }
}

/// Solve at a chosen effort.
///
/// `max_attempts` bounds the search so a client on a slow device can give up
/// rather than spin forever; `None` means try until found. Returns `None` if
/// the budget was exhausted — the caller can retry at lower effort, which is
/// the graceful degradation a threshold design has no room for.
pub fn solve(params: &PowParams, effort: u32, max_attempts: Option<u64>) -> Option<PowSolution> {
    let effort = effort.clamp(1, MAX_EFFORT);
    let seed = hex::decode(&params.seed_hex).ok()?;
    let budget = max_attempts.unwrap_or(u64::MAX);
    for nonce in 0..budget {
        if meets_effort(&hash_attempt(&seed, effort, nonce), effort) {
            return Some(PowSolution {
                seed_hex: params.seed_hex.clone(),
                effort,
                nonce,
            });
        }
    }
    None
}

#[derive(Debug, PartialEq)]
pub enum PowError {
    WrongSeed,
    Stale,
    EffortTooHigh,
    BadSolution,
}

/// Check a solution and return the effort it actually demonstrates.
///
/// Verification is one hash regardless of the effort claimed — which is what
/// makes the scheme usable under flood. A service that had to do work
/// proportional to the client's would be the thing being attacked.
pub fn verify(
    params: &PowParams,
    sol: &PowSolution,
    now: u64,
) -> Result<u32, PowError> {
    if sol.seed_hex != params.seed_hex { return Err(PowError::WrongSeed); }
    if !params.is_fresh(now) { return Err(PowError::Stale); }
    if sol.effort > MAX_EFFORT { return Err(PowError::EffortTooHigh); }

    let seed = hex::decode(&sol.seed_hex).map_err(|_| PowError::BadSolution)?;
    if meets_effort(&hash_attempt(&seed, sol.effort, sol.nonce), sol.effort) {
        Ok(sol.effort)
    } else {
        Err(PowError::BadSolution)
    }
}

/// A request waiting to be introduced, ordered by verified effort.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedIntro<T> {
    pub effort: u32,
    /// Tie-break, and the reason this isn't ordered by effort alone: without
    /// it, equal-effort requests would be served in whatever order the heap
    /// happened to produce, and a client could be starved indefinitely by a
    /// steady stream of others at the same effort.
    pub seq: u64,
    pub payload: T,
}

impl<T: Eq> Ord for QueuedIntro<T> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Higher effort first; among equals, earlier arrival first. `seq` is
        // reversed because BinaryHeap is a max-heap and we want the smallest
        // sequence number to win.
        self.effort.cmp(&other.effort)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}
impl<T: Eq> PartialOrd for QueuedIntro<T> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(other)) }
}

/// The service's introduction queue.
///
/// Requests are served highest-effort-first. Nothing is rejected for being
/// cheap: under normal load the queue drains faster than it fills and a
/// minimum-effort request is served immediately.
pub struct IntroQueue<T: Eq> {
    heap: BinaryHeap<QueuedIntro<T>>,
    next_seq: u64,
    capacity: usize,
    /// Effort of the last request dropped for capacity, used to advise
    /// clients what it currently takes to get in.
    last_dropped_effort: u32,
}

impl<T: Eq> IntroQueue<T> {
    pub fn new(capacity: usize) -> Self {
        Self { heap: BinaryHeap::new(), next_seq: 0, capacity, last_dropped_effort: 0 }
    }

    pub fn len(&self) -> usize { self.heap.len() }
    pub fn is_empty(&self) -> bool { self.heap.is_empty() }

    /// Add a verified request. Returns false if it was dropped.
    ///
    /// At capacity the *lowest*-effort request is evicted, which may be the
    /// one just offered. Dropping the newest arrival regardless would let a
    /// flood of cheap requests lock out an expensive one that arrived a
    /// moment late.
    pub fn push(&mut self, effort: u32, payload: T) -> bool {
        let item = QueuedIntro { effort, seq: self.next_seq, payload };
        self.next_seq += 1;

        if self.heap.len() < self.capacity {
            self.heap.push(item);
            return true;
        }

        // Full: find the weakest entry and compare.
        let min = self.heap.iter().min_by(|a, b| {
            a.effort.cmp(&b.effort).then_with(|| b.seq.cmp(&a.seq))
        }).map(|q| (q.effort, q.seq));

        match min {
            Some((min_effort, min_seq)) if effort > min_effort => {
                // Rebuild without the weakest. BinaryHeap has no remove-by-
                // predicate, and at these sizes (hundreds) the rebuild is
                // cheaper than maintaining a second index.
                let kept: Vec<_> = std::mem::take(&mut self.heap)
                    .into_vec()
                    .into_iter()
                    .filter(|q| !(q.effort == min_effort && q.seq == min_seq))
                    .collect();
                self.heap = BinaryHeap::from(kept);
                self.heap.push(item);
                self.last_dropped_effort = min_effort;
                true
            }
            _ => {
                self.last_dropped_effort = effort;
                false
            }
        }
    }

    /// Take the highest-effort request.
    pub fn pop(&mut self) -> Option<T> {
        self.heap.pop().map(|q| q.payload)
    }

    /// What a client should spend to be served promptly right now.
    ///
    /// Reported rather than enforced: it's the effort currently at the queue's
    /// entry point, so a client that matches it gets in. Under no load this is
    /// the default, and spending more buys nothing.
    pub fn suggested_effort(&self) -> u32 {
        if self.heap.len() < self.capacity {
            DEFAULT_EFFORT
        } else {
            // One above the weakest currently held: enough to displace it.
            self.heap.iter().map(|q| q.effort).min()
                .map(|e| e.saturating_add(1))
                .unwrap_or(DEFAULT_EFFORT)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(now: u64) -> PowParams { PowParams::new(DEFAULT_EFFORT, now) }

    #[test]
    fn a_solution_verifies_at_the_effort_it_was_solved_for() {
        let p = params(1000);
        let s = solve(&p, 100, Some(1_000_000)).expect("should solve at low effort");
        assert_eq!(verify(&p, &s, 1000), Ok(100));
    }

    #[test]
    fn claimed_effort_cannot_be_inflated() {
        // The whole scheme rests on this: if a cheap solution could be
        // relabelled as expensive, the queue would order by assertion.
        let p = params(1000);
        let mut s = solve(&p, 10, Some(100_000)).unwrap();
        s.effort = 1_000_000;
        assert_eq!(verify(&p, &s, 1000), Err(PowError::BadSolution));
    }

    #[test]
    fn a_solution_for_another_challenge_is_refused() {
        // Otherwise one solve could be replayed across every service.
        let a = params(1000);
        let b = params(1000);
        let s = solve(&a, 50, Some(100_000)).unwrap();
        assert_eq!(verify(&b, &s, 1000), Err(PowError::WrongSeed));
    }

    #[test]
    fn stale_challenges_are_refused() {
        // Without expiry an attacker could solve at leisure and hold a stock
        // of high-effort solutions to spend the moment they attack.
        let p = params(1000);
        let s = solve(&p, 10, Some(100_000)).unwrap();
        assert_eq!(verify(&p, &s, 1000 + CHALLENGE_LIFETIME_SECS + 1), Err(PowError::Stale));
    }

    #[test]
    fn tampering_with_the_nonce_invalidates_it() {
        let p = params(1000);
        let mut s = solve(&p, 100, Some(1_000_000)).unwrap();
        s.nonce = s.nonce.wrapping_add(1);
        assert_eq!(verify(&p, &s, 1000), Err(PowError::BadSolution));
    }

    #[test]
    fn higher_effort_is_served_first() {
        // The property the whole design exists for.
        let mut q = IntroQueue::new(10);
        q.push(10, "cheap");
        q.push(5000, "expensive");
        q.push(100, "middling");
        assert_eq!(q.pop(), Some("expensive"));
        assert_eq!(q.pop(), Some("middling"));
        assert_eq!(q.pop(), Some("cheap"));
    }

    #[test]
    fn equal_effort_is_first_come_first_served() {
        // Without a tie-break, a steady stream of equal-effort requests could
        // starve one that arrived first.
        let mut q = IntroQueue::new(10);
        q.push(100, "first");
        q.push(100, "second");
        q.push(100, "third");
        assert_eq!(q.pop(), Some("first"));
        assert_eq!(q.pop(), Some("second"));
    }

    #[test]
    fn a_cheap_request_is_still_served_when_there_is_room() {
        // Nothing is rejected for being cheap — that's the difference from a
        // threshold. Under normal load minimum effort is enough.
        let mut q = IntroQueue::new(10);
        assert!(q.push(1, "minimal"));
        assert_eq!(q.pop(), Some("minimal"));
    }

    #[test]
    fn a_flood_of_cheap_requests_cannot_displace_an_expensive_one() {
        // The attack this defends against: fill the queue with junk so real
        // clients never get in.
        let mut q = IntroQueue::new(5);
        assert!(q.push(9999, "legitimate"));
        for i in 0..100 { q.push(1, if i == 0 { "flood" } else { "flood-n" }); }
        assert_eq!(q.pop(), Some("legitimate"),
                   "an expensive request must survive a cheap flood");
    }

    #[test]
    fn an_expensive_late_arrival_displaces_a_cheap_one() {
        // Dropping the newest arrival regardless of effort would let a flood
        // lock out someone who arrived a moment later and paid far more.
        let mut q = IntroQueue::new(3);
        q.push(1, "a"); q.push(1, "b"); q.push(1, "c");
        assert!(q.push(500, "late-but-expensive"));
        assert_eq!(q.pop(), Some("late-but-expensive"));
    }

    #[test]
    fn the_queue_refuses_to_grow_without_bound() {
        let mut q = IntroQueue::new(4);
        for i in 0..50 { q.push(10 + i, i); }
        assert_eq!(q.len(), 4, "capacity must hold under sustained load");
    }

    #[test]
    fn suggested_effort_is_the_default_when_idle() {
        // Spending more than this buys nothing when there's no contention,
        // and telling clients otherwise would waste their battery.
        let q: IntroQueue<u32> = IntroQueue::new(10);
        assert_eq!(q.suggested_effort(), DEFAULT_EFFORT);
    }

    #[test]
    fn suggested_effort_rises_with_contention() {
        // Guidance, not a gate: it tells a client what it currently takes to
        // be served promptly.
        let mut q = IntroQueue::new(3);
        q.push(100, 1); q.push(200, 2); q.push(300, 3);
        assert!(q.suggested_effort() > 100);
    }

    #[test]
    fn verification_is_cheap_regardless_of_claimed_effort() {
        // A service doing work proportional to the client's would itself be
        // the thing under attack.
        let p = params(1000);
        let s = solve(&p, 200, Some(2_000_000)).unwrap();
        let t = std::time::Instant::now();
        for _ in 0..1000 { let _ = verify(&p, &s, 1000); }
        assert!(t.elapsed().as_millis() < 500, "1000 verifications should be fast");
    }

    #[test]
    fn effort_zero_is_treated_as_minimal_not_free_pass() {
        let p = params(1000);
        let s = solve(&p, 0, Some(1000)).expect("clamps to 1");
        assert!(verify(&p, &s, 1000).is_ok());
    }

    #[test]
    fn a_solver_can_give_up_and_retry_cheaper() {
        // Graceful degradation a threshold design has no room for: a slow
        // device lowers its bid instead of being excluded.
        let p = params(1000);
        assert!(solve(&p, 100_000_000, Some(50)).is_none(), "budget exhausted");
        assert!(solve(&p, 10, Some(100_000)).is_some(), "retry cheaper succeeds");
    }
}
