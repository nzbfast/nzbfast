//! What a fold slice's budget bounds: the HOLD, not only the intake.
//!
//! The three budgeted folds - [`Index::shatter_fold`],
//! [`Index::session_fold`], [`Index::album_fold`] - all run inside the
//! daemon's index write mutex, one slice per `with_index_mut`, and all
//! take their budget from the same `index_fold_secs` dial. Every one of
//! them was written the same way: do a unit of work, then ask whether
//! the budget is spent. That bounds when the loop stops TAKING work. It
//! does not bound the hold, because the unit already in flight runs to
//! completion afterwards, and the caller has been waiting for the mutex
//! the whole time.
//!
//! The gap was measured on a live 125 GB index on 16 Sep 2026, on an
//! idle 32-core workstation
//! (`research/INDEX-SCAN-CHUNK-SWEEP-2026-09-16.md` section 10, and the
//! re-read in section 11): at the shipped `index_fold_secs` = 4 the
//! shatter fold's p50 hold was 4,002 ms - the budget, tracked exactly -
//! and its p90 was 4,108 ms, which is the overrun. It is ADDITIVE and
//! not proportional, which is why scaling a 1 s reading up by four
//! missed it: the overrun is one unit's cost, and a unit costs what it
//! costs whatever the budget is.
//!
//! What a unit costs, measured the same day against an APFS clone of a
//! real 122 GB index: the fold's own SQL is microseconds, and 50-350 ms
//! of it is `tx.commit()`, which at `WAL_AUTOCHECKPOINT_PAGES` = 4,000
//! is usually a WAL checkpoint writing 16 MiB of scattered pages back
//! into a multi-gigabyte file. So the unit that overruns is not a big
//! fold, it is any fold that commits.
//!
//! # The rule, and the one case it cannot cover
//!
//! Never START a unit unless the time left covers the dearest unit this
//! call has already run. Two properties follow, and the second is the
//! honest limit:
//!
//! - Once a call has run one unit, its hold is bounded by the budget
//!   unless a unit turns out dearer than every unit before it in the
//!   same call - the estimate is a running maximum, so it only
//!   under-predicts a new worst case.
//! - The FIRST unit always runs. It has to: a unit dearer than the
//!   whole budget would otherwise be refused for ever and the fold
//!   would never advance past it. So the true bound is `max(budget, one
//!   unit)` and not `budget`, and no amount of pacing changes that -
//!   shrinking it means making the unit itself smaller, which for a
//!   commit means checkpointing somewhere other than under the mutex.
//!
//! "The first unit" means the first unit of WORK, and a fold's
//! read-only candidate discovery is not one. Every fold opens with a
//! discovery SELECT; when that was counted as the first unit, a read
//! dearer than half the budget left `room()` false before the first
//! merge, so the call folded nothing and moved no cursor, and every
//! later slice re-ran the identical read from the identical park - a
//! permanent livelock at the shipped 1-4 s budgets on a cold index
//! (19 Nov 2026 sweep N-IDX-01). A discovery read is recorded with
//! [`FoldPace::scan_end`]: it teaches the worst-unit estimate, so the
//! units AFTER the first still pay for it, but it never spends the
//! guarantee. The bound is therefore `budget + discovery + one unit`.
//!
//! A ZERO budget is the one exception, and it is deliberate: it admits
//! no unit of work at all, while the discovery still runs. That is what
//! lets a test price a fold's fixed cost by timing a zero-budget call
//! that leaves its fixture untouched (`testutil::probe_fold_cost`). The
//! daemon never passes zero (`index_fold_secs` has a floor of 1).
//!
//! Admitting one unit per call is not by itself forward progress: a
//! fold that parks its cursor at the window start re-walks the same
//! refused candidates every call. Each fold therefore also persists a
//! resume point INSIDE the parked window (`Index::fold_resume_*`).
//!
//! # Why a running MAXIMUM and not a mean
//!
//! The thing being bounded is a tail. A mean unit cost predicts the
//! median slice and under-predicts exactly the slices that cross the
//! bound, which are the only ones anybody is waiting on. The price of
//! the maximum is that a slice stops up to one worst-unit early, so the
//! fold gets less done per slice: measured on the clone at a 1 s budget,
//! [see the A/B in section 11 of the sweep]. `research/FOLD-BUDGET-DIAL-
//! 2026-09-02.md` measured the fold's per-second yield FLAT from a 4 s
//! slice to a 10 s one, so that loss is proportional and nothing worse.
//!
//! The maximum is per CALL and not remembered across calls, deliberately.
//! A single pathological unit - the 123 s first checkpoint an APFS clone
//! pays, say - would otherwise poison every later slice on a daemon that
//! never sees one again.

use std::cell::Cell;
use std::time::{Duration, Instant};

/// One budgeted fold slice's clock, plus what it has learned about the
/// cost of the indivisible units it is made of.
///
/// Shared immutably down the fold's call tree (the folds take
/// `&mut self`, so an `&mut` second argument would fight borrowck for
/// nothing), which is what the [`Cell`]s are for.
pub(crate) struct FoldPace {
    started: Instant,
    budget: Duration,
    /// The dearest unit this call has run.
    worst: Cell<Duration>,
    /// Units of WORK completed. Zero means "nothing done yet, so run
    /// it". Discovery reads ([`Self::scan_end`]) do not count.
    units: Cell<u64>,
}

impl FoldPace {
    pub(crate) fn new(budget: Duration) -> Self {
        Self {
            started: Instant::now(),
            budget,
            worst: Cell::new(Duration::ZERO),
            units: Cell::new(0),
        }
    }

    /// Is there room for one more indivisible unit?
    ///
    /// True for the first unit of work whatever the clock says (unless
    /// the budget is zero) - see the module header for why refusing it
    /// would stall the fold for good.
    pub(crate) fn room(&self) -> bool {
        if self.units.get() == 0 {
            return !self.budget.is_zero();
        }
        let room = self.budget.saturating_sub(self.started.elapsed()) >= self.worst.get();
        #[cfg(test)]
        if !room {
            REFUSALS.with(|c| c.set(c.get() + 1));
        }
        room
    }

    /// Mark the start of one indivisible unit. Pair it with
    /// [`Self::unit_end`], which is what teaches the pacer.
    pub(crate) fn unit_start(&self) -> Instant {
        Instant::now()
    }

    /// Record what the unit of work started at `at` cost.
    pub(crate) fn unit_end(&self, at: Instant) {
        self.learn(at);
        self.units.set(self.units.get() + 1);
    }

    /// Record what a read-only discovery read started at `at` cost. It
    /// teaches the worst-unit estimate but does NOT spend the first-unit
    /// guarantee - see the module header (N-IDX-01).
    pub(crate) fn scan_end(&self, at: Instant) {
        #[cfg(test)]
        std::thread::sleep(SCAN_SLEEP.with(Cell::get));
        self.learn(at);
    }

    fn learn(&self, at: Instant) {
        let took = at.elapsed();
        if took > self.worst.get() {
            self.worst.set(took);
        }
    }
}

/// A resume point INSIDE a parked fold window, the other half of
/// N-IDX-01's forward-progress guarantee.
///
/// Each fold parks its cursor at the START of a window (or sub-stride)
/// it could not finish, because advancing it would orphan the
/// unvisited remainder. A candidate the fold FOLDED rescans to nothing
/// next time, but one a gate REFUSED is still there, unchanged - so a
/// window whose refused prefix costs more than one slice was re-walked
/// from the top by every slice for ever. The resume point records the
/// last candidate fully handled, tagged with the window it belongs to
/// (`"<window start>:<candidate key>"`), and the fold skips everything
/// at or below it while the cursor is still parked on that window.
/// Candidates are walked in a deterministic order (stem, or lowest
/// member id) for exactly this.
impl super::Index {
    pub(super) fn fold_resume_get(&self, key: &str, at: i64) -> Option<String> {
        let v = self.kv_get(key)?;
        let (tag, rest) = v.split_once(':')?;
        (tag.parse::<i64>().ok() == Some(at)).then(|| rest.to_string())
    }

    pub(super) fn fold_resume_set(&self, key: &str, at: i64, after: &str) -> rusqlite::Result<()> {
        self.kv_set(key, &format!("{at}:{after}"))
    }

    /// Forget the resume point once its window is finished. Writes only
    /// when there is one, so a fold that never parked pays nothing.
    pub(super) fn fold_resume_clear(&self, key: &str) -> rusqlite::Result<()> {
        if self.kv_get(key).is_some_and(|v| !v.is_empty()) {
            self.kv_set(key, "")?;
        }
        Ok(())
    }
}

// Units this process's folds have declined for want of time, for the
// end-to-end fold tests to read.
//
// It answers "is the pacer actually consulted inside the fold", which
// is the one thing an end-to-end test can ask here WITHOUT a clock in
// the assertion. What it deliberately does not answer is "is the hold
// inside the budget": see the test that reads it for the four timing
// formulations that were tried for that and why each one either passes
// on both rules or reds on a shared box.
#[cfg(test)]
thread_local! {
    static REFUSALS: Cell<u64> = const { Cell::new(0) };
}

// A test-only floor under every discovery read's cost: [`FoldPace::scan_end`]
// sleeps this long first, so a fold test can make the read dearer than its
// budget DETERMINISTICALLY - a sleep only ever lengthens, so a loaded box
// cannot make the case it builds disappear, and no assertion reads a clock.
#[cfg(test)]
thread_local! {
    static SCAN_SLEEP: Cell<Duration> = const { Cell::new(Duration::ZERO) };
}

/// Make every discovery read on this thread cost at least `d` until
/// reset with `Duration::ZERO`.
#[cfg(test)]
pub(crate) fn set_scan_sleep(d: Duration) {
    SCAN_SLEEP.with(|c| c.set(d));
}

/// Read and clear [`REFUSALS`].
#[cfg(test)]
pub(crate) fn take_refusals() -> u64 {
    REFUSALS.with(|c| c.take())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_unit_always_runs_however_dear_the_last_one_was() {
        let p = FoldPace::new(Duration::from_millis(10));
        assert!(p.room(), "nothing measured yet");
        let u = p.unit_start();
        std::thread::sleep(Duration::from_millis(30));
        p.unit_end(u);
        // Over budget AND the worst unit is dearer than the whole
        // budget: a fresh slice must still admit one of these or the
        // fold never gets past it.
        assert!(!p.room(), "this call is spent");
        assert!(FoldPace::new(Duration::from_millis(10)).room());
    }

    /// A discovery read dearer than the whole budget must not cost the
    /// slice its one guaranteed unit of work (N-IDX-01).
    #[test]
    fn a_dear_discovery_read_never_spends_the_first_unit() {
        let p = FoldPace::new(Duration::from_millis(10));
        let u = p.unit_start();
        std::thread::sleep(Duration::from_millis(30));
        p.scan_end(u);
        assert!(p.room(), "no work done yet, so the first unit runs");
        let u = p.unit_start();
        p.unit_end(u);
        // ...and the read's cost is still learned: the time left cannot
        // cover a 30 ms worst unit, so the second unit is refused.
        assert!(!p.room());
    }

    /// Zero admits no work at all, which is what keeps a zero-budget
    /// call a free sample of the discovery read.
    #[test]
    fn a_zero_budget_admits_no_unit_of_work() {
        let p = FoldPace::new(Duration::ZERO);
        assert!(!p.room());
        let u = p.unit_start();
        p.scan_end(u);
        assert!(!p.room());
    }

    #[test]
    fn a_unit_that_would_not_fit_is_refused_before_it_starts() {
        let p = FoldPace::new(Duration::from_millis(200));
        let u = p.unit_start();
        std::thread::sleep(Duration::from_millis(120));
        p.unit_end(u);
        // ~80 ms left against a ~120 ms unit: refused, and the refusal
        // is what keeps the hold under the budget rather than at 240 ms.
        assert!(!p.room());
    }

    #[test]
    fn cheap_units_keep_their_room_until_the_budget_is_nearly_gone() {
        // Five seconds of budget against 5 ms units, and not 400 ms:
        // this fleet's boxes dilate a sleep by tens of times under the
        // parallel suite, and the margin has to swallow that or the
        // test reds on the box rather than on the rule.
        let p = FoldPace::new(Duration::from_secs(5));
        for _ in 0..3 {
            assert!(p.room());
            let u = p.unit_start();
            std::thread::sleep(Duration::from_millis(5));
            p.unit_end(u);
        }
        assert!(p.room(), "15 ms of 5 s spent on 5 ms units");
    }
}
