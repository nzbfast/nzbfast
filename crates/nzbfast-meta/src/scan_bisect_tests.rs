//! [`super::bisect_cutoff`] against a table of article dates, which the
//! mock cannot serve (it stamps every overview row with one fixed Date).
//! Article `n` is dated `n` seconds, so the right answer for a cutoff of
//! `c` is article `c`, give or take the bisection's 1,000-article grain.

// A one-hole table is the common case here, and `vec![a..b]` is a list
// of holes, not a mistaken range-to-vec.
#![expect(clippy::single_range_in_vec_init)]

use super::{DateProbe, bisect_cutoff};

/// A group whose articles in `holes` are gone.
struct Table {
    holes: Vec<std::ops::Range<u64>>,
    probes: u32,
}

impl DateProbe for Table {
    async fn date_at(&mut self, n: u64, hi: u64) -> i64 {
        self.probes += 1;
        (n..=(n + 999).min(hi))
            .find(|a| !self.holes.iter().any(|h| h.contains(a)))
            .map_or(0, |a| a as i64)
    }
}

fn bisect(holes: Vec<std::ops::Range<u64>>, lo: u64, hi: u64, cutoff: i64) -> (u64, u32) {
    let mut t = Table { holes, probes: 0 };
    let at = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(bisect_cutoff(&mut t, lo, hi, cutoff));
    (at, t.probes)
}

/// indexer-5 (bug sweep 20 Nov 2026): an empty window where the first
/// probe lands, INSIDE the retained range and above the true cutoff,
/// used to read as the old side - the scan then started at the hole and
/// skipped 30,000 articles the age window asked for.
#[test]
fn a_hole_above_the_cutoff_does_not_start_the_scan_at_the_hole() {
    let (at, _) = bisect(vec![50_000..51_000], 1, 100_000, 20_000);
    assert!(
        (19_000..=20_000).contains(&at),
        "started at {at}, the cutoff is article 20,000"
    );
}

/// Controls. A hole BELOW the cutoff, and a dead prefix above the
/// server's claimed `low` (the common case), still read as old: the
/// start lands at the cutoff, not down in the dead numbers. A hole the
/// size of most of the group costs a logarithmic number of probes.
#[test]
fn a_hole_below_the_cutoff_and_a_dead_prefix_still_read_as_old() {
    let (at, _) = bisect(vec![50_000..51_000], 1, 100_000, 80_000);
    assert!((79_000..=80_000).contains(&at), "{at}");
    let (at, _) = bisect(vec![1..60_000], 1, 100_000, 70_000);
    assert!((69_000..=70_000).contains(&at), "{at}");
    // A cutoff inside the dead prefix: anywhere at or below the first
    // live article loses nothing.
    let (at, _) = bisect(vec![1..60_000], 1, 100_000, 10_000);
    assert!(at <= 60_000, "{at}");
    let (at, probes) = bisect(vec![1..90_000_000], 1, 100_000_000, 95_000_000);
    assert!((94_999_000..=95_000_000).contains(&at), "{at}");
    assert!(probes < 400, "{probes} probes");
}

/// Nothing above `lo` answers at all (every OVER refused, here modelled
/// as every article gone): that reads as the NEW side, the direction that
/// scans more. Control: one surviving article at the very top is a real
/// edge and the start lands there.
#[test]
fn a_window_with_nothing_dated_around_it_scans_more() {
    let (at, _) = bisect(vec![2..100_001], 1, 100_000, 50_000);
    assert!(at < 2_000, "{at}");
    let (at, _) = bisect(vec![2..100_000], 1, 100_000, 50_000);
    assert!(at >= 98_000, "{at}");
}

/// The probe COST of a hole (review of indexer-5's first fix). That
/// version looped back into a hole it had already bracketed and
/// re-galloped it on every iteration, so a wide hole across the cutoff
/// cost tens of thousands of OVERs on the live scan path, and a dead
/// prefix with the cutoff inside it about 30 times a plain bisection.
/// Each shape here must stay within a small multiple of the ~23 probes a
/// hole-free bisection costs, and still start at or below the first
/// article the age window wants.
#[test]
fn a_wide_hole_across_the_cutoff_costs_a_few_dozen_probes_not_thousands() {
    // Hole-free, for the baseline.
    let (at, base) = bisect(vec![], 1, 4_000_000_000, 3_000_000_000);
    assert!((2_999_999_000..=3_000_000_000).contains(&at), "{at}");
    assert!(base <= 30, "hole-free: {base} probes");

    // 40M..90M gone in a 100M group, the cutoff inside the hole: the
    // first wanted article is 90M.
    let (at, probes) = bisect(vec![40_000_000..90_000_000], 1, 100_000_000, 60_000_000);
    assert!((39_999_000..=90_000_000).contains(&at), "{at}");
    assert!(at >= 89_000_000, "the empty hole should be skipped: {at}");
    assert!(probes <= 4 * base, "40M hole: {probes} probes");

    // A 5k hole straddling the cutoff in a 4-billion-article group.
    let (at, probes) = bisect(
        vec![2_999_998_000..3_000_003_000],
        1,
        4_000_000_000,
        3_000_000_000,
    );
    assert!(at <= 3_000_003_000, "{at}");
    assert!(at >= 2_999_997_000, "{at}");
    assert!(probes <= 4 * base, "5k hole: {probes} probes");

    // A 100k hole straddling it.
    let (at, probes) = bisect(
        vec![2_999_950_000..3_000_050_000],
        1,
        4_000_000_000,
        3_000_000_000,
    );
    assert!((2_999_949_000..=3_000_050_000).contains(&at), "{at}");
    assert!(probes <= 4 * base, "100k hole: {probes} probes");

    // A dead prefix with the cutoff inside it (max-age longer than the
    // server's real retention): lands at the edge of retention.
    let (at, probes) = bisect(vec![1..90_000_000], 1, 100_000_000, 10_000_000);
    assert!((89_000_000..=90_000_000).contains(&at), "{at}");
    assert!(probes <= 4 * base, "dead prefix: {probes} probes");

    // Every OVER refused, `lo` included: answers `lo` (scan more), and
    // quickly, since on a sick connection each probe may be a timeout.
    let (at, probes) = bisect(vec![0..u64::MAX], 1, 100_000_000, 50_000_000);
    assert_eq!(at, 1);
    assert!(probes <= 4 * base, "all refused: {probes} probes");
}
