//! The index and spotnet scan commands: header scanning passes, backfill bisection, index search, spot search/get, and the release/test NZB synthesis.
//!
//! Split out of main.rs verbatim; behaviour unchanged.

use crate::*;
use nzbkit::extract::release_stem;
use std::path::Path;
use tracing::{info, warn};

// ---------------------------------------------------------------------------
// index / search - the built-in indexer (M12)
// ---------------------------------------------------------------------------

/// The longest age [`parse_age`] answers, in seconds: a thousand years.
/// Far past any server's retention, so no real limit is changed, and
/// small enough that every caller's `now - age as i64` stays a past
/// instant. A larger figure used to saturate at `u64::MAX`, which is
/// `-1` as an i64, so "1e30d" put the cutoff ONE SECOND IN THE FUTURE
/// and a scan asked for everything bisected to the newest thousand
/// articles.
const MAX_AGE_SECS: u64 = 1000 * 31_557_600;

/// "90d" / "26w" / "6m" / "2y" (bare number = days) → seconds; ""/0 = 0.
///
/// A negative, NaN or infinite figure is refused: `-5d` used to read as
/// 0, which every caller takes as "no limit" - the opposite of a
/// tighter one.
pub fn parse_age(s: &str) -> Result<u64> {
    let s = s.trim();
    if s.is_empty() || s == "0" {
        return Ok(0);
    }
    let (num, unit) = match s.chars().last().unwrap() {
        c if c.is_ascii_digit() => (s, 'd'),
        // Slice at a char boundary: `s.len() - 1` lands inside a multi-byte
        // final char (e.g. "90д") and panics; strip the char's real width.
        c => (&s[..s.len() - c.len_utf8()], c.to_ascii_lowercase()),
    };
    let per = match unit {
        'd' => 86_400.0,
        'w' => 7.0 * 86_400.0,
        'm' => 30.44 * 86_400.0,
        'y' => 365.25 * 86_400.0,
        _ => anyhow::bail!("age unit must be d/w/m/y: {s:?}"),
    };
    let n: f64 = num
        .parse()
        .map_err(|_| anyhow::anyhow!("can't parse age {s:?}"))?;
    if !n.is_finite() || n < 0.0 {
        anyhow::bail!("can't parse age {s:?}");
    }
    Ok(((n * per) as u64).min(MAX_AGE_SECS))
}

#[cfg(test)]
mod parse_age_tests {
    use super::{MAX_AGE_SECS, parse_age};

    /// NEGATIVE CONTROL, run: without the sign/finite check `-5d` reads
    /// 0 ("no limit") and `nan` reads 0; without the cap `1e30d` reads
    /// `u64::MAX`, a cutoff in the future.
    #[test]
    fn a_negative_or_absurd_age_is_refused_or_capped() {
        assert_eq!(parse_age("90d").unwrap(), 90 * 86_400);
        assert_eq!(parse_age("2").unwrap(), 2 * 86_400);
        assert_eq!(parse_age("").unwrap(), 0);
        for bad in ["-5d", "-1", "nan", "inf", "-inf"] {
            assert!(parse_age(bad).is_err(), "{bad:?} parsed");
        }
        let huge = parse_age("1e30d").unwrap();
        assert_eq!(huge, MAX_AGE_SECS);
        let now = 1_800_000_000_i64;
        assert!(now - (huge as i64) < now, "the cutoff must be in the past");
    }
}

/// The Date of the first article at or after `n` on this connection, 0
/// when the window is empty or the server refuses it. One OVER of up to
/// 1,000 lines; shared by the age bisection and the history-cursor
/// alignment below.
pub(crate) async fn date_at(conn: &mut Connection, n: u64, hi: u64) -> i64 {
    match conn.over(n, (n + 999).min(hi)).await {
        Ok(es) => es.iter().map(|e| e.date).find(|d| *d > 0).unwrap_or(0),
        Err(_) => 0,
    }
}

/// Where [`bisect_cutoff`] reads a date from: a live connection in the
/// daemon, a table in its tests (the mock serves one fixed Date for
/// every row, so it cannot model an age gradient).
pub(crate) trait DateProbe {
    async fn date_at(&mut self, n: u64, hi: u64) -> i64;
}

impl DateProbe for Connection {
    async fn date_at(&mut self, n: u64, hi: u64) -> i64 {
        date_at(self, n, hi).await
    }
}

/// First article number whose Date >= cutoff, found by bisecting the
/// group's number range with small OVER probes (~20 round-trips) instead
/// of fetching years of headers only to discard them.
///
/// A probe window with no dated article in it - an expired or taken-down
/// block, or an OVER the server refused, which [`date_at`] reads the same
/// way - decides NOTHING by itself. It used to read as the old side,
/// which moved the START up to the hole and skipped everything between
/// the true cutoff and it (bug sweep 20 Nov 2026, indexer-5; the doc
/// here said that "errs toward scanning more", which was backwards). So
/// the bisection looks for the nearest dated article on each side of the
/// hole ([`nearest_dated`]) and decides on those:
///
/// - the one above is old: the cutoff is above it, and the bisection
///   carries on from there (a dead prefix above the server's claimed
///   `low` reads as old, as it always did, and lands at the edge of
///   retention);
/// - the one below is new: the cutoff is below it, and the bisection
///   carries on below;
/// - otherwise the hole is BRACKETED - old (or `lo`) below it, new (or
///   `hi`) above it - and the answer is the hole's upper edge, returned
///   at once. A first version looped back into the same hole here and
///   re-galloped it on every iteration, which a reviewer measured at
///   thousands to tens of thousands of OVERs for one wide hole across
///   the cutoff;
/// - nothing dated on either side (every OVER refused): `lo`, the
///   direction that scans more.
///
/// The gallop probes a logarithmic sample, so a small dated island
/// inside a hole can still be leapt over - the same grain every
/// bisection here already has.
///
/// Probe bound: a hole costs at most two gallops (each about 2 log2 of
/// the hole's width over 1,000 OVERs), and only an arm that moves `lo`
/// or `hi` past the hole loops again, so a hole-free bisection is ~23
/// probes and a typical hole adds a few dozen. On top of that every call
/// stops at [`BISECT_PROBE_BUDGET`] probes and returns the current `lo`,
/// the conservative side, so no layout of holes can turn one call into
/// minutes of OVER round trips on the scan path.
pub(crate) async fn bisect_cutoff(conn: &mut impl DateProbe, lo: u64, hi: u64, cutoff: i64) -> u64 {
    let mut conn = Counted {
        inner: conn,
        probes: 0,
    };
    bisect_counted(&mut conn, lo, hi, cutoff).await
}

/// The most OVER probes one [`bisect_cutoff`] call may send. About four
/// times a hole-free bisection of a 4-billion-article group plus two
/// full gallops; past it the call answers its current `lo`.
const BISECT_PROBE_BUDGET: u32 = 160;

/// A [`DateProbe`] that counts what it sends, for the budget.
struct Counted<'a, P> {
    inner: &'a mut P,
    probes: u32,
}

impl<P: DateProbe> DateProbe for Counted<'_, P> {
    async fn date_at(&mut self, n: u64, hi: u64) -> i64 {
        self.probes += 1;
        self.inner.date_at(n, hi).await
    }
}

async fn bisect_counted<P: DateProbe>(
    conn: &mut Counted<'_, P>,
    mut lo: u64,
    mut hi: u64,
    cutoff: i64,
) -> u64 {
    // An empty group legitimately reports `low == high + 1` (RFC 3977), so
    // `hi < lo` reaches here on any group whose articles have all expired.
    // There is nothing to bisect, and `hi - lo` below would underflow: a
    // subtract-overflow panic in debug, ~64 OVER probes over garbage ranges
    // in release. `hi == lo` already fell straight through the loop.
    if hi <= lo {
        return lo;
    }
    // Every probe window is capped at the GROUP's high, not the moving
    // `hi`: a hole's upper edge is a window start, and the dated article
    // it found can sit up to 999 past it.
    let top = hi;
    if conn.date_at(lo, top).await >= cutoff {
        return lo; // whole retention is newer than the cutoff
    }
    while hi - lo > 1000 {
        if conn.probes >= BISECT_PROBE_BUDGET {
            return lo;
        }
        let mid = lo + (hi - lo) / 2;
        let d = conn.date_at(mid, top).await;
        if d > 0 {
            if d < cutoff {
                lo = mid;
            } else {
                hi = mid;
            }
            continue;
        }
        let up = nearest_dated(conn, mid, hi, top).await;
        if let Some((at, d)) = up.found
            && d < cutoff
        {
            lo = at;
            continue;
        }
        let down = nearest_dated(conn, mid, lo, top).await;
        match down.found {
            Some((at, d)) if d >= cutoff => hi = at,
            // Bracketed: old (or `lo`) below the hole, new (or `hi`)
            // above it. Nothing in the hole is dated, so the first
            // article at or past the cutoff is just above its upper
            // edge.
            Some(_) => return up.edge,
            None if up.found.is_some() => return up.edge,
            // Nothing dated anywhere between `lo` and `hi`: scan more.
            None => return lo,
        }
    }
    lo
}

/// What [`nearest_dated`] found: the dated window nearest the hole, if
/// any, and the farthest position it knows to be empty (the hole's edge
/// on that side, to the gallop's grain; `from` itself when the first
/// probe answered).
struct Nearest {
    found: Option<(u64, i64)>,
    edge: u64,
}

/// The nearest probe window to the empty one at `from` that carries a
/// date, searching toward `bound` (exclusive; above or below `from`).
/// `found` is `None` when nothing strictly between them answers. Gallops
/// 1,000, 2,000, 4,000... articles out so a hole of any size costs a
/// logarithmic number of probes, then bisects back between the last
/// empty window and the first dated one so the answer sits at the hole's
/// edge rather than up to a gallop's stride past it. `hi` caps each
/// probe window, as for [`date_at`].
async fn nearest_dated(conn: &mut impl DateProbe, from: u64, bound: u64, hi: u64) -> Nearest {
    let up = bound > from;
    let gap = if up { bound - from } else { from - bound };
    let at = |off: u64| if up { from + off } else { from - off };
    // Galloping out: `empty` is the farthest offset known empty, `found`
    // the first offset that answered.
    let mut empty = 0u64;
    let mut step = 1000u64;
    let (mut found, mut date) = loop {
        // Never past the bound: the last probe sits just inside it, so a
        // dated stretch beyond the stride is not leapt over.
        let off = step.min(gap.saturating_sub(1));
        if off <= empty {
            return Nearest {
                found: None,
                edge: at(empty),
            };
        }
        let d = conn.date_at(at(off), hi).await;
        if d > 0 {
            break (off, d);
        }
        empty = off;
        step = step.saturating_mul(2);
    };
    // Back toward `from`: the dated window nearest the hole.
    while found - empty > 1000 {
        let off = empty + (found - empty) / 2;
        let d = conn.date_at(at(off), hi).await;
        if d > 0 {
            (found, date) = (off, d);
        } else {
            empty = off;
        }
    }
    Nearest {
        found: Some((at(found), date)),
        edge: at(empty),
    }
}

/// How stale the index totals on a scan progress or per-group summary
/// line may be. The exact query behind them is a full `SCAN releases`
/// (seconds on a production-sized index), asked every ~100k headers by
/// up to eight concurrent groups before this memo existed.
const SCAN_STATS_TTL: std::time::Duration = std::time::Duration::from_secs(45);

pub async fn index_scan(
    config: &Path,
    group: &str,
    backfill: u64,
    max_age_secs: u64,
    gates: Option<&gates::Gates>,
    db: &Path,
) -> Result<()> {
    let mut ix = nzbkit::index::Index::open(db)?;
    // CLI scans classify with the built-ins only (custom categories are
    // daemon settings); the daemon's reclassify pass reconciles any rows
    // a CLI scan ingested.
    index_scan_into(
        config,
        group,
        backfill,
        max_age_secs,
        gates,
        Vec::new(),
        &mut ix,
        None,
        0,
        None,
        1,
        true,
        true,
        // §74: no watchlist in a CLI scan, so nothing to report an
        // arrival TO.
        None,
    )
    .await?;
    // The one exact summary a CLI scan gets - the per-group line above
    // serves the TTL memo (A4).
    let (rel, comp) = ix.stats()?;
    println!("index now {rel} releases, {comp} complete");
    Ok(())
}

/// §74: arm the arrival watch for ONE leg, or stand it down.
///
/// `arrivals` says whether this leg is reading articles that were posted
/// since the last pass looked - which is what an arrival IS, and the same
/// question the tip watcher settles with its own mark. Only a leg
/// starting strictly ABOVE a mark the group already had qualifies:
///
/// * mark 0 is a first-sight backfill, tens of thousands of articles of
///   GROUP HISTORY;
/// * a leg starting at or below the mark is a deliberate deep re-scan of
///   ground already covered (`index_scan_now&value=n`);
/// * the deepen leg walks history by definition.
///
/// Reporting any of those would tell the watchlist that a whole shelf of
/// old posts had just landed.
fn arm_arrival_watch(
    ix: &mut nzbkit::index::Index,
    watch: Option<&crate::watchlist::InstantMatcher>,
    arrivals: bool,
) {
    // No watchlist at all: never install anything. The index pays a null
    // check per touched release for an absent watch and a closure call
    // for a present one, and an install with nothing watched should keep
    // paying the former.
    let Some(m) = watch else { return };
    if !arrivals {
        // Not `set_watch_names(None)`, which is the same seam's HYGIENE
        // call and empties the journal with it - so standing down that
        // way between two legs threw away everything the previous leg
        // had just reported and the pass ended with nothing to hand
        // back. A predicate that admits nothing stands the watch down
        // over the history legs and leaves the journal alone.
        ix.set_watch_names(Some(Box::new(|_: &str| false)));
        return;
    }
    let m = m.clone();
    ix.set_watch_names(Some(Box::new(move |name: &str| m.wants(name))));
}

/// How far back a server REALLY carries a group, as the Unix date of
/// the oldest article an OVER ladder can still find. `None` = nothing
/// was measurable.
///
/// `GROUP`'s `count` and `low` are an ESTIMATE, and at least one
/// provider on a live install returns `count == high - low` EXACTLY - a
/// 100.00% fill claim over 7.37 billion articles it does not have.
/// Electing the history leg's server on that number sent six of seven
/// live groups to a carrier holding 6-18 days over two holding 437-948,
/// and 18 of 18 deepen slices came back with ZERO headers (measured
/// 1 Sep 2026, `research/DEEPEN-LEG-IS-ON-THE-WRONG-PROVIDER-2026-09-01.md`,
/// TODO 321).
///
/// A DATE and not an article offset, because article numbers are
/// per-spool: "40M below the tip" is a different amount of history on
/// every server, while a date is directly the quantity the deepen leg
/// exists to extend.
///
/// **Stated limit: this is an ELECTION input, not a retention
/// measurement, and must not be published as one.** The article-number
/// space is full of holes, so a ladder that gives up after two empty
/// rungs can UNDERSTATE a server that has a wide gap above deeper
/// content. That is why the rungs DOUBLE rather than step: the question
/// here is "16 days or 650" between candidates probed the same way, not
/// what either one's floor is. A bisection would be the wrong tool
/// twice over - it assumes the space is monotonic, which it is not, and
/// it costs a round trip per bit for precision this decision cannot use.
async fn carriage_depth(conn: &mut Connection, low: u64, high: u64) -> Option<i64> {
    /// Articles per rung. Wide enough that one sparse patch inside an
    /// otherwise-carried region does not read as the end of history.
    const WINDOW: u64 = 1_000;
    /// Where the ladder starts. Below this every candidate answers the
    /// same and the probe tells the election nothing.
    const FIRST: u64 = 10_000_000;
    /// Bounds the whole probe at 12 OVERs of WINDOW articles per server
    /// per group, run at most once a week (see `cached_carriage_depth`).
    const MAX_RUNGS: usize = 12;

    let mut deepest = None;
    let mut misses = 0;
    let mut off = FIRST;
    for _ in 0..MAX_RUNGS {
        let Some(lo) = high.checked_sub(off).filter(|lo| *lo > low) else {
            break;
        };
        match conn.over(lo, (lo + WINDOW - 1).min(high)).await {
            // The deepest rung that answered wins, so this overwrites
            // on the way down and the last write is the oldest.
            Ok(es) => match es.iter().map(|e| e.date).find(|d| *d > 0) {
                Some(d) => {
                    deepest = Some(d);
                    misses = 0;
                }
                None => misses += 1,
            },
            // A refusal reads as a miss, not as a failure of the pass:
            // `423 No articles in that range` is the ANSWER here, and a
            // transport error two rungs running ends the ladder anyway.
            Err(_) => misses += 1,
        }
        if misses >= 2 {
            break;
        }
        off = off.saturating_mul(2);
    }
    deepest
}

/// How long a measured carriage depth is trusted before it is probed
/// again. Retention is a provider POLICY: it moves on the scale of a
/// contract, not of a scan lap, and a lap runs every ~18 minutes.
const CARRIAGE_TTL_SECS: i64 = 7 * 86_400;

/// `carriage_depth` behind a `kv` cache, so the ladder costs one probe
/// per (group, server) per week rather than one per pass.
async fn cached_carriage_depth(
    ix: &mut nzbkit::index::Index,
    group: &str,
    skey: &str,
    conn: &mut Connection,
    low: u64,
    high: u64,
    now: i64,
) -> Option<i64> {
    let k = format!("scan_depth:{group}:{skey}");
    if let Some(v) = ix.kv_get(&k)
        && let Some((date, at)) = v.split_once(',')
        && let (Ok(date), Ok(at)) = (date.parse::<i64>(), at.parse::<i64>())
        && now.saturating_sub(at) < CARRIAGE_TTL_SECS
    {
        return (date > 0).then_some(date);
    }
    let d = carriage_depth(conn, low, high).await;
    // A failure is cached too, as `0`. Otherwise a server that cannot
    // answer is re-laddered by every pass forever, which is the one
    // shape this cache exists to prevent.
    let _ = ix.kv_set(&k, &format!("{},{now}", d.unwrap_or(0)));
    d
}

/// Rank one primary candidate. Bigger wins.
///
/// Split out because it is the whole of TODO 321 and the only part of
/// the election that can be tested without a spool: measured depth
/// first (OLDEST date wins, hence the `Reverse`), then the claimed
/// span, then config order. An UNMEASURED candidate ranks below every
/// measured one (`None < Some(_)`), and when nothing could be measured
/// every candidate is `None` and the claimed span decides exactly as it
/// did before this existed.
pub(crate) fn primary_rank(
    depth: Option<i64>,
    span: u64,
    idx: usize,
) -> (
    Option<std::cmp::Reverse<i64>>,
    u64,
    std::cmp::Reverse<usize>,
) {
    (depth.map(std::cmp::Reverse), span, std::cmp::Reverse(idx))
}

/// One scan-eligible backbone that carries the group this pass: its
/// config, marks key, open connection and GROUP answer.
struct Probe {
    server: ServerConfig,
    key: String,
    conn: Connection,
    info: nzbkit::nntp::GroupInfo,
}

/// A history cursor must not sit ABOVE ground another backbone has
/// already deepened through. Article numbers are per server, so the
/// comparison is by DATE: `cur_date` is when the primary's own low-water
/// article was posted, `frontier_date` the oldest low-water any other
/// server holds for the group. True when the primary should bisect down
/// to the frontier instead of re-walking the band between.
///
/// Why this exists (research/LIVE-INDEX-CENSUS-2026-09-02.md, section
/// 4c): marks are per (group, server), so a NEWLY ELECTED primary starts
/// its deepen leg from a fresh mark near its tip. On one install the
/// election moved a group from a backbone that had deepened it to
/// 17 Feb 2026 to one whose mark seeded at 31 Aug - and the leg then
/// spent 21 slices walking ground the index already held, inserting
/// nothing (rows are UNIQUE on stem/poster/grp). 315M articles of that
/// remained: ~21 days of laps before one new row. The same shape
/// appeared on a second install the hour its election changed.
///
/// One day of slack, so two servers whose marks differ by propagation
/// jitter or an OVER window's width never ping-pong; a zero date on
/// either side means "could not read it" and is never a reason to move.
pub(crate) fn history_cursor_should_jump(cur_date: i64, frontier_date: i64) -> bool {
    const SLACK: i64 = 86_400;
    cur_date > 0 && frontier_date > 0 && frontier_date + SLACK < cur_date
}

/// The oldest dated low-water any OTHER server holds for the group:
/// `(date, host, article)`. Undated entries (0) are skipped - a server
/// whose mark could not be read is not evidence of depth.
pub(crate) fn deepest_history_frontier(marks: &[(i64, String, u64)]) -> Option<(i64, String, u64)> {
    marks
        .iter()
        .filter(|(d, _, _)| *d > 0)
        .min_by_key(|(d, _, _)| *d)
        .cloned()
}

/// Move the primary's history cursor down to the deepest frontier any
/// other backbone already covers, when it sits above one. Runs once per
/// pass, before the deepen slice, and costs one OVER per other server
/// with a mark plus one for the primary's own cursor; the bisection
/// (~30 OVERs) only when a jump is actually due, which is once per
/// election change. The band skipped is ground the previous primary
/// ingested; message-ids are portable and ingest merges, so nothing the
/// index holds is lost, and what the new spool carries that the old one
/// did not is the gap-fill pass's job, exactly as for every other
/// history band. Returns the new low-water when it moved.
async fn align_history_cursor(
    ix: &mut nzbkit::index::Index,
    group: &str,
    skey: &str,
    conn: &mut Connection,
    g: &nzbkit::nntp::GroupInfo,
    others: &mut [Probe],
    // The `index_max_age` cutoff as a date (0 = no cutoff). A frontier
    // older than it is not followed: the deepen leg never walks past the
    // cutoff, so a cursor parked below it would simply stop deepening.
    age_floor: i64,
) -> Option<u64> {
    let cur = ix.low_water(group, skey);
    if cur <= g.low {
        return None;
    }
    let mut marks = Vec::with_capacity(others.len());
    for p in others.iter_mut() {
        let olow = ix.low_water(group, &p.key);
        if olow == 0 || olow > p.info.high {
            continue;
        }
        let d = date_at(&mut p.conn, olow, p.info.high).await;
        marks.push((d, p.server.host.clone(), olow));
    }
    let (fdate, fhost, flow) = deepest_history_frontier(&marks)?;
    if fdate < age_floor {
        return None;
    }
    let cur_date = date_at(conn, cur, g.high).await;
    if !history_cursor_should_jump(cur_date, fdate) {
        return None;
    }
    let target = bisect_cutoff(conn, g.low, g.high, fdate).await;
    if target >= cur {
        return None;
    }
    if ix.set_low_water(group, skey, target).is_err() {
        return None;
    }
    let msg = format!(
        "{group}: history cursor moved from article {cur} down to {target}: {fhost} already \
         deepened to article {flow} ({} days older), so the band between is covered ground",
        (cur_date - fdate).max(0) / 86_400
    );
    println!("{msg}");
    info!(target: "scan", "{msg}");
    Some(target)
}

/// Elect the server this pass will run its history leg from, and hand
/// back the probes that were not chosen.
///
/// Returns `(primary, others, now)`. `now` is minted INSIDE, after the
/// probe round trips, because that is where it was read before this
/// split and every age cutoff downstream is measured from it - lifting
/// it to the caller would move the clock by the probe time.
///
/// Moved verbatim out of [`index_scan_into`] for the 500-line function
/// ceiling: the probe loop, the two refusals, the depth measurement,
/// the rank, the candidate log line and the persisted choice are the
/// original lines and run in the original order.
async fn elect_scan_primary(
    cfg: &Config,
    group: &str,
    ix: &mut nzbkit::index::Index,
) -> anyhow::Result<(Probe, Vec<Probe>, i64)> {
    // Probe every scan-eligible backbone: who carries this group, and
    // how much of it? A probe failure only drops that server from this
    // pass - its coverage resumes from its own marks next time.
    let mut probes: Vec<Probe> = Vec::new();
    for s in scan_servers(cfg) {
        match Connection::connect(&s).await {
            Ok((mut c, _)) => match c.group(group).await {
                Ok(info) => probes.push(Probe {
                    key: nzbkit::index::Index::server_key(&s.host),
                    server: s,
                    conn: c,
                    info,
                }),
                Err(e) => {
                    // 411 = this server does not carry the group. Routine,
                    // and exactly what per-group provider choice is for.
                    info!(target: "scan", "{}: {group}: {e}", s.host);
                    c.quit().await;
                }
            },
            Err(e) => info!(target: "scan", "{}: connect: {e}", s.host),
        }
    }
    if probes.is_empty() {
        anyhow::bail!("no configured server carries {group}");
    }
    if probes.iter().all(|p| !p.server.may_spend_on_measurement()) {
        info!(
            target: "scan",
            "{group}: every server carrying it is metered (block account \
             or billed per byte) - header traffic is spending the user's \
             own bytes"
        );
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    // Primary = the probe that can take the history leg FURTHEST BACK,
    // measured rather than claimed (TODO 321). This used to be the
    // largest `high - low`, on the reading that one number captures
    // both carriage and retention depth. It does not: `GROUP` returns
    // an ESTIMATE, and a provider that reports `count == high - low`
    // over billions of articles it does not hold wins the election
    // outright and then answers the deepen leg with nothing. See
    // `carriage_depth`, which is the probe, and `primary_rank`, which
    // is the order. The claimed span is still the tiebreak and still
    // the whole rule when nothing can be measured, so an install whose
    // servers all refuse the ladder behaves exactly as it did.
    //
    // The primary runs the full forward + deepen legs; every other
    // backbone contributes a cheap tip leg below.
    let mut depths: Vec<Option<i64>> = Vec::with_capacity(probes.len());
    for i in 0..probes.len() {
        let (skey, low, high) = (
            probes[i].key.clone(),
            probes[i].info.low,
            probes[i].info.high,
        );
        let d = cached_carriage_depth(ix, group, &skey, &mut probes[i].conn, low, high, now).await;
        depths.push(d);
    }
    let pi = probes
        .iter()
        .enumerate()
        .max_by_key(|(i, p)| primary_rank(depths[*i], p.info.high.saturating_sub(p.info.low), *i))
        .map(|(i, _)| i)
        .expect("probes is non-empty");
    // Say what was elected and on what evidence: a group deepening
    // against the wrong spool is invisible until somebody counts
    // headers, which is how this went unnoticed.
    if probes.len() > 1 {
        let age = |d: Option<i64>| match d {
            Some(d) => format!("{}d", (now - d).max(0) / 86_400),
            None => "unmeasured".to_string(),
        };
        info!(
            target: "scan",
            "{group}: history leg -> {} ({} of carriage); candidates: {}",
            probes[pi].server.host,
            age(depths[pi]),
            probes
                .iter()
                .enumerate()
                .map(|(i, p)| format!("{} {}", p.server.host, age(depths[i])))
                .collect::<Vec<_>>()
                .join(", "),
        );
    }
    let chosen = probes.remove(pi);
    // Persist the choice so the realtime tip watcher follows the same
    // server between passes (marks are only valid against their server).
    let _ = ix.kv_set(&format!("scan_primary:{group}"), &chosen.key);
    Ok((chosen, probes, now))
}

/// How far a stored high-water mark may sit ABOVE the server's own high
/// before it is read as a renumbered spool rather than a lagging
/// frontend. Load-balanced frontends behind one hostname can disagree by
/// minutes of a busy group's traffic, which in a big binaries group is
/// hundreds of thousands of articles; a reseller migration or a
/// recreated group is billions off. The cost of a false positive is the
/// whole mark pair, so this errs wide.
const STALE_MARK_SLACK: u64 = 5_000_000;

/// [`STALE_MARK_SLACK`] for a Spotnet group's `spots:<group>` marks. A
/// spot group is tiny beside a binaries group - free.pt carries about
/// 4.4M articles in all, at roughly 190 spots a day - so the binaries
/// slack would leave nearly every realistic spot-spool renumbering (an
/// old mark of 4.4M against a new numbering anywhere up to 4.4M lower)
/// read as a lagging frontend, and the spot scan stalled for good
/// (review of bug sweep 20 Nov 2026, indexer-2). A false positive here
/// is cheap: the forward leg re-seeds from the backfill floor and
/// `insert_spot` ignores a spot it already holds, so the cost is OVER
/// traffic, not data. 10,000 is weeks of spot traffic, far past any
/// frontend lag.
const SPOT_STALE_MARK_SLACK: u64 = 10_000;

/// The (group, server) mark to resume from, reset to "never scanned"
/// when it sits more than `slack` above the server's current high, which
/// is further than any lagging frontend explains ([`STALE_MARK_SLACK`]
/// for the release index, [`SPOT_STALE_MARK_SLACK`] for spot groups).
///
/// RFC 3977 says article numbers never decrease, and a provider that
/// repoints a hostname at another spool, or recreates a group, breaks
/// that under an unchanged key. The forward leg then started past the
/// server's high every pass and printed "up to date" forever, the tip
/// watcher (`high <= mark`) skipped every tick, and nothing said why
/// (bug sweep 18 Nov 2026, B135). Both marks go: the low-water one sits
/// in the old numbering too, and the deepen leg would walk empty numbers
/// down from it. The pass then seeds the way a first scan does.
fn reset_stale_mark(
    ix: &nzbkit::index::Index,
    group: &str,
    key: &str,
    host: &str,
    high: u64,
    slack: u64,
) -> u64 {
    let mark = ix.high_water(group, key);
    // `high == 0` is an empty group (`211 0 0 0`) or a reply whose fields
    // did not parse, never evidence of a renumbering: one such answer
    // must not wipe a group's whole history of marks.
    if high == 0 || mark <= high.saturating_add(slack) {
        return mark;
    }
    warn!(
        target: "index",
        "{group} on {host}: the stored mark {mark} is above the server's newest article \
         {high} - the group was renumbered or the host now serves another spool; \
         re-seeding it as a first scan"
    );
    if ix.set_high_water(group, key, 0).is_err() || ix.set_low_water(group, key, 0).is_err() {
        // Could not reset: resume as before rather than pretend.
        return mark;
    }
    0
}

/// Scan into an already-open Index - the daemon shares ONE connection
/// between the scan loop and every query handler, so committed rows are
/// visible immediately (two connections in one process don't reliably
/// share WAL state until checkpoint).
///
/// OVER fetching fans out over a few concurrent connections (headers are
/// the bottleneck at ~10-50k/s/conn; ingest keeps up on one thread). The
/// high-water mark only ever advances over a CONTIGUOUS completed prefix,
/// so an aborted pass resumes without holes.
///
/// `deep` = one-off backfill override: rescan the last n articles even
/// below the high-water mark (ingest is idempotent - message-id keyed).
/// `progress`, when given, is kept at the pass's fetched-header count.
#[expect(clippy::too_many_arguments)]
pub async fn index_scan_into(
    config: &Path,
    group: &str,
    backfill: u64,
    max_age_secs: u64,
    gates: Option<&gates::Gates>,
    // 24D user categories: applied to the ingest gate AND installed on
    // the index so classification at ingest matches the daemon's rules.
    cats: Vec<nzbkit::categories::CustomCategory>,
    ix: &mut nzbkit::index::Index,
    deep: Option<u64>,
    // Articles of HISTORY to add per pass below the low-water mark
    // (auto-deepen); 0 = off.
    deepen: u64,
    progress: Option<Arc<AtomicU64>>,
    // M28: how many group scans run concurrently (this one included) -
    // the per-scan connection budget divides the account limit by this
    // so parallel groups never exceed it.
    share: usize,
    // M30 turbo: nothing is downloading, so header fetch may use a
    // deeper per-group connection fan-out (clamp 10 instead of 5).
    turbo: bool,
    // A8: scan the OTHER eligible backbones' tips too (their own marks),
    // so propagation holes and single-backbone posts reach the index.
    coverage: bool,
    // §74: the compiled watchlist, so a release this pass is the first
    // to READ still reaches the instant path. The tip watcher is not the
    // only leg that ingests new articles - it stands down for the whole
    // of every download, every full pass and every indexing pause, and
    // what covers the range it missed is this pass's forward leg. Armed
    // for the forward legs only; see `arm_arrival_watch`. The caller
    // drains the journal with `take_watch_hits` when the pass returns.
    arrival_watch: Option<crate::watchlist::InstantMatcher>,
) -> Result<()> {
    // index-deepen-lap-timing (1 Sep 2026): every leg of this pass
    // carries its own wall clock, reported in one line at the end. The
    // pass total was already timed (`done:` below) but its SPLIT was
    // not, so nothing could say what share of a lap the deepen leg is -
    // which is exactly what raising `index_deepen` needs to be a
    // decision rather than a guess (research/
    // INDEX-DEPTH-AND-DEEPEN-RATE-2026-09-01.md). Same lesson as the
    // spot resolver's own clock: a duration derived from the gap
    // between two log lines measures the whole lap, not the leg.
    let t_pass = Instant::now();
    if let Some(g) = gates {
        let g = g.clone();
        let gc = cats.clone();
        ix.set_gate(Box::new(move |stem| g.allows_with(stem, &gc)));
    }
    ix.set_custom(cats);
    let cfg = Config::load(config).with_context(|| {
        format!(
            "loading {} (copy config.local.json.example?)",
            config.display()
        )
    })?;
    if cfg.servers.is_empty() {
        anyhow::bail!("no servers configured");
    }
    // Single-server-era marks rows (server='') were built against
    // whichever server was first in the config - claim them before any
    // mark is read. Idempotent, so every scan path may call it.
    let _ = ix.adopt_legacy_marks(&cfg.servers[0].host);

    let (chosen, mut probes, now) = elect_scan_primary(&cfg, group, ix).await?;
    let server = chosen.server;
    let skey = chosen.key;
    let mut conn = chosen.conn;
    let g = chosen.info;

    let mark = reset_stale_mark(ix, group, &skey, &server.host, g.high, STALE_MARK_SLACK);
    // Resume from the mark; first scan starts at the age cutoff when
    // one is set (Date bisection), else backfill-count from the newest.
    // A deep override starts n articles back regardless of the mark.
    let mut low = if let Some(n) = deep {
        let start = g.high.saturating_sub(n).max(g.low);
        if mark > 0 {
            start.min(mark.saturating_add(1))
        } else {
            start
        }
    } else if mark > 0 {
        mark.saturating_add(1)
    } else if max_age_secs > 0 {
        let at = bisect_cutoff(&mut conn, g.low, g.high, now - max_age_secs as i64).await;
        println!(
            "{group}: age cutoff at article {at} (group spans {}..{})",
            g.low, g.high
        );
        at
    } else {
        g.high.saturating_sub(backfill).max(g.low)
    };
    // Max-age still gates a deep backfill: never walk past the cutoff.
    if deep.is_some() && max_age_secs > 0 && low < g.high {
        let at = bisect_cutoff(&mut conn, g.low, g.high, now - max_age_secs as i64).await;
        low = low.max(at);
    }
    let t0 = Instant::now();
    // Everything before t0: the per-server connect + GROUP probes, the
    // primary choice, and the Date bisection when a max-age is set. It
    // is per PASS, not per article, so it is the part of a group's cost
    // that raising `index_deepen` does not move.
    let t_setup = t_pass.elapsed();
    let mut t_forward = std::time::Duration::ZERO;
    let mut n_forward = 0u64;
    let mut e_forward = 0u64;
    let mut t_deepen = std::time::Duration::ZERO;
    let mut n_deepen = 0u64;
    // Headers the deepen slice actually returned. This, not the slice
    // width, is what the leg's time is spent on - see `ScanPass`.
    let mut e_deepen = 0u64;
    // Articles ASKED for by the deepen leg (the `index_deepen` slice,
    // clamped by the group floor) as against headers the server
    // actually returned - a slice over expired numbers returns fewer.
    // The rate that prices the dial is articles per second, since that
    // is what moves the low-water mark.
    let mut a_deepen = 0u64;
    let mut t_coverage = std::time::Duration::ZERO;
    let mut n_coverage = 0u64;
    let mut e_coverage = 0u64;
    let mut legs_coverage = 0usize;
    let mut scanned = 0u64;
    let mut completed = 0u32;
    // False once a pass has been abandoned on the idle deadline: the
    // fan-out is unhealthy, so no leg after it may claim coverage.
    let mut healthy = true;
    if low > g.high {
        println!("{group}: up to date (high {})", g.high);
    } else {
        println!(
            "indexing {group}: articles {low}..{} ({})",
            g.high,
            g.high - low + 1
        );
        arm_arrival_watch(ix, arrival_watch.as_ref(), mark > 0 && low > mark);
        let t_leg = Instant::now();
        let pass = scan_article_range(
            &server,
            group,
            &skey,
            low,
            g.high,
            ix,
            now,
            Some(mark),
            progress.as_ref(),
            0,
            t0,
            share,
            turbo,
        )
        .await?;
        t_forward = t_leg.elapsed();
        n_forward = pass.scanned;
        e_forward = pass.entries;
        scanned += pass.scanned;
        completed += pass.completed;
        // An abandoned forward pass needs no repair here: the high-water
        // only ever advanced over the contiguous prefix, so the next pass
        // resumes exactly where coverage ends. The deepen leg is skipped
        // though - the fan-out is already unhealthy, and a second pass on
        // the same server would just spend another idle deadline.
        healthy = pass.complete;
        // The forward leg is over; everything below this point is
        // history (the deepen slice) until a coverage leg arms again.
        arm_arrival_watch(ix, arrival_watch.as_ref(), false);
    }
    // Seed the low-water on first sight of the group - including the
    // up-to-date branch (a group idle at scan time otherwise never
    // starts deepening). Worst case the seed sits above already-scanned
    // coverage and one slice gets rescanned; ingest is idempotent.
    if ix.low_water(group, &skey) == 0 {
        let seed = if low > g.high { mark } else { low }.max(g.low);
        if seed > 0 {
            let _ = ix.set_low_water(group, &skey, seed);
        }
    }

    // A newly elected primary must not re-walk the old primary's ground;
    // see `align_history_cursor`. The other probes still hold their
    // connections here, which is what makes the date comparison cheap.
    if deepen > 0 && healthy {
        let age_floor = if max_age_secs > 0 {
            now - max_age_secs as i64
        } else {
            0
        };
        align_history_cursor(ix, group, &skey, &mut conn, &g, &mut probes, age_floor).await;
    }
    // Auto-deepen: besides tracking NEW posts, each pass also extends
    // the index a bounded slice BACKWARD through group history, so
    // depth accumulates in the background (a fresh index otherwise only
    // ever covers its seed backfill - ~40k articles ≈ 2 h of a busy
    // group - plus the live trickle, and 'left overnight it barely
    // grew'). The low-water mark moves only once the WHOLE slice lands;
    // a failed slice is rescanned next pass (ingest is idempotent).
    if deepen > 0 && healthy {
        let cur = ix.low_water(group, &skey);
        let mut floor = g.low;
        if max_age_secs > 0 && cur > floor {
            floor =
                floor.max(bisect_cutoff(&mut conn, g.low, g.high, now - max_age_secs as i64).await);
        }
        if cur > floor {
            let hi2 = cur - 1;
            let lo2 = cur.saturating_sub(deepen).max(floor);
            println!(
                "deepening {group}: articles {lo2}..{hi2} ({})",
                hi2 - lo2 + 1
            );
            let t_leg = Instant::now();
            let pass = scan_article_range(
                &server,
                group,
                &skey,
                lo2,
                hi2,
                ix,
                now,
                None,
                progress.as_ref(),
                scanned,
                t0,
                share,
                turbo,
            )
            .await?;
            t_deepen = t_leg.elapsed();
            n_deepen = pass.scanned;
            e_deepen = pass.entries;
            a_deepen = hi2 - lo2 + 1;
            scanned += pass.scanned;
            completed += pass.completed;
            // The low-water marks history as COVERED, and this leg tracks
            // no contiguous prefix - so an abandoned pass must not move
            // it, or the un-scanned slice is written off forever. The
            // whole slice is simply retried next pass (ingest is
            // idempotent).
            if pass.complete {
                ix.set_low_water(group, &skey, lo2)?;
                println!(
                    "  history now back to article {lo2} ({} older articles remain)",
                    lo2.saturating_sub(floor)
                );
            } else {
                println!(
                    "  deepen pass abandoned - history mark left at {cur}, slice retried next pass"
                );
            }
        }
    }
    conn.quit().await;

    // A8 coverage legs: every other eligible backbone advances its OWN
    // forward tip under its own (grp, server) marks. Message-ids are
    // portable, so ingest merges whatever the primary's spool never
    // received - the release that looked permanently incomplete
    // completes the moment another backbone's headers land. Forward
    // only, on purpose: history depth is the primary's job (it was
    // chosen for having the most of it), and old incompletes are the
    // targeted gap-fill pass's job - re-deepening every backbone would
    // multiply the whole history cost for mostly-duplicate headers.
    // A secondary's failure never fails the pass; it resumes from its
    // own marks next time.
    if coverage {
        for p in probes {
            let Probe {
                server: s,
                key,
                conn: mut sconn,
                info,
            } = p;
            let smark = reset_stale_mark(ix, group, &key, &s.host, info.high, STALE_MARK_SLACK);
            let lo = if smark > 0 {
                smark.saturating_add(1)
            } else if max_age_secs > 0 {
                bisect_cutoff(&mut sconn, info.low, info.high, now - max_age_secs as i64).await
            } else {
                info.high.saturating_sub(backfill).max(info.low)
            };
            sconn.quit().await;
            if lo > info.high {
                continue;
            }
            println!(
                "coverage {group} via {}: articles {lo}..{} ({})",
                s.host,
                info.high,
                info.high - lo + 1
            );
            // Forward, over this backbone's OWN mark - an arrival here is
            // an arrival like any other, and on a propagation hole this
            // is the leg that sees the post first.
            arm_arrival_watch(ix, arrival_watch.as_ref(), smark > 0 && lo > smark);
            let t_leg = Instant::now();
            let leg = scan_article_range(
                &s,
                group,
                &key,
                lo,
                info.high,
                ix,
                now,
                Some(smark),
                progress.as_ref(),
                scanned,
                t0,
                share,
                turbo,
            )
            .await;
            arm_arrival_watch(ix, arrival_watch.as_ref(), false);
            t_coverage += t_leg.elapsed();
            legs_coverage += 1;
            match leg {
                Ok(pass) => {
                    n_coverage += pass.scanned;
                    e_coverage += pass.entries;
                    scanned += pass.scanned;
                    completed += pass.completed;
                }
                Err(e) => info!(target: "scan", "{}: coverage leg for {group}: {e}", s.host),
            }
        }
    } else {
        for p in probes {
            p.conn.quit().await;
        }
    }

    let t_tail = Instant::now();
    // Say what this group's ingest did with reposted postings, once,
    // before the breakdown below. The figures were a per-BATCH `warn!`
    // until 18 Sep 2026 and were 80% of everything the daemon logged
    // (`nzbkit::index::GenFold`); folding them here is what makes the
    // scan's output one line per leg rather than thousands.
    ix.flush_gen_fold();
    if let Some(g) = gates {
        let (min, max) = g.size_bounds();
        if min > 0 || max > 0 {
            let n = ix.prune_size(min, max)?;
            if n > 0 {
                println!("  pruned {n} releases outside size gates");
            }
        }
    }
    // A4: no exact stats query here - this runs once per GROUP, and the
    // daemon fans out up to eight groups per pass, each of which would
    // pay a full `SCAN releases` on a production-sized index. The
    // cached figures cost nothing a progress line already paid; the
    // daemon computes one exact set per pass after its JoinSet, and the
    // CLI prints an exact summary in `index_scan`.
    let (rel, comp) = ix.stats_cached(SCAN_STATS_TTL)?;
    println!(
        "done: {scanned} headers in {:.1?} - index around {rel} releases, {comp} complete (+{completed} this run)",
        t0.elapsed()
    );
    // The leg breakdown, on the `index` target so it carries a
    // timestamp (the `indexing` / `deepening` / `done:` lines above are
    // `println!`s with none, which is why the 1 Sep depth memo had to
    // place them against neighbouring lines to time anything at all).
    // One line per group per pass, in the order the legs ran.
    //
    // Deliberately NOT emitted from a pass that returned early or was
    // dropped mid-leg: a stand-down already logs itself, and a partial
    // breakdown read as a whole one is worse than no breakdown. So
    // these lines describe COMPLETED group passes only.
    //
    // "articles" and not "headers": `scanned` counts the article SPAN a
    // leg covered (`scanned += hi - lo + 1`), not the OVER entries that
    // came back - a range over expired numbers covers its whole span
    // and returns almost nothing. The `done:` line above has always
    // called the same quantity headers; this line does not repeat the
    // mistake, and the gap between the deepen leg's asked-for slice and
    // what it covered is what says a leg was abandoned.
    info!(
        target: "index",
        "{group} pass in {:.1?}: setup {:.1?}, forward {n_forward} articles \
         ({e_forward} headers) in {:.1?}, deepen {n_deepen}/{a_deepen} articles \
         ({e_deepen} headers) in {:.1?} ({}), coverage {n_coverage} articles \
         ({e_coverage} headers) in {:.1?} over {legs_coverage} server(s), tail {:.1?}",
        t_pass.elapsed(),
        t_setup,
        t_forward,
        t_deepen,
        // Articles per second is the rate that prices `index_deepen`:
        // the dial is an article count, and it is articles that move
        // the low-water mark. Headers per second is the same number
        // scaled by the group's density and is already on the `done:`
        // line.
        if a_deepen > 0 && t_deepen > std::time::Duration::ZERO {
            format!(
                "{:.0} articles/s, {:.0} headers/s, {:.1}% dense",
                a_deepen as f64 / t_deepen.as_secs_f64(),
                e_deepen as f64 / t_deepen.as_secs_f64(),
                100.0 * e_deepen as f64 / a_deepen as f64,
            )
        } else {
            "no deepen leg".to_string()
        },
        t_coverage,
        t_tail.elapsed(),
    );
    Ok(())
}

/// A8 phase 2: targeted gap-fill. Pick up to `count` incomplete
/// releases and re-OVER each one's posting window on the OTHER eligible
/// backbones - idempotent ingest merges whatever headers the release's
/// scanning server never received, and `complete` flips the moment the
/// last part lands. Marks are untouched (out-of-band coverage, exactly
/// like the one-off deep rescan); every pick is stamped the moment it
/// is picked, so the rotation moves on whatever the outcome - a pass
/// whose future is dropped mid-OVER included.
///
/// The oracle ledger RANKS the candidate backbones (best measured
/// carrier of the release's family and age first) but never skips one:
/// the ledger measures BODY availability, and headers may well still be
/// listed where bodies are gone - and an NZB indexed here is
/// downloadable from the whole pool, not just the server that indexed
/// it.
///
/// Returns (releases tried, releases now complete).
pub async fn index_gapfill_pass(
    config: &Path,
    ix: &mut nzbkit::index::Index,
    count: u32,
    stop: impl Fn() -> bool,
) -> Result<(u32, u32)> {
    // The window around first_posted to re-read. first_posted is the
    // EARLIEST article date seen, and uploads run forward from there,
    // so the window leans forward. Multi-day uploads outrun this; the
    // budget below bounds the spend either way.
    const WIN_BACK: i64 = 1800;
    const WIN_FWD: i64 = 4 * 3600;
    // OVER budget per (group, server) per pass - a busy group's 4.5 h
    // window can span ~100k articles, and this is background polish
    // that must never crowd out the scan proper.
    const MAX_ARTICLES: u64 = 100_000;
    const CHUNK: u64 = 20_000;

    let cfg = Config::load(config)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let servers = scan_servers(&cfg);
    if servers.len() < 2 {
        // One backbone total: there is no "other" provider to ask.
        // Decided BEFORE the pick: the pick sorts the whole incomplete
        // band, and a single-backbone install would otherwise pay that
        // sort every pass to feed a loop that can never run (B1).
        return Ok((0, 0));
    }
    let picks = ix.gapfill_pick(count, now)?;
    if picks.is_empty() {
        return Ok((0, 0));
    }
    // Stamp every pick NOW, before the first network await - including
    // ones a stop() or a dropped future will cut short. Rotating an
    // untried pick is the lesser evil against a pause storm pinning the
    // same picks forever. It used to happen at the END of the pass, and
    // the caller races this future against a 100 ms pause poll and DROPS
    // it mid-OVER when a job arrives, so the stamp never ran and the
    // next lap picked the same releases again (bug sweep 18 Nov 2026,
    // B138). The picks are already chosen, so this does not change which
    // releases this pass works on.
    for (id, _, _) in &picks {
        let _ = ix.gapfill_mark(*id, now);
    }
    let snap = ix.oracle_snapshot().unwrap_or_default();
    let mut by_grp: std::collections::BTreeMap<String, Vec<(i64, i64)>> = Default::default();
    for (id, grp, posted) in &picks {
        by_grp.entry(grp.clone()).or_default().push((*id, *posted));
    }
    let mut completed = 0u32;
    'grps: for (grp, mut rels) in by_grp {
        if stop() {
            break;
        }
        let primary = ix
            .kv_get(&format!("scan_primary:{grp}"))
            .unwrap_or_default();
        let fam = nzbkit::oracle::group_family(&grp);
        rels.sort_by_key(|&(_, p)| p);
        // Cluster overlapping windows: one busy evening's picks cost one
        // bisection pair, not one per release.
        let mut windows: Vec<(i64, i64)> = Vec::new();
        for &(_, p) in &rels {
            let (s, e) = (p - WIN_BACK, p + WIN_FWD);
            match windows.last_mut() {
                Some(w) if s <= w.1 => w.1 = w.1.max(e),
                _ => windows.push((s, e)),
            }
        }
        // The ledger bucket the ranking reads: the median pick's age.
        let mid_posted = rels[rels.len() / 2].1;
        let bucket = nzbkit::oracle::age_bucket(((now - mid_posted).max(0) / 86_400) as u32);
        let mut secs: Vec<&ServerConfig> = servers
            .iter()
            .filter(|s| nzbkit::index::Index::server_key(&s.host) != primary)
            .collect();
        if secs.is_empty() {
            continue;
        }
        // Best measured carrier first; a blind spot ranks between a good
        // and a bad cell (unknown is not gone).
        let rate = |s: &ServerConfig| {
            snap.carry_rate(&nzbkit::oracle::backbone_of(&s.host), &fam, bucket)
                .unwrap_or(0.75)
        };
        secs.sort_by(|a, b| {
            rate(b)
                .partial_cmp(&rate(a))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        for s in secs {
            if stop() {
                break 'grps;
            }
            let Ok((mut conn, _)) = Connection::connect(s).await else {
                continue;
            };
            let Ok(g) = conn.group(&grp).await else {
                conn.quit().await;
                continue;
            };
            let mut budget = MAX_ARTICLES;
            for &(ws, we) in &windows {
                if budget == 0 || stop() {
                    break;
                }
                let lo = bisect_cutoff(&mut conn, g.low, g.high, ws).await;
                let hi = bisect_cutoff(&mut conn, g.low, g.high, we)
                    .await
                    .min(g.high);
                if hi <= lo {
                    continue;
                }
                let mut at = lo;
                while at <= hi && budget > 0 && !stop() {
                    let chunk_hi = at.saturating_add(CHUNK.min(budget) - 1).min(hi);
                    match conn.over(at, chunk_hi).await {
                        Ok(entries) => {
                            // The wire request size and the ingest batch
                            // size are separate decisions (see
                            // `nzbkit::index::INGEST_BATCH`): the OVER
                            // above ran at `CHUNK`, the ingest runs at
                            // `INGEST_BATCH`, one `blocking_db` hop PER
                            // sub-batch so the write lock is genuinely
                            // dropped between them. This was a no-op
                            // when it landed - both constants were
                            // 20,000, so it was one sub-batch - and it
                            // is what let `INGEST_BATCH` go to 10,000
                            // on 16 Sep 2026 without also changing what
                            // this leg asks the server for. Two
                            // sub-batches per window now.
                            //
                            // Nothing here is tied to a batch boundary:
                            // this leg touches no marks at all (the
                            // doc comment above says so - gapfill is
                            // out-of-band coverage), `budget` is counted
                            // from the article range below rather than
                            // from the rows, and completeness is read
                            // once the whole window is done.
                            for sub in entries.chunks(nzbkit::index::INGEST_BATCH) {
                                // blocking_db: an inline ingest transaction on
                                // an async worker starves the runtime (see
                                // persist::blocking_db).
                                let _hold = crate::holdstat::Timer::start(
                                    "gapfill_ingest",
                                    file!(),
                                    line!(),
                                );
                                let _ = crate::persist::blocking_db(|| ix.ingest(&grp, sub, now));
                            }
                        }
                        Err(_) => break,
                    }
                    budget = budget.saturating_sub(chunk_hi - at + 1);
                    at = chunk_hi.saturating_add(1);
                }
            }
            conn.quit().await;
            if rels.iter().all(|&(id, _)| ix.is_complete(id)) {
                break; // every pick in this group landed - stop spending
            }
        }
        for &(id, _) in &rels {
            if ix.is_complete(id) {
                completed += 1;
            }
        }
    }
    Ok((picks.len() as u32, completed))
}

/// Connect for a header scan, opting in to RFC 8054 COMPRESS DEFLATE
/// when the server advertises it - overview text compresses ~10:1 and a
/// scan is pure OVER traffic. Scan path ONLY: the download path never
/// compresses (yEnc bodies don't compress, the CPU would be waste).
/// Provider tolerance beats the win: a refused or malformed COMPRESS
/// exchange falls back to a fresh uncompressed connection, never a
/// corrupted scan. NZBFAST_NNTP_COMPRESS=0 is the kill switch.
pub(crate) async fn scan_connect(
    server: &nzbkit::config::ServerConfig,
) -> Result<Connection, nzbkit::nntp::NntpError> {
    let (mut c, _) = Connection::connect(server).await?;
    if std::env::var("NZBFAST_NNTP_COMPRESS").is_ok_and(|v| v == "0") {
        return Ok(c);
    }
    match c.capabilities().await {
        Ok(caps) if nzbkit::nntp::caps_support_compress_deflate(&caps) => {
            match c.enable_compression().await {
                Ok(cc) => {
                    // Say so ONCE per host: raw deflate is invisible on
                    // the wire, and if a server's compression is slow or
                    // flaky, a user's log must show what was negotiated
                    // (NZBFAST_NNTP_COMPRESS=0 is the off switch).
                    static ANNOUNCED: std::sync::Mutex<Vec<String>> =
                        std::sync::Mutex::new(Vec::new());
                    let mut seen = ANNOUNCED.lock_ok();
                    if !seen.iter().any(|h| h == &server.host) {
                        seen.push(server.host.clone());
                        info!(target: "scan", "COMPRESS DEFLATE active on {}", server.host);
                    }
                    Ok(cc)
                }
                // Advertised but the exchange failed - retry plain once,
                // and say so: a broken COMPRESS implementation costs a
                // failed handshake per scan connection to this server.
                Err(e) => {
                    info!(
                        target: "scan",
                        "{} advertised COMPRESS DEFLATE but the exchange \
                         failed ({e}) - scanning uncompressed",
                        server.host
                    );
                    Ok(Connection::connect(server).await?.0)
                }
            }
        }
        // No COMPRESS on offer, or a pre-3977 server rejecting
        // CAPABILITIES outright (its status line was consumed, the
        // connection is still clean) - carry on uncompressed.
        Ok(_) | Err(nzbkit::nntp::NntpError::Unexpected { .. }) => Ok(c),
        Err(e) => Err(e),
    }
}

/// Outcome of one OVER fan-out pass.
pub(crate) struct ScanPass {
    pub(crate) scanned: u64,
    /// OVER entries the server actually returned, as against `scanned`,
    /// which is the article SPAN the leg covered. The two differ by the
    /// density of the range, and on this data that difference is the
    /// whole story: a 200,000-article deepen slice through a sparse
    /// stretch of history returns almost nothing and lands in ~1.5 s,
    /// while a dense one of the same width takes ~40 s (measured 1 Sep
    /// 2026 on a clone of the live index). Nothing could see that
    /// before, because every count on the scan's log lines is a span.
    pub(crate) entries: u64,
    pub(crate) completed: u32,
    /// False when the pass was ABANDONED on the idle deadline: some chunk
    /// never came back, so coverage of `lo..=hi` is NOT complete. The
    /// caller must not claim the range - in particular the deepen leg's
    /// `set_low_water` has to be skipped, or the missing slice is written
    /// off as scanned and never revisited.
    pub(crate) complete: bool,
}

/// How long the collector waits for ANY worker to deliver a chunk before
/// abandoning the pass. Generous: it is idle time across the whole
/// fan-out, not per chunk.
///
/// The workers used to be detached tasks each holding a clone of the
/// result sender, and the collector was a bare `while let Some(..) =
/// rx.recv()`. One worker wedged somewhere the NNTP idle deadline does not
/// reach never dropped its sender, so `recv()` never returned None,
/// `index_scan_into` never returned, and the caller's scan JoinSet blocked
/// forever - no group indexed again until restart. Two changes close that:
/// the workers now live in a JoinSet that is aborted when this function
/// returns, and the collector is bounded by this deadline.
pub(crate) fn scan_idle_timeout() -> std::time::Duration {
    let secs = std::env::var("NZBFAST_SCAN_IDLE_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(300);
    std::time::Duration::from_secs(secs)
}

/// Fan OVER chunks for articles lo..=hi over a few connections and
/// ingest them. `forward_mark` = Some(mark): the group's high-water
/// advances over the contiguous completed prefix (an aborted pass
/// resumes without holes). None = a backward deepen slice - no marks
/// are touched here; the caller moves the low-water once the whole
/// slice has landed.
#[expect(clippy::too_many_arguments)]
pub(crate) async fn scan_article_range(
    server: &nzbkit::config::ServerConfig,
    group: &str,
    // Marks identity of `server` - the high-water this pass advances
    // belongs to (group, mark_server).
    mark_server: &str,
    low: u64,
    g_high: u64,
    ix: &mut nzbkit::index::Index,
    now: i64,
    forward_mark: Option<u64>,
    progress: Option<&Arc<AtomicU64>>,
    progress_base: u64,
    t0: Instant,
    // M28: concurrent scans sharing the account's connection budget.
    share: usize,
    turbo: bool,
) -> Result<ScanPass> {
    // A few connections multiply header throughput; OVER is cheap for
    // the server, but stay well inside the account's connection budget.
    let nconn =
        (server.connections as u64 / share.max(1) as u64).clamp(1, if turbo { 10 } else { 5 });
    // Chunk size scales INVERSELY with the fan-out: per-request server
    // latency (not RTT - measured stalls up to ~1 s before a response
    // starts streaming) dominates small requests, so a lone connection
    // wants big streaming ranges (100k articles ≈ 82-95k hdr/s vs
    // 31-54k/s at 10k measured per-request). A wide fan-out keeps the
    // old 10k chunks: there the whole pass finishes in seconds and
    // work-stealing granularity wins - the 23 Jul A/B measured 20k
    // chunks at 10 conns ~14% SLOWER by median (a straggling last
    // chunk sets the tail). Budget also bounds buffered headers and
    // keeps the contiguous-prefix resume mark reasonably fine-grained.
    let chunk: u64 = (100_000 / nconn).clamp(10_000, 100_000);
    let nconn = nconn.min(g_high.saturating_sub(low) / chunk + 1) as usize;
    let next = Arc::new(AtomicU64::new(low));
    // Bounded channel: workers stall rather than outrun SQLite ingest.
    // Bound counts CHUNKS, so it shrinks as chunks grow - queued headers
    // stay ~200k regardless of the chunk/fan-out split.
    let bound = ((100_000 / chunk) as usize).clamp(2, 8);
    let (tx, mut rx) =
        tokio::sync::mpsc::channel::<Result<(u64, u64, Vec<nzbkit::nntp::OverEntry>)>>(bound);
    // A JoinSet, not detached `tokio::spawn`: dropping it on the way out
    // ABORTS every worker, so an abandoned pass takes its wedged
    // connection with it instead of leaving it running for the life of
    // the process (see `scan_idle_timeout`).
    let mut workers = tokio::task::JoinSet::new();
    // Bytes every worker has taken off the wire, so the collector's
    // deadline can be a no-progress one rather than a whole-chunk one
    // (see `collect_scan_pass`). One counter for the whole fan-out: the
    // question it answers is "is ANY OVER still moving", which is
    // exactly the question the deadline asks.
    let wire = Arc::new(AtomicU64::new(0));
    for _ in 0..nconn {
        let server = server.clone();
        let group_s = group.to_string();
        let next = next.clone();
        let tx = tx.clone();
        let wire = wire.clone();
        let mut conn: Option<Connection> = None;
        // `tx` is moved into the task, so it drops on every exit path -
        // normal return, early `break`, and panic-unwind alike (tokio
        // drops a panicked task's future). What it does NOT cover is a
        // worker that simply never returns; that is the collector's
        // idle deadline below.
        workers.spawn(async move {
            loop {
                let lo = next.fetch_add(chunk, Ordering::Relaxed);
                if lo > g_high {
                    break;
                }
                // Saturating: `g_high` is server-supplied (validated below
                // u64::MAX in `group()`), but keep the chunk-high computation
                // itself wrap-proof so a near-ceiling `lo` can never produce a
                // reversed `hi < lo` range (which would underflow the
                // `hi - lo + 1` accounting below and revisit ranges forever).
                let hi = lo.saturating_add(chunk - 1).min(g_high);
                // One reconnect-and-retry per chunk before giving up.
                let mut retried = false;
                let entries = loop {
                    if conn.is_none() {
                        // E2: compressed when the server offers it - see
                        // scan_connect for the fallback contract. A chunk
                        // RETRY reconnects PLAIN: if the first attempt
                        // died mid-stream (e.g. a server whose deflate
                        // implementation is broken past the handshake),
                        // trying compression again would just fail the
                        // chunk for good.
                        let fresh = if retried {
                            Connection::connect(&server).await.map(|(c, _)| c)
                        } else {
                            scan_connect(&server).await
                        };
                        match fresh {
                            Ok(mut c) => match c.group(&group_s).await {
                                Ok(_) => {
                                    c.note_over_progress(wire.clone());
                                    conn = Some(c);
                                }
                                Err(e) if retried => break Err(anyhow::Error::from(e)),
                                Err(_) => {
                                    retried = true;
                                    continue;
                                }
                            },
                            Err(e) if retried => break Err(anyhow::Error::from(e)),
                            Err(_) => {
                                retried = true;
                                continue;
                            }
                        }
                    }
                    match conn.as_mut().unwrap().over(lo, hi).await {
                        Ok(es) => break Ok(es),
                        Err(e) => {
                            conn = None;
                            if retried {
                                break Err(anyhow::Error::from(e));
                            }
                            retried = true;
                        }
                    }
                };
                let failed = entries.is_err();
                if tx.send(entries.map(|es| (lo, hi, es))).await.is_err() || failed {
                    break;
                }
            }
            if let Some(c) = conn {
                c.quit().await;
            }
        });
    }
    drop(tx);

    let pass = collect_scan_pass(
        &mut rx,
        ix,
        group,
        mark_server,
        low,
        g_high,
        now,
        forward_mark,
        progress,
        progress_base,
        chunk,
        t0,
        scan_idle_timeout(),
        &wire,
    )
    .await;
    // Dropping `workers` here aborts anything still running - including
    // the worker that wedged - which also releases its connection.
    drop(workers);
    pass
}

/// The collect half of [`scan_article_range`], split out so the abandon
/// path is reachable from a test without an NNTP server.
#[expect(clippy::too_many_arguments)]
pub(crate) async fn collect_scan_pass(
    rx: &mut tokio::sync::mpsc::Receiver<Result<(u64, u64, Vec<nzbkit::nntp::OverEntry>)>>,
    ix: &mut nzbkit::index::Index,
    group: &str,
    mark_server: &str,
    low: u64,
    g_high: u64,
    now: i64,
    forward_mark: Option<u64>,
    progress: Option<&Arc<AtomicU64>>,
    progress_base: u64,
    chunk: u64,
    t0: Instant,
    // How long to wait without PROGRESS before abandoning (a parameter
    // so the abandon path is testable without a 5-minute test).
    idle: std::time::Duration,
    // Bytes the workers have taken off the wire, cumulative across the
    // whole fan-out. A chunk landing is progress; so is this number
    // moving, which is what makes the deadline below no-progress rather
    // than whole-chunk. See the abandon arm.
    wire: &AtomicU64,
) -> Result<ScanPass> {
    let mut scanned = 0u64;
    let mut n_entries = 0u64;
    let mut completed = 0u32;
    // Chunks land out of order; the mark advances over the contiguous
    // prefix only (never regressing below a pre-existing mark).
    let mut next_expected = low;
    let mut pending: std::collections::BTreeMap<u64, u64> = std::collections::BTreeMap::new();
    let mut failure: Option<anyhow::Error> = None;
    let mut complete = true;
    let mut seen_wire = wire.load(Ordering::Relaxed);
    loop {
        let msg = match tokio::time::timeout(idle, rx.recv()).await {
            Ok(Some(m)) => m,
            // Every worker finished and dropped its sender: the pass
            // covered the range.
            Ok(None) => break,
            Err(_) => {
                // Nothing DELIVERED for the whole deadline - but a chunk
                // is a whole OVER range, and a 100k-row range on a slow
                // link is minutes of perfectly healthy transfer that
                // delivers nothing until it finishes. Judging on delivery
                // alone abandoned a live stream mid-transfer, and the
                // articles it had already paid for were refetched next
                // pass. The wire counter is the difference: any byte off
                // any worker's socket since the last look is progress,
                // and the deadline re-arms.
                let now_wire = wire.load(Ordering::Relaxed);
                if now_wire != seen_wire {
                    seen_wire = now_wire;
                    continue;
                }
                // Nothing delivered AND nothing on the wire. Abandon
                // the pass rather than block the scan loop forever. What
                // has been ingested stays (ingest is idempotent and the
                // marks below only ever advanced over the CONTIGUOUS
                // prefix), but the range is not claimed.
                complete = false;
                let dropped = g_high
                    .saturating_sub(low)
                    .saturating_add(1)
                    .saturating_sub(scanned);
                info!(
                    target: "scan",
                    "{group}: nothing on the wire for {}s - abandoning this pass \
                     ({scanned} headers in, ~{dropped} articles of {low}..{g_high} not scanned; \
                     they are retried next pass)",
                    idle.as_secs()
                );
                rx.close();
                break;
            }
        };
        match msg {
            Ok((lo, hi, entries)) => {
                // The fetch size and the ingest size are separate
                // decisions that want opposite answers, so this splits
                // them: the OVER above ran at `chunk`, which is up to
                // 100,000 on a single connection because that is what
                // the wire wants, and the ingest runs at
                // `INGEST_BATCH` because a 100,000-article transaction
                // holds the database's write lock for ~2.7 s at p50
                // (~4.1 s worst) against a 10 s `busy_timeout` that
                // every OTHER connection - the daemon's writer, the API,
                // the wall enricher - is queued behind. See
                // `INGEST_BATCH` for the table and for what this does to
                // generation outcomes, which is measured rather than
                // assumed.
                //
                // One `blocking_db` hop PER sub-batch, not one around
                // the loop: the point is that the write lock is dropped
                // between them, and a single hop holding the whole loop
                // would keep exactly the transaction the split exists to
                // shorten.
                for sub in entries.chunks(nzbkit::index::INGEST_BATCH) {
                    // blocking_db: same reasoning as the gapfill leg -
                    // this is the deepen pass's main ingest, three of
                    // which ran concurrently in the measured 38 s runner
                    // starvation.
                    //
                    // Timed, because the pass's own `done:` line reports
                    // headers/s for the WHOLE pass and nothing said what
                    // share of it was this: the accumulated `total_us`
                    // divided by the pass wall is that share, which is
                    // the question `INGEST_BATCH`'s doc comment asks to
                    // answer before the constant moves.
                    let _hold = crate::holdstat::Timer::start("deepen_ingest", file!(), line!());
                    completed += crate::persist::blocking_db(|| ix.ingest(group, sub, now))?;
                }
                n_entries += entries.len() as u64;
                scanned += hi - lo + 1;
                if let Some(p) = progress {
                    p.store(progress_base + scanned, Ordering::Relaxed);
                }
                pending.insert(lo, hi);
                while pending
                    .first_key_value()
                    .is_some_and(|(&l, _)| l == next_expected)
                {
                    let (_, hi) = pending.pop_first().unwrap();
                    next_expected = hi.saturating_add(1);
                    if let Some(mark) = forward_mark
                        && hi > mark
                    {
                        ix.set_high_water(group, mark_server, hi)?;
                    }
                }
                if scanned % 100_000 < chunk {
                    // A4: memoized - the exact query is a full table
                    // scan and this line fires every ~100k headers on
                    // each of up to eight concurrent group connections.
                    let (rel, comp) = ix.stats_cached(SCAN_STATS_TTL)?;
                    println!(
                        "  … {scanned} headers, {rel} releases ({comp} complete), {:.0}/s",
                        scanned as f64 / t0.elapsed().as_secs_f64()
                    );
                }
            }
            Err(e) => {
                // Stop the fan-out; the contiguous mark makes the next
                // pass resume exactly where coverage ends.
                failure = Some(e);
                rx.close();
            }
        }
    }
    if let Some(e) = failure {
        return Err(e);
    }
    Ok(ScanPass {
        scanned,
        entries: n_entries,
        completed,
        complete,
    })
}

/// Truncate to at most `n` BYTES on a char boundary - `&s[..60]` panics
/// mid-char on non-ASCII release names (Usenet-controlled text).
pub(crate) fn trunc(s: &str, n: usize) -> &str {
    if s.len() <= n {
        return s;
    }
    let mut i = n;
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    &s[..i]
}

pub fn search_index(query: &str, db: &Path, nzb_out: Option<&std::path::Path>) -> Result<()> {
    let ix = nzbkit::index::Index::open(db)?;
    let hits = ix.search(query, 30)?;
    if hits.is_empty() {
        println!("no matches for '{query}'");
        return Ok(());
    }
    for r in &hits {
        println!(
            "{:>6}  {:<60} {:>9.2} GB  {:>3} files  {}{}",
            r.id,
            trunc(&r.stem, 60),
            r.total_bytes as f64 / 1e9,
            r.files,
            if r.complete { "complete" } else { "partial" },
            if r.has_par2 { " +par2" } else { "" },
        );
    }
    if let Some(path) = nzb_out {
        let xml = ix.make_nzb(hits[0].id)?;
        std::fs::write(path, xml)?;
        println!("wrote {} ({})", path.display(), hits[0].stem);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// spots / spot-search / spot-get - Spotnet ingestion (M14j)
// ---------------------------------------------------------------------------

pub async fn spots_scan(config: &Path, group: &str, backfill: u64, db: &Path) -> Result<()> {
    let server = load_server(config)?;
    let mut ix = nzbkit::index::Index::open(db)?;
    let (mut conn, _) = Connection::connect(&server).await?;
    let t0 = Instant::now();
    let _ = ix.adopt_legacy_marks(&server.host);
    reset_stale_spot_mark(&mut conn, &mut ix, group, &server.host).await?;
    let sum =
        nzbkit::spot::scan_spots(&mut conn, &mut ix, group, &server.host, backfill, 0).await?;
    conn.quit().await;
    let total = ix.spot_stats()?;
    let records = sum.valid + sum.unverified;
    println!(
        "scanned {} headers in {:.1?}: {} spot records, {} verified{} ({} new), {} unverified, \
         {} not spots{}{} - index now {total} spots",
        sum.scanned,
        t0.elapsed(),
        records,
        sum.valid,
        if records > 0 {
            format!(" ({:.1}%)", 100.0 * sum.valid as f64 / records as f64)
        } else {
            String::new()
        },
        sum.new,
        sum.unverified,
        sum.invalid - sum.unverified,
        if sum.moderation > 0 {
            format!(", {} moderation records", sum.moderation)
        } else {
            String::new()
        },
        if sum.hashcash_warn > 0 {
            format!(", {} hashcash warnings", sum.hashcash_warn)
        } else {
            String::new()
        },
    );
    Ok(())
}

/// One daemon spot pass over one group, into an already-open index.
///
/// Spots ride a single server: the feed is one decentralized group that
/// every backbone carries the same way, so a second server would re-scan
/// the same 200-odd records a day for nothing. Marks are per-server (A8),
/// so switching servers later just costs one backfill.
pub async fn spot_scan_pass(
    config: &Path,
    ix: &mut nzbkit::index::Index,
    group: &str,
    backfill: u64,
    deepen: u64,
) -> Result<nzbkit::spot::SpotScanSummary> {
    let cfg = Config::load(config)?;
    let server = scan_servers(&cfg)
        .into_iter()
        .next()
        .context("no enabled server to scan spots from")?;
    let (mut conn, _) = Connection::connect(&server).await?;
    let _ = ix.adopt_legacy_marks(&server.host);
    let sum = match reset_stale_spot_mark(&mut conn, ix, group, &server.host).await {
        Ok(()) => nzbkit::spot::scan_spots(&mut conn, ix, group, &server.host, backfill, deepen)
            .await
            .map_err(anyhow::Error::from),
        Err(e) => Err(e),
    };
    conn.quit().await;
    sum
}

/// [`reset_stale_mark`] for a Spotnet group's `spots:<group>` marks,
/// which B135 never visited: a spot mark above the server's newest
/// article left the spot scan's forward leg starting past `high` every
/// pass and reading nothing, with nothing logged, and the deepen leg
/// walking empty numbers down from the old low-water mark (bug sweep
/// 20 Nov 2026, indexer-2). The same rule, not a second copy of it:
/// `scan_spots` sits in nzbkit and cannot reach this crate, so both spot
/// callers run it first. Costs one GROUP command, which `scan_spots`
/// then repeats. The slack is the spot one, [`SPOT_STALE_MARK_SLACK`]
/// (10,000 articles), not the release index's 5,000,000: a spot group
/// is small enough that the wide slack missed most renumberings.
async fn reset_stale_spot_mark(
    conn: &mut Connection,
    // `&mut`, not `&`: `Index` is Send but not Sync, so a shared borrow
    // held across the GROUP await would make every caller's future !Send.
    ix: &mut nzbkit::index::Index,
    group: &str,
    host: &str,
) -> Result<()> {
    let g = conn.group(group).await?;
    reset_stale_mark(
        ix,
        &format!("spots:{group}"),
        host,
        host,
        g.high,
        SPOT_STALE_MARK_SLACK,
    );
    Ok(())
}

/// Spot resolution - the fetch budget, the miss report and `spot_search`.
/// Out of this file for the size gate's 4,000-line ceiling; re-exported
/// so callers keep their `scan::` paths.
mod spots;
pub use spots::{
    SpotResolveSummary, nzb_import, search_misses, spot_get, spot_resolve_pass, spot_search,
};
// The budget's own cases stay in this file's `mod scan_pass_tests`.
#[cfg(test)]
use spots::{SPOT_FETCH_CONNS_MAX, spot_fetch_conns};

// `release_stem` is `nzbkit::extract::release_stem`, imported at the head
// of this file. It USED to be written out a second time here, and the two
// spellings drifted twice: once into a third private `.vol-NN` rule, which
// stemmed a complete post's volumes to `Rel.vol-01` while its main and data
// stemmed to `Rel`, so `make_release_nzb` below never saw main, volume and
// data in one release map and reported "no complete release with par2
// found" (14 Aug 2026 sweep - that fix shared `nzb::par2_vol_suffix` and
// left the rest of the function duplicated); and then into a missing
// split-container cut, so a split 7z or zip post shattered into one
// "release" per volume and could never reach the three-file floor the
// qualifier applies (31 Aug 2026, `research/RELEASE-STEM-TWIN-2026-08-31.md`).
// Do not write a second one: there is one public home for this rule.

/// Does this release member put a RAR extractor in the job's path?
/// Suffix-only, so a `.rar` in the middle of a name does not count:
/// `x.rar` and `x.part01.rar` both end `.rar`, and the old split
/// shapes are `x.r00` / `x.s00`.
///
/// DELIBERATELY NARROWER THAN THE CUT `release_stem` MAKES, and this
/// used to claim they were the same spellings - which stopped being true
/// on 31 Aug 2026 when the twin above was collapsed onto
/// `extract::release_stem`, whose old-style continuation range is
/// `r..=z` (a set past `.s99` rolls on into `.t00` … `.z99`, and
/// `vol_sort_key` orders that whole range). Two reasons this question
/// stays at `r`/`s` rather than following it:
///
/// * `.zNN` is ALSO how PKZIP spells a split zip volume - the shape
///   `manifest::is_consumable_source` names as its ZIP arm - so a
///   widened rule answers true for a set with no RAR anywhere in it,
///   and the ONE caller is `--require-rar`, a screen whose whole job is
///   to refuse a release that puts no extractor in path.
/// * It loses nothing here even so. The caller asks this of every
///   member of a release (`rel.keys().any(..)`), and an old-style
///   sequence that reaches `.t00` began at `.rar` and passed through
///   `.r00` … `.s99` to get there, so such a set always carries a
///   member this answers true for. A false negative would only make the
///   descent continue; a false positive hands back the fixture the flag
///   exists to reject.
pub(crate) fn is_rar_member(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".rar") {
        return true;
    }
    let Some(dot) = lower.rfind('.') else {
        return false;
    };
    let tail = &lower[dot + 1..];
    tail.len() >= 2
        && (tail.starts_with('r') || tail.starts_with('s'))
        && tail[1..].bytes().all(|c| c.is_ascii_digit())
}

pub async fn make_release_nzb(
    config: &Path,
    group: &str,
    min_gb: f64,
    max_gb: f64,
    require_rar: bool,
    out: &Path,
) -> Result<()> {
    use std::collections::BTreeMap;
    use std::collections::HashMap;

    let server = load_server(config)?;
    let (mut conn, _) = Connection::connect(&server).await?;
    let g = conn.group(group).await?;

    // (poster, stem) → filename → (total parts, part → (msgid, bytes))
    type Parts = BTreeMap<u32, (String, u64)>;
    type Release = HashMap<String, (u32, Parts)>;
    let mut releases: HashMap<(String, String), Release> = HashMap::new();

    let mut high = g.high;
    let mut scanned = 0u64;
    let mut winner: Option<((String, String), Release)> = None;
    while winner.is_none() && high > g.low && scanned < 2_000_000 {
        let from = high.saturating_sub(20_000).max(g.low);
        for e in conn.over(from, high).await? {
            // Files without a (n/m) counter (nfo/sfv posts) are single-part.
            let (base, part, total) =
                split_subject(&e.subject).unwrap_or_else(|| (e.subject.clone(), 1, 1));
            if e.message_id.is_empty() || part == 0 || total == 0 {
                continue;
            }
            // Quoted filename from the counter-stripped subject.
            let Some(fname) = quoted_name(&base) else {
                continue;
            };
            let stem = release_stem(&fname);
            if stem.is_empty() {
                continue;
            }
            let rel = releases.entry((e.from.clone(), stem)).or_default();
            let entry = rel.entry(fname).or_insert_with(|| (total, BTreeMap::new()));
            entry.1.insert(part, (e.message_id, e.bytes));
        }
        scanned += high - from;

        // A release qualifies when: every seen file is complete, it has a
        // par2 main + at least one volume + at least one data file, and the
        // total size is in range. (Volumes prove the par2 set is fetchable;
        // the main index is what activates in-stream verification.)
        for (key, rel) in &releases {
            let all_complete = rel.values().all(|(t, p)| p.len() as u32 == *t);
            if !all_complete || rel.len() < 3 {
                continue;
            }
            let has_main = rel.keys().any(|n| {
                let l = n.to_ascii_lowercase();
                l.ends_with(".par2") && nzbkit::nzb::par2_vol_suffix(n).is_none()
            });
            let has_vol = rel
                .keys()
                .any(|n| nzbkit::nzb::par2_vol_suffix(n).is_some());
            let has_data = rel
                .keys()
                .any(|n| !n.to_ascii_lowercase().ends_with(".par2"));
            // `--require-rar` keeps the DESCENT going past a release
            // that qualifies on every other count, rather than
            // returning it and making the caller re-scan a different
            // group. Sourcing class F's fixtures on 23 Aug 2026 found
            // the newest complete par2-bearing release was RAR-shaped
            // in 2 of 20 groups, so one-sample-per-group roulette is
            // the wrong instrument for a corpus that has moved: see
            // `research/NOTE-2026-08-23-class-F-fixture-sourcing-measured.md`.
            if require_rar && !rel.keys().any(|n| is_rar_member(n)) {
                continue;
            }
            let size: u64 = rel
                .values()
                .flat_map(|(_, p)| p.values())
                .map(|v| v.1)
                .sum();
            let gb = size as f64 / 1e9;
            if has_main && has_vol && has_data && gb >= min_gb && gb <= max_gb {
                println!(
                    "release: {} ({} files, {:.2} GB) by {}",
                    key.1,
                    rel.len(),
                    gb,
                    key.0
                );
                winner = Some((key.clone(), rel.clone()));
                break;
            }
        }
        if from == g.low {
            break;
        }
        high = from - 1;
    }
    conn.quit().await;

    let Some(((poster, _stem), rel)) = winner else {
        let want = if require_rar { " with rar members" } else { "" };
        anyhow::bail!("no complete release{want} with par2 found in {scanned} headers");
    };
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n",
    );
    let mut names: Vec<&String> = rel.keys().collect();
    names.sort();
    for fname in names {
        let (total, parts) = &rel[fname];
        let size: u64 = parts.values().map(|v| v.1).sum();
        println!("  {fname}  ({total} parts, {:.1} MB)", size as f64 / 1e6);
        xml.push_str(&format!(
            "  <file poster=\"{}\" date=\"0\" subject=\"{}\">\n    <groups><group>{}</group></groups>\n    <segments>\n",
            xml_escape(&poster),
            xml_escape(&format!("\"{fname}\" yEnc (1/{total})")),
            xml_escape(group),
        ));
        for (num, (msgid, bytes)) in parts {
            xml.push_str(&format!(
                "      <segment bytes=\"{bytes}\" number=\"{num}\">{}</segment>\n",
                xml_escape(msgid.trim_matches(['<', '>']))
            ));
        }
        xml.push_str("    </segments>\n  </file>\n");
    }
    xml.push_str("</nzb>\n");
    std::fs::write(out, xml)?;
    println!("wrote {}", out.display());
    Ok(())
}

/// First quoted substring (unquoted-convention fallback included) -
/// shared with the indexer so both paths accept the same subjects.
pub(crate) fn quoted_name(s: &str) -> Option<String> {
    nzbkit::index::quoted_name(s)
}

// ---------------------------------------------------------------------------
// make-test-nzb - assemble a real NZB from complete posts in a group
// ---------------------------------------------------------------------------

pub async fn make_test_nzb(
    config: &Path,
    group: &str,
    want_files: usize,
    max_file_mb: u64,
    out: &Path,
) -> Result<()> {
    use std::collections::BTreeMap;
    use std::collections::HashMap;

    let server = load_server(config)?;
    let (mut conn, _) = Connection::connect(&server).await?;
    let g = conn.group(group).await?;

    // (poster, base-subject) → (total parts, map part → (msgid, bytes))
    type Parts = BTreeMap<u32, (String, u64)>;
    let mut groups: HashMap<(String, String), (u32, Parts)> = HashMap::new();
    let mut complete: Vec<((String, String), (u32, Parts))> = Vec::new();

    let mut high = g.high;
    let mut scanned = 0u64;
    while complete.len() < want_files && high > g.low && scanned < 300_000 {
        let from = high.saturating_sub(8_000).max(g.low);
        for e in conn.over(from, high).await? {
            let Some((base, part, total)) = split_subject(&e.subject) else {
                continue;
            };
            if e.message_id.is_empty() || part == 0 || total < 2 {
                continue;
            }
            let entry = groups
                .entry((e.from.clone(), base))
                .or_insert_with(|| (total, BTreeMap::new()));
            entry.1.insert(part, (e.message_id, e.bytes));
            if entry.1.len() as u32 == entry.0 {
                let key = (e.from.clone(), split_subject(&e.subject).unwrap().0);
                if let Some(done) = groups.remove(&key) {
                    let size: u64 = done.1.values().map(|v| v.1).sum();
                    if size <= max_file_mb * 1_000_000 {
                        complete.push((key, done));
                    }
                }
            }
        }
        scanned += high - from;
        if from == g.low {
            break;
        }
        high = from - 1;
    }
    conn.quit().await;
    anyhow::ensure!(
        complete.len() >= want_files,
        "only {} complete files found (wanted {want_files})",
        complete.len()
    );
    complete.truncate(want_files);

    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n",
    );
    for ((poster, base), (total, parts)) in &complete {
        let size: u64 = parts.values().map(|v| v.1).sum();
        println!("  {base}  ({total} parts, {:.1} MB)", size as f64 / 1e6);
        xml.push_str(&format!(
            "  <file poster=\"{}\" date=\"0\" subject=\"{}\">\n    <groups><group>{}</group></groups>\n    <segments>\n",
            xml_escape(poster),
            xml_escape(&format!("{base} (1/{total})")),
            xml_escape(group),
        ));
        for (num, (msgid, bytes)) in parts {
            xml.push_str(&format!(
                "      <segment bytes=\"{bytes}\" number=\"{num}\">{}</segment>\n",
                xml_escape(msgid.trim_matches(['<', '>']))
            ));
        }
        xml.push_str("    </segments>\n  </file>\n");
    }
    xml.push_str("</nzb>\n");
    std::fs::write(out, xml)?;
    println!("wrote {} ({} files)", out.display(), complete.len());
    Ok(())
}

/// Split `… "name" yEnc (n/m)` → (base subject without the counter, n, m).
/// Shared with the indexer - rightmost parsing counter, `[n/m]`/`of` forms.
pub(crate) fn split_subject(subject: &str) -> Option<(String, u32, u32)> {
    nzbkit::index::split_subject(subject)
}

pub(crate) fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod scan_pass_tests {
    use super::*;
    use std::time::Duration;

    /// `&stem[..60]` panicked mid-char on non-ASCII release names.
    ///
    /// Lived in `repair/repair_tests.rs` and reached `trunc` through
    /// main.rs's `use scan::*;` root glob, which is why it was
    /// `#[cfg(feature = "indexer")]` in a file that has nothing else
    /// gated in it. Crate-split step 3 put `repair` in `nzbfast-unpack`,
    /// a sibling layer of `scan`'s, so the test moved to the subject
    /// rather than the subject being exported to the test.
    #[test]
    fn trunc_respects_char_boundaries() {
        let s = "é".repeat(40); // 80 bytes; byte 60 is mid-char
        let t = trunc(&s, 60);
        assert!(t.len() <= 60 && s.starts_with(t));
        assert_eq!(trunc("short", 60), "short");
        assert_eq!(trunc("exactly!", 8), "exactly!");
    }

    /// The cursor jumps only when another server's frontier is OLDER
    /// than the primary's own low-water by more than a day, and never
    /// on a date that could not be read. The shape that motivated it: the
    /// new primary at 31 Aug, the old one at 17 Feb.
    #[test]
    fn history_cursor_jumps_only_over_covered_ground() {
        let day = 86_400;
        let aug31 = 1_788_134_400;
        let feb17 = aug31 - 195 * day;
        assert!(history_cursor_should_jump(aug31, feb17));
        // The other way round: the primary is already deeper. Stay.
        assert!(!history_cursor_should_jump(feb17, aug31));
        // Inside the day of slack: propagation jitter, not depth.
        assert!(!history_cursor_should_jump(aug31, aug31 - day));
        assert!(!history_cursor_should_jump(aug31, aug31 - day + 1));
        assert!(history_cursor_should_jump(aug31, aug31 - day - 1));
        // An unreadable date on either side is never evidence.
        assert!(!history_cursor_should_jump(0, feb17));
        assert!(!history_cursor_should_jump(aug31, 0));
    }

    /// The frontier is the OLDEST dated mark among the other servers;
    /// an undated one is skipped even if it is the only one.
    #[test]
    fn deepest_frontier_is_the_oldest_dated_mark() {
        let marks = vec![
            (0, "news.c.example".to_string(), 10),
            (1_780_000_000, "news.b.example".to_string(), 20),
            (1_770_000_000, "news.a.example".to_string(), 30),
        ];
        let (d, host, low) = deepest_history_frontier(&marks).unwrap();
        assert_eq!(
            (d, host.as_str(), low),
            (1_770_000_000, "news.a.example", 30)
        );
        assert!(deepest_history_frontier(&[(0, "x".to_string(), 1)]).is_none());
        assert!(deepest_history_frontier(&[]).is_none());
    }

    /// The spot resolver's fan-out has to stay inside the account's
    /// budget on every shape of config, including the two that have no
    /// room for a fan-out at all. It takes half the sessions because a
    /// download is entitled to the rest, and one MORE session than this
    /// is opened for the corroborating STATs - so the arithmetic below
    /// is what keeps `fetchers + 1` off the account's ceiling for every
    /// configuration a user can plausibly have.
    #[test]
    fn the_spot_fan_out_stays_inside_the_account() {
        // Half, until the cap bites.
        assert_eq!(spot_fetch_conns(2, 500), 1);
        assert_eq!(spot_fetch_conns(4, 500), 2);
        assert_eq!(spot_fetch_conns(8, 500), 4);
        assert_eq!(spot_fetch_conns(16, 500), 8);
        // Capped: a 60-connection account does not get 30 background
        // sessions, and the resolver is latency-bound anyway.
        assert_eq!(spot_fetch_conns(60, 500), SPOT_FETCH_CONNS_MAX);
        assert_eq!(spot_fetch_conns(u32::MAX, 500), SPOT_FETCH_CONNS_MAX);
        // The degenerate accounts. Never zero: a pass with no fetcher
        // fetches nothing, which is a silently dead lane rather than a
        // narrow one. At `connections = 1` the extra STAT session is
        // the one the server refuses, and the pass still resolves.
        assert_eq!(spot_fetch_conns(1, 500), 1);
        assert_eq!(spot_fetch_conns(0, 500), 1);
    }

    /// A short pending list must not open sessions it will leave idle -
    /// the last pass of a drained backlog is one or two spots.
    #[test]
    fn the_spot_fan_out_never_exceeds_the_work() {
        assert_eq!(spot_fetch_conns(60, 1), 1);
        assert_eq!(spot_fetch_conns(60, 3), 3);
        assert_eq!(spot_fetch_conns(60, 40), SPOT_FETCH_CONNS_MAX);
        // Belt and braces: the caller returns early on an empty list,
        // so this shape never reaches the fan-out - but a zero here
        // would mean zero workers and a pass that hangs on a receive
        // that can never fire.
        assert_eq!(spot_fetch_conns(60, 0), 1);
    }

    /// 14 Aug sweep: this file kept a THIRD private spelling of the
    /// "is it a recovery volume?" rule, demanding digits before the
    /// separator. `make_release_nzb` groups by this stem, so on a
    /// `.vol-NN.par2` post the volumes stemmed to `Rel.vol-01` while
    /// main and data stemmed to `Rel` - no group ever held all three,
    /// and a complete post finished "no complete release with par2
    /// found". Every volume shape must reduce to the same stem.
    #[test]
    fn every_par2_volume_shape_shares_the_release_stem() {
        for n in [
            "Rel.par2",
            "Rel.vol000+01.par2",
            "Rel.vol127-199.par2",
            // The bare ordinal - the shape that was missed.
            "Rel.vol-01.par2",
            "Rel.vol-09.par2",
            "Rel.part01.rar",
            "Rel.rar",
            "Rel.r00",
        ] {
            assert_eq!(release_stem(n), "Rel", "{n} must stem to the release");
        }
        // The negatives the shared rule protects: a spelt-out "volume"
        // and a compilation numbered Vol-3 name releases, not volumes.
        assert_eq!(release_stem("Rel.volume-2.par2"), "Rel.volume-2");
        assert_eq!(
            release_stem("VA.Best.Hits.Vol-3.par2"),
            "VA.Best.Hits.Vol-3"
        );
    }

    /// `make_release_nzb` groups by this stem, so a split-container
    /// post - 7-Zip's `%s.%03d` volumes, or a PKZIP byte split - has to
    /// reduce every part AND its par2 sidecar to one key or the release
    /// shatters into one "release" per volume and can never reach the
    /// three-file floor the qualifier applies. The canonical rule cuts
    /// the numeric tail and KEEPS the container extension, which is what
    /// puts `Big.Post.7z.001` and `Big.Post.7z.par2` in one map.
    #[test]
    fn a_split_container_post_groups_every_part_with_its_par2() {
        for (n, want) in [
            ("Big.Post.7z.001", "Big.Post.7z"),
            ("Big.Post.7z.002", "Big.Post.7z"),
            ("Big.Post.7z.100", "Big.Post.7z"),
            // Four digits past 999 - 7-Zip widens the field.
            ("Big.Post.7z.1000", "Big.Post.7z"),
            ("Big.Post.7z.par2", "Big.Post.7z"),
            ("Big.Post.7z.vol000+01.par2", "Big.Post.7z"),
            ("Big.Post.zip.001", "Big.Post.zip"),
            ("Big.Post.ZIP.001", "Big.Post.ZIP"),
        ] {
            assert_eq!(release_stem(n), want, "{n} must stem to the set");
        }
        // The negatives the digit bounds protect: one and two digits stay,
        // because `Track.01` is somebody's music and not a volume, and a
        // numeric tail after anything other than a container extension is
        // part of the name.
        assert_eq!(release_stem("Track.01"), "Track.01");
        assert_eq!(release_stem("Big.Post.7z.01"), "Big.Post.7z.01");
        assert_eq!(
            release_stem("Show.S01E05.1080p.264"),
            "Show.S01E05.1080p.264"
        );
    }

    /// The screen `--require-rar` applies, and the reason class F's
    /// fixture sourcing needed it: on 23 Aug 2026 the newest complete
    /// par2-bearing release was a bare payload plus a par2 ladder in
    /// 12 of the 14 groups that yielded anything, so a job sourced
    /// without this runs with no extractor in path. The negatives are
    /// what stop it: a par2 member and an `.mkv` are not rar members,
    /// and neither is a name that merely contains "rar".
    #[test]
    fn rar_members_are_recognised_by_suffix_only() {
        for n in [
            "Rel.rar",
            "Rel.part01.rar",
            "Rel.PART01.RAR",
            "Rel.r00",
            "Rel.s01",
        ] {
            assert!(is_rar_member(n), "{n} puts an extractor in path");
        }
        for n in [
            "Rel.par2",
            "Rel.vol000+01.par2",
            "Show.S01E05.1080p.WEB-DL.mkv",
            "Rel.rar.txt",
            "Rel.nfo",
            "rar",
        ] {
            assert!(!is_rar_member(n), "{n} is not a rar member");
        }
    }

    fn tmp_index(tag: &str) -> (PathBuf, nzbkit::index::Index) {
        let dir =
            std::env::temp_dir().join(format!("nzbfast-scanpass-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ix = nzbkit::index::Index::open(&dir.join("index.db")).unwrap();
        (dir, ix)
    }

    /// Tear the fixture down, closing the index BEFORE removing its
    /// directory.
    ///
    /// The drop is load-bearing, not tidiness. `Index` holds an open SQLite
    /// connection to `dir/index.db`, and SQLite opens its files without
    /// FILE_SHARE_DELETE, so Windows refuses to remove the directory
    /// underneath it: "The process cannot access the file because it is
    /// being used by another process" (os error 32). Unix unlinks an open
    /// file quite happily, which is why leaving the connection alive was
    /// invisible here for as long as the suite only ever ran on Linux and
    /// macOS. Every product assertion in these tests passed first - the
    /// teardown was the only thing Windows objected to.
    fn teardown(dir: PathBuf, ix: nzbkit::index::Index) {
        drop(ix);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// BUG (HIGH): one wedged scan worker froze ALL indexing for the
    /// process lifetime. Each worker held a clone of the result sender and
    /// the collector was a bare `while let Some(..) = rx.recv().await`, so
    /// a worker that never reached its exit path never dropped its sender,
    /// `recv()` never returned None, `scan_article_range` and
    /// `index_scan_into` never returned, and the caller's scan JoinSet
    /// blocked forever - no further pass for ANY group until restart.
    ///
    /// The collector is now bounded: a stall abandons the pass.
    #[tokio::test]
    async fn a_wedged_worker_cannot_freeze_the_scan_collector() {
        let (dir, mut ix) = tmp_index("wedged");
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        // One chunk lands, then a worker wedges holding its sender.
        let wedged = tx.clone();
        tx.send(Ok((100, 199, Vec::new()))).await.unwrap();
        drop(tx);

        let pass = tokio::time::timeout(
            Duration::from_secs(10),
            collect_scan_pass(
                &mut rx,
                &mut ix,
                "alt.test",
                "srv1",
                100,
                999,
                0,
                Some(0),
                None,
                0,
                100,
                Instant::now(),
                Duration::from_millis(50),
                &AtomicU64::new(0),
            ),
        )
        .await
        .expect("the collector must not block on a sender that never drops")
        .unwrap();

        assert!(!pass.complete, "an abandoned pass must not report complete");
        assert_eq!(pass.scanned, 100);
        // CRITICAL: the contiguous prefix stops where coverage really
        // ends. Advancing it to g_high would write the missing 200..999
        // off as scanned forever.
        assert_eq!(ix.high_water("alt.test", "srv1"), 199);
        drop(wedged);
        teardown(dir, ix);
    }

    /// The control: a healthy pass must still report complete, so the
    /// caller's `set_low_water` (the deepen leg) keeps running.
    #[tokio::test]
    async fn a_healthy_pass_reports_complete_and_advances_the_prefix() {
        let (dir, mut ix) = tmp_index("healthy");
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        // Out-of-order arrival: the prefix must still reach 299.
        tx.send(Ok((200, 299, Vec::new()))).await.unwrap();
        tx.send(Ok((100, 199, Vec::new()))).await.unwrap();
        drop(tx);

        let pass = tokio::time::timeout(
            Duration::from_secs(10),
            collect_scan_pass(
                &mut rx,
                &mut ix,
                "alt.test",
                "srv1",
                100,
                299,
                0,
                Some(0),
                None,
                0,
                100,
                Instant::now(),
                Duration::from_millis(50),
                &AtomicU64::new(0),
            ),
        )
        .await
        .expect("a healthy pass must not hit the idle deadline")
        .unwrap();

        assert!(pass.complete);
        assert_eq!(pass.scanned, 200);
        assert_eq!(ix.high_water("alt.test", "srv1"), 299);
        teardown(dir, ix);
    }

    /// TODO 23: the collector's deadline is a NO-PROGRESS one, not a
    /// whole-chunk one.
    ///
    /// A chunk is a whole OVER range - up to 100,000 rows - and nothing
    /// reaches the channel until it is finished. So a slow-but-live
    /// stream delivered nothing for minutes and the collector, which
    /// only ever looked at deliveries, abandoned the pass mid-transfer.
    /// The articles already paid for were thrown away and refetched next
    /// pass, and on a link slow enough the group could never finish a
    /// pass at all.
    ///
    /// The wire counter is what tells a slow OVER from a dead one. Here
    /// it moves across four whole idle windows with NOTHING delivered,
    /// which under the old rule was four abandons; the pass must survive
    /// all of them and then complete on the chunk that finally lands.
    ///
    /// This drives a PAUSED virtual clock rather than racing a real one:
    /// `collect_scan_pass`'s deadline is entirely `tokio::time::timeout`,
    /// never a `std::time::Instant` comparison, so pausing tokio's clock
    /// makes it drivable. Under `start_paused = true` a current-thread
    /// runtime auto-advances the virtual clock to the next pending
    /// timer whenever every task is blocked on one, so the feeder's
    /// `idle / 2` ticks and the collector's `idle` timeout fire in exact
    /// virtual-time order with no real scheduling margin to lose - the
    /// four-tick, one-shot form is not a race, it is a queue of timers
    /// with 25ms < 50ms relations built in from the durations alone.
    #[tokio::test(start_paused = true)]
    async fn a_slow_but_live_over_stream_is_not_abandoned_mid_transfer() {
        let (dir, mut ix) = tmp_index("slowwire");
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let idle = Duration::from_millis(50);
        let wire = Arc::new(AtomicU64::new(0));

        // The worker: silent on the channel for 4 x idle while bytes
        // keep landing, then it finishes its one chunk and goes away.
        let w = wire.clone();
        let feeder = tokio::spawn(async move {
            for _ in 0..8 {
                tokio::time::sleep(idle / 2).await;
                w.fetch_add(4096, Ordering::Relaxed);
            }
            tx.send(Ok((100, 199, Vec::new()))).await.unwrap();
        });

        let pass = tokio::time::timeout(
            Duration::from_secs(10),
            collect_scan_pass(
                &mut rx,
                &mut ix,
                "alt.test",
                "srv1",
                100,
                199,
                0,
                Some(0),
                None,
                0,
                100,
                Instant::now(),
                idle,
                &wire,
            ),
        )
        .await
        .expect("the collector must not block")
        .unwrap();

        feeder.await.unwrap();
        assert!(
            pass.complete,
            "a stream that was moving the whole time was abandoned - the \
             deadline is still whole-chunk, not no-progress"
        );
        assert_eq!(pass.scanned, 100);
        assert_eq!(ix.high_water("alt.test", "srv1"), 199);
        teardown(dir, ix);
    }

    /// The other half of the same rule: a wire that is NOT moving is
    /// still abandoned on time. Without this, "re-arm on progress" could
    /// be satisfied by never abandoning at all, which is the freeze the
    /// deadline exists to prevent.
    ///
    /// Paused-clock for the same reason as its sibling above: the
    /// collector's deadline is pure `tokio::time::timeout`, so pausing
    /// tokio's clock makes abandonment fire on the virtual 50ms mark
    /// with no real time elapsing at all, rather than trusting a real
    /// clock to abandon inside a generous but still finite margin.
    #[tokio::test(start_paused = true)]
    async fn a_silent_wire_is_still_abandoned_on_the_deadline() {
        let (dir, mut ix) = tmp_index("deadwire");
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let wedged = tx.clone();
        tx.send(Ok((100, 199, Vec::new()))).await.unwrap();
        drop(tx);
        // Non-zero from the start: the collector must compare against
        // what it last SAW, not against zero.
        let wire = Arc::new(AtomicU64::new(9_000_000));

        let t0 = tokio::time::Instant::now();
        let pass = tokio::time::timeout(
            Duration::from_secs(10),
            collect_scan_pass(
                &mut rx,
                &mut ix,
                "alt.test",
                "srv1",
                100,
                999,
                0,
                Some(0),
                None,
                0,
                100,
                Instant::now(),
                Duration::from_millis(50),
                &wire,
            ),
        )
        .await
        .expect("a silent wire must not hold the collector open")
        .unwrap();

        assert!(!pass.complete, "an abandoned pass must not report complete");
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "abandoning took {:?} of virtual time - a static counter must \
             not re-arm the deadline",
            t0.elapsed()
        );
        assert_eq!(ix.high_water("alt.test", "srv1"), 199);
        drop(wedged);
        teardown(dir, ix);
    }

    /// The gap-fill pass's caller DROPS its future mid-await when a job
    /// arrives (a `select!` against a 100 ms pause poll), so a stamp
    /// taken at the end of the pass never ran and the next lap picked the
    /// same releases forever. The picks are stamped when picked now (bug
    /// sweep 18 Nov 2026, B138): two backbones that accept a connection
    /// and never say a word stand in for the OVER the pass is parked in.
    #[tokio::test]
    async fn a_gapfill_pass_dropped_mid_await_has_already_rotated_its_picks() {
        let (dir, mut ix) = tmp_index("gapstamp");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        // Three incomplete releases (part 1 of 2 each), old enough to pick.
        for i in 0..3 {
            let e = nzbkit::nntp::OverEntry {
                number: 0,
                subject: format!("\"Gap.Fill.Show.S01E0{i}.1080p.WEB.x264-GRP.mkv\" yEnc (1/2)"),
                from: "p@x".into(),
                message_id: format!("<gapfill{i}@x>"),
                bytes: 2_000_000_000,
                date: now - 7200,
            };
            ix.ingest("alt.test", &[e], now - 7200).unwrap();
        }
        let first: Vec<i64> = ix
            .gapfill_pick(2, now)
            .unwrap()
            .into_iter()
            .map(|(id, _, _)| id)
            .collect();
        assert_eq!(first.len(), 2, "the fixture must be in the gap-fill band");
        let mut servers = Vec::new();
        let mut held = Vec::new();
        // Distinct `group`s: two loopback servers are otherwise one
        // backbone to `scan_servers`, and one backbone has no "other"
        // provider to ask, so the pass would return before picking.
        for b in 0..2 {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = l.local_addr().unwrap().port();
            held.push(tokio::spawn(async move {
                let mut socks = Vec::new();
                while let Ok((sock, _)) = l.accept().await {
                    socks.push(sock); // accept, then say nothing, forever
                }
            }));
            servers.push(serde_json::json!({
                "host": "127.0.0.1",
                "port": port,
                "group": format!("backbone-{b}"),
            }));
        }
        let cfg = dir.join("config.json");
        std::fs::write(&cfg, serde_json::json!({ "servers": servers }).to_string()).unwrap();
        let pass = index_gapfill_pass(&cfg, &mut ix, 2, || false);
        assert!(
            tokio::time::timeout(Duration::from_millis(300), pass)
                .await
                .is_err(),
            "the fixture must park the pass in a network await"
        );
        let next = ix.gapfill_pick(1, now).unwrap();
        assert!(
            next.len() == 1 && !first.contains(&next[0].0),
            "a dropped pass left its picks at the head of the rotation: {first:?} then {next:?}"
        );
        for h in held {
            h.abort();
        }
        teardown(dir, ix);
    }

    /// A mark above the server's newest article is a renumbered spool,
    /// not an up-to-date group: the pass re-seeds and indexes the new
    /// numbering (B135, bug sweep 18 Nov 2026). Controls: a mark inside
    /// the range resumes after itself, and one at the top is up to date.
    #[tokio::test]
    async fn a_mark_above_the_servers_high_is_reseeded_not_up_to_date() {
        use nzbkit::mock::{Chaos, MockServer, OverRow};
        let overview: Vec<OverRow> = (100..=199u64)
            .map(|n| OverRow {
                number: n,
                subject: format!("\"Renumbered.Post.{n}.mkv\" yEnc (1/1)"),
                from: "p@x".into(),
                message_id: format!("<renum{n}@x>"),
                bytes: 1_000,
            })
            .collect();
        let srv = MockServer::start_full(
            std::collections::HashMap::new(),
            std::collections::HashMap::new(),
            overview,
            Chaos::default(),
        )
        .await;
        let sc = srv.server_config();
        for (tag, before, after) in [
            ("stale", 50_000_000u64, 199u64),
            ("inside", 150, 199),
            ("top", 199, 199),
        ] {
            let (dir, mut ix) = tmp_index(&format!("stalemark-{tag}"));
            let cfg = dir.join("config.json");
            std::fs::write(
                &cfg,
                serde_json::json!({ "servers": [sc.clone()] }).to_string(),
            )
            .unwrap();
            ix.set_high_water("alt.test", &sc.host, before).unwrap();
            index_scan_into(
                &cfg,
                "alt.test",
                1_000,
                0,
                None,
                Vec::new(),
                &mut ix,
                None,
                0,
                None,
                1,
                false,
                false,
                None,
            )
            .await
            .unwrap();
            assert_eq!(ix.high_water("alt.test", &sc.host), after, "{tag}");
            let n: i64 = ix.stats().unwrap().0 as i64;
            match tag {
                "stale" => assert_eq!(n, 100, "the new numbering was indexed"),
                "inside" => assert_eq!(n, 49, "resumed after the mark"),
                _ => assert_eq!(n, 0, "up to date reads nothing"),
            }
            teardown(dir, ix);
        }
    }

    /// A HOLE in the middle must not let the mark jump the gap, abandoned
    /// or not: the prefix stops at the hole and the pass is incomplete.
    #[tokio::test]
    async fn an_abandoned_pass_never_marks_over_a_hole() {
        let (dir, mut ix) = tmp_index("hole");
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let wedged = tx.clone();
        tx.send(Ok((100, 199, Vec::new()))).await.unwrap();
        // 200..299 never arrives; 300..399 does.
        tx.send(Ok((300, 399, Vec::new()))).await.unwrap();
        drop(tx);

        let pass = tokio::time::timeout(
            Duration::from_secs(10),
            collect_scan_pass(
                &mut rx,
                &mut ix,
                "alt.test",
                "srv1",
                100,
                399,
                0,
                Some(0),
                None,
                0,
                100,
                Instant::now(),
                Duration::from_millis(50),
                &AtomicU64::new(0),
            ),
        )
        .await
        .expect("the collector must not block")
        .unwrap();

        assert!(!pass.complete);
        assert_eq!(
            ix.high_water("alt.test", "srv1"),
            199,
            "the mark must stop at the hole, not follow the last chunk in"
        );
        drop(wedged);
        teardown(dir, ix);
    }
}

#[cfg(test)]
#[path = "scan_spot_tests.rs"]
mod scan_spot_tests;

#[cfg(test)]
#[path = "scan_bisect_tests.rs"]
mod scan_bisect_tests;

#[cfg(test)]
mod primary_election_tests {
    use super::primary_rank;

    /// One candidate per (measured depth, claimed span), elected the
    /// way `index_scan_into` elects.
    fn elect(cands: &[(Option<i64>, u64)]) -> usize {
        cands
            .iter()
            .enumerate()
            .max_by_key(|(i, (d, span))| primary_rank(*d, *span, *i))
            .map(|(i, _)| i)
            .expect("no candidates")
    }

    /// TODO 321, the defect this exists for, with the live numbers.
    ///
    /// `usenet.farm` answered `GROUP alt.binaries.movies` with a
    /// claimed span of 7,372,647,585 while carrying ~10 days, against
    /// giganews at 5,906,081,615 claimed and 656 days real and
    /// vipernews at 6,297,024,382 and 642. Under the old rule the
    /// largest span won outright, so six of seven live groups ran their
    /// history leg on the shallowest carrier and 18 of 18 deepen slices
    /// came back with zero headers.
    #[test]
    fn the_deepest_carrier_wins_even_with_the_smallest_claimed_span() {
        let day = 86_400;
        let farm = (Some(-10 * day), 7_372_647_585u64);
        let giga = (Some(-656 * day), 5_906_081_615u64);
        let viper = (Some(-642 * day), 6_297_024_382u64);
        assert_eq!(elect(&[farm, giga, viper]), 1, "giganews carries the most");
        // Order must not decide it: the same three in any arrangement.
        assert_eq!(elect(&[giga, farm, viper]), 0);
        assert_eq!(elect(&[viper, farm, giga]), 2);
    }

    /// The fallback is the OLD rule exactly, so an install whose
    /// servers all refuse the ladder is unaffected by TODO 321.
    #[test]
    fn with_nothing_measurable_the_claimed_span_still_decides() {
        assert_eq!(elect(&[(None, 10), (None, 900), (None, 20)]), 1);
    }

    /// A measured candidate beats an unmeasured one whatever the spans
    /// say. Refusing the ladder is not evidence of depth, and the
    /// alternative - letting an unmeasured server keep winning on a
    /// claimed span - is the defect.
    #[test]
    fn a_measured_carrier_outranks_an_unmeasured_one() {
        let day = 86_400;
        assert_eq!(elect(&[(None, u64::MAX), (Some(-3 * day), 1)]), 1);
    }

    /// Ties fall to config order, first entry first, which is what the
    /// old rule did through `Reverse(i)` and what the level ranking
    /// upstream of it expects.
    #[test]
    fn an_exact_tie_keeps_config_order() {
        let d = Some(-100 * 86_400);
        assert_eq!(elect(&[(d, 5), (d, 5), (d, 5)]), 0);
    }

    /// Depth outranks the span, but the span is still consulted when
    /// two carriers measured identically - the case a single provider
    /// with two hostnames actually produces.
    #[test]
    fn equal_depth_falls_through_to_the_claimed_span() {
        let d = Some(-500 * 86_400);
        assert_eq!(elect(&[(d, 100), (d, 900)]), 1);
    }
}
