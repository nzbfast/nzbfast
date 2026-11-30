//! The line-cap curve's own test suite: the rate -> fleet ladder and its
//! rungs, the supply arm that grows a fleet whose sockets cannot fill
//! the line, the holds ledger's stand-down, and the seeding that carries
//! one job's measured carry into the next.
//!
//! Its own file rather than an inline `mod tests`, which had taken
//! `linecap.rs` to 3,418 of the size gate's 4,000-line file ceiling on
//! 7 Sep 2026 (claim `debt-split-hot-files-7sep`) with production code
//! accounting for only 1,509 of them. Same move, and for the same
//! reason, as `postfast/src/container/tests.rs` and the six test
//! children of `nzbfast-unpack/src/repair.rs`: a `#[cfg(test)] mod x;`
//! target is whole-file test code, so it is scored against the 12,000-
//! line test ceiling and the production file gets its own back.
//!
//! Verbatim move - every case, helper and comment is the one that was
//! inline, dedented by one level and nothing else.

use super::*;

/// Mbit/s as the bytes/s a gauge actually reports, so the cases
/// below read as line rates and not as nine-digit constants.
fn mbit(m: u64) -> u64 {
    m * 1_000_000 / 8
}

/// The per-socket carry the TODO 275 ladders measured on a cold
/// giganews route, in bytes/s: ~10 Mbps, flat from fleet 25 to 100
/// on a 10 GbE line (27 Aug 2026) and reproduced at 18-22 Mbps over
/// a second long-haul route the next day. On a gigabit line it implies exactly
/// 100 sockets, which is what makes it the right fixture for the
/// second ceiling: the arm is self-limiting, so a faster carry
/// stops the fleet below 50 for reasons that have nothing to do
/// with any ceiling.
const COLD_CARRY_BPS: u64 = 1_250_000;

#[test]
fn a_fleet_is_still_whatever_number_it_is_handed() {
    // `fleet_cap` decides one thing and it is what `0` means; the
    // curve above it is what decides the number.
    assert_eq!(fleet_cap(LINE_CAP_DEFAULT_FLEET), Some(25));
    assert_eq!(fleet_cap(4), Some(4));
}

#[test]
fn no_line_reading_can_shrink_the_fleet_below_what_shipped() {
    // The property the whole curve is built on: a box that reads
    // its line as nothing, or slowly, or wrongly, gets exactly the
    // flat constant that shipped on 23 Aug 2026.
    assert_eq!(fleet_for_line(0), LINE_CAP_DEFAULT_FLEET);
    assert_eq!(fleet_for_line(1), LINE_CAP_DEFAULT_FLEET);
    assert_eq!(fleet_for_line(mbit(10)), LINE_CAP_DEFAULT_FLEET);
    assert_eq!(fleet_for_line(mbit(99)), LINE_CAP_DEFAULT_FLEET);
    assert_eq!(fleet_for_line(mbit(247)), LINE_CAP_DEFAULT_FLEET);
    // A gigabit, where §208's A/B measured fleet 20 a second ahead
    // of fleet 360.
    assert_eq!(fleet_for_line(mbit(1_000)), LINE_CAP_DEFAULT_FLEET);
    // And the ~1.5 Gbit the TODO paragraph names as the edge of the
    // measurement: still the floor, because the band above it is
    // not measured either and the floor is what was.
    assert_eq!(fleet_for_line(mbit(1_500)), LINE_CAP_DEFAULT_FLEET);
    assert_eq!(fleet_for_line(mbit(3_750)), LINE_CAP_DEFAULT_FLEET);
}

#[test]
fn a_multi_gig_line_reaches_the_measured_knee_and_stops_there() {
    // The 24 Aug 2026 mummy round: ~9 Gbps of line, where 25
    // sockets walled 90 s against the uncapped arm's 71 - and the
    // knee sweep, where 50 sockets wall the same 69-71 s as 360.
    assert_eq!(fleet_for_line(mbit(9_000)), LINE_CAP_MAX_FLEET);
    assert_eq!(fleet_for_line(mbit(10_000)), LINE_CAP_MAX_FLEET);
    // Nothing above it, ever: every socket past the knee is
    // measured to buy wall nothing and cost 2.3x the cpu.
    assert_eq!(fleet_for_line(mbit(40_000)), LINE_CAP_MAX_FLEET);
    assert_eq!(fleet_for_line(u64::MAX), LINE_CAP_MAX_FLEET);
}

#[test]
fn the_curve_climbs_in_rungs_and_never_dips() {
    // Monotone at every Mbit from nothing to well past the ceiling,
    // and only ever on a rung: those two together are what make a
    // wobbling gauge unable to move the fleet inside a rung.
    let mut prev = 0;
    for m in (0..12_000).step_by(25) {
        let f = fleet_for_line(mbit(m));
        assert!(f >= prev, "fell at {m} Mbit: {prev} -> {f}");
        assert_eq!(f % LINE_CAP_RUNG, 0, "{f} is not on a rung at {m} Mbit");
        assert!((LINE_CAP_DEFAULT_FLEET..=LINE_CAP_MAX_FLEET).contains(&f));
        prev = f;
    }
    // The band between the floor and the ceiling is real rather
    // than a step: a 6 Gbit line asks for more than 25 and less
    // than 50.
    let mid = fleet_for_line(mbit(6_000));
    assert!(
        mid > LINE_CAP_DEFAULT_FLEET && mid < LINE_CAP_MAX_FLEET,
        "{mid}"
    );
}

#[test]
fn one_fast_second_does_not_move_the_fleet() {
    // The hysteresis: a burst has to hold LINE_CAP_RAISE_TICKS
    // consecutive ticks, and one slower reading puts the count back
    // to nothing.
    let fast = mbit(9_000);
    let (f, s) = fleet_step(LINE_CAP_DEFAULT_FLEET, 0, fast, 0, 0, LINE_CAP_MAX_FLEET);
    assert_eq!((f, s), (LINE_CAP_DEFAULT_FLEET, 1));
    let (f, s) = fleet_step(f, s, fast, 0, 0, LINE_CAP_MAX_FLEET);
    assert_eq!((f, s), (LINE_CAP_DEFAULT_FLEET, 2));
    // The burst stops one tick short and the count is lost.
    let (f, s) = fleet_step(f, s, mbit(400), 0, 0, LINE_CAP_MAX_FLEET);
    assert_eq!((f, s), (LINE_CAP_DEFAULT_FLEET, 0));
    // So it has to start again from the beginning.
    let (f, s) = fleet_step(f, s, fast, 0, 0, LINE_CAP_MAX_FLEET);
    assert_eq!((f, s), (LINE_CAP_DEFAULT_FLEET, 1));
}

#[test]
fn a_reading_that_holds_moves_the_fleet_once_and_stays() {
    let fast = mbit(9_000);
    let mut st = (LINE_CAP_DEFAULT_FLEET, 0);
    for _ in 0..LINE_CAP_RAISE_TICKS {
        st = fleet_step(st.0, st.1, fast, 0, 0, LINE_CAP_MAX_FLEET);
    }
    assert_eq!(st, (LINE_CAP_MAX_FLEET, 0));
    // At the ceiling nothing further can accumulate, so a fleet
    // that has arrived cannot keep re-announcing itself.
    for _ in 0..10 {
        st = fleet_step(st.0, st.1, fast, 0, 0, LINE_CAP_MAX_FLEET);
        assert_eq!(st, (LINE_CAP_MAX_FLEET, 0));
    }
}

/// TODO 312 item 2: the reported number is GH #62's own arithmetic,
/// and it is deliberately NOT clamped where `fleet_for_supply` is.
///
/// Their line reads 1 Gbit and their sockets carry ~6.4-7.6 Mbit
/// each against AU-routed providers. The supply arm can only ever
/// hand them `LINE_CAP_MAX_FLEET`; the honest answer to "what would
/// fill this line at that carry" is three times that, and hiding it
/// behind the ceiling is what leaves the user unable to see what the
/// ceiling is costing them. That gap is the whole reason the probe
/// reports rather than spends.
#[test]
fn an_implied_fleet_is_reported_past_the_ceiling_the_pool_would_clamp_to() {
    let line = mbit(1_000);
    let carry = mbit(7);
    let implied = fleet_implied_by_carry(line, carry);
    assert_eq!(implied, 145, "1 Gbit over a 7 Mbit carry, up to the rung");
    assert!(
        implied > LINE_CAP_MAX_FLEET,
        "clamping here would hide exactly what the user pressed the button to find out"
    );
    // The arm that SPENDS still clamps, and that is the half this
    // number must never be plumbed into.
    assert_eq!(
        fleet_for_supply(
            line,
            mbit(35),
            5,
            LINE_CAP_DEFAULT_FLEET,
            LINE_CAP_MAX_FLEET
        ),
        LINE_CAP_MAX_FLEET
    );
}

/// Both roundings go UP and both are the same two `fleet_for_supply`
/// applies, so the two numbers a user is shown side by side are
/// comparable. A carry that leaves a fleet one socket short of a
/// rung is a fleet that rung does not carry.
#[test]
fn an_implied_fleet_rounds_up_to_the_rung_the_supply_arm_uses() {
    // 26 sockets' worth of line: up to the rung, never down to it.
    let carry = LINE_CAP_SOCKET_BPS / 2;
    let line = carry * 26;
    assert_eq!(fleet_implied_by_carry(line, carry), 30);
    assert_eq!(fleet_implied_by_carry(carry * 25, carry), 25);
    // The remainder is a whole socket, not a rounding artefact.
    assert_eq!(fleet_implied_by_carry(carry * 25 + 1, carry), 30);
}

/// The panel rung and the verdict rung are ONE arithmetic, and this
/// is what holds them to it.
///
/// They arrived the same day from the two halves of TODO 312, in
/// the same file, neither lane able to see the other, and for a few
/// hours main carried `line / carry` and its [`LINE_CAP_RUNG`]
/// quantisation written out twice. Below the plan the two must
/// agree exactly; at or above it they part company for one stated
/// reason and one only, which is the gate the panel wants.
#[test]
fn the_reported_rung_and_the_verdict_rung_are_the_same_arithmetic() {
    let line = mbit(1_000);
    for m in [1, 3, 7, 20, 60, 120, 149] {
        let carry = mbit(m);
        assert!(carry < LINE_CAP_SOCKET_BPS, "{m} Mbit is under the plan");
        assert_eq!(
            fleet_implied_by_carry(line, carry),
            sockets_for_carry(line, carry),
            "the two rungs disagree at {m} Mbit a socket"
        );
    }
    // The ONE difference, and it is the panel's gate rather than a
    // second opinion about the arithmetic: at the plan the report
    // falls silent while the verdict still answers.
    assert_eq!(fleet_implied_by_carry(line, LINE_CAP_SOCKET_BPS), 0);
    assert!(sockets_for_carry(line, LINE_CAP_SOCKET_BPS) > 0);
}

/// Zero is NO OPINION at every door, and a carry that is meeting the
/// plan is the curve's business rather than this function's - the
/// same two gates `fleet_for_supply` opens with, so a reader cannot
/// find a regime where one of them answers and the other does not.
#[test]
fn a_carry_meeting_the_plan_and_a_missing_input_both_report_nothing() {
    assert_eq!(fleet_implied_by_carry(0, mbit(7)), 0, "no line reading");
    assert_eq!(fleet_implied_by_carry(mbit(1_000), 0), 0, "no carry");
    assert_eq!(
        fleet_implied_by_carry(mbit(1_000), LINE_CAP_SOCKET_BPS),
        0,
        "the plan is holding, so the curve owns the answer"
    );
    assert_eq!(
        fleet_implied_by_carry(mbit(9_000), LINE_CAP_SOCKET_BPS * 4),
        0,
        "a carry ABOVE the plan is the regime the knee sweep measured"
    );
    // One byte under the plan is an opinion again - the gate is the
    // same `>=` on both sides.
    assert!(fleet_implied_by_carry(mbit(1_000), LINE_CAP_SOCKET_BPS - 1) > 0);
}

#[test]
fn the_fleet_never_falls_within_a_run() {
    // An achieved rate is a LOWER bound on the line, so a reading
    // that drops is evidence about the SUPPLY and none at all about
    // the line: sockets already handed out are never taken back,
    // which is also what stops the governor oscillating.
    let mut st = (LINE_CAP_DEFAULT_FLEET, 0);
    for _ in 0..LINE_CAP_RAISE_TICKS {
        st = fleet_step(st.0, st.1, mbit(9_000), 0, 0, LINE_CAP_MAX_FLEET);
    }
    assert_eq!(st.0, LINE_CAP_MAX_FLEET);
    for r in [mbit(500), 0, mbit(20), mbit(3_000)] {
        st = fleet_step(st.0, st.1, r, 0, 0, LINE_CAP_MAX_FLEET);
        assert_eq!(st, (LINE_CAP_MAX_FLEET, 0), "a {r} B/s reading moved it");
    }
}

#[test]
fn a_gauge_wobbling_inside_a_rung_moves_nothing_at_all() {
    // The cheap half of the hysteresis, and the half that runs on
    // every tick: two readings either side of the same rung ask for
    // the same fleet, so no count ever starts.
    // 5,250 to 6,000 Mbit is one rung (40 sockets at 150 Mbit
    // each), which is the width the quantisation buys: three
    // quarters of a gigabit of gauge noise, for nothing.
    let base = fleet_for_line(mbit(6_000));
    assert_eq!(base, fleet_for_line(mbit(5_300)));
    let mut st = (base, 0);
    for m in [5_300, 5_990, 5_500, 5_900, 6_000] {
        st = fleet_step(st.0, st.1, mbit(m), 0, 0, LINE_CAP_MAX_FLEET);
        assert_eq!(st, (base, 0), "{m} Mbit started a raise");
    }
}

#[test]
fn a_two_rung_jump_applies_whole_once_the_count_is_served() {
    // The count is about the reading being real, not about walking
    // one socket at a time - the whole window is three rungs wide.
    let mut st = (LINE_CAP_DEFAULT_FLEET, 0);
    for _ in 0..LINE_CAP_RAISE_TICKS {
        st = fleet_step(st.0, st.1, mbit(10_000), 0, 0, LINE_CAP_MAX_FLEET);
    }
    assert_eq!(st.0, LINE_CAP_MAX_FLEET);
}

/// A two-server fleet as `get::fleet` seeds it on an ANCHORLESS
/// run: `spawn` slots born per server, the live target at the
/// curve's floor share, the governor armed.
fn seeded_fleet(spawn: usize) -> (Arc<Shared>, Vec<Arc<ConnTarget>>) {
    seeded_fleet_n(&[spawn; 2], LINE_CAP_DEFAULT_FLEET, 0)
}

/// The same seed for one server per entry of `spawns` - each
/// entry that server's own `connections`, which is the ceiling the
/// share walk mins into - under a cap of `cap`, with the install's
/// persisted link anchor at `anchor_bps` (0 = the anchorless run
/// above).
///
/// GH #62 is a FIVE-server config, and the number its reporter
/// actually sees is `server_share(cap, 5)` rather than the fleet -
/// so the share walk is the half of the rule that has to be
/// asserted on, and it is per-target rather than a single number.
/// The per-server ceilings are a slice rather than one number for
/// the same reason: a real config's providers do not all grant the
/// same account size, and what the walk does with the odd one out
/// is a property nothing had ever asserted.
fn seeded_fleet_n(
    spawns: &[usize],
    cap: usize,
    anchor_bps: u64,
) -> (Arc<Shared>, Vec<Arc<ConnTarget>>) {
    // A TYPED anchor, which is what every test written before TODO
    // 275 item 7 assumed and what keeps them all asserting about
    // the first ceiling.
    seeded_fleet_full(spawns, cap, anchor_bps, false)
}

/// [`seeded_fleet_n`] with the line anchor's PROVENANCE said out
/// loud (TODO 275 item 7).
///
/// `measured` becomes `PoolConfig::line_anchor_measured` on every
/// server, which is what `LineCap::new` ALL-folds, and each
/// server's `line_cap_uncapped` is its own `spawns` entry - the
/// grant the second ceiling is bounded by, exactly as
/// `get::fleet::cap_exposed` stamps it for a server the cap may
/// cut.
fn seeded_fleet_full(
    spawns: &[usize],
    cap: usize,
    anchor_bps: u64,
    measured: bool,
) -> (Arc<Shared>, Vec<Arc<ConnTarget>>) {
    // A fixture stamps NO holds ceiling, so TODO 275 item 10's
    // growth gate is inert for every test but the ones about it.
    // That is the point rather than a convenience: the gate reads a
    // PROCESS-WIDE gauge, and a fixture carrying a cap would make
    // every fleet test in this file depend on what an unrelated
    // test left in that gauge.
    seeded_fleet_holds(spawns, cap, anchor_bps, measured, 0)
}

/// [`seeded_fleet_full`] with the consumer's held-span ceiling set,
/// which is what arms TODO 275 item 10's growth gate.
fn seeded_fleet_holds(
    spawns: &[usize],
    cap: usize,
    anchor_bps: u64,
    measured: bool,
    holds_cap: u64,
) -> (Arc<Shared>, Vec<Arc<ConnTarget>>) {
    seeded_fleet_tiered(
        spawns,
        &vec![0; spawns.len()],
        cap,
        anchor_bps,
        measured,
        holds_cap,
    )
}

/// [`seeded_fleet_holds`] with each server's `level` set (GH #103), and
/// every target seeded at [`level_share`] of the cap - what the fleet
/// build hands it. All-zero `levels` is exactly the fixture every test
/// above was written against.
fn seeded_fleet_tiered(
    spawns: &[usize],
    levels: &[u32],
    cap: usize,
    anchor_bps: u64,
    measured: bool,
    holds_cap: u64,
) -> (Arc<Shared>, Vec<Arc<ConnTarget>>) {
    assert_eq!(levels.len(), spawns.len(), "one level per server");
    let targets: Vec<_> = levels
        .iter()
        .map(|&l| ConnTarget::new(level_share(cap, levels, l)))
        .collect();
    let servers: Vec<(ServerConfig, PoolConfig)> = targets
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let spawn = spawns[i];
            (
                ServerConfig {
                    host: format!("s{i}.example"),
                    port: 119,
                    tls: false,
                    username: None,
                    password: None,
                    connections: spawn as u32,
                    pin_connections: false,
                    rcvbuf: None,
                    level: levels[i],
                    group: None,
                    retention_days: 0,
                    block_bytes: None,
                    block_account: false,
                    bind_ip: None,
                    socks5: None,
                    http_proxy: None,
                    enabled: true,
                    warm_pool: false,
                    idle_release_secs: None,
                    idle_keep: None,
                    max_source_ips: None,
                    address_family: Default::default(),
                    tls_hostname: None,
                    warm_reserve: None,
                },
                PoolConfig {
                    connections: spawn,
                    live_target: Some(t.clone()),
                    line_cap_fleet: cap,
                    line_cap_auto: true,
                    // `0` is an anchorless run: a CLI `get`, a
                    // sidecar, a daemon that has never finished a
                    // job. Anything else is the daemon's persisted
                    // `linkpeak.effective`.
                    line_anchor_bps: anchor_bps,
                    line_anchor_measured: measured,
                    line_cap_uncapped: spawn,
                    holds_cap,
                    rate: FIXTURE_RATE.with(|r| r.borrow().clone()),
                    ..PoolConfig::default()
                },
            )
        })
        .collect();
    (
        Shared::new(vec![ArticleReq::fresh("<a@x>")], &servers).0,
        targets,
    )
}

thread_local! {
    /// The speed limiter [`seeded_fleet_tiered`] stamps on every server,
    /// `None` for every test but B011's. Thread-local rather than a
    /// parameter so the fixture's many callers stay as they are; each
    /// test runs on its own thread, so nothing leaks between them.
    static FIXTURE_RATE: std::cell::RefCell<Option<Arc<crate::pool::ratelimit::RateLimit>>> =
        const { std::cell::RefCell::new(None) };
}

/// TODO 277 end to end, and the reason the seed spawns wide: three
/// agreeing ticks of a 10 GbE reading must actually put more
/// sockets on the wire, on a run whose seed saw no line at all.
///
/// The second half is the whole point. A fleet spawned at the
/// number it dials - every shape this pool was built in until 24
/// Aug 2026 - takes the identical three ticks, moves its cap to the
/// ceiling exactly the same way, and changes NOTHING about the
/// targets, because `want` is `min`ed into the spawn count and
/// there is nothing above it to wake.
#[test]
fn a_governor_raise_only_reaches_the_wire_on_a_fleet_spawned_wide() {
    let floor = server_share(LINE_CAP_DEFAULT_FLEET, 2);
    let ceiling = server_share(LINE_CAP_MAX_FLEET, 2);
    for (spawn, want) in [(ceiling, ceiling), (floor, floor)] {
        let (sh, targets) = seeded_fleet(spawn);
        sh.sat.set_peak_bps(1_250_000_000); // 10 Gbit
        assert!(targets.iter().all(|t| t.get() == floor));
        // One tick a second, which is what the CAS inside admits.
        for i in 1..=LINE_CAP_RAISE_TICKS as u64 {
            sh.line_cap_tick(i * LINE_CAP_TICK_MS, false);
        }
        assert!(
            targets.iter().all(|t| t.get() == want),
            "spawned {spawn}: wanted {want}, got {:?}",
            targets.iter().map(|t| t.get()).collect::<Vec<_>>()
        );
    }
    assert_ne!(floor, ceiling, "or the two arms above prove nothing");
}

#[test]
fn off_means_no_cap() {
    assert_eq!(fleet_cap(0), None);
}

#[test]
fn the_default_puts_five_connections_on_each_of_five_providers() {
    let fleet = fleet_cap(LINE_CAP_DEFAULT_FLEET).unwrap();
    assert_eq!(server_share(fleet, 5), 5);
    assert_eq!(server_share(fleet, 1), 25);
    assert_eq!(server_share(fleet, 3), 9);
}

#[test]
fn shares_round_up_and_never_go_below_one() {
    assert_eq!(server_share(50, 5), 10);
    assert_eq!(server_share(125, 5), 25);
    assert_eq!(server_share(50, 3), 17);
    assert_eq!(server_share(2, 5), 1);
    assert_eq!(server_share(50, 0), 50);
}

/// GH #62 / TODO 275 item 1: the reported configuration, as
/// arithmetic. A 1 Gbit line, five servers granting 50 connections
/// each, and providers that carry ~13 Mbit a socket rather than the
/// 150 the curve plans for.
///
/// The curve alone returns its FLOOR at this rate and the governor
/// could never move off it - that is the defect, and the first two
/// assertions are what the reporter saw.
#[test]
fn the_supply_arm_grows_a_fleet_whose_sockets_cannot_fill_the_line() {
    let line = mbit(1_000);
    assert_eq!(
        fleet_for_line(line),
        LINE_CAP_DEFAULT_FLEET,
        "a 1 Gbit line is the curve's floor"
    );
    assert_eq!(
        server_share(LINE_CAP_DEFAULT_FLEET, 5),
        5,
        "which is the reporter's 5 connections a server"
    );
    // 25 sockets at ~13 Mbit each: ~325 Mbit of a 1 Gbit line.
    let now = mbit(325);
    let got = fleet_for_supply(line, now, 25, LINE_CAP_DEFAULT_FLEET, LINE_CAP_MAX_FLEET);
    assert!(
        got > LINE_CAP_DEFAULT_FLEET,
        "the line is a third used and the sockets are under the plan: {got}"
    );
    assert_eq!(got, LINE_CAP_MAX_FLEET, "and it is held at the ceiling");
    // The old rule could not move: same inputs, no rate.
    assert_eq!(
        fleet_step(LINE_CAP_DEFAULT_FLEET, 2, line, 0, 0, LINE_CAP_MAX_FLEET).0,
        LINE_CAP_DEFAULT_FLEET,
        "the curve alone is stuck at the floor, which is the bug"
    );
    assert_eq!(
        fleet_step(LINE_CAP_DEFAULT_FLEET, 2, line, now, 25, LINE_CAP_MAX_FLEET).0,
        LINE_CAP_MAX_FLEET,
        "and the supply arm carries it through the same streak rule"
    );
}

/// The gates, each shown to be the thing that holds. Every case
/// here MUST return the fleet unchanged, and each fails for its own
/// reason - so a gate that stops working shows up as one named
/// assertion rather than as a silently wider rule.
#[test]
fn the_supply_arm_has_no_opinion_outside_its_regime() {
    let line = mbit(1_000);
    let f = LINE_CAP_DEFAULT_FLEET;
    assert_eq!(
        fleet_for_supply(line, mbit(800), 25, f, LINE_CAP_MAX_FLEET),
        f,
        "80% of the line is LINE-bound - the regime the curve measured"
    );
    assert_eq!(
        fleet_for_supply(line, mbit(750), 25, f, LINE_CAP_MAX_FLEET),
        f,
        "the gate is inclusive at exactly LINE_CAP_SUPPLY_PCT"
    );
    assert_eq!(
        fleet_for_supply(mbit(10_000), mbit(4_000), 25, f, LINE_CAP_MAX_FLEET),
        f,
        "160 Mbit a socket is ABOVE the planned carry, so the curve owns this \
         one however little of the line is used - the arm is about sockets \
         that under-deliver, not about headroom on its own"
    );
    assert_eq!(
        fleet_for_supply(0, mbit(100), 25, f, LINE_CAP_MAX_FLEET),
        f,
        "no line reading, no opinion"
    );
    assert_eq!(
        fleet_for_supply(line, 0, 25, f, LINE_CAP_MAX_FLEET),
        f,
        "no rate, no opinion"
    );
    assert_eq!(
        fleet_for_supply(line, mbit(100), 0, f, LINE_CAP_MAX_FLEET),
        f,
        "nothing dialling, no divisor, no opinion"
    );
    assert_eq!(
        fleet_for_supply(line, mbit(100), 25, 0, LINE_CAP_MAX_FLEET),
        0,
        "the rule off stays off"
    );
}

/// The safety properties, which are the reason this arm is allowed
/// to run on a reading it cannot prove is measured rather than
/// typed.
#[test]
fn the_supply_arm_is_monotone_clamped_and_self_limiting() {
    // A wildly wrong (typed) line on a slow pipe reaches the
    // ceiling and stops there - the rung §208 Round A cleared.
    assert_eq!(
        fleet_for_supply(
            mbit(10_000),
            mbit(90),
            25,
            LINE_CAP_DEFAULT_FLEET,
            LINE_CAP_MAX_FLEET
        ),
        LINE_CAP_MAX_FLEET,
        "the worst a wrong reading can do is a measured-free rung"
    );
    // Self-limiting: once the bigger fleet fills the line, the gate
    // shuts and the fleet stops growing.
    let line = mbit(1_000);
    let grown = fleet_for_supply(
        line,
        mbit(325),
        25,
        LINE_CAP_DEFAULT_FLEET,
        LINE_CAP_MAX_FLEET,
    );
    assert_eq!(
        fleet_for_supply(line, mbit(950), grown, grown, LINE_CAP_MAX_FLEET),
        grown,
        "a fleet that now fills its line asks for nothing more"
    );
    // Never falls, whatever it is handed.
    for now in [1, mbit(1), mbit(10), mbit(999)] {
        for dialling in [1, 7, 25, 50, 500] {
            let got = fleet_for_supply(line, now, dialling, LINE_CAP_MAX_FLEET, LINE_CAP_MAX_FLEET);
            assert!(
                got >= LINE_CAP_MAX_FLEET,
                "fell from the ceiling at now={now} dialling={dialling}: {got}"
            );
            assert!(got <= LINE_CAP_MAX_FLEET, "left the window: {got}");
        }
    }
}

/// The divisor is the DIALLING count and not the cap, which is the
/// one input a reader is most likely to wire wrong: TODO 277's seed
/// spawns a surplus and parks it, so dividing by the spawned or
/// capped number under-reads the carry and over-asks.
#[test]
fn the_supply_arm_divides_by_what_is_dialling_not_by_the_cap() {
    let line = mbit(1_000);
    // 10 sockets holding 300 Mbit is 30 Mbit each - under the plan,
    // so it grows.
    assert!(fleet_for_supply(line, mbit(300), 10, 25, LINE_CAP_MAX_FLEET) > 25);
    // The SAME rate carried by 1 socket is 300 Mbit - at twice the
    // plan, so the curve owns it and this arm stands down.
    assert_eq!(
        fleet_for_supply(line, mbit(300), 1, 25, LINE_CAP_MAX_FLEET),
        25,
        "a socket above the planned carry is not this arm's business"
    );
}

/// Drive the fleet gauge at a constant `bps` and run the
/// governor's once-a-second tick over `secs` seconds of synthetic
/// clock, from a cold pool. Returns the clock it stopped at.
///
/// It samples every 10 ms because the EWMA's warm-up correction is
/// EXACT for a constant input - `val(t)` is `steady x fill` and
/// `corrected_rate` divides by exactly that `fill` - so the reading
/// is the imposed rate from the FIRST tick rather than after a
/// warm-up. That is what makes these deterministic instead of
/// timing-dependent, and it is why the carry can be asserted to
/// within a percent below rather than to an order of magnitude.
fn feed_and_tick(sh: &Arc<Shared>, secs: u64, bps: u64, tail: bool) -> u64 {
    feed_and_tick_from(sh, 0, secs, bps, tail)
}

/// [`feed_and_tick`] CONTINUING from a clock this fleet has already
/// seen, returning the new one.
///
/// A second `feed_and_tick` on the same pool does almost nothing
/// and does it silently: it restarts at zero, so the governor's own
/// interval guard (`now - lc.at < LINE_CAP_TICK_MS`) drops every
/// tick in it and the saturation window is fed timestamps behind
/// the ones it holds. Any test that wants a SECOND stretch of run -
/// a condition that lifts, a latch that does not - has to move the
/// clock forward instead. `from` is left a multiple of
/// [`LINE_CAP_TICK_MS`] by every caller, so the tick alignment
/// carries across the join.
fn feed_and_tick_from(sh: &Arc<Shared>, from: u64, secs: u64, bps: u64, tail: bool) -> u64 {
    let step = 10u64;
    let per = bps * step / 1000;
    let mut now = from;
    let end = from + secs * 1000;
    while now < end {
        now += step;
        sh.sat.note_bytes(now, per, tail);
        if now.is_multiple_of(LINE_CAP_TICK_MS) {
            sh.line_cap_tick(now, tail);
        }
    }
    now
}

/// GH #62 / TODO 275 item 1: the supply arm sizes off the carry it
/// MEASURES, and this pins the number rather than the direction.
///
/// Every other test of this arm asserts that the fleet GREW, and a
/// version that grew it for the wrong reason passes all of them -
/// most of them land on [`LINE_CAP_MAX_FLEET`], where the clamp
/// hides whatever arithmetic produced it. So the case here is
/// deliberately INTERIOR: a 1 Gbit line whose sockets carry 3.624
/// MB/s each wants 35 sockets, which is neither the floor nor the
/// ceiling, so the exact answer is visible.
///
/// That is also the sharpest available check of the DIVISOR, which
/// is the input a reader is most likely to wire wrong (TODO 277's
/// seed spawns a surplus and parks it). The same fleet rate divided
/// by the SPAWNED 50 rather than the DIALLING 25 halves the carry,
/// doubles the ask and lands on the ceiling - so at an interior
/// answer the two are separable, where at the ceiling they are not.
#[test]
fn the_supply_arm_sizes_off_the_carry_it_measures() {
    let line = mbit(1_000);
    let dialling = 25;
    let carry = 3_624_000u64; // ~29 Mbit a socket
    let now = carry * dialling as u64;
    // The imposed carry, as arithmetic: what the line needs at it,
    // rounded up to a rung and clamped into the curve's window.
    let want = line.div_ceil(carry) as usize;
    assert_eq!(want, 35, "the case is only interesting off the clamps");
    assert_eq!(
        fleet_for_supply(
            line,
            now,
            dialling,
            LINE_CAP_DEFAULT_FLEET,
            LINE_CAP_MAX_FLEET
        ),
        35,
        "the arm must return the carry's own answer, not merely a bigger one"
    );
    // Wired to the spawned count instead, the same rate reads as
    // half the carry and runs into the ceiling.
    assert_eq!(
        fleet_for_supply(line, now, 50, LINE_CAP_DEFAULT_FLEET, LINE_CAP_MAX_FLEET),
        LINE_CAP_MAX_FLEET,
        "or this case does not separate the divisor from the clamp"
    );
    // And across the band, the answer is exactly the rounded-up
    // rung of `line / carry` wherever that lands inside the window.
    for c in [3_000_000u64, 4_000_000, 5_000_000, 6_000_000, 8_000_000] {
        let n = c * dialling as u64;
        if n.saturating_mul(100) >= line.saturating_mul(LINE_CAP_SUPPLY_PCT) {
            continue; // line-bound: the arm has no opinion there
        }
        let ideal = line.div_ceil(c) as usize;
        let expect = ideal
            .div_ceil(LINE_CAP_RUNG)
            .saturating_mul(LINE_CAP_RUNG)
            .clamp(LINE_CAP_DEFAULT_FLEET, LINE_CAP_MAX_FLEET);
        assert_eq!(
            fleet_for_supply(
                line,
                n,
                dialling,
                LINE_CAP_DEFAULT_FLEET,
                LINE_CAP_MAX_FLEET
            ),
            expect,
            "carry {c} B/s a socket wants {ideal} sockets"
        );
    }
}

/// GH #62 end to end through the real tick, in the reporter's own
/// shape: FIVE servers, a 1 Gbit anchor, and sockets carrying far
/// under the plan.
///
/// Three things are asserted that nothing else asserts. The GAUGE
/// reads back the carry the fixture imposed, so the arm is sizing
/// off a measurement and not off an artefact of the fold. The
/// DIVISOR is the dialling count: 50 workers are live and 25 of
/// them parked, which is exactly the seed's shape, and dividing by
/// the live count instead would land on the ceiling rather than on
/// the interior rung this asserts. And the SHARE WALK hands every
/// one of the five targets its new share - the reporter's visible
/// number is `server_share`, not the fleet, so 25 -> 35 is 5 -> 7
/// connections a server.
#[test]
fn the_governor_measures_the_carry_across_a_five_server_fleet() {
    let line = mbit(1_000);
    let per_server_ceiling = server_share(LINE_CAP_MAX_FLEET, 5);
    let (sh, targets) = seeded_fleet_n(&[per_server_ceiling; 5], LINE_CAP_DEFAULT_FLEET, line);
    assert!(
        targets.iter().all(|t| t.get() == 5),
        "the reporter's seed is 5 connections on each of 5 servers"
    );
    // The seed's own shape: the ceiling's share spawned, the
    // curve's share admitted, the rest parked.
    sh.workers_live
        .store(per_server_ceiling * 5, Ordering::Release);
    sh.parked_total.store(
        per_server_ceiling * 5 - LINE_CAP_DEFAULT_FLEET,
        Ordering::Release,
    );
    assert_eq!(sh.workers_dialling(), LINE_CAP_DEFAULT_FLEET);
    // 25 sockets at 3.624 MB/s each - ~29 Mbit, the long-haul
    // regime - is 72% of a gigabit, under the supply gate.
    let carry = 3_624_000u64;
    let at = feed_and_tick(&sh, 8, carry * LINE_CAP_DEFAULT_FLEET as u64, false);
    // The measurement itself, before anything derived from it.
    let read = sh.sat.now_rate(at).expect("the gauge never trained");
    let measured = read / sh.workers_dialling() as f64;
    assert!(
        (measured - carry as f64).abs() / carry as f64 <= 0.01,
        "the gauge read {measured:.0} B/s a socket against an imposed {carry}"
    );
    assert!(
        targets.iter().all(|t| t.get() == 7),
        "every server should hold its share of 35: {:?}",
        targets.iter().map(|t| t.get()).collect::<Vec<_>>()
    );
    assert_eq!(server_share(35, 5), 7);
}

/// TODO 275 item 7, acceptance (a): an install whose line reading
/// is TYPED, or absent, tops out exactly where it always did.
///
/// This is the half of item 7 that is a promise about EVERY
/// install rather than about the regime the ladders measured, and
/// it is what makes the second ceiling safe at all
/// (`supply_ceiling`'s doc has the argument): the typed 10 Gbps on
/// a 100 Mbit line holds the supply gate open for ever, so the only
/// thing between it and §208's measured-bad far end is where this
/// clamp lands.
///
/// The grants swept here go far past the second ceiling on purpose.
/// A fleet's ACCOUNT allowance says nothing about whether its line
/// reading is worth believing, and a rule that read the two
/// together would let a big account buy provenance.
#[test]
fn a_typed_or_absent_anchor_tops_out_where_it_always_did() {
    for grant in [0, 1, 25, 50, 77, 100, 500, usize::MAX] {
        assert_eq!(
            supply_ceiling(false, grant),
            LINE_CAP_MAX_FLEET,
            "a typed anchor with a grant of {grant} moved the ceiling"
        );
    }
    // And through the arm itself, in the shape that most nearly
    // reaches for the second ceiling: a wildly over-stated line, a
    // carry far under the plan, and every tick agreeing for long
    // enough that the hysteresis is not what is holding it.
    let ceiling = supply_ceiling(false, 500);
    let mut st = (LINE_CAP_DEFAULT_FLEET, 0);
    for _ in 0..(LINE_CAP_RAISE_TICKS * 10) {
        st = fleet_step(st.0, st.1, mbit(10_000), mbit(90), 25, ceiling);
        assert!(
            st.0 <= LINE_CAP_MAX_FLEET,
            "a typed anchor reached {} sockets",
            st.0
        );
    }
    assert_eq!(st.0, LINE_CAP_MAX_FLEET, "and it still reaches the first");
}

/// TODO 275 item 7, acceptance (b): a MEASURED anchor may walk past
/// the first ceiling, and never past the account's own grant.
///
/// The grant is the operative bound and the constant is the
/// backstop, which is the whole shape of the decision taken on
/// 2 Sep 2026: `conntune::line_cap_spawn_slots` already held the
/// fleet to what each account sells, so the second ceiling needed
/// no new number to be safe - only one to bound the band above the
/// grant, where nothing has been measured on any route.
#[test]
fn a_measured_anchor_may_walk_up_to_the_account_grant() {
    // Never below the first ceiling, whatever the grant says. A
    // small account is already held by its own share walk, and a
    // ceiling that dipped under 50 would take sockets off an
    // install that had them before this existed.
    for grant in [0, 1, 25, 49, 50] {
        assert_eq!(
            supply_ceiling(true, grant),
            LINE_CAP_MAX_FLEET,
            "a grant of {grant} lowered the ceiling"
        );
    }
    // Between the two it IS the grant: the fleet can never ask a
    // provider for more than it sells.
    for grant in [51, 60, 77, 99] {
        assert_eq!(supply_ceiling(true, grant), grant, "grant {grant}");
    }
    // And above it the constant is what bounds the unmeasured band.
    for grant in [100, 250, 500, usize::MAX] {
        assert_eq!(
            supply_ceiling(true, grant),
            LINE_CAP_SUPPLY_MAX_FLEET,
            "grant {grant} walked past the measured band"
        );
    }
    // Monotone in the grant, so no account size is a cliff.
    let mut last = 0;
    for grant in 0..=200 {
        let got = supply_ceiling(true, grant);
        assert!(got >= last, "ceiling fell at grant {grant}");
        last = got;
    }
}

/// The same, through the governor's own step: the second ceiling
/// changes WHERE the walk stops and nothing about HOW it walks.
///
/// Every property the first ceiling had is asserted again here
/// rather than assumed, because the ceiling is the one argument
/// `fleet_step` gained and an arm that reached it by any other
/// route would pass a test that only looked at the destination: a
/// raise still needs `LINE_CAP_RAISE_TICKS` consecutive ticks, the
/// fleet still never falls, and a tick with no supply reading
/// (`now_bps == 0`) still leaves the curve to answer alone - which
/// on this line is the floor.
#[test]
fn the_second_ceiling_moves_the_destination_and_not_the_walk() {
    let line = mbit(1_000);
    // 25 sockets at 10 Mbps each - the carry the 27 Aug ladder
    // MEASURED against a cold provider, flat across a 4x fleet
    // range - which is 25% of a gigabit and implies 100 sockets.
    let now = COLD_CARRY_BPS * LINE_CAP_DEFAULT_FLEET as u64;
    let ceiling = supply_ceiling(true, 100);
    assert_eq!(ceiling, LINE_CAP_SUPPLY_MAX_FLEET);

    // A raise still costs a full agreement streak, at every rung.
    let mut st = (LINE_CAP_DEFAULT_FLEET, 0);
    let mut raises = 0;
    for _ in 0..(LINE_CAP_RAISE_TICKS * 12) {
        let before = st.0;
        st = fleet_step(st.0, st.1, line, now, LINE_CAP_DEFAULT_FLEET, ceiling);
        if st.0 > before {
            raises += 1;
            assert_eq!(st.1, 0, "a raise clears the count");
        }
    }
    assert!(raises >= 1, "the fleet never moved at all");
    assert!(
        st.0 > LINE_CAP_MAX_FLEET,
        "a measured anchor stopped at the first ceiling: {}",
        st.0
    );
    assert!(st.0 <= ceiling, "it left the window: {}", st.0);

    // It never falls, and a tick carrying no supply reading is the
    // curve alone - which at 1 Gbit is the floor, so the fleet
    // simply stays where it is.
    let held = st.0;
    for r in [0, mbit(10), mbit(999)] {
        st = fleet_step(st.0, st.1, line, r, LINE_CAP_DEFAULT_FLEET, ceiling);
        assert!(st.0 >= held, "a {r} B/s reading shrank the fleet");
    }
}

/// TODO 275 item 7 end to end through the real tick, and the pair
/// that says the provenance is what does it: two fleets identical
/// in every number - same line, same carry, same grant, same seed -
/// and only the anchor's PROVENANCE different.
///
/// That is the configuration `a_typed_anchor_and_a_measured_one_are_distinguishable_in_the_pool`
/// pinned as merely VISIBLE on 28 Aug 2026, with a note saying that
/// the edit which made a rule read it is where the measurement has
/// to be. This is that edit, and the measurement is in
/// `LINE_CAP_SUPPLY_MAX_FLEET`'s own doc: three published rounds,
/// two routes, carry flat to 100 sockets.
#[test]
fn only_a_measured_anchor_puts_the_extra_sockets_on_the_wire() {
    let line = mbit(1_000);
    // Grant each of the five servers 20, so the fleet's own
    // allowance is 100 - the second ceiling - and the share walk
    // has somewhere to go.
    let per_server = 20usize;
    let mut reached = Vec::new();
    for measured in [false, true] {
        let (sh, targets) =
            seeded_fleet_full(&[per_server; 5], LINE_CAP_DEFAULT_FLEET, line, measured);
        // The seed's own shape: the headroom's share spawned, the
        // curve's share admitted, the rest parked.
        sh.workers_live.store(per_server * 5, Ordering::Release);
        sh.parked_total
            .store(per_server * 5 - LINE_CAP_DEFAULT_FLEET, Ordering::Release);
        assert_eq!(sh.workers_dialling(), LINE_CAP_DEFAULT_FLEET);
        // The ladder's own measured cold carry: 10 Mbps a socket,
        // so this line wants 100 of them and the gate is open the
        // whole way.
        let carry = COLD_CARRY_BPS;
        feed_and_tick(&sh, 30, carry * LINE_CAP_DEFAULT_FLEET as u64, false);
        let cap = sh.line_cap.cur.load(Ordering::Relaxed);
        let widest = targets.iter().map(|t| t.get()).max().unwrap_or(0);
        assert_eq!(
            widest,
            server_share(cap, 5).min(per_server),
            "every target should hold its share of {cap} (measured {measured})"
        );
        reached.push(cap);
    }
    assert_eq!(
        reached[0], LINE_CAP_MAX_FLEET,
        "a typed anchor must stop at the first ceiling"
    );
    assert!(
        reached[1] > reached[0],
        "a measured anchor bought nothing: {} against {}",
        reached[1],
        reached[0]
    );
    assert!(
        reached[1] <= LINE_CAP_SUPPLY_MAX_FLEET,
        "and it left the measured band: {}",
        reached[1]
    );
}

/// TODO 275 item 10: the ledger question, on its own and with no
/// pool in the way.
///
/// A cap of 0 is NO CLAIM and must read as "yes". That is the arm
/// most likely to be got wrong by a later edit, because a missing
/// number and a full ledger are both falsy-looking and only one of
/// them is a constraint - a fixture, a rig, or any caller that
/// stamped no budget would otherwise have its fleet gated by a
/// ceiling nobody set.
#[test]
fn a_ledger_with_no_ceiling_constrains_nothing() {
    for bytes in [0, 1, 1 << 30, u64::MAX] {
        assert!(
            holds_allow_growth(bytes, 0),
            "a cap of 0 gated growth at {bytes} bytes"
        );
    }
    let cap = 1_000_000_000u64;
    assert!(holds_allow_growth(0, cap), "an empty ledger");
    assert!(
        holds_allow_growth(cap / 4, cap),
        "the quarter measured healthy"
    );
    assert!(
        holds_allow_growth(cap * LINE_CAP_HOLDS_PCT / 100 - 1, cap),
        "one byte under the bar"
    );
    assert!(
        !holds_allow_growth(cap * LINE_CAP_HOLDS_PCT / 100, cap),
        "the bar itself is inclusive, like the supply gate"
    );
    assert!(!holds_allow_growth(cap, cap), "the ledger measured pinned");
    // Neither side may overflow into the wrong answer.
    assert!(!holds_allow_growth(u64::MAX, cap));
    assert!(holds_allow_growth(0, u64::MAX));
}

/// TODO 275 item 10 through the real tick, as a control pair: the
/// SAME fleet, the same line, the same carry, and only the
/// consumer's ledger different.
///
/// This is the defect the 2 Sep 2026 round found in item 7 as
/// shipped. The fleet buys a reorder window, a cold route fills it,
/// and past the ledger's cap the sequential consumer head-of-line
/// blocks - 3.31x longer per GB at 100 sockets than at 50. The arm
/// could not see it, and worse, it feeds itself: a blocked consumer
/// drops the achieved rate, which makes the LINE look even more
/// under-used, which is the arm's own signal to ask for more
/// sockets.
///
/// It holds the gauge lock because the ledger is a PROCESS-wide
/// atomic, and it puts back exactly what it added rather than
/// resetting, so a test running beside it in the same process keeps
/// whatever it was counting.
#[test]
fn a_full_holds_ledger_stops_the_fleet_at_the_first_ceiling() {
    let _guard = crate::memgauge::one_gauge_test_at_a_time();
    let line = mbit(1_000);
    let per_server = 20usize;
    let holds_cap = 1_000_000_000u64;
    let carry = COLD_CARRY_BPS;
    let mut reached = Vec::new();
    // Full first, then empty: the second arm is the control and it
    // must reach the second ceiling, or the first proves nothing.
    for full in [true, false] {
        let charged = match full {
            true => holds_cap,
            false => 0,
        };
        crate::memgauge::add(crate::memgauge::Sub::Holds, charged);
        let (sh, _t) = seeded_fleet_holds(
            &[per_server; 5],
            LINE_CAP_DEFAULT_FLEET,
            line,
            true,
            holds_cap,
        );
        sh.workers_live.store(per_server * 5, Ordering::Release);
        sh.parked_total
            .store(per_server * 5 - LINE_CAP_DEFAULT_FLEET, Ordering::Release);
        feed_and_tick(&sh, 30, carry * LINE_CAP_DEFAULT_FLEET as u64, false);
        reached.push(sh.line_cap.cur.load(Ordering::Relaxed));
        crate::memgauge::sub(crate::memgauge::Sub::Holds, charged);
    }
    assert_eq!(
        reached[0], LINE_CAP_MAX_FLEET,
        "a fleet whose consumer is already blocked climbed to {}",
        reached[0]
    );
    assert!(
        reached[1] > LINE_CAP_MAX_FLEET,
        "the control never reached the second ceiling, so this test proves nothing: {}",
        reached[1]
    );
}

/// The gate must NOT fire below the first ceiling, which is the
/// constraint that keeps it away from every TODO 208 round.
///
/// Those rounds measured the 25-to-50 window on lines this rule
/// still governs, and a consumer-pressure gate reaching into it
/// would change what they measured for every install, including
/// every one that never goes near the second ceiling.
#[test]
fn a_full_holds_ledger_still_lets_a_fleet_reach_the_first_ceiling() {
    let _guard = crate::memgauge::one_gauge_test_at_a_time();
    let holds_cap = 1_000_000_000u64;
    crate::memgauge::add(crate::memgauge::Sub::Holds, holds_cap);
    let (sh, targets) = seeded_fleet_holds(
        &[20; 5],
        LINE_CAP_DEFAULT_FLEET,
        mbit(1_000),
        true,
        holds_cap,
    );
    sh.workers_live.store(100, Ordering::Release);
    sh.parked_total
        .store(100 - LINE_CAP_DEFAULT_FLEET, Ordering::Release);
    feed_and_tick(
        &sh,
        30,
        COLD_CARRY_BPS * LINE_CAP_DEFAULT_FLEET as u64,
        false,
    );
    let cap = sh.line_cap.cur.load(Ordering::Relaxed);
    crate::memgauge::sub(crate::memgauge::Sub::Holds, holds_cap);
    assert_eq!(
        cap, LINE_CAP_MAX_FLEET,
        "the fleet must still climb to the first ceiling under a full ledger"
    );
    assert!(
        targets.iter().all(|t| t.get() == server_share(cap, 5)),
        "and the share walk must have handed it out: {:?}",
        targets.iter().map(|t| t.get()).collect::<Vec<_>>()
    );
}

/// The gate stops GROWTH and never takes sockets back.
///
/// The cap may not fall within a run - a reading is an achieved
/// rate and so a lower bound on the line, which is evidence for
/// growing and none at all for shrinking - and a ceiling that could
/// shrink a fleet would let a ledger crossing its bar oscillate the
/// whole fleet for the rest of the job. So a fleet already past the
/// first ceiling when the ledger fills STAYS there.
#[test]
fn a_ledger_that_fills_after_the_fleet_grew_takes_nothing_back() {
    let _guard = crate::memgauge::one_gauge_test_at_a_time();
    let holds_cap = 1_000_000_000u64;
    let (sh, _t) = seeded_fleet_holds(
        &[20; 5],
        LINE_CAP_DEFAULT_FLEET,
        mbit(1_000),
        true,
        holds_cap,
    );
    sh.workers_live.store(100, Ordering::Release);
    sh.parked_total
        .store(100 - LINE_CAP_DEFAULT_FLEET, Ordering::Release);
    // Grow with the ledger empty.
    let at = feed_and_tick(
        &sh,
        30,
        COLD_CARRY_BPS * LINE_CAP_DEFAULT_FLEET as u64,
        false,
    );
    let grown = sh.line_cap.cur.load(Ordering::Relaxed);
    assert!(grown > LINE_CAP_MAX_FLEET, "the fleet never grew: {grown}");
    // Now fill it and keep ticking.
    crate::memgauge::add(crate::memgauge::Sub::Holds, holds_cap);
    for _ in 0..LINE_CAP_RAISE_TICKS * 4 {
        sh.line_cap.at.store(0, Ordering::Relaxed);
        sh.line_cap_tick(at + 1_000, false);
    }
    let after = sh.line_cap.cur.load(Ordering::Relaxed);
    crate::memgauge::sub(crate::memgauge::Sub::Holds, holds_cap);
    assert_eq!(after, grown, "a full ledger shrank the fleet from {grown}");
}

/// TODO 275 item 7, acceptance (c): a provider that REFUSES for
/// capacity takes the second ceiling back off the table.
///
/// The walk-back is a stand-down and NOT a shrink, which is the one
/// thing to read before changing it. The cap never falls within a
/// run - a reading is a lower bound on the line, so it is evidence
/// for growing and none at all for shrinking - and a ceiling that
/// could shrink a fleet would let one refusal from one server
/// oscillate the whole fleet for the rest of the job. What this
/// buys is that a fleet cannot keep climbing into an account that
/// has already said no; the surplus workers that meet the refusal
/// are parked by `park_or_probe`, which is the machinery that
/// shipped and is untouched here.
#[test]
fn a_capacity_refusal_stands_the_second_ceiling_down() {
    let line = mbit(1_000);
    let per_server = 20usize;
    let (sh, _targets) = seeded_fleet_full(&[per_server; 5], LINE_CAP_DEFAULT_FLEET, line, true);
    sh.workers_live.store(per_server * 5, Ordering::Release);
    sh.parked_total
        .store(per_server * 5 - LINE_CAP_DEFAULT_FLEET, Ordering::Release);
    // ONE server of five, in the provider's own words. The ceiling
    // is a whole-fleet budget, so one refusing account is enough:
    // the arm cannot aim its extra sockets at the four that are
    // not refusing.
    sh.auth[3].note(
        crate::nntp::AuthRefusal::Capacity,
        "481 exceeded maximum number of connections per user",
    );
    assert!(sh.auth[3].capacity_refused());
    let carry = COLD_CARRY_BPS;
    feed_and_tick(&sh, 30, carry * LINE_CAP_DEFAULT_FLEET as u64, false);
    let cap = sh.line_cap.cur.load(Ordering::Relaxed);
    assert_eq!(
        cap, LINE_CAP_MAX_FLEET,
        "a refused fleet climbed past the first ceiling to {cap}"
    );
    // And it is the REFUSAL doing it: the identical fleet without
    // one is the control, and it walks past.
    let (ok, _t) = seeded_fleet_full(&[per_server; 5], LINE_CAP_DEFAULT_FLEET, line, true);
    ok.workers_live.store(per_server * 5, Ordering::Release);
    ok.parked_total
        .store(per_server * 5 - LINE_CAP_DEFAULT_FLEET, Ordering::Release);
    feed_and_tick(&ok, 30, carry * LINE_CAP_DEFAULT_FLEET as u64, false);
    assert!(
        ok.line_cap.cur.load(Ordering::Relaxed) > LINE_CAP_MAX_FLEET,
        "the control never reached the second ceiling, so the test proves nothing"
    );
}

/// TODO 275 item 7, the residue handoff's OWED 4: the stand-down
/// this arm applies REACHES A SURFACE.
///
/// `LiveStats::line_cap_ceiling` was seeded at fleet build and
/// never written again, which was right for one day and wrong from
/// the moment this arm made the ceiling a per-tick quantity. On the
/// install the second ceiling was built for - a measured anchor
/// over an account granting more than the first ceiling - the gauge
/// went on reading the grant while the governor was pinned at
/// `LINE_CAP_MAX_FLEET` for the rest of the run, and
/// `whyslow::fleet_bound` reads exactly that gauge to decide
/// whether a cap can still fix itself. So the one thing pinning the
/// fleet was the one thing the "why is this slow?" panel could not
/// say.
///
/// The cap DOES NOT MOVE in either arm here and that is deliberate:
/// the failure being repaired is a stand-down that PREVENTS a
/// raise, so a test that waited for a move would be waiting for the
/// thing this case does not have.
///
/// The control is the identical fleet with no refusal, which is
/// what says the refusal and not the seeding did it.
#[test]
fn the_tick_publishes_the_stand_down_it_applied() {
    let line = mbit(1_000);
    let grant = LINE_CAP_SUPPLY_MAX_FLEET;
    // The fixture's own guard: without a grant past the first
    // ceiling there is no second ceiling to stand down from, and
    // both arms below would read 50 whatever the code did.
    assert_eq!(
        supply_ceiling(true, grant),
        grant,
        "a measured anchor must reach past the first ceiling here"
    );
    assert!(grant > LINE_CAP_MAX_FLEET);
    let (sh, _t, live) = seeded_fleet_live_full(LINE_CAP_DEFAULT_FLEET, line, grant, 0, true);
    assert_eq!(
        live.line_cap_ceiling.load(Ordering::Relaxed),
        grant,
        "the fleet was built with the whole grant available to it"
    );
    assert!(
        !live.line_cap_refused.load(Ordering::Relaxed),
        "nothing has refused anything yet"
    );
    // One server of two, in the provider's own words. The arm is
    // fleet-wide because the cap is, so the gauge is too.
    sh.auth[1].note(
        crate::nntp::AuthRefusal::Capacity,
        "481 max simultaneous IP addresses reached",
    );
    let carry = COLD_CARRY_BPS * LINE_CAP_DEFAULT_FLEET as u64;
    let at = feed_and_tick(&sh, 5, carry, false);
    assert_eq!(
        live.line_cap_ceiling.load(Ordering::Relaxed),
        LINE_CAP_MAX_FLEET,
        "the gauge went on offering a ceiling the governor had taken away"
    );
    assert!(
        live.line_cap_refused.load(Ordering::Relaxed),
        "the number alone cannot say a refusal is why it fell"
    );
    // And it LATCHES with the arm it mirrors: five more seconds of
    // an account serving normally do not put the ceiling back,
    // because the question the arm asks is whether this account has
    // said no AT ANY POINT.
    feed_and_tick_from(&sh, at, 5, carry, false);
    assert_eq!(
        live.line_cap_ceiling.load(Ordering::Relaxed),
        LINE_CAP_MAX_FLEET,
        "a run the account went back to serving got its second ceiling back"
    );
    assert!(live.line_cap_refused.load(Ordering::Relaxed));
    // The control: the same fleet, the same ticks, no refusal.
    let (ok, _t2, live2) = seeded_fleet_live_full(LINE_CAP_DEFAULT_FLEET, line, grant, 0, true);
    feed_and_tick(
        &ok,
        5,
        COLD_CARRY_BPS * LINE_CAP_DEFAULT_FLEET as u64,
        false,
    );
    assert_eq!(
        live2.line_cap_ceiling.load(Ordering::Relaxed),
        grant,
        "the control lost its ceiling with nothing refusing it"
    );
    assert!(!live2.line_cap_refused.load(Ordering::Relaxed));
}

/// The refusal receipt is published on a TYPED cap too, where there
/// is no ceiling for the refusal to take away.
///
/// The governor does not run on a typed cap, so nothing lowers a
/// ceiling and `line_cap_ceiling` keeps the number it was seeded
/// with. But `whyslow::fleet_bound` convicts a typed cap on evidence
/// that never asks about a ceiling at all - a typed cap never grows,
/// so it binds at whatever number it holds - and the panel then
/// offers to raise the connection budget. That offer is the one this
/// receipt exists to withhold, and it is made here as readily as in
/// the automatic regime.
#[test]
fn a_typed_cap_publishes_the_refusal_even_though_no_ceiling_moved() {
    let line = mbit(1_000);
    let grant = LINE_CAP_SUPPLY_MAX_FLEET;
    let (sh, _t, live) = seeded_fleet_live_full(LINE_CAP_DEFAULT_FLEET, line, grant, 0, false);
    let seeded = live.line_cap_ceiling.load(Ordering::Relaxed);
    sh.auth[0].note(
        crate::nntp::AuthRefusal::Capacity,
        "481 exceeded maximum number of connections per user",
    );
    feed_and_tick(
        &sh,
        5,
        COLD_CARRY_BPS * LINE_CAP_DEFAULT_FLEET as u64,
        false,
    );
    assert!(
        live.line_cap_refused.load(Ordering::Relaxed),
        "a typed cap met a refusal and published nothing a surface could read"
    );
    assert_eq!(
        live.line_cap_ceiling.load(Ordering::Relaxed),
        seeded,
        "a typed cap has no ceiling arm, so nothing may move the ceiling gauge"
    );
    assert_eq!(
        sh.line_cap.cur.load(Ordering::Relaxed),
        LINE_CAP_DEFAULT_FLEET,
        "the governor ran on a typed cap, so this fixture is not the regime it claims"
    );
}

/// The DESIGN CALL at the centre of OWED 4, made testable: the
/// gauge carries the LATCHED half of the ceiling and not the
/// passing one.
///
/// Two arms lower the tick's ceiling and they are not the same kind
/// of fact. A capacity refusal is a durable statement about an
/// account and never cleared; item 10's held-span gate is a
/// condition that passes, and its own comment says the ceiling
/// comes back when the ledger drains. `fleet_bound` reads this
/// gauge to ask whether a cap can still fix itself, so a gauge that
/// simply mirrored the tick's ceiling would flap with the holds arm
/// and convict a cap that really is three ticks from raising
/// itself - which is the defect OWED 4 repairs, wearing the other
/// hat.
///
/// So: a full ledger holds the GOVERNOR at the first ceiling, and
/// leaves the gauge alone. Both halves are asserted, because a
/// gauge that stayed put on a fleet whose governor was never gated
/// would prove nothing.
#[test]
fn a_full_holds_ledger_gates_the_governor_and_not_the_gauge() {
    let _guard = crate::memgauge::one_gauge_test_at_a_time();
    let line = mbit(1_000);
    let grant = LINE_CAP_SUPPLY_MAX_FLEET;
    let holds_cap = 1_000_000_000u64;
    let (sh, _t, live) =
        seeded_fleet_live_full(LINE_CAP_DEFAULT_FLEET, line, grant, holds_cap, true);
    // Wide enough that a raise has somewhere to land, so a cap that
    // stops at the first ceiling stopped because it was gated.
    sh.workers_live.store(grant, Ordering::Release);
    sh.parked_total
        .store(grant - LINE_CAP_DEFAULT_FLEET, Ordering::Release);
    crate::memgauge::add(crate::memgauge::Sub::Holds, holds_cap);
    let carry = COLD_CARRY_BPS * LINE_CAP_DEFAULT_FLEET as u64;
    let at = feed_and_tick(&sh, 30, carry, false);
    let gated = sh.line_cap.cur.load(Ordering::Relaxed);
    let ceiling = live.line_cap_ceiling.load(Ordering::Relaxed);
    let refused = live.line_cap_refused.load(Ordering::Relaxed);
    crate::memgauge::sub(crate::memgauge::Sub::Holds, holds_cap);
    assert_eq!(
        gated, LINE_CAP_MAX_FLEET,
        "the governor was not gated by the ledger, so the gauge half proves nothing"
    );
    assert_eq!(
        ceiling, grant,
        "a passing condition took the durable ceiling off the gauge"
    );
    assert!(
        !refused,
        "a full ledger is not an account refusing anything"
    );
    // Drained - the `sub` above - the governor walks past the first
    // ceiling again, which is the property that makes this cap one
    // that CAN fix itself and so the one a verdict must not
    // convict. The clock CONTINUES: a second run from zero would be
    // dropped by the governor's own interval guard and would read
    // as a gate that never lifted.
    feed_and_tick_from(&sh, at, 30, carry, false);
    assert!(
        sh.line_cap.cur.load(Ordering::Relaxed) > LINE_CAP_MAX_FLEET,
        "the ledger drained and the fleet stayed put, so it was never the ledger"
    );
}

/// TODO 275 item 1 part 2, the other end of the same tick: the
/// carry the arm just sized off is PUBLISHED, so the daemon can
/// persist it and the next job can seed from it. Until it is on
/// `LiveStats` it dies with the pool, which is the whole defect.
///
/// Three properties, and each is a way the memory could be wrong
/// rather than merely absent. It is the SAME number the arm sized
/// off - a carry taken anywhere else would let the seed and the
/// governor disagree about one link. It is the MAXIMUM over the
/// run, which is the conservative direction because a high carry
/// asks for FEWER sockets. And a queue-dry tail publishes nothing,
/// for the reason the F6 guard exists: a short queue is not a slow
/// socket, and banking a tail's sag would seed the NEXT job at the
/// ceiling on the strength of this one's last few articles.
#[test]
fn the_tick_publishes_the_carry_it_measured() {
    let line = mbit(1_000);
    let (sh, _targets, live) = seeded_fleet_live(LINE_CAP_DEFAULT_FLEET, line);
    sh.workers_live.store(LINE_CAP_MAX_FLEET, Ordering::Release);
    sh.parked_total.store(
        LINE_CAP_MAX_FLEET - LINE_CAP_DEFAULT_FLEET,
        Ordering::Release,
    );
    assert_eq!(sh.workers_dialling(), LINE_CAP_DEFAULT_FLEET);
    assert_eq!(
        live.line_carry_bps.load(Ordering::Relaxed),
        0,
        "nothing measured is nothing published"
    );
    let carry = 3_624_000u64;
    feed_and_tick(&sh, 8, carry * LINE_CAP_DEFAULT_FLEET as u64, false);
    let banked = live.line_carry_bps.load(Ordering::Relaxed);
    // 2% and not the 1% the five-server test above holds the gauge
    // to: this is the same windowed reading through one more
    // rounding (an integer divide by the dialling count), so the
    // slack is the arithmetic and not a weaker claim about it.
    assert!(
        (banked as f64 - carry as f64).abs() / carry as f64 <= 0.02,
        "published {banked} B/s a socket against an imposed {carry}"
    );
    // A slower stretch does not un-teach it: the run's summary is
    // its best, exactly as `linkpeak`'s is for a link.
    feed_and_tick(&sh, 4, carry * 4, false);
    assert_eq!(
        live.line_carry_bps.load(Ordering::Relaxed),
        banked,
        "the maximum stands, so a mid-run sag cannot inflate the next seed"
    );
    // And the tail publishes nothing at all, at any rate.
    let (sh2, _t2, live2) = seeded_fleet_live(LINE_CAP_DEFAULT_FLEET, line);
    sh2.workers_live
        .store(LINE_CAP_MAX_FLEET, Ordering::Release);
    sh2.parked_total.store(
        LINE_CAP_MAX_FLEET - LINE_CAP_DEFAULT_FLEET,
        Ordering::Release,
    );
    feed_and_tick(&sh2, 8, carry * LINE_CAP_DEFAULT_FLEET as u64, true);
    assert_eq!(
        live2.line_carry_bps.load(Ordering::Relaxed),
        0,
        "a queue-dry tail is not evidence about a socket"
    );
}

/// [`seeded_fleet_n`]'s two-server shape with a real `LiveStats`
/// attached, which is the channel the daemon reads the carry back
/// through. Kept separate rather than folded into that helper: a
/// dozen tests use it to assert the SHARE WALK, and none of them
/// should have to care that a gauge is hanging off the side.
fn seeded_fleet_live(
    cap: usize,
    anchor_bps: u64,
) -> (Arc<Shared>, Vec<Arc<ConnTarget>>, Arc<LiveStats>) {
    // A grant of 0 leaves `supply_ceiling` at the FIRST ceiling for
    // every one of this helper's older callers, which is what they
    // were written against.
    seeded_fleet_live_full(cap, anchor_bps, 0, 0, true)
}

/// [`seeded_fleet_live`] with the two inputs the second ceiling and
/// its two stand-down arms are made of: the account `grant` the
/// ceiling is bounded by ([`seed_uncapped`], split evenly over the
/// two servers) and the consumer's `holds_cap`.
///
/// `auto` is the cap's own provenance: `true` is the curve's number
/// and the governor may walk it, `false` is one somebody typed and
/// the governor never runs at all - which is the regime that has a
/// refusal receipt to publish and no ceiling to take away.
///
/// A grant of 0 and a holds cap of 0 are both "inert", not "zero":
/// the first leaves `supply_ceiling` at [`LINE_CAP_MAX_FLEET`] and
/// the second leaves item 10's growth gate unarmed, which is what
/// keeps a fixture from making every test in this file depend on
/// what an unrelated one left in a process-wide gauge.
fn seeded_fleet_live_full(
    cap: usize,
    anchor_bps: u64,
    grant: usize,
    holds_cap: u64,
    auto: bool,
) -> (Arc<Shared>, Vec<Arc<ConnTarget>>, Arc<LiveStats>) {
    let per = server_share(LINE_CAP_MAX_FLEET, 2);
    let targets: Vec<_> = (0..2)
        .map(|_| ConnTarget::new(server_share(cap, 2)))
        .collect();
    let mut servers = anchor_cfgs(&[true, true], anchor_bps);
    for (i, (sc, pc)) in servers.iter_mut().enumerate() {
        sc.connections = per as u32;
        pc.connections = per;
        pc.live_target = Some(targets[i].clone());
        pc.line_cap_fleet = cap;
        pc.line_cap_uncapped = grant / 2;
        pc.holds_cap = holds_cap;
        pc.line_cap_auto = auto;
    }
    let live = LiveStats::for_servers(&servers);
    for (_, pc) in servers.iter_mut() {
        pc.live = Some(live.clone());
    }
    let sh = Shared::new(vec![ArticleReq::fresh("<a@x>")], &servers).0;
    (sh, targets, live)
}

/// TODO 275 item 1, F6 (27 Aug sweep): no reading taken past
/// queue-dry is supply evidence, and until this test nothing held
/// the guard.
///
/// A tail's fleet rate sags because the QUEUE is short, not because
/// the sockets are slow - a handful of last articles spread over a
/// full fleet reads exactly like under-supply - and three such
/// ticks would wake the parked surplus to dial into an empty queue
/// and join the endgame duplicate racing. The fixture is the rig
/// above with one bit flipped, so a guard that stopped working
/// shows up here and nowhere else.
#[test]
fn a_queue_dry_tail_is_never_supply_evidence() {
    let line = mbit(1_000);
    let ceiling = server_share(LINE_CAP_MAX_FLEET, 5);
    let carry = 3_624_000u64;
    let bps = carry * LINE_CAP_DEFAULT_FLEET as u64;
    let (sh, targets) = seeded_fleet_n(&[ceiling; 5], LINE_CAP_DEFAULT_FLEET, line);
    sh.workers_live.store(ceiling * 5, Ordering::Release);
    sh.parked_total
        .store(ceiling * 5 - LINE_CAP_DEFAULT_FLEET, Ordering::Release);
    // Eight ticks of exactly the reading that raises the fleet in
    // the test above, every one of them inside the tail.
    feed_and_tick(&sh, 8, bps, true);
    assert!(
        targets.iter().all(|t| t.get() == 5),
        "a queue-dry tail woke the parked surplus: {:?}",
        targets.iter().map(|t| t.get()).collect::<Vec<_>>()
    );
    // The same reading outside the tail does raise it, so this is
    // not passing because the fixture cannot raise at all.
    let (sh, targets) = seeded_fleet_n(&[ceiling; 5], LINE_CAP_DEFAULT_FLEET, line);
    sh.workers_live.store(ceiling * 5, Ordering::Release);
    sh.parked_total
        .store(ceiling * 5 - LINE_CAP_DEFAULT_FLEET, Ordering::Release);
    feed_and_tick(&sh, 8, bps, false);
    assert!(
        targets.iter().all(|t| t.get() == 7),
        "control did not raise"
    );
}

/// B011 (18 Nov 2026 sweep): a rate the user's speed limiter is
/// holding down is not supply evidence. The exact reading that raises
/// the five-server fleet above, taken under a limit below the line,
/// used to read as "line under-used" and grow the fleet towards the
/// ceiling - a raise the byte rate could never close. Controls: the same
/// fixture with the limiter present but UNLIMITED (0, the daemon's
/// default) still raises, so the gate reads the limit, not the field; and
/// so does a limit under the line that the fleet is nowhere near, so the
/// gate reads a BINDING limit, not any limit.
#[test]
fn a_speed_limited_run_is_not_read_as_an_under_used_line() {
    let line = mbit(1_000);
    let ceiling = server_share(LINE_CAP_MAX_FLEET, 5);
    let bps = 3_624_000u64 * LINE_CAP_DEFAULT_FLEET as u64;
    // A limit the fleet is moving within 10% of (binding), the limiter
    // unlimited, and a limit below the line but far above what the fleet
    // moves (not binding, so not a reason to freeze the governor).
    // (~91 MB/s moving on a 125 MB/s line: the third limit, ~113 MB/s, is
    // under the line and over 90% of the rate, so only "binding" tells it
    // apart from the first.)
    for (limit, raises) in [(bps + bps / 20, false), (0, true), (bps * 5 / 4, true)] {
        FIXTURE_RATE
            .with(|r| *r.borrow_mut() = Some(crate::pool::ratelimit::RateLimit::new(limit)));
        let (sh, targets) = seeded_fleet_n(&[ceiling; 5], LINE_CAP_DEFAULT_FLEET, line);
        FIXTURE_RATE.with(|r| *r.borrow_mut() = None);
        sh.workers_live.store(ceiling * 5, Ordering::Release);
        sh.parked_total
            .store(ceiling * 5 - LINE_CAP_DEFAULT_FLEET, Ordering::Release);
        feed_and_tick(&sh, 8, bps, false);
        let got: Vec<usize> = targets.iter().map(|t| t.get()).collect();
        if raises {
            assert!(
                got.iter().all(|&t| t == 7),
                "control did not raise: {got:?}"
            );
        } else {
            assert!(
                got.iter().all(|&t| t == 5),
                "a limited run grew the fleet: {got:?}"
            );
        }
    }
}

/// The half of GH #62's fix that is about everybody ELSE: an
/// install whose fleet is filling its line must not be grown.
///
/// This is the regime TODO 208 measured - where more sockets bought
/// nothing and cost wall, RSS and duplicate wire - so the supply
/// arm standing down here is what keeps the fix away from every
/// rung those rounds cleared. Same five-server fixture, same
/// under-the-plan per-socket carry, and the ONLY difference is that
/// the fleet is moving 80% of its line instead of 72%.
#[test]
fn a_five_server_fleet_that_is_filling_its_line_is_left_alone() {
    let line = mbit(1_000);
    let ceiling = server_share(LINE_CAP_MAX_FLEET, 5);
    let (sh, targets) = seeded_fleet_n(&[ceiling; 5], LINE_CAP_DEFAULT_FLEET, line);
    sh.workers_live.store(ceiling * 5, Ordering::Release);
    sh.parked_total
        .store(ceiling * 5 - LINE_CAP_DEFAULT_FLEET, Ordering::Release);
    // 80% of the line, still only 4 MB/s a socket - well under the
    // 18.75 MB/s the curve plans for, so it is the LINE gate and
    // not the carry gate that has to hold here.
    let bps = line * 80 / 100;
    assert!(
        bps / (LINE_CAP_DEFAULT_FLEET as u64) < LINE_CAP_SOCKET_BPS,
        "the per-socket carry must still be under the plan, or this \
         test passes for the other gate's reason"
    );
    feed_and_tick(&sh, 12, bps, false);
    assert!(
        targets.iter().all(|t| t.get() == 5),
        "a line-bound fleet was grown: {:?}",
        targets.iter().map(|t| t.get()).collect::<Vec<_>>()
    );
}

/// What the arm concludes when the providers are NOT uniform,
/// which is GH #62's realistic shape: two AU-routed providers and
/// three ordinary ones, not five identical ones.
///
/// The arm divides an AGGREGATE rate by an AGGREGATE socket count,
/// so what it sizes off is the fleet's MEAN carry. Stated as the
/// property it is: the fleet it asks for is the one that would fill
/// the line if every socket carried the mean, which is the right
/// answer for the fleet as a whole and is NOT the same as sizing
/// each server off its own carry. Per-server sizing would put more
/// sockets on the slow providers and fewer on the fast ones; the
/// fleet-wide arm spreads the increase evenly through
/// [`server_share`] and lets the §112 walker and the steering
/// gates do the per-server part, which is their job and not this
/// rule's.
///
/// The two answers are close here rather than equal, and the
/// direction is the safe one: the mean is dragged DOWN by the slow
/// providers, so the fleet-wide arm asks for MORE sockets than a
/// fast-server-only reading would - the same direction the clamp
/// bounds.
#[test]
fn the_supply_arm_reads_a_mixed_speed_fleet_as_its_mean_carry() {
    let line = mbit(1_000);
    // Two providers at ~10 Mbit a socket, three at ~40, five
    // sockets each: the reporter's config with realistic routing.
    let slow = 1_250_000u64;
    let fast = 5_000_000u64;
    let per_server = 5usize;
    let dialling = per_server * 5;
    let now = (2 * per_server as u64) * slow + (3 * per_server as u64) * fast;
    let mean = now / dialling as u64;
    assert_eq!(mean, 3_500_000, "the fleet's mean carry");
    let got = fleet_for_supply(
        line,
        now,
        dialling,
        LINE_CAP_DEFAULT_FLEET,
        LINE_CAP_MAX_FLEET,
    );
    let by_mean = line.div_ceil(mean) as usize;
    assert_eq!(
        got,
        by_mean
            .div_ceil(LINE_CAP_RUNG)
            .saturating_mul(LINE_CAP_RUNG)
            .clamp(LINE_CAP_DEFAULT_FLEET, LINE_CAP_MAX_FLEET),
        "the arm sizes the fleet off its mean carry"
    );
    // A fleet of only the FAST three would read a higher carry and
    // ask for fewer sockets, which is what "the mean is dragged
    // down" means in numbers.
    let fast_only = fleet_for_supply(
        line,
        (3 * per_server as u64) * fast,
        3 * per_server,
        LINE_CAP_DEFAULT_FLEET,
        LINE_CAP_MAX_FLEET,
    );
    assert!(
        fast_only <= got,
        "mixed {got} should ask for at least the fast-only {fast_only}"
    );
}

/// A server whose ACCOUNT is smaller than its share keeps its account,
/// and since 8 Nov 2026 the shortfall goes to the other primaries.
///
/// Until then this pinned the opposite (27 Aug 2026): the walk was
/// `share.min(ceiling)` per server with no second pass, so a fleet of 35
/// across five providers was 7 each, a provider granting 3 contributed
/// 3, and the fleet on the wire was 31. That was recorded as the
/// conservative direction, with redistribution left as "which provider
/// deserves the surplus". [`water_fill`] answers it without steering:
/// the surplus is split evenly over the primaries that have room, so
/// the wire carries the 35 the rule decided. It cost GitHub #103's
/// reporter 30 of frugal's 100 at a fleet of 150
/// (`research/LINECAP-WATERFILL-SPLIT-2026-11-08.md`).
#[test]
fn a_small_accounts_shortfall_goes_to_the_other_primaries() {
    let line = mbit(1_000);
    let big = server_share(LINE_CAP_MAX_FLEET, 5);
    let (sh, targets) = seeded_fleet_n(&[big, big, big, big, 3], LINE_CAP_DEFAULT_FLEET, line);
    sh.workers_live.store(big * 4 + 3, Ordering::Release);
    sh.parked_total
        .store(big * 4 + 3 - LINE_CAP_DEFAULT_FLEET, Ordering::Release);
    let carry = 3_624_000u64;
    feed_and_tick(&sh, 8, carry * sh.workers_dialling() as u64, false);
    let got: Vec<usize> = targets.iter().map(|t| t.get()).collect();
    assert_eq!(
        got,
        vec![8, 8, 8, 8, 3],
        "the small account kept its own size and the rest took its slice"
    );
    assert_eq!(
        got.iter().sum::<usize>(),
        35,
        "so the fleet on the wire is the 35 the rule decided"
    );
}

/// GH #62's remaining gap, as arithmetic, so the ladder that
/// prices it has a number to move: what the reporter's measured
/// carry actually asks for, against what the ceiling allows.
///
/// The reporter's own figures - a 1 Gbit line and providers
/// carrying ~13 Mbit a socket - want 77 sockets. The supply arm
/// takes them from 25 to 50, which is a real doubling and is not
/// the whole answer, and the reason it stops there is
/// [`LINE_CAP_MAX_FLEET`] rather than any property of their line.
/// Pinned here so that a future raise of that constant is a
/// deliberate edit with a measurement behind it, and so the shape
/// of what is still owed does not have to be re-derived.
#[test]
fn the_reported_config_still_wants_more_than_the_ceiling_allows() {
    let line = mbit(1_000);
    let carry = mbit(13); // ~1.625 MB/s a socket
    let ideal = line.div_ceil(carry) as usize;
    assert_eq!(ideal, 77, "the reporter's measured arithmetic");
    assert_eq!(
        fleet_for_supply(
            line,
            carry * 25,
            25,
            LINE_CAP_DEFAULT_FLEET,
            LINE_CAP_MAX_FLEET
        ),
        LINE_CAP_MAX_FLEET,
        "and the arm is held at the ceiling, not at 77"
    );
    assert_eq!(server_share(LINE_CAP_DEFAULT_FLEET, 5), 5, "what they saw");
    assert_eq!(server_share(LINE_CAP_MAX_FLEET, 5), 10, "what they now get");
    assert_eq!(server_share(ideal, 5), 16, "what the measurement wants");
}

/// TODO 275 item 1 part 2: the second job starts where the first
/// one ENDED, and this is what "ended" means in arithmetic.
///
/// GH #62's reporter again. Job one seeds at the curve's floor
/// because a 1 Gbit line plans for 7 sockets, runs, and the in-run
/// arm measures ~13 Mbit a socket on the way to walking the fleet
/// up. Without a memory job two starts at that same floor and
/// re-walks the identical climb - which is paid at the FRONT of the
/// job, where the backlog is. With one, the seed asks the same
/// question of the same number and gets the same answer, at once.
#[test]
fn the_next_job_seeds_from_the_carry_the_last_one_measured() {
    let line = mbit(1_000);
    let carry = mbit(13);
    // Job one: no memory, so the curve's floor and nothing else.
    assert_eq!(
        fleet_for_carry(line, 0, fleet_for_line(line)),
        LINE_CAP_DEFAULT_FLEET,
        "a fresh install is exactly the behaviour that shipped"
    );
    // Job two, seeded from what job one measured.
    let seeded = fleet_for_carry(line, carry, fleet_for_line(line));
    assert_eq!(
        seeded, LINE_CAP_MAX_FLEET,
        "and it starts where the in-run arm finished"
    );
    // The seed and the governor must agree about the same link, or
    // one of them is walking somewhere the other would undo. Same
    // carry, same line, same answer.
    assert_eq!(
        seeded,
        fleet_for_supply(
            line,
            carry * 25,
            25,
            LINE_CAP_DEFAULT_FLEET,
            LINE_CAP_MAX_FLEET
        ),
        "the seed asks the in-run arm's own question"
    );
    assert_eq!(server_share(seeded, 5), 10, "10 a server, not 5");
}

/// The seed inherits every one of the in-run arm's gates, so each
/// is shown here to be the thing that holds. Every case MUST return
/// the fleet unchanged and each fails for its own reason.
#[test]
fn the_seed_stands_down_wherever_the_in_run_arm_does() {
    let f = LINE_CAP_DEFAULT_FLEET;
    // LINE-BOUND, which is the regime TODO 208 measured and the one
    // this arm must never touch: 25 sockets at 40 Mbit would be
    // filling the line, so there is nothing to grow for.
    assert_eq!(
        fleet_for_carry(mbit(1_000), mbit(40), f),
        f,
        "a fleet that would fill its line is not short of sockets"
    );
    // The PLAN is holding: at or above LINE_CAP_SOCKET_BPS the
    // curve owns the answer and this arm has no opinion.
    assert_eq!(
        fleet_for_carry(mbit(100_000), LINE_CAP_SOCKET_BPS, f),
        f,
        "a socket carrying what the curve planned needs no help"
    );
    // No evidence, in each of the three ways there is none.
    assert_eq!(fleet_for_carry(mbit(1_000), 0, f), f, "no carry banked");
    assert_eq!(
        fleet_for_carry(0, mbit(13), f),
        f,
        "no line to divide - an anchorless run seeds at the floor"
    );
    assert_eq!(fleet_for_carry(mbit(1_000), mbit(13), 0), 0, "rule off");
}

/// The acceptance property of part 2, stated as the only thing that
/// could make it unsafe: no carry, however small or however wrong,
/// may seed a fleet past today's ceiling. That ceiling is what
/// `fleet_for_supply`'s safety case rests on - it is the rung TODO
/// 208 Round A cleared at 99 Mbit - and part 2 deliberately does
/// not move it. Part 3 is where that decision lives.
#[test]
fn no_banked_carry_can_seed_past_todays_ceiling() {
    for line in [
        0,
        mbit(10),
        mbit(99),
        mbit(1_000),
        mbit(10_000),
        u64::MAX / 2,
        u64::MAX,
    ] {
        for carry in [1, 1_024, mbit(1), mbit(13), mbit(150), u64::MAX] {
            for fleet in [0, 1, LINE_CAP_DEFAULT_FLEET, LINE_CAP_MAX_FLEET] {
                let got = fleet_for_carry(line, carry, fleet);
                assert!(
                    got <= LINE_CAP_MAX_FLEET.max(fleet),
                    "line {line} carry {carry} fleet {fleet} seeded {got}"
                );
                assert!(
                    got >= fleet,
                    "and it is monotone: {fleet} -> {got} at line {line} carry {carry}"
                );
            }
        }
    }
}

/// TODO 275 item 1 part 1: the pool can now tell a line reading it
/// MEASURED from one a user typed into Settings.
///
/// The two are the SAME NUMBER here on purpose. That is exactly the
/// configuration the fleet rules cannot distinguish today and the
/// one the whole provenance question is about: an install that
/// typed 10 Gbps on a 100 Mbit line presents to `fleet_for_supply`
/// identically to a slow-carry link, and only this word separates
/// them.
///
/// It asserts availability and NOT behaviour, deliberately. Nothing
/// in the shipped rules branches on it - raising the ceiling for a
/// measured anchor is part 3 and is a judgement about what every
/// install spends. If a future edit makes a rule read this, that
/// edit is where the measurement has to be.
#[test]
fn a_typed_anchor_and_a_measured_one_are_distinguishable_in_the_pool() {
    let anchor = mbit(10_000);
    for (measured, want) in [(true, true), (false, false)] {
        let servers = anchor_cfgs(&[measured, measured], anchor);
        let lc = LineCap::new(&servers);
        assert_eq!(lc.anchor_bps, anchor, "the number is unchanged");
        assert_eq!(
            lc.anchor_measured, want,
            "and the word survives the fold ({measured})"
        );
    }
    // ALL-folded: one typed anchor makes the fleet's reading typed,
    // because it is a claim about the LINE and one link carries the
    // whole fleet. MAX-folding it would let the strongest evidence
    // in the config speak for the weakest.
    let mixed = anchor_cfgs(&[true, false], anchor);
    assert!(
        !LineCap::new(&mixed).anchor_measured,
        "the weakest evidence is what the claim is worth"
    );
    assert!(
        !LineCap::new(&[]).anchor_measured,
        "and no servers at all is not the strongest evidence in the system"
    );
}

/// Two server configs carrying the same anchor with the provenance
/// asked for. Deliberately not `seeded_fleet_n`: this is about
/// `LineCap::new`'s fold and wants no pool, no targets and no
/// spawn counts in the way of reading it.
fn anchor_cfgs(measured: &[bool], anchor_bps: u64) -> Vec<(ServerConfig, PoolConfig)> {
    measured
        .iter()
        .enumerate()
        .map(|(i, m)| {
            (
                ServerConfig {
                    host: format!("s{i}.example"),
                    port: 119,
                    tls: false,
                    username: None,
                    password: None,
                    connections: 10,
                    pin_connections: false,
                    rcvbuf: None,
                    level: 0,
                    group: None,
                    retention_days: 0,
                    block_bytes: None,
                    block_account: false,
                    bind_ip: None,
                    socks5: None,
                    http_proxy: None,
                    enabled: true,
                    warm_pool: false,
                    idle_release_secs: None,
                    idle_keep: None,
                    max_source_ips: None,
                    address_family: Default::default(),
                    tls_hostname: None,
                    warm_reserve: None,
                },
                PoolConfig {
                    line_cap_fleet: LINE_CAP_DEFAULT_FLEET,
                    line_cap_auto: true,
                    line_anchor_bps: anchor_bps,
                    line_anchor_measured: *m,
                    ..PoolConfig::default()
                },
            )
        })
        .collect()
}

/// GH #103, the half that must NOT move: a fleet whose servers all sit
/// at one level - every fleet any §208/§277 round measured - splits to
/// the socket as the equal split did, at every fleet size and server
/// count, and whatever that one level is.
#[test]
fn a_fleet_at_one_level_splits_exactly_as_it_always_did() {
    for fleet in [1, 2, 7, 25, 35, 50, 100, 101] {
        for n in 1..=8 {
            for level in [0, 1, 3] {
                assert_eq!(
                    level_share(fleet, &vec![level; n], level),
                    server_share(fleet, n),
                    "fleet {fleet} over {n} servers at level {level}"
                );
                assert_eq!(
                    fill_tail_share(fleet, &vec![level; n], level),
                    server_share(fleet, n),
                    "and the queue-dry share is the same number"
                );
            }
        }
    }
    // No servers at all is the equal split's own answer, not a panic.
    assert_eq!(level_share(50, &[], 0), server_share(50, 0));
}

/// GH #103, the reporter's own fleet: two level-0 servers, a level-1
/// and a level-2 block account under a fleet of 100. The equal split
/// gave each 25 and the two fill servers carried 0.0 MB; the fill tier
/// now holds its floor and the primaries split the rest - 45, 45, 5, 5,
/// the budget conserved. Measured on the loopback rig (research note in
/// `fill_tail_share`'s doc): 35.9 s -> 22.6 s, same bytes.
#[test]
fn the_fill_tier_holds_a_floor_and_the_primaries_split_the_rest() {
    let levels = [0, 0, 1, 2];
    let shares: Vec<usize> = levels
        .iter()
        .map(|&l| level_share(100, &levels, l))
        .collect();
    assert_eq!(
        shares,
        vec![45, 45, LINE_CAP_FILL_SHARE, LINE_CAP_FILL_SHARE]
    );
    assert_eq!(shares.iter().sum::<usize>(), 100, "the fleet is conserved");
    // The default fleet with no line reading, which is a CLI run's and
    // a daemon's first job's: 7 each before, now 8, 8, 5, 5.
    let floor: Vec<usize> = levels
        .iter()
        .map(|&l| level_share(LINE_CAP_DEFAULT_FLEET, &levels, l))
        .collect();
    assert_eq!(floor, vec![8, 8, 5, 5]);
    // "Lowest level", not "level 0": the pool's tiering is relative, so
    // a fleet with no level-0 server has its level-1 servers as the
    // primaries.
    let shifted = [1, 1, 2, 3];
    assert_eq!(
        shifted
            .iter()
            .map(|&l| level_share(100, &shifted, l))
            .collect::<Vec<_>>(),
        shares
    );
}

/// A fill server is never handed MORE than the equal share, so a fleet
/// too small to give every server five cannot grow its fill tier, and a
/// primary is never handed less than the equal share either.
#[test]
fn a_small_fleet_never_grows_its_fill_tier_or_shrinks_a_primary() {
    for fleet in 1..=60 {
        for levels in [&[0, 1][..], &[0, 0, 1, 2], &[0, 1, 1, 1, 1, 1]] {
            let equal = server_share(fleet, levels.len());
            for &l in levels {
                let got = level_share(fleet, levels, l);
                match l {
                    0 => assert!(got >= equal, "primary {got} < {equal} at {fleet}"),
                    _ => assert!(got <= equal, "fill {got} > {equal} at {fleet}"),
                }
                assert!(got >= 1, "never below one connection");
            }
        }
    }
}

/// Past queue-dry a fill server's share is the equal one again: the
/// primaries have nothing new to fetch and the fill tier's backlog IS
/// the tail. Measured on the #103 rig with 5% of articles missing from
/// both primaries: a fill tier held at its floor throughout spent 20 s
/// of a 37 s run on 57 holes; raised at queue-dry the run took 27 s.
#[test]
fn past_queue_dry_a_fill_server_gets_its_equal_share_back() {
    let levels = [0, 0, 1, 2];
    let tail: Vec<usize> = levels
        .iter()
        .map(|&l| fill_tail_share(100, &levels, l))
        .collect();
    assert_eq!(tail, vec![45, 45, 25, 25]);
}

/// The governor end to end on the reporter's fleet: the seed's 45/45/5/5
/// holds for as long as the queue does, and the queue-dry edge raises
/// the two fill targets to the equal share - on an ANCHORLESS run too,
/// which may never shed and whose tick otherwise returns before it
/// touches a target. The primaries are left exactly where they were.
#[test]
fn the_queue_dry_edge_raises_the_fill_tier_and_nothing_else() {
    for anchor in [0, mbit(1_000)] {
        let levels = [0, 0, 1, 2];
        let (sh, targets) =
            seeded_fleet_tiered(&[100, 50, 100, 50], &levels, 100, anchor, false, 0);
        let got = || targets.iter().map(|t| t.get()).collect::<Vec<_>>();
        assert_eq!(got(), vec![45, 45, 5, 5], "the seed, anchor {anchor}");
        sh.line_cap_tick(LINE_CAP_TICK_MS, false);
        sh.line_cap_tick(2 * LINE_CAP_TICK_MS, false);
        assert_eq!(
            got(),
            vec![45, 45, 5, 5],
            "no tail, no raise, anchor {anchor}"
        );
        sh.line_cap_tick(3 * LINE_CAP_TICK_MS, true);
        assert_eq!(got(), vec![45, 45, 25, 25], "queue dry, anchor {anchor}");
        sh.line_cap_tick(4 * LINE_CAP_TICK_MS, true);
        assert_eq!(got(), vec![45, 45, 25, 25], "and it stays, anchor {anchor}");
    }
}

/// An all-primary fleet's tail moves nothing: the queue-dry raise is a
/// fill-tier rule and a fleet without one must keep the exact §208
/// behaviour through its tail as well as before it.
#[test]
fn an_all_primary_fleet_is_untouched_by_the_queue_dry_edge() {
    let (sh, targets) = seeded_fleet_tiered(&[100; 4], &[0; 4], 100, 0, false, 0);
    sh.line_cap_tick(LINE_CAP_TICK_MS, true);
    sh.line_cap_tick(2 * LINE_CAP_TICK_MS, true);
    assert!(
        targets.iter().all(|t| t.get() == 25),
        "{:?}",
        targets.iter().map(|t| t.get()).collect::<Vec<_>>()
    );
}

/// Drive [`probe_step`] once a second for `secs` seconds over a fleet
/// whose rate is `rate(dialling)`, with every slot the probe asks for
/// dialling at once. Returns the fleet after each tick.
fn probe_run(seed: usize, secs: u64, ceiling: usize, rate: impl Fn(usize) -> u64) -> Vec<usize> {
    probe_run_to(seed, secs, ceiling, ceiling, true, rate)
}

/// [`probe_run`] on a COLD run: no line anchor at all, so the probe reads
/// [`LINE_CAP_PROBE_COLD_MIN_BPS`] as its gate.
fn probe_run_cold(
    seed: usize,
    secs: u64,
    ceiling: usize,
    rate: impl Fn(usize) -> u64,
) -> Vec<usize> {
    probe_run_to(seed, secs, ceiling, ceiling, false, rate)
}

/// [`probe_run`] with a separate `proven` ceiling for the steps after
/// a rung has paid.
fn probe_run_to(
    seed: usize,
    secs: u64,
    ceiling: usize,
    proven: usize,
    anchored: bool,
    rate: impl Fn(usize) -> u64,
) -> Vec<usize> {
    let mut p = Probe::default();
    let mut fleet = seed;
    let mut seen = Vec::new();
    for t in 0..secs {
        let (f, next) = probe_step(
            p,
            fleet,
            t * 1_000,
            rate(fleet),
            fleet,
            fleet,
            ceiling,
            proven,
            anchored,
        );
        assert!(f >= fleet, "the probe never shrinks a fleet");
        let bound = ceiling.max(proven).max(fleet);
        assert!(f <= bound, "{f} past ceiling {bound}");
        p = next;
        fleet = f;
        seen.push(fleet);
    }
    seen
}

/// 12 Oct 2026, the regime the probe exists for: a 10 GbE line whose
/// sockets each carry ~170 Mbit, so the SOCKETS are the limit. The
/// curve stalls here (it plans 150 Mbit a socket and reads the fleet's
/// own rate as the line); the probe reaches the ceiling it is handed on
/// the seed's own 1 s dwell (8 Nov 2026) and stops there.
#[test]
fn the_probe_climbs_a_fast_line_whose_sockets_are_the_limit() {
    let seen = probe_run(LINE_CAP_DEFAULT_FLEET, 12, LINE_CAP_MAX_FLEET, |d| {
        mbit(170) * d as u64
    });
    assert_eq!(seen[0], LINE_CAP_DEFAULT_FLEET, "{seen:?}");
    assert_eq!(seen[1], LINE_CAP_MAX_FLEET, "{seen:?}");
    assert_eq!(*seen.last().unwrap(), LINE_CAP_MAX_FLEET, "{seen:?}");
}

/// A fast line the seed fleet already FILLS: the first rung buys
/// nothing, so probing ends there for the run. One rung of
/// over-provisioning is the whole cost.
#[test]
fn the_probe_stops_at_the_first_rung_that_does_not_pay() {
    let seen = probe_run(LINE_CAP_DEFAULT_FLEET, 30, LINE_CAP_MAX_FLEET, |_| {
        mbit(3_000)
    });
    assert_eq!(*seen.last().unwrap(), 50, "{seen:?}");
}

/// Sockets that each add a little but well under half the average
/// carry: a line that is nearly full. That is not paying.
#[test]
fn a_rung_that_buys_under_half_its_share_does_not_pay() {
    // 25 -> 50 sockets is +100%; +15% of rate is under half of that.
    let seen = probe_run(
        LINE_CAP_DEFAULT_FLEET,
        30,
        LINE_CAP_MAX_FLEET,
        |d| match d {
            25 => mbit(4_000),
            _ => mbit(4_600),
        },
    );
    assert_eq!(*seen.last().unwrap(), 50, "{seen:?}");
}

/// §208's protected regime: a 99 Mbit line (and a 1 GbE one) can never
/// show the probe's 2 Gbit gate, however its sockets behave, so the
/// fleet stays exactly on its seed.
#[test]
fn the_probe_never_fires_on_a_slow_line() {
    for line in [mbit(99), mbit(940), mbit(1_990)] {
        let seen = probe_run(LINE_CAP_DEFAULT_FLEET, 60, LINE_CAP_MAX_FLEET, |_| line);
        assert!(
            seen.iter().all(|&f| f == LINE_CAP_DEFAULT_FLEET),
            "{seen:?}"
        );
    }
}

/// GitHub #103, 24 Oct 2026: a COLD run on providers carrying ~33 Mbit
/// a socket (`carry_bps: 4130236`) on 10 Gbit fiber. The seed reads ~825
/// Mbit, which the anchored gate never lets the probe see, so a
/// first job ran pinned at 25 for its whole length. The sockets ARE the
/// limit, so every rung pays and the probe reaches the first ceiling.
#[test]
fn a_cold_probe_climbs_a_slow_per_socket_fleet_on_a_fast_line() {
    let rate = |d: usize| mbit(33) * d as u64;
    let warm = probe_run(LINE_CAP_DEFAULT_FLEET, 12, LINE_CAP_MAX_FLEET, rate);
    assert!(
        warm.iter().all(|&f| f == LINE_CAP_DEFAULT_FLEET),
        "the anchored gate moved: {warm:?}"
    );
    let cold = probe_run_cold(LINE_CAP_DEFAULT_FLEET, 12, LINE_CAP_MAX_FLEET, rate);
    assert_eq!(cold[2], LINE_CAP_MAX_FLEET, "{cold:?}");
    assert_eq!(*cold.last().unwrap(), LINE_CAP_MAX_FLEET, "{cold:?}");
}

/// The cold gate still keeps §208's regime out: a 99 Mbit line, and
/// anything under 200 Mbit (400 until 8 Nov 2026), never opens it.
#[test]
fn a_cold_probe_never_fires_on_a_slow_line() {
    for line in [mbit(99), mbit(150), mbit(195)] {
        let seen = probe_run_cold(LINE_CAP_DEFAULT_FLEET, 60, LINE_CAP_MAX_FLEET, |_| line);
        assert!(
            seen.iter().all(|&f| f == LINE_CAP_DEFAULT_FLEET),
            "{seen:?}"
        );
    }
}

/// Drive [`probe_step`] every 500 ms over a fleet whose sockets CONNECT
/// one at a time, `ramp_ms` apart, after each raise, and whose rate is
/// `per_socket` times the sockets that are up, capped at `grant` sockets
/// (an account that grants no more), read through the gauge's 1 s
/// half-life as the governor reads it. The reporter's run connected ~270
/// ms a socket fleet-wide (28 of 50 up 2 s after a raise, 38 at 4 s, all
/// 50 at 8 s), slower than `ramp_delay` alone because every dial pays a
/// TCP, TLS and login round trip to a server 67-145 ms away.
/// `judge_on_admitted` replays the pre-25-Oct probe, which divided by
/// the admitted count and judged on the dwell alone. Returns the fleet
/// after each tick and the tick (ms) of every raise.
fn probe_ramp_run(
    secs: u64,
    per_socket: u64,
    ramp_ms: u64,
    grant: usize,
    proven: usize,
    judge_on_admitted: bool,
) -> (Vec<usize>, Vec<u64>) {
    let mut p = Probe::default();
    let mut fleet = LINE_CAP_DEFAULT_FLEET;
    // The seed is up from the start; after each raise, socket k of the
    // new rung connects k x ramp_ms later, never past what is granted.
    let mut up = LINE_CAP_DEFAULT_FLEET.min(grant);
    let mut gauge = (per_socket * up as u64) as f64;
    let (mut rung_base, mut raised_at) = (up, 0u64);
    let (mut seen, mut raises) = (Vec::new(), Vec::new());
    for tick in 0..secs * 2 {
        let now = tick * 500;
        let dialled = (now.saturating_sub(raised_at) / ramp_ms) as usize;
        up = fleet.min(grant).min(rung_base + dialled).max(up);
        let connected = if judge_on_admitted { fleet } else { up };
        // One 500 ms step of a 1 s half-life: 29% of the way to the
        // instantaneous rate.
        gauge += ((per_socket * up as u64) as f64 - gauge) * (1.0 - 0.5f64.sqrt());
        let (f, next) = probe_step(
            p,
            fleet,
            now,
            gauge as u64,
            fleet,
            connected,
            LINE_CAP_MAX_FLEET,
            proven,
            false,
        );
        p = next;
        if f != fleet {
            raises.push(now);
            raised_at = now;
            rung_base = up;
            fleet = f;
        }
        seen.push(fleet);
    }
    (seen, raises)
}

/// GitHub #103, 25 Oct 2026, the reporter's first job on 1.9.0: sockets
/// carrying ~33 Mbit each, dialled 150 ms apart. The 35 -> 50 rung was
/// judged at its 2 s dwell with 28 of 50 sockets up, read as unpaid, and
/// latched at 50 for the job. Judged once its sockets are up, the same
/// rung pays and the probe walks on to the proven ceiling.
#[test]
fn a_probe_rung_is_judged_once_its_sockets_are_up() {
    let carry = mbit(33);
    let ramp = 300;
    let (old, _) = probe_ramp_run(40, carry, ramp, usize::MAX, 100, true);
    let (new, raises) = probe_ramp_run(40, carry, ramp, usize::MAX, 100, false);
    assert!(
        *old.last().unwrap() <= LINE_CAP_MAX_FLEET,
        "the replayed old probe should stop at the first ceiling: {old:?}"
    );
    assert!(
        *new.last().unwrap() > LINE_CAP_MAX_FLEET,
        "a rung judged once up should pay and walk past 50: {new:?}"
    );
    // Each rung waits for its sockets: no two raises closer than the
    // time their sockets took to dial.
    for w in raises.windows(2) {
        assert!(w[1] - w[0] >= LINE_CAP_PROBE_SETTLE_MS, "{raises:?}");
    }
}

/// An account that grants fewer sockets than the rung asks for never
/// reaches `connected >= dialling`. The probe must still judge the rung
/// at LINE_CAP_PROBE_MAX_DWELL_MS, on the sockets that did come up, and
/// not wait for ever.
#[test]
fn a_rung_a_provider_holds_short_is_judged_at_the_max_dwell() {
    // 40 sockets granted: the 25 -> 50 rung gets fifteen more and never
    // fills.
    let (seen, raises) = probe_ramp_run(40, mbit(33), 300, 40, 100, false);
    assert!(raises.len() >= 2, "{seen:?} {raises:?}");
    let to_50 = raises[0];
    let judged_after = raises.get(1).map(|r| r - to_50);
    match judged_after {
        // 40 > 25 sockets carrying their share pays, so it raises again,
        // but only once the max dwell has passed.
        Some(gap) => assert!(gap >= LINE_CAP_PROBE_MAX_DWELL_MS, "{raises:?}"),
        None => panic!("the short rung was never judged: {seen:?} {raises:?}"),
    }
}

/// 8 Nov 2026: the class the 400 Mbit gate left open. Sockets carrying
/// ~13 Mbit each read ~325 Mbit on 25 of them, under the old gate, and
/// the fleet stayed at 25 for the whole job; they ARE the limit, so the
/// first rung pays and the probe walks on to the grant.
#[test]
fn a_cold_probe_climbs_a_fleet_carrying_13_mbit_a_socket() {
    let seen = probe_run_to(
        LINE_CAP_DEFAULT_FLEET,
        20,
        LINE_CAP_MAX_FLEET,
        LINE_CAP_SUPPLY_MAX_FLEET,
        false,
        |d| mbit(13) * d as u64,
    );
    assert!(seen.contains(&LINE_CAP_MAX_FLEET), "{seen:?}");
    assert_eq!(*seen.last().unwrap(), LINE_CAP_SUPPLY_MAX_FLEET, "{seen:?}");
}

/// The price `LINE_CAP_PROBE_COLD_MIN_BPS` names, on a FLAT reading: a
/// cold run on a full line between 200 Mbit and 2 Gbit gets the first
/// rung and no more, because a line the seed already fills cannot pay.
/// Pinned at exactly one rung, so a pay rule that stopped refusing a
/// full line fails here. (A real run's ramping baseline can buy one
/// rung more, up to the first ceiling; the constant's doc measures it.)
#[test]
fn a_cold_probe_on_a_full_line_costs_one_rung() {
    for line in [mbit(200), mbit(320), mbit(400), mbit(940), mbit(1_990)] {
        let seen = probe_run_cold(LINE_CAP_DEFAULT_FLEET, 60, LINE_CAP_MAX_FLEET, |_| line);
        assert_eq!(*seen.last().unwrap(), 50, "{line}: {seen:?}");
        assert!(seen.iter().all(|&f| f <= 50), "{line}: {seen:?}");
    }
}

/// No evidence is no move, and that includes the queue-dry tail, where
/// the governor hands the arms `now_bps == 0`.
#[test]
fn the_probe_waits_for_a_dwell_and_ignores_no_reading() {
    let p = Probe::default();
    let (f, p) = probe_step(
        p,
        25,
        0,
        mbit(5_000),
        25,
        25,
        LINE_CAP_MAX_FLEET,
        LINE_CAP_MAX_FLEET,
        true,
    );
    assert_eq!(f, 25);
    let (f, p) = probe_step(
        p,
        25,
        LINE_CAP_PROBE_FIRST_SETTLE_MS - 1,
        mbit(5_000),
        25,
        25,
        50,
        50,
        true,
    );
    assert_eq!(f, 25, "inside the dwell");
    let (f, q) = probe_step(
        p,
        25,
        10_000,
        0,
        25,
        25,
        LINE_CAP_MAX_FLEET,
        LINE_CAP_MAX_FLEET,
        true,
    );
    assert_eq!((f, q), (25, p), "a zero reading changes nothing");
    let (f, _) = probe_step(
        p,
        25,
        LINE_CAP_PROBE_FIRST_SETTLE_MS,
        mbit(5_000),
        25,
        25,
        50,
        50,
        true,
    );
    assert_eq!(f, 50);
}

/// A fleet the curve raised under the probe gets a fresh dwell rather
/// than being judged on time it never had.
#[test]
fn a_curve_raise_restarts_the_probes_dwell() {
    let (_, p) = probe_step(Probe::default(), 25, 0, mbit(5_000), 25, 25, 50, 50, true);
    let (f, p) = probe_step(p, 30, 1_900, mbit(5_000), 30, 30, 50, 50, true);
    assert_eq!(f, 30);
    let (f, _) = probe_step(p, 30, 2_100, mbit(5_000), 30, 30, 50, 50, true);
    assert_eq!(f, 30, "30's dwell began at 1.9 s");
    let (f, _) = probe_step(p, 30, 3_900, mbit(5_000), 30, 30, 50, 50, true);
    assert_eq!(f, 50, "30 doubles to 60, held to the ceiling");
}

/// Slots that never came up add no dialling sockets, and a rung that
/// did not add any cannot pay, whatever the rate did.
#[test]
fn a_rung_whose_slots_never_dialled_does_not_pay() {
    let mut p = Probe::default();
    let mut fleet = 25;
    for t in 0..20u64 {
        // The account grants 25 and no more.
        let (f, n) = probe_step(
            p,
            fleet,
            t * 1_000,
            mbit(4_500 + t * 10),
            25,
            25,
            50,
            50,
            true,
        );
        p = n;
        fleet = f;
    }
    assert_eq!(fleet, 50);
    assert!(p.done);
}

/// The probe is clamped by the same per-tick ceiling as the supply arm.
/// Above the first ceiling only a measured anchor can take it there.
#[test]
fn the_probe_respects_the_ceiling_it_is_handed() {
    let seen = probe_run(LINE_CAP_DEFAULT_FLEET, 20, 40, |d| mbit(170) * d as u64);
    assert_eq!(*seen.last().unwrap(), 40, "{seen:?}");
    let seen = probe_run(LINE_CAP_DEFAULT_FLEET, 20, LINE_CAP_SUPPLY_MAX_FLEET, |d| {
        mbit(170) * d as u64
    });
    assert_eq!(*seen.last().unwrap(), LINE_CAP_SUPPLY_MAX_FLEET, "{seen:?}");
}

/// 12 Oct 2026, Option B: once a rung has PAID, the probe may walk to
/// `proven` (the second ceiling) - the first, unproven step may not.
/// A line whose sockets are the limit, on a seed under the 2 Gbit gate
/// (a COLD run, 60 Mbit a socket), goes 25 -> 50 -> 100 (2x rungs since
/// 8 Nov 2026), the account's grant, and no further. A seed over the
/// gate skips the first rung altogether; the next test pins that.
#[test]
fn a_probe_that_paid_walks_past_the_first_ceiling() {
    let seen = probe_run_to(
        LINE_CAP_DEFAULT_FLEET,
        20,
        LINE_CAP_MAX_FLEET,
        LINE_CAP_SUPPLY_MAX_FLEET,
        false,
        |d| mbit(60) * d as u64,
    );
    assert_eq!(*seen.last().unwrap(), LINE_CAP_SUPPLY_MAX_FLEET, "{seen:?}");
    assert!(
        seen.iter().all(|&f| f <= LINE_CAP_SUPPLY_MAX_FLEET),
        "{seen:?}"
    );
    assert!(seen.contains(&50), "{seen:?}");
    assert!(!seen.contains(&70), "1.4x rungs are gone: {seen:?}");
}

/// 8 Nov 2026: the same line at 120 Mbit a socket. The seed alone moves
/// 3 Gbit, past the gate, so the first judgement goes straight to the
/// grant without dwelling at the first ceiling.
#[test]
fn a_fast_seed_jumps_to_the_grant_in_one_step() {
    let seen = probe_run_to(
        LINE_CAP_DEFAULT_FLEET,
        20,
        LINE_CAP_MAX_FLEET,
        LINE_CAP_SUPPLY_MAX_FLEET,
        false,
        |d| mbit(120) * d as u64,
    );
    assert_eq!(*seen.last().unwrap(), LINE_CAP_SUPPLY_MAX_FLEET, "{seen:?}");
    assert!(!seen.contains(&LINE_CAP_MAX_FLEET), "{seen:?}");
}

/// The first step has no rung behind it, so it is bounded by `ceiling`
/// however generous `proven` is - unless the seed ALONE already moves
/// [`LINE_CAP_PROBE_MIN_BPS`] (8 Nov 2026), which is the provenance the
/// second ceiling asks for, so it goes straight to `proven`.
#[test]
fn the_first_probe_step_uses_the_proven_ceiling_only_on_a_fast_seed() {
    let (f, _) = probe_step(Probe::default(), 25, 0, mbit(5_000), 25, 25, 30, 100, true);
    assert_eq!(f, 25);
    // A cold seed under the 2 Gbit gate: the unproven step stops at `ceiling`.
    let (_, p) = probe_step(Probe::default(), 25, 0, mbit(1_000), 25, 25, 30, 100, false);
    let (f, p) = probe_step(p, 25, 2_000, mbit(1_000), 25, 25, 30, 100, false);
    assert_eq!(f, 30, "the unproven step stops at `ceiling`");
    assert!(!p.paid);
    // The same seed moving 5 Gbit jumps to `proven`, cold or anchored.
    for anchored in [false, true] {
        let (_, p) = probe_step(
            Probe::default(),
            25,
            0,
            mbit(5_000),
            25,
            25,
            30,
            100,
            anchored,
        );
        let (f, p) = probe_step(p, 25, 1_000, mbit(5_000), 25, 25, 30, 100, anchored);
        assert_eq!(f, 100, "anchored {anchored}: a fast seed jumps to `proven`");
        assert!(p.paid);
    }
    // Exactly at the gate counts; a hair under does not.
    let (_, p) = probe_step(Probe::default(), 25, 0, 1, 25, 25, 30, 100, false);
    let (f, _) = probe_step(
        p,
        25,
        1_000,
        LINE_CAP_PROBE_MIN_BPS - 1,
        25,
        25,
        30,
        100,
        false,
    );
    assert_eq!(f, 30);
}

/// A line 50 sockets nearly fill (8 Gbit at 150 Mbit a socket). Under
/// the 1.4x rungs the probe stopped at 70, one rung past the knee; under
/// 2x rungs that rung was the grant; and since the fast-seed jump (8 Nov
/// 2026) a seed moving this much goes to the grant on its first
/// judgement. The loopback A/Bs (`research/LINECAP-PROBE-DOUBLING-2026-11-08.md`,
/// `research/LINECAP-FAST-JUMP-2026-11-08.md`) measured the S shape, full
/// at 50, running faster at 100 than the old arm at 50.
#[test]
fn a_proven_probe_still_stops_where_the_line_is_full() {
    let line = mbit(8_000);
    let seen = probe_run_to(
        LINE_CAP_DEFAULT_FLEET,
        30,
        LINE_CAP_MAX_FLEET,
        LINE_CAP_SUPPLY_MAX_FLEET,
        true,
        |d| (mbit(150) * d as u64).min(line),
    );
    assert_eq!(*seen.last().unwrap(), LINE_CAP_SUPPLY_MAX_FLEET, "{seen:?}");
    // The seed moves 3.75 Gbit, so since 8 Nov it reaches the grant in
    // one jump and the pay test it fails there only latches the probe.
    // What protects a line that gets WORSE past the knee is the
    // step-back check, which `regret_step`'s own tests pin.
    assert!(!seen.contains(&LINE_CAP_MAX_FLEET), "{seen:?}");
}

/// Option B's spawn change must not move the I/O shard layout: an
/// automatic cap with no MEASURED anchor now spawns the second
/// ceiling's headroom, and `shard_basis` holds its shard input to the
/// first ceiling, which is what such a run spawned before. A measured
/// anchor, a typed fleet and a cap that is off keep the spawn count.
#[test]
fn the_shard_basis_holds_an_unproven_auto_cap_to_the_first_ceiling() {
    let fleet = |cap: usize, auto: bool, measured: bool| -> Vec<(ServerConfig, PoolConfig)> {
        (0..5)
            .map(|i| {
                let s: ServerConfig = serde_json::from_value(serde_json::json!({
                    "host": format!("s{i}.example"), "port": 119, "connections": 20
                }))
                .unwrap();
                let c = PoolConfig {
                    connections: 20,
                    line_cap_fleet: cap,
                    line_cap_auto: auto,
                    line_anchor_measured: measured,
                    ..PoolConfig::default()
                };
                (s, c)
            })
            .collect()
    };
    assert_eq!(shard_basis(&fleet(25, true, false)), LINE_CAP_MAX_FLEET);
    assert_eq!(shard_basis(&fleet(25, true, true)), 100);
    assert_eq!(shard_basis(&fleet(25, false, false)), 100, "typed fleet");
    assert_eq!(shard_basis(&fleet(0, true, false)), 100, "cap off");
}

/// Tick [`regret_step`] once a second from `t0` over `rates` (MB/s), all
/// `fleet` sockets up, evidence on. Returns the fleet after each tick.
fn regret_run(r: Regret, fleet: usize, t0: u64, rates: &[u64]) -> (Vec<usize>, Regret) {
    let (mut r, mut cap, mut seen) = (r, fleet, Vec::new());
    for (i, mbs) in rates.iter().enumerate() {
        let (f, next) = regret_step(
            r,
            cap,
            cap,
            t0 + i as u64 * 1_000,
            mbs * 1_000_000,
            cap,
            cap,
            true,
        );
        r = next;
        cap = f;
        seen.push(cap);
    }
    (seen, r)
}

/// GitHub #103, 25 Oct 2026, the reporter's second 1.9.0 job: 70 -> 100 on
/// a line moving ~340 MB/s, after which the total settled at ~215 (63%).
/// Three settled readings under 70% of the best step the fleet back to 70
/// and hold it.
#[test]
fn a_raise_that_cut_the_total_is_stepped_back_and_held() {
    let (f, r) = regret_step(Regret::default(), 70, 100, 0, 340_000_000, 70, 70, true);
    assert_eq!(f, 100);
    // 279 is 82% of the best, no strike; 216, 215 and 214 are under 70%
    // and step back on the third.
    let (seen, r) = regret_run(r, 100, 2_000, &[279, 216, 215, 214, 216]);
    assert_eq!(seen, vec![100, 100, 100, 70, 70], "{seen:?}");
    // Held: the arms asking for more again get no more than 70.
    let (f, _) = regret_step(r, 70, 100, 9_000, 215_000_000, 70, 70, true);
    assert_eq!(f, 70, "a stepped-back fleet grew again");
}

/// A raise that paid, or held the line level, is never stepped back.
#[test]
fn a_raise_that_paid_or_held_is_kept() {
    for after in [[360u64, 380, 390, 400], [335, 330, 340, 338]] {
        let (_, r) = regret_step(Regret::default(), 70, 100, 0, 340_000_000, 70, 70, true);
        let (seen, _) = regret_run(r, 100, 2_000, &after);
        assert!(seen.iter().all(|&f| f == 100), "{after:?}: {seen:?}");
    }
}

/// One bad reading is noise: the strikes have to be consecutive.
#[test]
fn a_single_dip_does_not_step_back() {
    let (_, r) = regret_step(Regret::default(), 70, 100, 0, 340_000_000, 70, 70, true);
    let (seen, _) = regret_run(r, 100, 2_000, &[200, 200, 330, 200, 200, 330, 200]);
    assert!(seen.iter().all(|&f| f == 100), "{seen:?}");
}

/// No evidence, no strike: a zero reading (queue-dry, the tail) and a
/// reading the client limited (a full holds ledger, a refusal) neither
/// strike nor step back, and a rung still connecting is not judged.
#[test]
fn the_step_back_only_reads_line_evidence() {
    let (_, r0) = regret_step(Regret::default(), 70, 100, 0, 340_000_000, 70, 70, true);
    let mut r = r0;
    for t in 0..6u64 {
        let (f, n) = regret_step(r, 100, 100, 2_000 + t * 1_000, 0, 100, 100, true);
        assert_eq!(f, 100);
        r = n;
    }
    let mut r = r0;
    for t in 0..6u64 {
        let (f, n) = regret_step(r, 100, 100, 2_000 + t * 1_000, 150_000_000, 100, 100, false);
        assert_eq!(f, 100, "a client-limited reading stepped back");
        r = n;
    }
    // 60 of 100 up and inside the max dwell: not settled, not judged.
    let mut r = r0;
    for t in 0..6u64 {
        let (f, n) = regret_step(r, 100, 100, 2_000 + t * 1_000, 150_000_000, 100, 60, true);
        assert_eq!(f, 100, "a rung still connecting was judged");
        r = n;
    }
}

/// A drop long after the raise is not that raise's fault.
#[test]
fn a_drop_past_the_window_is_not_blamed_on_the_raise() {
    let (_, r) = regret_step(Regret::default(), 70, 100, 0, 340_000_000, 70, 70, true);
    let t0 = LINE_CAP_REGRET_WINDOW_MS + 1_000;
    let (seen, _) = regret_run(r, 100, t0, &[150, 150, 150, 150]);
    assert!(seen.iter().all(|&f| f == 100), "{seen:?}");
}

/// The baseline is the BEST rate since the raise, not the reading at it:
/// a raise usually lands while the rung below is still ramping. The rig
/// in fault_rigs/linecap_rigs.rs read 0.39 MB/s at its raise, 1.03 MB/s
/// three seconds later and 0.64 once the line had collapsed - under the
/// reading at the raise it would never have stepped back.
#[test]
fn the_step_back_baseline_is_the_best_since_the_raise() {
    let (_, r) = regret_step(Regret::default(), 50, 55, 0, 390_000, 50, 50, true);
    let rates_kb = [1_030u64, 730, 650, 640, 630];
    let (mut r, mut cap, mut seen) = (r, 55, Vec::new());
    for (i, kb) in rates_kb.iter().enumerate() {
        let (f, n) = regret_step(
            r,
            cap,
            cap,
            2_000 + i as u64 * 1_000,
            kb * 1_000,
            55,
            55,
            true,
        );
        r = n;
        cap = f;
        seen.push(cap);
    }
    assert_eq!(seen, vec![55, 55, 55, 55, 50], "{seen:?}");
}

/// 8 Nov 2026: a slot the governor wakes mid-run dials at once, still
/// paced against its own server's other dials, and never waits out the
/// `ramp_delay x slot` its high slot number used to charge it. The loopback
/// A/B in `research/LINECAP-PROBE-DOUBLING-2026-11-08.md` measured the old
/// wait as 0.75-2.85 s after every raise, with a probe rung waiting on it.
#[tokio::test(start_paused = true)]
async fn a_woken_slot_dials_at_once_but_never_closer_than_the_gap() {
    let (sh, _) = seeded_fleet(20);
    let gap = std::time::Duration::from_millis(150);
    let ms = |d: std::time::Duration| d.as_millis() as u64;
    // A fleet admitted together keeps the old stagger, in admission order.
    let start: Vec<u64> = (0..5)
        .map(|_| ms(super::super::dial_pace(&sh, 0, gap)))
        .collect();
    assert_eq!(start, [0, 150, 300, 450, 600]);
    // The other server is paced on its own.
    assert_eq!(ms(super::super::dial_pace(&sh, 1, gap)), 0);
    // Ten seconds on, a raise wakes slots 5-9: the first dials at once,
    // where `ramp_delay x 5` used to hold it 750 ms.
    tokio::time::advance(std::time::Duration::from_secs(10)).await;
    let raised: Vec<u64> = (0..5)
        .map(|_| ms(super::super::dial_pace(&sh, 0, gap)))
        .collect();
    assert_eq!(raised, [0, 150, 300, 450, 600]);
}

/// 8 Nov 2026: the probe's proven ceiling is the PRIMARY servers' whole
/// grant, never [`LINE_CAP_SUPPLY_MAX_FLEET`], and a fill tier's
/// connections are not in it.
#[test]
fn the_probe_ceiling_is_the_primaries_grant() {
    let fleet = |rows: &[(u32, usize)]| -> Vec<(ServerConfig, PoolConfig)> {
        rows.iter()
            .enumerate()
            .map(|(i, &(level, n))| {
                let s: ServerConfig = serde_json::from_value(serde_json::json!({
                    "host": format!("s{i}.example"), "port": 119,
                    "connections": n, "level": level
                }))
                .unwrap();
                let c = PoolConfig {
                    connections: n,
                    line_cap_uncapped: n,
                    ..PoolConfig::shipped()
                };
                (s, c)
            })
            .collect()
    };
    // GH #103's shape: two primaries (100 + 50) and two fill servers.
    let gh103 = fleet(&[(0, 100), (0, 50), (1, 50), (1, 90)]);
    assert_eq!(seed_primary_grant(&gh103), 150);
    assert_eq!(probe_ceiling(seed_primary_grant(&gh103)), 150);
    // Five primaries of 100: past the old 100 backstop.
    let five = fleet(&[(0, 100); 5]);
    assert_eq!(probe_ceiling(seed_primary_grant(&five)), 500);
    // Small accounts never pull it under the first ceiling, and no claim
    // holds it there.
    assert_eq!(
        probe_ceiling(seed_primary_grant(&fleet(&[(0, 10), (0, 10)]))),
        LINE_CAP_MAX_FLEET
    );
    assert_eq!(probe_ceiling(0), LINE_CAP_MAX_FLEET);
    // Relative tiering: a fleet of level-1 and level-2 servers has its
    // level-1 servers as the primaries.
    assert_eq!(
        seed_primary_grant(&fleet(&[(1, 60), (2, 40), (1, 70)])),
        130
    );
}

/// 8 Nov 2026: with a primaries' grant of 500, a fast seed jumps only to
/// [`LINE_CAP_SUPPLY_MAX_FLEET`], and every rung past it must pay. A line
/// 100 sockets already fill (12 Gbit at 120 Mbit a socket) stops there;
/// one whose sockets stay the limit walks 100 -> 200 -> 400 -> 500.
#[test]
fn past_100_the_probe_climbs_only_on_rungs_that_pay() {
    let full = probe_run_to(
        LINE_CAP_DEFAULT_FLEET,
        30,
        LINE_CAP_MAX_FLEET,
        500,
        false,
        |d| (mbit(120) * d as u64).min(mbit(12_000)),
    );
    assert_eq!(full[1], LINE_CAP_SUPPLY_MAX_FLEET, "{full:?}");
    assert!(full.iter().all(|&f| f <= 200), "{full:?}");
    let open = probe_run_to(
        LINE_CAP_DEFAULT_FLEET,
        30,
        LINE_CAP_MAX_FLEET,
        500,
        false,
        |d| mbit(120) * d as u64,
    );
    assert!(open.contains(&200) && open.contains(&400), "{open:?}");
    assert_eq!(*open.last().unwrap(), 500, "{open:?}");
}

/// 8 Nov 2026: [`water_fill`] is the equal split while every ceiling
/// holds its share, and passes what a small account cannot take to the
/// rest - GH #103's fleet at 150 (primaries' pool 140 after the two
/// fill floors) gives newsdemon its knee of 33 and frugal its 100.
#[test]
fn water_fill_passes_a_small_accounts_slice_on() {
    assert_eq!(water_fill(140, &[100, 100]), vec![70, 70]);
    assert_eq!(water_fill(100, &[20, 20, 20, 20, 20]), vec![20; 5]);
    assert_eq!(water_fill(140, &[100, 33]), vec![100, 33]);
    assert_eq!(water_fill(140, &[100, 50]), vec![90, 50]);
    assert_eq!(water_fill(90, &[45, 45]), vec![45, 45]);
    // More than every ceiling together: nobody past its own.
    assert_eq!(water_fill(300, &[100, 50]), vec![100, 50]);
    assert_eq!(water_fill(0, &[10, 10]), vec![0, 0]);
    // Smallest first, whatever the order they arrive in.
    assert_eq!(water_fill(150, &[10, 100, 100]), vec![10, 70, 70]);
}

/// 9 Nov 2026: [`recall_check`] waits for the fleet to be up and dwelt,
/// then keeps a recalled fleet on a line moving the cold gate and sends
/// it back below it.
#[test]
fn a_recalled_fleet_is_judged_once_it_is_up() {
    let fast = mbit(5_000);
    let slow = LINE_CAP_PROBE_COLD_MIN_BPS - 1;
    // Not dwelt, not up, or no reading: no answer yet.
    assert_eq!(recall_check(0, 500, fast, 100, 100, 100), None);
    assert_eq!(recall_check(0, 2_000, fast, 100, 60, 60), None);
    assert_eq!(recall_check(0, 2_000, 0, 100, 100, 100), None);
    // Up and dwelt.
    assert_eq!(recall_check(0, 1_000, fast, 100, 100, 100), Some(true));
    assert_eq!(recall_check(0, 1_000, slow, 100, 100, 100), Some(false));
    assert_eq!(
        recall_check(0, 1_000, LINE_CAP_PROBE_COLD_MIN_BPS, 100, 100, 100),
        Some(true),
        "exactly at the gate keeps it"
    );
    // A slow line is told from a fleet still connecting: 60 of 100 up
    // carrying 100 Mbit project to 167 Mbit, under the gate, so it falls
    // back without waiting; the same 60 carrying 1 Gbit wait for the rest.
    assert_eq!(recall_check(0, 1_000, mbit(100), 100, 60, 60), Some(false));
    assert_eq!(recall_check(0, 1_000, mbit(1_000), 100, 60, 60), None);
    // An account that never grants the last sockets is judged anyway.
    assert_eq!(
        recall_check(0, LINE_CAP_PROBE_MAX_DWELL_MS, slow, 100, 60, 60),
        Some(false)
    );
    // B015 (18 Nov 2026 sweep): a cold ramp. 26 sessions up at the
    // judgement, only 13 of them up across the gauge's window, carrying
    // 3.6 MB/s between them: over the 26 that projects 13.8 MB/s for
    // the fleet (under the gate, the old false fall-back), over the 13
    // that were really carrying it 27.7 MB/s - a line that earns the
    // fleet, so no answer yet. And no early exit at all on a first tick
    // with nothing up before it.
    assert_eq!(recall_check(0, 1_000, 3_600_000, 100, 26, 13), None);
    assert_eq!(recall_check(0, 1_000, 3_600_000, 100, 26, 0), None);
}

/// Two servers of 100 sockets on a measured 10 Gbit anchor, seeded at a
/// RECALLED fleet of `recall` (the curve alone would seed `from`) and
/// started under `hold`, with `dialling` sockets admitted.
fn recalled_fleet(
    recall: usize,
    from: usize,
    hold: usize,
) -> (Arc<Shared>, Vec<Arc<ConnTarget>>, Arc<LiveStats>) {
    let targets: Vec<_> = (0..2)
        .map(|_| ConnTarget::new(server_share(recall, 2)))
        .collect();
    let mut servers = anchor_cfgs(&[true, true], mbit(10_000));
    for (i, (sc, pc)) in servers.iter_mut().enumerate() {
        sc.connections = 100;
        pc.connections = 100;
        pc.live_target = Some(targets[i].clone());
        pc.line_cap_fleet = recall;
        pc.line_cap_uncapped = 100;
        pc.line_cap_auto = true;
        pc.line_anchor_measured = true;
        pc.line_cap_recall_from = from;
        pc.line_cap_hold = hold;
    }
    let live = LiveStats::for_servers(&servers);
    for (_, pc) in servers.iter_mut() {
        pc.live = Some(live.clone());
    }
    let sh = Shared::new(vec![ArticleReq::fresh("<a@x>")], &servers).0;
    sh.workers_live.store(200, Ordering::Release);
    sh.parked_total.store(200 - recall, Ordering::Release);
    (sh, targets, live)
}

/// The case the check exists for: last night's 100 sockets handed to a
/// run on a line now moving 100 Mbit (a laptop moved, an anchor that has
/// not learned down yet). Once the fleet has dwelt, it goes back to the
/// seed the curve would have given it, and that is the verdict banked
/// for the next job.
#[test]
fn a_recalled_fleet_on_a_slow_line_falls_back_to_the_seed() {
    let (sh, targets, live) = recalled_fleet(100, 50, 0);
    // Judged at the dwell cap (the fixture holds no sessions), so a
    // second past it. Later ticks are the supply arm's own business.
    feed_and_tick(&sh, 12, mbit(100), false);
    assert!(
        targets.iter().all(|t| t.get() == server_share(50, 2)),
        "{:?}",
        targets.iter().map(|t| t.get()).collect::<Vec<_>>()
    );
    assert_eq!(live.line_cap_settled.load(Ordering::Relaxed), 50);
}

/// The same recalled fleet on a line that still earns it stays put: the
/// probe's first judgement reads a fast seed already at its bound and
/// stops, which banks the same fleet again.
#[test]
fn a_recalled_fleet_on_a_fast_line_starts_and_stays_there() {
    let (sh, targets, live) = recalled_fleet(100, 50, 0);
    feed_and_tick(&sh, 14, mbit(5_000), false);
    assert!(
        targets.iter().all(|t| t.get() == server_share(100, 2)),
        "{:?}",
        targets.iter().map(|t| t.get()).collect::<Vec<_>>()
    );
    assert_eq!(live.line_cap_settled.load(Ordering::Relaxed), 100);
    assert_eq!(live.line_cap_hold.load(Ordering::Relaxed), 0);
}

/// A step-back the last job made is held from the start: a fast seed
/// that would jump to 100 stops at the hold, and the gauge carries the
/// hold forward so the daemon keeps it until it expires.
#[test]
fn a_remembered_step_back_holds_the_climb() {
    let (sh, targets, live) = recalled_fleet(25, 0, 50);
    assert_eq!(live.line_cap_hold.load(Ordering::Relaxed), 50);
    sh.parked_total.store(200 - 25, Ordering::Release);
    let now = feed_and_tick(&sh, 6, mbit(5_000), false);
    sh.parked_total.store(200 - 50, Ordering::Release);
    feed_and_tick_from(&sh, now, 14, mbit(5_000), false);
    let got: Vec<_> = targets.iter().map(|t| t.get()).collect();
    assert!(
        got.iter().all(|&t| t == server_share(50, 2)),
        "the hold is the ceiling: {got:?}"
    );
    assert_eq!(live.line_cap_settled.load(Ordering::Relaxed), 50);
}

/// A hold under the seed is no reason to shrink it: it bounds a climb.
#[test]
fn a_hold_under_the_seed_never_shrinks_it() {
    let (sh, targets, _live) = recalled_fleet(50, 0, 25);
    feed_and_tick(&sh, 14, mbit(5_000), false);
    assert!(targets.iter().all(|t| t.get() == server_share(50, 2)));
}

/// A job that ends before its probe stops still banks the fleet it was
/// raised to (`line_cap_finish`) - and a run never raised banks nothing.
#[test]
fn a_short_job_banks_the_fleet_it_ran_dry_at() {
    let (sh, _targets, live) = recalled_fleet(25, 0, 0);
    sh.parked_total.store(200 - 25, Ordering::Release);
    let now = feed_and_tick(&sh, 4, mbit(5_000), false);
    assert_eq!(
        live.line_cap_settled.load(Ordering::Relaxed),
        0,
        "still climbing"
    );
    feed_and_tick_from(&sh, now, 2, mbit(5_000), true);
    sh.line_cap_finish();
    let running = live.line_cap_fleet.load(Ordering::Relaxed);
    assert!(running > 25, "the fixture must have raised: {running}");
    assert_eq!(live.line_cap_settled.load(Ordering::Relaxed), running);
    // Seeded at the anchor curve's own 50, as the fleet build seeds it.
    let (sh, _targets, live) = recalled_fleet(50, 0, 0);
    feed_and_tick(&sh, 4, mbit(100), true);
    sh.line_cap_finish();
    assert_eq!(live.line_cap_settled.load(Ordering::Relaxed), 0);
}

/// The slow-line fallback answers inside a queue-dry tail too: a small
/// job on a recalled fleet can run dry in its first seconds, and waiting
/// for a non-tail reading left the stale fleet running AND banked.
#[test]
fn a_recalled_fleet_falls_back_even_once_the_queue_is_dry() {
    let (sh, targets, live) = recalled_fleet(100, 50, 0);
    feed_and_tick(&sh, 12, mbit(100), true);
    assert!(targets.iter().all(|t| t.get() == server_share(50, 2)));
    assert_eq!(live.line_cap_settled.load(Ordering::Relaxed), 50);
}

/// NP-19: a typed line of u64::MAX over a one-byte-a-second socket used
/// to overflow the rung multiply (a panic in debug); both sizing arms
/// now saturate rather than wrap or truncate.
#[test]
fn an_absurd_line_saturates_instead_of_overflowing() {
    let n = sockets_for_carry(u64::MAX, 1);
    assert!(n >= LINE_CAP_RUNG, "{n}");
    assert_eq!(fleet_for_line(u64::MAX), LINE_CAP_MAX_FLEET);
}

/// B012 (18 Nov 2026 sweep): a rung judged on a tick the held-span
/// ledger gates must not latch the probe for the run. The gate lowers
/// `ceiling` and `proven` to the first ceiling for that tick only, and
/// `probe_step` read the lowered bound as "the ceiling was reached" and
/// set `done`. On a gated tick the probe judges nothing and restarts the
/// dwell; once the ledger drains the same rung pays and climbs.
#[test]
fn a_holds_gated_tick_never_latches_the_probe() {
    let rung = Probe {
        fleet: LINE_CAP_MAX_FLEET,
        since: 0,
        base: Some((mbit(1_050), 35)),
        done: false,
        paid: true,
    };
    let at = LINE_CAP_PROBE_SETTLE_MS + 10;
    let rate = mbit(1_500);
    let fleet = LINE_CAP_MAX_FLEET;
    // The old path: judged under the gate, ceiling = proven = 50, the
    // rung pays and still latches.
    let (_, latched) = probe_step(rung, fleet, at, rate, fleet, fleet, fleet, fleet, false);
    assert!(latched.done, "the shape this pins: a lowered bound latches");
    // The gated tick: nothing judged, the dwell restarts, nothing latched.
    let (want, held) = probe_hold(rung, fleet, at);
    assert_eq!(want, fleet);
    assert!(!held.done);
    assert_eq!(held.since, at, "the dwell is restarted, not carried");
    // The ledger drains: the same rung, judged on a clean window, climbs.
    let later = at + LINE_CAP_PROBE_SETTLE_MS + 10;
    let (want, next) = probe_step(held, fleet, later, rate, fleet, fleet, fleet, 150, false);
    assert!(want > LINE_CAP_MAX_FLEET, "the probe walks on: {want}");
    assert!(!next.done);
}
