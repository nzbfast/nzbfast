//! The tail-optimization campaign's payout/safety rigs (TODO 113).
//!
//! Moved verbatim out of pool.rs's inline `tests` mod: these are the
//! chaos-rig legs (payout_*, safety_*, flap/gauntlet/fight, CRC-retry
//! storms, TTFB hedge) that grew the file past its size-gate entry
//! during the 5 Aug fault campaign. A child module of `pool` (same
//! pattern as unit_tests.rs) so private internals stay reachable via
//! `super::*`; sibling `#[cfg(test)]` mods cannot share helpers, so the
//! rig helpers (payout_leg and friends) live here with every test that
//! uses them.

use super::*;

/// Payout rig: run one full fetch against mock servers and return
/// (elapsed, done-count, reconnect-note ring). Every leg must
/// complete every article - a payout that loses data is a loss.
pub(super) async fn payout_leg(
    servers: Vec<(ServerConfig, PoolConfig)>,
    ids: Vec<ArticleReq>,
) -> (Duration, usize, Vec<String>) {
    let live = LiveStats::for_servers(&servers);
    let servers: Vec<(ServerConfig, PoolConfig)> = servers
        .into_iter()
        .map(|(s, mut c)| {
            c.live = Some(live.clone());
            (s, c)
        })
        .collect();
    let (tx, mut rx) = mpsc::channel(64);
    let t0 = Instant::now();
    let fetch = tokio::spawn(async move { fetch_all_multi(&servers, ids, tx).await });
    let collect = tokio::spawn(async move {
        let mut done = 0usize;
        while let Some(o) = rx.recv().await {
            if matches!(o, FetchOutcome::Done { .. }) {
                done += 1;
            }
        }
        done
    });
    tokio::time::timeout(Duration::from_secs(120), fetch)
        .await
        .expect("payout leg hung")
        .unwrap();
    let elapsed = t0.elapsed();
    let done = collect.await.unwrap();
    let notes: Vec<String> = live
        .events
        .lock()
        .unwrap()
        .iter()
        .map(|e| format!("{} {}", e.host, e.detail))
        .collect();
    (elapsed, done, notes)
}

pub(super) fn payout_server(
    srv: &crate::mock::MockServer,
    conns: usize,
    cfg: PoolConfig,
) -> (ServerConfig, PoolConfig) {
    let mut sc = srv.server_config();
    sc.connections = conns as u32;
    (
        sc,
        PoolConfig {
            connections: conns,
            ramp_delay: Duration::from_millis(0),
            ..cfg
        },
    )
}

/// PAYOUT: hedged requests, in the one shape the OLD rules cannot
/// see. A single article stalls on a server whose other connection
/// stays healthy - so the owner never reads as slow (the 2x rate
/// rule stays dark) and the only rescues are the flat 8 s stale
/// rule (off) versus the hedge's adaptive bound (on). Both servers
/// are throttled to EQUAL per-connection rates for the same reason.
/// The first version of this rig stalled ids early on an unthrottled
/// server and proved something else entirely: the rate rule rescued
/// everything in 500 ms because a hung loopback server's per-worker
/// rate collapses instantly. That is worth knowing - the existing
/// rules already cover the whole-server-degraded shape - but the
/// hedge exists for the single-straggler-on-a-healthy-server shape,
/// which is what this rig now builds.
///
/// 9 SEP 2026: IT DOES NOT, and this rig is named OUT of nightly's
/// pool-rig filter until it is re-priced (claim
/// `red-long-suites-c765a60a`). The premise above is written for ONE
/// stall; the fixture below builds SIX on a server holding 3 of the 4
/// connections. The slow-owner comparison is per WORKER and a stalled
/// worker still divides the owner's rate, so two concurrent stalls put
/// A at 13.3 KB/s against B's 40 and the 2x rule fires after all -
/// rescuing at ~3 s where the `off > 9 s` precondition assumes the flat
/// 8 s. Both legs sample that race: on an idle box the hedge-ON leg has
/// twice finished fast with ZERO hedges issued, so the payout assertion
/// passes for the wrong reason as often as the precondition fails. The
/// engine is fine - every leg completes all 80 articles and wins all 6
/// dups. Numbers, per-rule tallies and three re-pricing sketches:
/// research/HEDGE-PAYOUT-RIG-CANNOT-ISOLATE-THE-HEDGE-2026-09-09.md
#[tokio::test(flavor = "multi_thread")]
#[ignore = "wall-clock payout measurement - flaky under suite load, run with --ignored"]
async fn payout_hedge_rescues_stalls_in_under_a_second_not_eight() {
    let data: Vec<u8> = (0..640_000u32).map(|i| i as u8).collect();
    let mk_maps = || {
        let mut articles = std::collections::HashMap::new();
        let segs = crate::mock::make_file_articles("h.bin", &data, 8_000, "hp", &mut articles);
        (articles, segs)
    };
    let (arts_a, segs) = mk_maps();
    let (arts_b, _) = mk_maps();
    // Stragglers late in the queue, so the owner has a healthy rate
    // history when they hit. Several of them, and A gets 3 of the 4
    // connections below, because the mock's stall triggers on the
    // FIRST request for an id wherever it lands: a single stalled id
    // first-requested by healthy B proves nothing, and which server
    // wins that race is a coin flip. Six ids against a 3:1 fleet
    // makes "no stall ever bit A" a (1/4)^6 event.
    let stall: std::collections::HashSet<String> = [55, 59, 63, 67, 71, 75]
        .into_iter()
        .map(|i| format!("<{}>", segs[i].0))
        .collect();
    let leg = |hedge: bool| {
        let arts_a = arts_a.clone();
        let arts_b = arts_b.clone();
        let stall = stall.clone();
        let ids: Vec<ArticleReq> = segs
            .iter()
            .map(|(id, _, _)| ArticleReq::fresh(format!("<{id}>")))
            .collect();
        async move {
            // 40 KB/s per connection stretches the run to ~4 s of
            // pre-stall history. That matters: the old rate rule
            // rescues once the hung server's RUN-AVERAGE decays
            // past 2x, and that crossing lands at roughly four
            // times the stall's onset - a fast rig compresses it
            // right onto the hedge's own timescale and the two
            // become indistinguishable (measured: 2.2 s vs 1.9 s
            // at 200 KB/s). At 40 KB/s the old rules answer at
            // ~11 s (flat-8s stale wins the crossing race), the
            // hedge at ~5 s, and the gap is the payout.
            let equal_rate = crate::mock::Throttle {
                per_conn_bps: 40_000,
                ..Default::default()
            };
            let a = crate::mock::MockServer::start(
                arts_a,
                crate::mock::Chaos {
                    stall,
                    throttle: equal_rate.clone(),
                    ..Default::default()
                },
            )
            .await;
            let b = crate::mock::MockServer::start(
                arts_b,
                crate::mock::Chaos {
                    throttle: equal_rate,
                    ..Default::default()
                },
            )
            .await;
            let cfg = PoolConfig {
                hedge,
                window: 2,
                read_timeout: Duration::from_secs(12),
                ..Default::default()
            };
            let servers = vec![payout_server(&a, 3, cfg.clone()), payout_server(&b, 1, cfg)];
            let r = payout_leg(servers, ids).await;
            println!(
                "  leg: A served {} accepted {} · B served {} accepted {}",
                a.served.load(Ordering::Relaxed),
                a.accepted.load(Ordering::Relaxed),
                b.served.load(Ordering::Relaxed),
                b.accepted.load(Ordering::Relaxed),
            );
            r
        }
    };
    let (off, done_off, _) = leg(false).await;
    let (on, done_on, _) = leg(true).await;
    println!("hedge payout: off {off:?} on {on:?}");
    assert_eq!(done_off, segs.len());
    assert_eq!(done_on, segs.len());
    // Off: the stragglers wait for whichever old rule answers first
    // (flat-8s stale, or the run-average crossing).
    assert!(
        off > Duration::from_secs(9),
        "off leg finished too fast for the stalls to have bitten \
         ({off:?}) - rig broken"
    );
    // On: the hedge rescues at the adaptive bound. Measured over
    // repeated runs: off 11.9-13.0 s, on 6.2-7.9 s - a ratio bound
    // absorbs the serialization variance through B's single idle
    // connection where an absolute one flaked.
    assert!(
        on.as_secs_f64() < off.as_secs_f64() * 0.75,
        "hedge paid out nothing ({on:?} vs {off:?})"
    );
}

/// PAYOUT: slope recycle. One degraded session (8 KB/s against
/// healthy 100 KB/s siblings) on a single server. Reactive rules
/// cannot dup same-server outside the tail; the slope recycle
/// redials the degraded session as soon as it proves itself slow,
/// and the replacement is healthy. Slow by construction (~1 min for
/// both legs) - run explicitly.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "payout measurement (~1 min) - run with --ignored"]
async fn payout_slope_recycle_frees_a_degraded_session() {
    let data: Vec<u8> = (0..6_000_000u32).map(|i| i as u8).collect();
    let mut articles = std::collections::HashMap::new();
    let segs = crate::mock::make_file_articles("s.bin", &data, 50_000, "sp", &mut articles);
    let leg = |slope: bool| {
        let articles = articles.clone();
        let ids: Vec<ArticleReq> = segs
            .iter()
            .map(|(id, _, _)| ArticleReq::fresh(format!("<{id}>")))
            .collect();
        async move {
            let srv = crate::mock::MockServer::start(
                articles,
                crate::mock::Chaos {
                    slow_conn: Some((1, 8_000)),
                    throttle: crate::mock::Throttle {
                        per_conn_bps: 100_000,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .await;
            let cfg = PoolConfig {
                recycle_slope: slope,
                ..Default::default()
            };
            payout_leg(vec![payout_server(&srv, 3, cfg)], ids).await
        }
    };
    let (off, done_off, notes_off) = leg(false).await;
    let (on, done_on, notes_on) = leg(true).await;
    println!("slope payout: off {off:?} on {on:?} (notes on: {notes_on:?})");
    assert_eq!(done_off, segs.len());
    assert_eq!(done_on, segs.len());
    assert!(
        notes_on.iter().any(|n| n.contains("degraded session")),
        "slope recycle never fired on the degraded-session rig"
    );
    assert!(
        !notes_off.iter().any(|n| n.contains("degraded session")),
        "off leg recycled - knob leak"
    );
    assert!(
        on < off,
        "recycling the degraded session did not pay ({on:?} vs {off:?})"
    );
}

/// PAYOUT: hot spare. Connections die every 5 bodies and a dial
/// costs 250 ms (the mock's greeting delay standing in for
/// TCP+TLS+AUTH). The spare pays that cost in the background; the
/// workers' critical path skips it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "wall-clock payout measurement - flaky under suite load, run with --ignored"]
async fn payout_hot_spare_hides_reconnect_latency() {
    let data: Vec<u8> = (0..1_800_000u32).map(|i| i as u8).collect();
    let mut articles = std::collections::HashMap::new();
    let segs = crate::mock::make_file_articles("k.bin", &data, 20_000, "ks", &mut articles);
    let leg = |spare: bool| {
        let articles = articles.clone();
        let ids: Vec<ArticleReq> = segs
            .iter()
            .map(|(id, _, _)| ArticleReq::fresh(format!("<{id}>")))
            .collect();
        async move {
            let srv = crate::mock::MockServer::start(
                articles,
                crate::mock::Chaos {
                    drop_after: 8,
                    greet_delay_ms: 250,
                    // Throttled so deaths arrive slower than the
                    // spare's refill cycle (poll + greet ~750 ms) -
                    // the realistic shape; unthrottled loopback
                    // kills sessions every few ms and no filler
                    // could keep up (nor would it need to: that
                    // shape is a dead server, not a flapping one).
                    throttle: crate::mock::Throttle {
                        per_conn_bps: 200_000,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .await;
            let cfg = PoolConfig {
                hot_spare: spare,
                connect_backoff: Duration::from_millis(50),
                ..Default::default()
            };
            payout_leg(vec![payout_server(&srv, 3, cfg)], ids).await
        }
    };
    let (off, done_off, _) = leg(false).await;
    let (on, done_on, _) = leg(true).await;
    println!("spare payout: off {off:?} on {on:?}");
    assert_eq!(done_off, segs.len());
    assert_eq!(done_on, segs.len());
    // The saving is bounded by the filler's 500 ms refill cycle
    // against this rig's ~300 ms death spacing (~2-3 of 11 deaths
    // covered, ~200 ms measured). Real sessions die minutes apart,
    // where every death is covered; the refill cadence is the
    // tuning lever if this graduates.
    assert!(
        on + Duration::from_millis(100) < off,
        "the spare hid no reconnect latency ({on:?} vs {off:?})"
    );
}

/// Flap breaker: six established-session deaths inside the window
/// flip a server to flapping (a trickle outside it never does); the
/// clamp needs another live server; the keeper slot is claimed
/// exactly once.
#[tokio::test]
async fn flap_breaker_clamps_a_flapping_server_to_one_keeper() {
    let mk = |host: &str| {
        (
            ServerConfig {
                host: host.into(),
                port: 119,
                tls: false,
                username: None,
                password: None,
                connections: 1,
                pin_connections: false,
                level: 0,
                group: None,
                retention_days: 0,
                rcvbuf: None,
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
            PoolConfig::default(),
        )
    };
    let servers = vec![mk("flappy"), mk("steady")];
    let reqs: Vec<ArticleReq> = (0..4)
        .map(|i| ArticleReq::fresh(format!("<f{i}>")))
        .collect();
    let (shared, _) = Shared::new(reqs, &servers);
    shared.alive[1].store(1, Ordering::Relaxed);

    // Each death is of a freshly dialled session: deaths with no redial
    // between them are one episode (20 Nov 2026 sweep pool-nntp-1).
    let fresh_death = || {
        let t = SessionTally::up(&shared, 0);
        shared.note_flap(0);
        drop(t);
    };
    for _ in 0..(FLAP_DEATHS - 1) {
        fresh_death();
    }
    assert!(!shared.is_flapping(0), "one short of the threshold");
    fresh_death();
    assert!(shared.is_flapping(0));
    assert!(shared.other_live(0), "steady is live");

    // Keeper slot: exactly one claimant wins (the default target is
    // one, however many capacity bounces were sampled).
    let claim = |target: usize| {
        shared.flap_keeper[0]
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |k| {
                (k < target).then_some(k + 1)
            })
            .is_ok()
    };
    let target = shared.flap_keeper_target(0, &servers[0].1);
    assert_eq!(target, 1, "shipped default: one keeper");
    assert!(claim(target), "first claim takes the keeper slot");
    assert!(!claim(target), "second claim must lose");

    // A lone server is never clamped - churn beats zero throughput.
    shared.alive[1].store(0, Ordering::Relaxed);
    assert!(!shared.other_live(0), "no other live server");
}

/// Cap-aware keepers (TODO 115): with `flap_cap_keepers` on, the
/// keeper target follows the OBSERVED accept cap - sessions held at
/// the moment a dial bounced off a capacity refusal - never above
/// the connection budget, and stays at the conservative one when no
/// bounce was ever sampled or the knob is off.
#[tokio::test]
async fn flap_keeper_target_follows_observed_cap() {
    let mk = |host: &str, cap_aware: bool| {
        (
            ServerConfig {
                host: host.into(),
                port: 119,
                tls: false,
                username: None,
                password: None,
                connections: 8,
                pin_connections: false,
                level: 0,
                group: None,
                retention_days: 0,
                rcvbuf: None,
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
                connections: 8,
                flap_cap_keepers: cap_aware,
                ..PoolConfig::default()
            },
        )
    };
    let servers = vec![mk("burned", true), mk("steady", true)];
    let reqs: Vec<ArticleReq> = (0..4)
        .map(|i| ArticleReq::fresh(format!("<f{i}>")))
        .collect();
    let (shared, _) = Shared::new(reqs, &servers);

    // No bounce ever sampled: the clamp stays at one.
    assert_eq!(shared.flap_keeper_target(0, &servers[0].1), 1);

    // Two sessions held when the dial bounced: target 2.
    shared.sessions[0].store(2, Ordering::Release);
    shared.note_cap_bounce(0, shared.sessions[0].load(Ordering::Acquire));
    assert_eq!(shared.flap_keeper_target(0, &servers[0].1), 2);

    // A later bounce against ghost-held slots (fewer of OUR
    // sessions live) must not shrink the estimate.
    shared.sessions[0].store(0, Ordering::Release);
    shared.note_cap_bounce(0, shared.sessions[0].load(Ordering::Acquire));
    assert_eq!(shared.flap_keeper_target(0, &servers[0].1), 2);

    // The connection budget is a hard ceiling - the account's own
    // limits (and max_source_ips-derived caps) already landed there.
    shared.sessions[0].store(30, Ordering::Release);
    shared.note_cap_bounce(0, shared.sessions[0].load(Ordering::Acquire));
    assert_eq!(shared.flap_keeper_target(0, &servers[0].1), 8);

    // Knob off: shipped behavior, one keeper, whatever was seen.
    let off = mk("burned", false);
    assert_eq!(shared.flap_keeper_target(0, &off.1), 1);
}

/// PAYOUT (fault campaign, TODO 111): the IP-cap flap - the
/// production eweka shape. Server "burned" allows 2 concurrent
/// sessions (the rest bounce off a 502 cap refusal), and the two
/// winners die every 2 bodies at a crawl; "steady" is healthy. The
/// flap breaker should collapse burned's churn to one keeper and
/// leave the wall no worse.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "wall-clock payout measurement - run with --ignored"]
async fn payout_flap_breaker_collapses_ip_cap_churn() {
    let data: Vec<u8> = (0..8_000_000u32).map(|i| i as u8).collect();
    let mut articles = std::collections::HashMap::new();
    let segs = crate::mock::make_file_articles("c.bin", &data, 50_000, "fc", &mut articles);
    let leg = |breaker: bool| {
        let arts_a = articles.clone();
        let arts_b = articles.clone();
        let ids: Vec<ArticleReq> = segs
            .iter()
            .map(|(id, _, _)| ArticleReq::fresh(format!("<{id}>")))
            .collect();
        async move {
            let burned = crate::mock::MockServer::start(
                arts_a,
                crate::mock::Chaos {
                    accept_cap: Some(2),
                    drop_after: 1,
                    throttle: crate::mock::Throttle {
                        per_conn_bps: 60_000,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .await;
            let steady = crate::mock::MockServer::start(
                arts_b,
                crate::mock::Chaos {
                    throttle: crate::mock::Throttle {
                        per_conn_bps: 150_000,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .await;
            let cfg = PoolConfig {
                flap_breaker: breaker,
                connect_backoff: Duration::from_millis(100),
                ..Default::default()
            };
            // Staggered dials for the capped server (the TODO 111
            // probes hit this): eight simultaneous dials race the
            // mock's live count past the cap before any accept task
            // checks it, so ALL of them can bounce and the
            // capacity-yield ladder sometimes bows the whole fleet
            // out before a session ever establishes - a served-0,
            // clampless leg. 50 ms apart, the first two win their
            // slots; the rest bounce off a genuinely full cap.
            let bcfg = PoolConfig {
                connections: 8,
                ramp_delay: Duration::from_millis(50),
                ..cfg.clone()
            };
            let mut bsc = burned.server_config();
            bsc.connections = 8;
            let servers = vec![(bsc, bcfg), payout_server(&steady, 4, cfg)];
            payout_leg(servers, ids).await
        }
    };
    let (off, done_off, notes_off) = leg(false).await;
    let (on, done_on, notes_on) = leg(true).await;
    let churn = |notes: &[String]| {
        notes
            .iter()
            .filter(|n| n.starts_with("127.0.0.1") && n.contains("session lost"))
            .count()
    };
    // The two mocks share a host string, so count per-leg totals -
    // steady never drops sessions, so every "session lost" is
    // burned's.
    println!(
        "flap payout: off {off:?} ({} drops) on {on:?} ({} drops) clamp_noted={}",
        churn(&notes_off),
        churn(&notes_on),
        notes_on.iter().any(|n| n.contains("sessions flapping")),
    );
    assert_eq!(done_off, segs.len());
    assert_eq!(done_on, segs.len());
    // The clamp NOTE is no longer asserted (6 Aug): with the
    // immediate-first-retry ladder default-on, the two cap-slot
    // winners redial with zero delay after each one-body death and
    // reclaim their own slots before any bounced worker's paced retry
    // can win one - so no worker ever LOSES the keeper claim, which
    // is the only event that printed "sessions flapping" here. The
    // clamp mechanism itself is pinned by the fast
    // flap_breaker_clamps_a_flapping_server_to_one_keeper test; what
    // this rig now pins is the OUTCOME the note used to stand in
    // for: the churn stays collapsed (a couple of dozen paced
    // redials, not NZBGet's 217-dial hammering on this same shape)
    // and the politeness costs no wall time.
    assert!(
        churn(&notes_on) < 60,
        "flap churn is no longer collapsed ({} drops)",
        churn(&notes_on)
    );
    assert!(
        on.as_secs_f64() < off.as_secs_f64() * 1.15,
        "the clamp cost wall time ({on:?} vs {off:?})"
    );
}

/// PAYOUT (TODO 115): cap-aware keepers on the same IP-cap flap.
/// The provider accepts TWO sessions; the shipped breaker keeps
/// one, leaving the second slot's throughput on the table (NZBGet
/// takes it - and pays 217 dials of hammering for it, fault matrix
/// 5 Aug). With NZBFAST_FLAP_CAP_KEEPERS the clamp holds
/// min(observed cap, budget) = 2 keepers: wall at-or-below the
/// single-keeper clamp, dials in the same order (each keeper
/// redials on its own session's death, paced on any bounce).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "wall-clock payout measurement - run with --ignored"]
async fn payout_flap_cap_keepers_hold_the_caps_worth() {
    let data: Vec<u8> = (0..8_000_000u32).map(|i| i as u8).collect();
    let mut articles = std::collections::HashMap::new();
    let segs = crate::mock::make_file_articles("c.bin", &data, 50_000, "fk", &mut articles);
    let leg = |cap_keepers: bool| {
        let arts_a = articles.clone();
        let arts_b = articles.clone();
        let ids: Vec<ArticleReq> = segs
            .iter()
            .map(|(id, _, _)| ArticleReq::fresh(format!("<{id}>")))
            .collect();
        async move {
            let burned = crate::mock::MockServer::start(
                arts_a,
                crate::mock::Chaos {
                    accept_cap: Some(2),
                    drop_after: 1,
                    throttle: crate::mock::Throttle {
                        per_conn_bps: 60_000,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .await;
            let steady = crate::mock::MockServer::start(
                arts_b,
                crate::mock::Chaos {
                    throttle: crate::mock::Throttle {
                        per_conn_bps: 150_000,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .await;
            let cfg = PoolConfig {
                flap_cap_keepers: cap_keepers,
                connect_backoff: Duration::from_millis(100),
                ..Default::default()
            };
            // Staggered dials, same reason as the flap payout above:
            // simultaneous dials can all bounce off a genuinely full
            // cap and bow the whole fleet out before a session
            // establishes.
            let bcfg = PoolConfig {
                connections: 8,
                ramp_delay: Duration::from_millis(50),
                ..cfg.clone()
            };
            let mut bsc = burned.server_config();
            bsc.connections = 8;
            let servers = vec![(bsc, bcfg), payout_server(&steady, 4, cfg)];
            let dials = burned.accepted.clone();
            let (wall, done, notes) = payout_leg(servers, ids).await;
            (wall, done, notes, dials.load(Ordering::Relaxed))
        }
    };
    let (off, done_off, _notes_off, dials_off) = leg(false).await;
    let (on, done_on, _notes_on, dials_on) = leg(true).await;
    println!(
        "cap-keeper payout: off {off:?} ({dials_off} dials) \
         on {on:?} ({dials_on} dials)"
    );
    assert_eq!(done_off, segs.len());
    assert_eq!(done_on, segs.len());
    // The clamp/widen NOTES are no longer asserted (6 Aug): with the
    // immediate-first-retry ladder default-on, the two cap-slot
    // winners reclaim their own slots with zero delay after each
    // one-body death, so the keeper claim race - and both narration
    // lines this rig used to key on - never happens on this shape;
    // the fleet arrives at the two-keeper outcome directly. The
    // mechanism tests (flap_breaker_clamps_a_flapping_server_to_one_
    // keeper and payout_flap_cap_keepers... in the fast suite) still
    // pin the notes where they can occur. What this rig pins is the
    // OUTCOME: the cap's worth of throughput at wall parity, dials
    // in the single-keeper's order - not NZBGet's 217-dial hammering
    // on this same shape.
    assert!(
        on.as_secs_f64() <= off.as_secs_f64() * 1.10,
        "cap-aware keepers cost wall time ({on:?} vs {off:?})"
    );
    assert!(
        dials_on <= dials_off * 3,
        "cap-aware keepers multiplied dials ({dials_on} vs {dials_off})"
    );
    assert!(
        dials_on < 100,
        "dials left the polite order on the cap flap ({dials_on})"
    );
}

/// SAFETY (fault campaign, TODO 111): jitter must kill nothing.
/// Every 5th body arrives 1.8 s late on an otherwise healthy
/// single server - the satellite shape. The adaptive timeout's
/// graduation gate: it must complete with no more session churn
/// and no more wall time than the flat path. (Its TTFB floor is
/// 2 s and its stall bound rolls with progress, so 1.8 s spikes
/// sit inside both by design - this pins that design.)
#[tokio::test(flavor = "multi_thread")]
#[ignore = "wall-clock safety measurement - run with --ignored"]
async fn safety_adaptive_timeout_kills_nothing_on_a_jittery_link() {
    let data: Vec<u8> = (0..1_600_000u32).map(|i| i as u8).collect();
    let mut articles = std::collections::HashMap::new();
    let segs = crate::mock::make_file_articles("j.bin", &data, 20_000, "jt", &mut articles);
    let leg = |adaptive: bool| {
        let articles = articles.clone();
        let ids: Vec<ArticleReq> = segs
            .iter()
            .map(|(id, _, _)| ArticleReq::fresh(format!("<{id}>")))
            .collect();
        async move {
            let srv = crate::mock::MockServer::start(
                articles,
                crate::mock::Chaos {
                    jitter: Some((5, 1_800)),
                    throttle: crate::mock::Throttle {
                        per_conn_bps: 100_000,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .await;
            let cfg = PoolConfig {
                adaptive_timeout: adaptive,
                read_timeout: Duration::from_secs(12),
                ..Default::default()
            };
            payout_leg(vec![payout_server(&srv, 3, cfg)], ids).await
        }
    };
    let (flat, done_flat, notes_flat) = leg(false).await;
    let (adap, done_adap, notes_adap) = leg(true).await;
    let churn = |notes: &[String]| notes.iter().filter(|n| n.contains("session lost")).count();
    println!(
        "jitter safety: flat {flat:?} ({} drops) adaptive {adap:?} ({} drops)",
        churn(&notes_flat),
        churn(&notes_adap)
    );
    assert_eq!(done_flat, segs.len());
    assert_eq!(done_adap, segs.len());
    assert!(
        churn(&notes_adap) <= churn(&notes_flat),
        "adaptive killed sessions jitter should not kill ({} vs {})",
        churn(&notes_adap),
        churn(&notes_flat)
    );
    assert!(
        adap.as_secs_f64() < flat.as_secs_f64() * 1.15,
        "adaptive cost wall time on a healthy jittery link ({adap:?} vs {flat:?})"
    );
}

/// PAYOUT (fault campaign, TODO 111): whole-server brownout - a
/// provider's frontend goes mute mid-run and never recovers, while
/// a healthy twin carries the group. Three legs: pre-1.0.16
/// behaviour (everything off), the shipped defaults (fan-out early
/// + hedge + slope recycle + flap breaker), and shipped + adaptive
/// timeout.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "wall-clock payout measurement - run with --ignored"]
async fn payout_brownout_recovery_across_config_tiers() {
    let data: Vec<u8> = (0..2_400_000u32).map(|i| i as u8).collect();
    let mut articles = std::collections::HashMap::new();
    let segs = crate::mock::make_file_articles("b.bin", &data, 20_000, "bo", &mut articles);
    let leg = |shipped: bool, adaptive: bool| {
        let arts_a = articles.clone();
        let arts_b = articles.clone();
        let ids: Vec<ArticleReq> = segs
            .iter()
            .map(|(id, _, _)| ArticleReq::fresh(format!("<{id}>")))
            .collect();
        async move {
            let throttle = crate::mock::Throttle {
                per_conn_bps: 100_000,
                ..Default::default()
            };
            let mute = crate::mock::MockServer::start(
                arts_a,
                crate::mock::Chaos {
                    brownout_after: 40,
                    throttle: throttle.clone(),
                    ..Default::default()
                },
            )
            .await;
            let steady = crate::mock::MockServer::start(
                arts_b,
                crate::mock::Chaos {
                    throttle,
                    ..Default::default()
                },
            )
            .await;
            let cfg = PoolConfig {
                tail_fanout: shipped,
                tail_fanout_early: shipped,
                hedge: shipped,
                recycle_slope: shipped,
                flap_breaker: shipped,
                adaptive_timeout: adaptive,
                read_timeout: Duration::from_secs(12),
                ..Default::default()
            };
            let servers = vec![
                payout_server(&mute, 3, cfg.clone()),
                payout_server(&steady, 3, cfg),
            ];
            payout_leg(servers, ids).await
        }
    };
    let (old, done_old, _) = leg(false, false).await;
    let (ship, done_ship, _) = leg(true, false).await;
    let (adap, done_adap, _) = leg(true, true).await;
    println!("brownout payout: old {old:?} shipped {ship:?} shipped+adaptive {adap:?}");
    assert_eq!(done_old, segs.len());
    assert_eq!(done_ship, segs.len());
    assert_eq!(done_adap, segs.len());
    assert!(
        old > Duration::from_secs(10),
        "old leg finished too fast for the brownout to have bitten ({old:?})"
    );
    assert!(
        ship.as_secs_f64() < old.as_secs_f64() * 0.7,
        "the shipped defaults paid out nothing on a brownout ({ship:?} vs {old:?})"
    );
    assert!(
        adap.as_secs_f64() < ship.as_secs_f64() * 1.15,
        "adaptive regressed the shipped config ({adap:?} vs {ship:?})"
    );
}

/// NEVER-REGRESS (fault matrix, TODO 115): the brownout wedge.
/// In the 5 Aug fault matrix one client NEVER finished this shape
/// (a server going mute mid-run with a same-priority healthy twin
/// present) - it sat on the mute server forever and reported
/// nothing. This fixture pins that nzbfast can never score the
/// shape that way: with the shipped tier of defenses the job must
/// COMPLETE, fast. Not ignored - a wedge here must scream in CI,
/// not print a slow number. Margins are structural: the pass path
/// is a few seconds, the wedge is forever (payout_leg's 120 s
/// completion bound fires first), so suite load cannot flake it.
#[tokio::test(flavor = "multi_thread")]
async fn safety_brownout_wedge_never_regresses() {
    let data: Vec<u8> = (0..1_200_000u32).map(|i| i as u8).collect();
    let mut articles = std::collections::HashMap::new();
    let segs = crate::mock::make_file_articles("nw.bin", &data, 20_000, "nw", &mut articles);
    let throttle = crate::mock::Throttle {
        per_conn_bps: 400_000,
        ..Default::default()
    };
    let mute = crate::mock::MockServer::start(
        articles.clone(),
        crate::mock::Chaos {
            brownout_after: 20,
            throttle: throttle.clone(),
            ..Default::default()
        },
    )
    .await;
    let steady = crate::mock::MockServer::start(
        articles,
        crate::mock::Chaos {
            throttle,
            ..Default::default()
        },
    )
    .await;
    // The shipped tier (what the daemon runs by default), pinned
    // explicitly like the payout rigs above.
    let cfg = PoolConfig {
        tail_fanout: true,
        tail_fanout_early: true,
        hedge: true,
        recycle_slope: true,
        flap_breaker: true,
        adaptive_timeout: true,
        read_timeout: Duration::from_secs(12),
        ..Default::default()
    };
    let ids: Vec<ArticleReq> = segs
        .iter()
        .map(|(id, _, _)| ArticleReq::fresh(format!("<{id}>")))
        .collect();
    let servers = vec![
        payout_server(&mute, 3, cfg.clone()),
        payout_server(&steady, 3, cfg),
    ];
    let (wall, done, _) = payout_leg(servers, ids).await;
    assert_eq!(
        done,
        segs.len(),
        "brownout wedge regression: {done}/{} articles after {wall:?}",
        segs.len()
    );
    assert!(
        wall < Duration::from_secs(60),
        "brownout took {wall:?} - the mute server is being waited on, \
         not abandoned; this is the wedge shape, fix it"
    );
}

/// NEVER-REGRESS (fault matrix, TODO 115): the slowconn
/// ride-along. In the 5 Aug fault matrix one client rode a single
/// degraded session (50 KB/s against a healthy server) all the way
/// to the end - 6x the field's wall - because nothing it shipped
/// could see a slow-but-alive connection. This fixture pins that
/// nzbfast always frees itself: one crawling session (1 KB/s
/// against 400 KB/s siblings, so each article it holds costs 20 s)
/// must not set the wall. Ride-along blows past 120 s (payout_leg
/// screams); the pass path is seconds.
#[tokio::test(flavor = "multi_thread")]
async fn safety_slowconn_ride_along_never_regresses() {
    let data: Vec<u8> = (0..1_200_000u32).map(|i| i as u8).collect();
    let mut articles = std::collections::HashMap::new();
    let segs = crate::mock::make_file_articles("nr.bin", &data, 20_000, "nr", &mut articles);
    let srv = crate::mock::MockServer::start(
        articles,
        crate::mock::Chaos {
            slow_conn: Some((1, 1_000)),
            throttle: crate::mock::Throttle {
                per_conn_bps: 400_000,
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .await;
    let cfg = PoolConfig {
        tail_fanout: true,
        tail_fanout_early: true,
        hedge: true,
        recycle_slope: true,
        flap_breaker: true,
        adaptive_timeout: true,
        read_timeout: Duration::from_secs(12),
        ..Default::default()
    };
    let ids: Vec<ArticleReq> = segs
        .iter()
        .map(|(id, _, _)| ArticleReq::fresh(format!("<{id}>")))
        .collect();
    let (wall, done, _) = payout_leg(vec![payout_server(&srv, 3, cfg)], ids).await;
    assert_eq!(
        done,
        segs.len(),
        "slowconn regression: {done}/{} articles after {wall:?}",
        segs.len()
    );
    assert!(
        wall < Duration::from_secs(45),
        "slowconn took {wall:?} - the degraded session is setting \
         the wall; this is the ride-along shape, fix it"
    );
}

/// PAYOUT (fault campaign, TODO 111): dead-air stalls price the
/// adaptive timeout, dark since 96.1. Six ids hang BEFORE the
/// status line; the flat path waits the whole read_timeout per hit,
/// the adaptive TTFB budget gives up at its floor (4 s since
/// 14 Aug 2026, 2 s when this payout was first priced).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "wall-clock payout measurement - run with --ignored"]
async fn payout_adaptive_timeout_cuts_dead_air_stalls() {
    let data: Vec<u8> = (0..640_000u32).map(|i| i as u8).collect();
    let mut articles = std::collections::HashMap::new();
    let segs = crate::mock::make_file_articles("d.bin", &data, 8_000, "at", &mut articles);
    let stall_pre: std::collections::HashSet<String> = [30, 38, 46, 54, 62, 70]
        .into_iter()
        .map(|i| format!("<{}>", segs[i].0))
        .collect();
    let leg = |adaptive: bool| {
        let articles = articles.clone();
        let stall_pre = stall_pre.clone();
        let ids: Vec<ArticleReq> = segs
            .iter()
            .map(|(id, _, _)| ArticleReq::fresh(format!("<{id}>")))
            .collect();
        async move {
            let srv = crate::mock::MockServer::start(
                articles,
                crate::mock::Chaos {
                    stall_pre,
                    throttle: crate::mock::Throttle {
                        per_conn_bps: 100_000,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .await;
            let cfg = PoolConfig {
                adaptive_timeout: adaptive,
                read_timeout: Duration::from_secs(12),
                ..Default::default()
            };
            payout_leg(vec![payout_server(&srv, 3, cfg)], ids).await
        }
    };
    let (off, done_off, _) = leg(false).await;
    let (on, done_on, _) = leg(true).await;
    println!("adaptive payout: off {off:?} on {on:?}");
    assert_eq!(done_off, segs.len());
    assert_eq!(done_on, segs.len());
    assert!(
        off > Duration::from_secs(12),
        "off leg finished too fast for the dead air to have bitten ({off:?})"
    );
    assert!(
        on.as_secs_f64() < off.as_secs_f64() * 0.6,
        "the adaptive budget paid out nothing ({on:?} vs {off:?})"
    );
}

/// PAYOUT (TODO 115): the TTFB-suspicion hedge prices what the
/// adaptive budget leaves on the table, in the shape where dead air
/// actually costs WALL time: stalls near the queue's end, where the
/// stalled article itself gates completion. BOTH legs run the
/// adaptive budget - the A/B is suspicion. Off, a tail stall costs
/// the full pre-byte floor plus a requeue round-trip before the
/// run can end; on, a sibling connection dup-races it after ~1 s of
/// silence and the answer lands with a second of budget still on
/// the clock. `greet` prices the same shape with a per-connection
/// dial cost, so the hedge proves it still pays when reconnects
/// cost real round trips.
///
/// Mid-queue stalls are deliberately NOT the rig: there the run is
/// capacity-bound and the budget seconds a stalled connection sits
/// out are lost either way ("kill nothing" means the owner waits
/// regardless) - measured 6.5 s vs 6.5 s with the dups firing on
/// cue. The hedge buys article LATENCY, and latency is wall time
/// only when supply is short. Tail fan-out is left off so the legs
/// price suspicion itself, not the shipped endgame racer it
/// partially overlaps (fan-out needs an IDLE picker and 500 ms on
/// the wire; suspicion races from any topping-up worker at ~1 s,
/// pre-endgame included, and is the only rule that races a
/// same-server stall outside the endgame).
async fn ttfb_hedge_deadair_legs(greet_delay_ms: u64) -> (Duration, Duration, usize) {
    let data: Vec<u8> = (0..640_000u32).map(|i| i as u8).collect();
    let mut articles = std::collections::HashMap::new();
    let segs = crate::mock::make_file_articles("t.bin", &data, 8_000, "th", &mut articles);
    // ONE stall, on the very last article: the shape is then
    // deterministic - the stalled read starts once its healthy
    // pipeline-mates are done, nothing traps behind it, and both
    // sibling connections are idle pickers when suspicion fires.
    // Several spread stalls measured bimodal (4-9 s per leg): with
    // window 4 a second stall lands as a trapped MATE of the first
    // stalled connection as often as not, and whether the serial
    // 2 s chains stack on one conn is a per-run coin flip.
    let stall_pre: std::collections::HashSet<String> =
        std::iter::once(format!("<{}>", segs[segs.len() - 1].0)).collect();
    let leg = |ttfb_hedge: bool| {
        let articles = articles.clone();
        let stall_pre = stall_pre.clone();
        let ids: Vec<ArticleReq> = segs
            .iter()
            .map(|(id, _, _)| ArticleReq::fresh(format!("<{id}>")))
            .collect();
        async move {
            let srv = crate::mock::MockServer::start(
                articles,
                crate::mock::Chaos {
                    stall_pre,
                    greet_delay_ms,
                    throttle: crate::mock::Throttle {
                        per_conn_bps: 100_000,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .await;
            let cfg = PoolConfig {
                adaptive_timeout: true,
                ttfb_hedge,
                read_timeout: Duration::from_secs(12),
                ..Default::default()
            };
            payout_leg(vec![payout_server(&srv, 3, cfg)], ids).await
        }
    };
    let (off, done_off, _) = leg(false).await;
    let (on, done_on, _) = leg(true).await;
    assert_eq!(done_off, segs.len());
    assert_eq!(done_on, segs.len());
    (off, on, segs.len())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "wall-clock payout measurement - flaky under suite load, run with --ignored"]
async fn payout_ttfb_hedge_beats_the_budget_on_dead_air() {
    let (off, on, _) = ttfb_hedge_deadair_legs(0).await;
    println!("ttfb-hedge payout: off {off:?} on {on:?}");
    // Off: tail stalls sit out the whole budget floor before the run
    // can end (healthy transfer alone is ~2.1 s). The bound is a lower
    // one, so the 4 s floor only widens the margin.
    assert!(
        off > Duration::from_secs(3),
        "off leg finished too fast for the dead air to have bitten ({off:?}) - rig broken"
    );
    // On: suspicion at ~1 s, the dup answers inside the budget. The
    // payout is per-stall seconds (budget floor minus suspicion
    // bound, ~1 s), so the bound is absolute, not a ratio.
    assert!(
        on.as_secs_f64() + 0.6 < off.as_secs_f64(),
        "the ttfb hedge paid out nothing ({on:?} vs {off:?})"
    );
}

/// PAYOUT (TODO 115): the greet-delay gate. Dials cost 250 ms on
/// this rig, so the off leg's timeout-and-requeue path pays real
/// reconnect round trips - the hedge must still win, not merely tie
/// a strategy whose redials happened to be free on loopback.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "wall-clock payout measurement - flaky under suite load, run with --ignored"]
async fn payout_ttfb_hedge_still_pays_when_dials_cost() {
    let (off, on, _) = ttfb_hedge_deadair_legs(250).await;
    println!("ttfb-hedge dial-cost payout: off {off:?} on {on:?}");
    assert!(
        off > Duration::from_secs(3),
        "off leg finished too fast for the dead air to have bitten ({off:?}) - rig broken"
    );
    assert!(
        on.as_secs_f64() + 0.6 < off.as_secs_f64(),
        "the ttfb hedge stopped paying once dials cost real time ({on:?} vs {off:?})"
    );
}

/// SAFETY (TODO 115): the jitter gate, same shape as
/// [`safety_adaptive_timeout_kills_nothing_on_a_jittery_link`].
/// Every 5th body arrives 1.8 s late PRE-BYTE on a healthy single
/// server, which is exactly what suspicion smells - so this is the
/// hedge's worst case: it may spend bounded dup fetches, but it
/// must add ZERO reconnects (the owner is never killed) and no
/// wall time.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "wall-clock safety measurement - run with --ignored"]
async fn safety_ttfb_hedge_kills_nothing_on_a_jittery_link() {
    let data: Vec<u8> = (0..1_600_000u32).map(|i| i as u8).collect();
    let mut articles = std::collections::HashMap::new();
    let segs = crate::mock::make_file_articles("j.bin", &data, 20_000, "js", &mut articles);
    let leg = |ttfb_hedge: bool| {
        let articles = articles.clone();
        let ids: Vec<ArticleReq> = segs
            .iter()
            .map(|(id, _, _)| ArticleReq::fresh(format!("<{id}>")))
            .collect();
        async move {
            let srv = crate::mock::MockServer::start(
                articles,
                crate::mock::Chaos {
                    jitter: Some((5, 1_800)),
                    throttle: crate::mock::Throttle {
                        per_conn_bps: 100_000,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .await;
            let cfg = PoolConfig {
                adaptive_timeout: true,
                ttfb_hedge,
                read_timeout: Duration::from_secs(12),
                ..Default::default()
            };
            let r = payout_leg(vec![payout_server(&srv, 3, cfg)], ids).await;
            (r, srv.accepted.load(Ordering::Relaxed))
        }
    };
    let ((off, done_off, notes_off), accepted_off) = leg(false).await;
    let ((on, done_on, notes_on), accepted_on) = leg(true).await;
    let churn = |notes: &[String]| notes.iter().filter(|n| n.contains("session lost")).count();
    println!(
        "ttfb-hedge jitter safety: off {off:?} ({} drops, {accepted_off} accepts) \
         on {on:?} ({} drops, {accepted_on} accepts)",
        churn(&notes_off),
        churn(&notes_on),
    );
    assert_eq!(done_off, segs.len());
    assert_eq!(done_on, segs.len());
    // THE gate: suspicion may dup, it must never dial. Every accept
    // beyond the off leg's would be a reconnect the hedge caused.
    assert!(
        accepted_on <= accepted_off,
        "the ttfb hedge added reconnects on a jittery link ({accepted_on} vs {accepted_off})"
    );
    assert!(
        churn(&notes_on) <= churn(&notes_off),
        "the ttfb hedge killed sessions jitter should not kill ({} vs {})",
        churn(&notes_on),
        churn(&notes_off)
    );
    assert!(
        on.as_secs_f64() < off.as_secs_f64() * 1.15,
        "the ttfb hedge cost wall time on a healthy jittery link ({on:?} vs {off:?})"
    );
}

/// [`payout_leg`] with a PAUSING consumer: reads outcomes for 1 s,
/// then stops reading for 2 s, forever - the external-enclosure
/// write-side stall (a disk that periodically parks/flushes while
/// the network is healthy). Channel depth is the caller's, because
/// that IS the experiment: how much outcome buffer it takes to
/// smooth a periodic write stall (TODO 108 evidence).
async fn payout_leg_pausing(
    servers: Vec<(ServerConfig, PoolConfig)>,
    ids: Vec<ArticleReq>,
    depth: usize,
) -> (Duration, usize) {
    let (tx, mut rx) = mpsc::channel(depth);
    let t0 = Instant::now();
    let fetch = tokio::spawn(async move { fetch_all_multi(&servers, ids, tx).await });
    let collect = tokio::spawn(async move {
        let mut done = 0usize;
        loop {
            let awake = Instant::now();
            while awake.elapsed() < Duration::from_secs(1) {
                match tokio::time::timeout(Duration::from_millis(50), rx.recv()).await {
                    Ok(Some(o)) => {
                        if matches!(o, FetchOutcome::Done { .. }) {
                            done += 1;
                        }
                    }
                    Ok(None) => return done,
                    Err(_) => {}
                }
            }
            // The stall: 2 s in every 3 during which NOTHING is
            // read - workers park on `out.send` once the channel
            // and the kernel's socket buffers are full.
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });
    tokio::time::timeout(Duration::from_secs(120), fetch)
        .await
        .expect("payout leg hung")
        .unwrap();
    let elapsed = t0.elapsed();
    (elapsed, collect.await.unwrap())
}

/// TODO 111 experiment 2, write-side stall: the consumer pauses
/// reading the outcome channel 2 s in every 3 (the external-
/// enclosure shape behind TODO 108) while the line itself is
/// healthy. Legs differ ONLY in outcome-channel depth - the
/// candidate smoothing knob (MemBudget::channel_depth clamps at 8
/// on small boxes, 256 on big ones; 512 models "spend more"). The
/// walls are the evidence curve for the slow-disk breaker design:
/// how much of the stall a deeper budget actually hides, and where
/// it stops paying.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "wall-clock payout measurement - flaky under suite load, run with --ignored"]
async fn payout_channel_depth_smooths_a_stalling_write_side() {
    let data: Vec<u8> = (0..7_680_000u32).map(|i| (i >> 4) as u8).collect();
    let mut articles = std::collections::HashMap::new();
    let segs = crate::mock::make_file_articles("s.bin", &data, 64_000, "ws", &mut articles);
    let leg = |depth: usize| {
        let articles = articles.clone();
        let ids: Vec<ArticleReq> = segs
            .iter()
            .map(|(id, _, _)| ArticleReq::fresh(format!("<{id}>")))
            .collect();
        async move {
            let srv = crate::mock::MockServer::start(
                articles,
                crate::mock::Chaos {
                    throttle: crate::mock::Throttle {
                        per_conn_bps: 400_000,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .await;
            let cfg = PoolConfig {
                window: 2,
                ..Default::default()
            };
            payout_leg_pausing(vec![payout_server(&srv, 3, cfg)], ids, depth).await
        }
    };
    let mut walls = Vec::new();
    for depth in [8usize, 64, 256, 512] {
        let (wall, done) = leg(depth).await;
        assert_eq!(done, segs.len(), "depth {depth} lost outcomes");
        println!("write-stall: depth {depth:>3} → wall {wall:.2?}");
        walls.push((depth, wall));
    }
    // The shallow (small-box) budget must pay measurably more wall
    // than the deep one on the same stall pattern - that gap is
    // the smoothing a deeper budget buys. Generous ratio: kernel
    // socket buffers absorb a real share of the stall on loopback
    // and that share is itself a finding, not noise to assert away.
    let shallow = walls[0].1.as_secs_f64();
    let deep = walls[3].1.as_secs_f64();
    assert!(
        shallow > deep * 1.1,
        "channel depth bought nothing: shallow {shallow:.2}s vs deep {deep:.2}s"
    );
}

/// TODO 111 round 7 (Starlink), SAFETY: single-dish satellite
/// handovers - the whole fleet freezes in dead air for 1.2 s every
/// 4 s, then fully recovers (the route switch). The shipped
/// defaults (fan-out early + hedge + slope recycle + flap breaker)
/// and the adaptive-timeout candidate must treat this as weather,
/// not damage: no recycle storm, no session churn, wall within the
/// freeze tax both ways. The freeze sits under the adaptive
/// pre-byte floor (2 s) and the slope window (10 s, and everyone
/// freezes TOGETHER so no session ever reads slow against the
/// fleet) - this rig pins that reasoning against the code.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "wall-clock payout measurement - flaky under suite load, run with --ignored"]
async fn safety_shipped_defaults_survive_starlink_handovers() {
    let data: Vec<u8> = (0..3_840_000u32).map(|i| (i >> 6) as u8).collect();
    let mut articles = std::collections::HashMap::new();
    let segs = crate::mock::make_file_articles("h.bin", &data, 8_000, "ho", &mut articles);
    let leg = |shipped: bool, adaptive: bool| {
        let articles = articles.clone();
        let ids: Vec<ArticleReq> = segs
            .iter()
            .map(|(id, _, _)| ArticleReq::fresh(format!("<{id}>")))
            .collect();
        async move {
            let srv = crate::mock::MockServer::start(
                articles,
                crate::mock::Chaos {
                    handover: Some((4_000, 1_200, 1)),
                    throttle: crate::mock::Throttle {
                        per_conn_bps: 100_000,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .await;
            let cfg = PoolConfig {
                tail_fanout: shipped,
                tail_fanout_early: shipped,
                hedge: shipped,
                recycle_slope: shipped,
                flap_breaker: shipped,
                adaptive_timeout: adaptive,
                read_timeout: Duration::from_secs(12),
                window: 2,
                ..Default::default()
            };
            let r = payout_leg(vec![payout_server(&srv, 3, cfg)], ids).await;
            (r, srv.accepted.load(Ordering::Relaxed))
        }
    };
    let ((old, done_old, _), acc_old) = leg(false, false).await;
    let ((ship, done_ship, _), acc_ship) = leg(true, false).await;
    let ((adap, done_adap, _), acc_adap) = leg(true, true).await;
    println!(
        "handover safety: old {old:.2?} ({acc_old} conns) · shipped {ship:.2?} \
         ({acc_ship}) · +adaptive {adap:.2?} ({acc_adap})"
    );
    assert_eq!(done_old, segs.len());
    assert_eq!(done_ship, segs.len());
    assert_eq!(done_adap, segs.len());
    // Weather, not damage: no leg may pay a churn tax over the
    // freeze-schedule floor the off leg establishes.
    assert!(
        ship.as_secs_f64() < old.as_secs_f64() * 1.15,
        "shipped defaults paid a churn tax on handovers ({ship:?} vs {old:?})"
    );
    assert!(
        adap.as_secs_f64() < old.as_secs_f64() * 1.15,
        "adaptive paid a churn tax on handovers ({adap:?} vs {old:?})"
    );
    // And no reconnect storm: the fleet is 3 connections; a recycle
    // or timeout loop would show up as accepts.
    assert!(
        acc_ship <= 5 && acc_adap <= 5,
        "handover freezes caused session churn (accepts: shipped {acc_ship}, \
         adaptive {acc_adap})"
    );
}

/// TODO 111 round 7 (Starlink x multi-WAN): one dish is always
/// mid-obstruction - two WANs whose 4 s freeze windows tile the
/// whole 8 s period, so at every moment exactly half the fleet is
/// in dead air, but NEVER the same half for long. Multi-WAN flips
/// the handover question from safety to PAYOUT: with one WAN a
/// freeze self-heals before any rule can react, but with two the
/// healthy half is an escape path, and the fan-out + hedge dup
/// machinery is the only thing that can take it mid-tail - the
/// frozen WAN's in-flight articles are otherwise hostages until
/// the window ends.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "wall-clock payout measurement - flaky under suite load, run with --ignored"]
async fn payout_multiwan_fanout_rescues_the_frozen_wan() {
    let data: Vec<u8> = (0..1_280_000u32).map(|i| (i >> 7) as u8).collect();
    let mut articles = std::collections::HashMap::new();
    let segs = crate::mock::make_file_articles("m.bin", &data, 8_000, "mw", &mut articles);
    let leg = |race: bool| {
        let articles = articles.clone();
        let ids: Vec<ArticleReq> = segs
            .iter()
            .map(|(id, _, _)| ArticleReq::fresh(format!("<{id}>")))
            .collect();
        async move {
            let srv = crate::mock::MockServer::start(
                articles,
                crate::mock::Chaos {
                    // Complementary windows: WAN 0 frozen [0,4),
                    // WAN 1 frozen [4,8) of every 8 s.
                    handover: Some((8_000, 4_000, 2)),
                    throttle: crate::mock::Throttle {
                        per_conn_bps: 40_000,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .await;
            let cfg = PoolConfig {
                tail_fanout: race,
                tail_fanout_early: race,
                hedge: race,
                read_timeout: Duration::from_secs(12),
                window: 2,
                ..Default::default()
            };
            payout_leg(vec![payout_server(&srv, 4, cfg)], ids).await
        }
    };
    let (off, done_off, _) = leg(false).await;
    let (on, done_on, _) = leg(true).await;
    println!("multi-WAN handover: off {off:.2?} on {on:.2?}");
    assert_eq!(done_off, segs.len());
    assert_eq!(done_on, segs.len());
    // Both legs pay the halved capacity; the payout is the tail,
    // where off waits out the frozen WAN's window (up to 4 s) and
    // on dups the hostages onto the healthy WAN within ~1 s.
    // Measured 20.45 s vs 17.56 s (the ~3 s is exactly one freeze
    // window) - the ratio bound leaves room for scheduler noise
    // around a payout that is structurally one window wide.
    assert!(
        on.as_secs_f64() < off.as_secs_f64() * 0.92,
        "the dup machinery rescued nothing across WANs ({on:?} vs {off:?})"
    );
}

/// TODO 111 round 7 (multi-WAN): asymmetric WANs - three
/// connections ride the fast dish (100 KB/s) and every fourth
/// lands on the slow fallback line (12 KB/s), round-robin, the
/// load-balancer shape. The open question this rig answers: does
/// the shipped slope recycle treat the slow-but-HEALTHY path as a
/// degraded session (its rate really is under 25% of the fleet
/// per-worker average) - and if it fires, is that churn or an
/// escape? With round-robin rebalancing a redial usually lands on
/// the fast WAN, so firing is probe-and-abandon of the slow path;
/// the rig prices exactly that.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "wall-clock payout measurement - flaky under suite load, run with --ignored"]
async fn payout_recycle_slope_probes_an_asymmetric_multiwan() {
    let data: Vec<u8> = (0..3_840_000u32).map(|i| (i >> 8) as u8).collect();
    let mut articles = std::collections::HashMap::new();
    let segs = crate::mock::make_file_articles("a.bin", &data, 8_000, "aw", &mut articles);
    let leg = |slope: bool| {
        let articles = articles.clone();
        let ids: Vec<ArticleReq> = segs
            .iter()
            .map(|(id, _, _)| ArticleReq::fresh(format!("<{id}>")))
            .collect();
        async move {
            let srv = crate::mock::MockServer::start(
                articles,
                crate::mock::Chaos {
                    wan_conn_bps: vec![100_000, 100_000, 100_000, 12_000],
                    ..Default::default()
                },
            )
            .await;
            let cfg = PoolConfig {
                recycle_slope: slope,
                read_timeout: Duration::from_secs(12),
                window: 2,
                ..Default::default()
            };
            payout_leg(vec![payout_server(&srv, 4, cfg)], ids).await
        }
    };
    let (off, done_off, notes_off) = leg(false).await;
    let (on, done_on, notes_on) = leg(true).await;
    let fired = |notes: &[String]| {
        notes
            .iter()
            .filter(|n| n.contains("recycled a degraded session"))
            .count()
    };
    println!(
        "asymmetric multi-WAN: off {off:.2?} ({} recycles) on {on:.2?} ({} recycles)",
        fired(&notes_off),
        fired(&notes_on),
    );
    assert_eq!(done_off, segs.len());
    assert_eq!(done_on, segs.len());
    assert_eq!(fired(&notes_off), 0, "slope off must not recycle");
    // The slow-but-healthy WAN really does read as degraded - the
    // recycle fires. The assert pins the OUTCOME being an escape,
    // not a churn loop: bounded firings and no wall regression.
    assert!(
        fired(&notes_on) >= 1,
        "the slow WAN never read as degraded - rig broken: {notes_on:?}"
    );
    assert!(
        fired(&notes_on) <= 6,
        "slope recycle churned on the asymmetric fleet ({} firings)",
        fired(&notes_on)
    );
    assert!(
        on.as_secs_f64() < off.as_secs_f64() * 1.05,
        "the escape regressed the wall ({on:?} vs {off:?})"
    );
}

/// TODO 111 round 7 (Starlink x multi-WAN): rain fade on ONE of
/// two paths. Two server entries (in production: the same provider
/// twice, each bound to a WAN via `bind_ip` - the one multi-WAN
/// shape nzbfast can actually see, since a load balancer under a
/// single entry is invisible to per-server stats). Three seconds
/// in, path A's line collapses to 20 KB/s and stays there - rain
/// on one dish. The queue self-balances by pull, so the healthy
/// path naturally takes more; the priced question is the shipped
/// rules' behaviour on the faded-but-alive path: the slope recycle
/// reads A's sessions as degraded but a redial lands on the SAME
/// faded path (nothing within A to escape to), and the endgame dup
/// rules are what actually rescue A's hostage articles via B.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "wall-clock payout measurement - flaky under suite load, run with --ignored"]
async fn payout_rain_fade_drains_to_the_healthy_wan() {
    let data: Vec<u8> = (0..2_880_000u32).map(|i| (i >> 3) as u8).collect();
    let mk_maps = || {
        let mut articles = std::collections::HashMap::new();
        let segs = crate::mock::make_file_articles("r.bin", &data, 8_000, "rf", &mut articles);
        (articles, segs)
    };
    let (arts_a, segs) = mk_maps();
    let (arts_b, _) = mk_maps();
    let leg = |shipped: bool| {
        let arts_a = arts_a.clone();
        let arts_b = arts_b.clone();
        let ids: Vec<ArticleReq> = segs
            .iter()
            .map(|(id, _, _)| ArticleReq::fresh(format!("<{id}>")))
            .collect();
        async move {
            let per_conn = crate::mock::Throttle {
                per_conn_bps: 60_000,
                ..Default::default()
            };
            let a = crate::mock::MockServer::start(
                arts_a,
                crate::mock::Chaos {
                    throttle: per_conn.clone(),
                    ..Default::default()
                },
            )
            .await;
            let b = crate::mock::MockServer::start(
                arts_b,
                crate::mock::Chaos {
                    throttle: per_conn,
                    ..Default::default()
                },
            )
            .await;
            // Rain sets in on path A three seconds into the run
            // and does not lift.
            let fade = a.line_control();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(3)).await;
                fade.set_line_bps(20_000);
            });
            let cfg = PoolConfig {
                tail_fanout: shipped,
                tail_fanout_early: shipped,
                hedge: shipped,
                recycle_slope: shipped,
                flap_breaker: shipped,
                read_timeout: Duration::from_secs(12),
                window: 2,
                ..Default::default()
            };
            let servers = vec![payout_server(&a, 3, cfg.clone()), payout_server(&b, 3, cfg)];
            payout_leg(servers, ids).await
        }
    };
    let (off, done_off, _) = leg(false).await;
    let (on, done_on, notes_on) = leg(true).await;
    let recycles = notes_on
        .iter()
        .filter(|n| n.contains("recycled a degraded session"))
        .count();
    println!("rain fade: off {off:.2?} on {on:.2?} ({recycles} recycles on the faded path)");
    assert_eq!(done_off, segs.len());
    assert_eq!(done_on, segs.len());
    // The shipped rules must at minimum not make rain WORSE - the
    // slope recycle's redials land back on the faded path, so any
    // win has to come from the dup machinery outweighing that
    // churn. The measured split is the finding either way.
    assert!(
        on.as_secs_f64() < off.as_secs_f64() * 1.10,
        "shipped rules regressed a one-path rain fade ({on:?} vs {off:?}, \
         {recycles} recycles)"
    );
}

/// TODO 111 round 7 (Starlink/CGNAT): mid-transfer silent eviction
/// - after 20 bodies a connection's NAT entry ages out and it goes
/// permanently mute, no close, no RST. The flat read timeout pays
/// its full 12 s per eviction; the adaptive TTFB budget gives up
/// at its floor and redials (a fresh accept = a fresh NAT
/// entry). This is the recoverable half of the keepalive story -
/// the idle-parked-connection half stays unpriceable on loopback.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "wall-clock payout measurement - flaky under suite load, run with --ignored"]
async fn payout_adaptive_timeout_survives_cgnat_evictions() {
    let data: Vec<u8> = (0..960_000u32).map(|i| (i >> 9) as u8).collect();
    let mut articles = std::collections::HashMap::new();
    let segs = crate::mock::make_file_articles("n.bin", &data, 8_000, "ce", &mut articles);
    let leg = |adaptive: bool| {
        let articles = articles.clone();
        let ids: Vec<ArticleReq> = segs
            .iter()
            .map(|(id, _, _)| ArticleReq::fresh(format!("<{id}>")))
            .collect();
        async move {
            let srv = crate::mock::MockServer::start(
                articles,
                crate::mock::Chaos {
                    mute_after_bodies: 20,
                    throttle: crate::mock::Throttle {
                        per_conn_bps: 100_000,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .await;
            let cfg = PoolConfig {
                adaptive_timeout: adaptive,
                read_timeout: Duration::from_secs(12),
                window: 2,
                ..Default::default()
            };
            payout_leg(vec![payout_server(&srv, 3, cfg)], ids).await
        }
    };
    let (off, done_off, _) = leg(false).await;
    let (on, done_on, _) = leg(true).await;
    println!("cgnat eviction: off {off:.2?} on {on:.2?}");
    assert_eq!(done_off, segs.len());
    assert_eq!(done_on, segs.len());
    assert!(
        off > Duration::from_secs(14),
        "off leg finished too fast for the evictions to have bitten ({off:?})"
    );
    assert!(
        on.as_secs_f64() < off.as_secs_f64() * 0.5,
        "the adaptive budget paid out nothing on evictions ({on:?} vs {off:?})"
    );
}

/// TODO 111 experiment 3, slow-start trickle: every FRESH
/// connection crawls for its first 1.2 s (congestion-window /
/// middlebox warm-up) and sessions keep dying (drop every 20
/// bodies), so a reconnect-heavy run pays the crawl over and over.
/// The hot spare is the priced candidate: a parked spare rides its
/// crawl window out while idle, so the worker that claims it after
/// a death starts at full speed instead of at the trickle. (The
/// warm pool shares this shape across RUNS; the spare is the
/// in-run version this rig can price.)
#[tokio::test(flavor = "multi_thread")]
#[ignore = "wall-clock payout measurement - flaky under suite load, run with --ignored"]
async fn payout_hot_spare_skips_the_slow_start_trickle() {
    let data: Vec<u8> = (0..1_920_000u32).map(|i| (i >> 5) as u8).collect();
    let mut articles = std::collections::HashMap::new();
    let segs = crate::mock::make_file_articles("t.bin", &data, 8_000, "ss", &mut articles);
    let leg = |spare: bool| {
        let articles = articles.clone();
        let ids: Vec<ArticleReq> = segs
            .iter()
            .map(|(id, _, _)| ArticleReq::fresh(format!("<{id}>")))
            .collect();
        async move {
            let srv = crate::mock::MockServer::start(
                articles,
                crate::mock::Chaos {
                    drop_after: 20,
                    slow_start: Some((1200, 10_000)),
                    // A real dial costs round trips; without this a
                    // loopback reconnect is free and the spare has
                    // nothing to hide.
                    greet_delay_ms: 250,
                    throttle: crate::mock::Throttle {
                        per_conn_bps: 100_000,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .await;
            let cfg = PoolConfig {
                hot_spare: spare,
                window: 2,
                ..Default::default()
            };
            let mut sv = payout_server(&srv, 3, cfg);
            // Stagger the fleet's dials so deaths desynchronize
            // (real sessions never die in lockstep) - otherwise
            // three simultaneous deaths fight over the one spare.
            sv.1.ramp_delay = Duration::from_millis(400);
            payout_leg(vec![sv], ids).await
        }
    };
    let (off, done_off, _) = leg(false).await;
    let (on, done_on, _) = leg(true).await;
    println!("slow-start trickle: off {off:.2?} on {on:.2?}");
    assert_eq!(done_off, segs.len());
    assert_eq!(done_on, segs.len());
    // MEASURED VERDICT (5 Aug, the finding this rig exists for):
    // the payout is real but SMALL - 19.2 s vs 20.7 s, ~7% - and
    // structurally bounded, not noise. One spare refilled every
    // 500 ms against fleet-wide deaths every ~1 s covers about a
    // third of the reconnects, and a spare claimed young is still
    // inside its own crawl window. Meanwhile the 2 s session
    // backoff every organic death (connect_backoff x 2^0) already
    // hides most of a 1.2 s crawl behind a sleep both legs pay.
    // Slow-start trickle wants FEWER RECONNECTS (keepalive) or a
    // spare per dying worker, not one faster spare - the assert
    // pins "never worse, some payout", which is all this shape
    // supports.
    assert!(
        on.as_secs_f64() < off.as_secs_f64() * 0.97,
        "the hot spare paid out nothing against slow-start ({on:?} vs {off:?})"
    );
}

/// [`payout_leg`] plus a decode pass over every Done body, with an
/// ACKING consumer (TODO 114): the collector plays the decode
/// consumer's part of the steer seam, reporting every Done body through
/// `note_decoded` exactly like `decode_consumer_loop` does - a Steered
/// ack drops the body and counts nothing (the refetched copy owns the
/// outcome). Counts bodies whose own yEnc CRC fails (`bad_crc`) and
/// bodies that are valid articles for the WRONG part (`wrong_part`,
/// judged against each request's declared `part`), so the CRC-retry
/// rigs assert on delivered DAMAGE rather than on wall clock. Returns
/// (wall, done, bad_crc, wrong_part, notes).
///
/// This IS the verified leg now: 2ffa1d071 retired the un-acking
/// `payout_leg_verified` once this superseded it.
async fn payout_leg_steered(
    servers: Vec<(ServerConfig, PoolConfig)>,
    ids: Vec<ArticleReq>,
) -> (Duration, usize, usize, usize, Vec<String>) {
    let parts: std::collections::HashMap<Arc<str>, u32> = ids
        .iter()
        .filter(|r| r.part > 0)
        .map(|r| (r.id.clone(), r.part))
        .collect();
    let live = LiveStats::for_servers(&servers);
    let servers: Vec<(ServerConfig, PoolConfig)> = servers
        .into_iter()
        .map(|(s, mut c)| {
            c.live = Some(live.clone());
            (s, c)
        })
        .collect();
    let ctl = Arc::new(QueueControl::default());
    let (tx, mut rx) = mpsc::channel(64);
    let t0 = Instant::now();
    let ctl_fetch = ctl.clone();
    let fetch =
        tokio::spawn(async move { fetch_all_multi_ctl(&servers, ids, tx, Some(&ctl_fetch)).await });
    let collect = tokio::spawn(async move {
        let (mut done, mut bad_crc, mut wrong_part) = (0usize, 0usize, 0usize);
        let mut scratch = Vec::new();
        while let Some(o) = rx.recv().await {
            if let FetchOutcome::Done { id, raw } = o {
                match crate::yenc_simd::decode_into_integrity(&raw, &mut scratch, true) {
                    Err(_) => {
                        if ctl.note_decoded(
                            &id,
                            DecodeReport::Bad {
                                why: "yEnc decode/CRC failed",
                            },
                        ) == DecodeAck::Steered
                        {
                            continue;
                        }
                        done += 1;
                        bad_crc += 1;
                    }
                    Ok((meta, _)) => {
                        if ctl.note_decoded(&id, DecodeReport::Clean { part: meta.part })
                            == DecodeAck::Steered
                        {
                            continue;
                        }
                        done += 1;
                        if let (Some(&want), Some(got)) = (parts.get(&*id), meta.part)
                            && got != want
                        {
                            wrong_part += 1;
                        }
                    }
                }
            }
        }
        (done, bad_crc, wrong_part)
    });
    tokio::time::timeout(Duration::from_secs(120), fetch)
        .await
        .expect("steered payout leg hung")
        .unwrap();
    let elapsed = t0.elapsed();
    let (done, bad_crc, wrong_part) = collect.await.unwrap();
    let notes: Vec<String> = live
        .events
        .lock()
        .unwrap()
        .iter()
        .map(|e| format!("{} {}", e.host, e.detail))
        .collect();
    (elapsed, done, bad_crc, wrong_part, notes)
}

/// TODO 114, corrupt storm through the consumer seam (`crc_steer`):
/// the acking collector (playing the decode consumer) reports each
/// body's verdict through `note_decoded`, and a bad body is
/// requeued AFTER claim/delivery. Server A corrupts EVERYTHING it
/// serves (not every 3rd) with 3 of the 4 connections, so steers
/// keep firing all the way through the tail - the shape only the
/// deferred `complete_one` can serve: with completion charged at
/// delivery, the run would already be over when the last verdicts
/// arrived.
#[tokio::test(flavor = "multi_thread")]
async fn crc_steer_storm_steers_damage_from_the_consumer_seam() {
    let data: Vec<u8> = (0..480_000u32).map(|i| (i >> 3) as u8).collect();
    let mk_maps = || {
        let mut articles = std::collections::HashMap::new();
        let segs = crate::mock::make_file_articles("s.bin", &data, 8_000, "st", &mut articles);
        (articles, segs)
    };
    let (arts_a, segs) = mk_maps();
    let (arts_b, _) = mk_maps();
    let ids: Vec<ArticleReq> = segs
        .iter()
        .map(|(id, _, part)| ArticleReq {
            id: format!("<{id}>").into(),
            age_days: 0,
            part: *part,
            file: u32::MAX,
        })
        .collect();
    let a = crate::mock::MockServer::start(
        arts_a,
        crate::mock::Chaos {
            corrupt_every: 1,
            ..Default::default()
        },
    )
    .await;
    let b = crate::mock::MockServer::start(arts_b, Default::default()).await;
    let cfg = PoolConfig {
        crc_steer: true,
        window: 2,
        ..Default::default()
    };
    let servers = vec![payout_server(&a, 3, cfg.clone()), payout_server(&b, 1, cfg)];
    let (_, done, bad, wrong, notes) = payout_leg_steered(servers, ids).await;
    println!("consumer-steer storm: {bad} damaged of {done} owned");
    assert_eq!(done, segs.len());
    assert_eq!(wrong, 0, "no split-brain in this rig");
    // Every body A serves is corrupt and B holds a clean copy of
    // every id - so not one corrupt body may be OWNED by the
    // consumer, however late in the run it was delivered.
    assert_eq!(bad, 0, "consumer steer accepted corrupt bodies: {notes:?}");
    assert!(
        notes
            .iter()
            .any(|n| n.contains("refetching from another server")),
        "no consumer steer was ever noted: {notes:?}"
    );
}

/// TODO 114 A/B: what the consumer steer actually SAVES, priced.
///
/// `crc_steer_storm_steers_damage_from_the_consumer_seam` above asserts
/// the strong property - not one corrupt body is OWNED - but it runs the
/// steer arm alone, so nothing in CI has ever said how much damage the
/// steer is routing away. The fault matrix's own answer
/// (research/FAULT-MATRIX-2026-08-05.md) is that this shape was our one
/// outright loss to the field, and TODO 237's line round finally saw the
/// part gate bite on a real provider on 23 Aug 2026; neither is a number
/// a test prints. This is that number, on loopback, in the suite.
///
/// Both legs are the same storm: server A corrupts every body it serves
/// with 3 of the 4 connections, server B holds a clean copy of every id.
/// The only difference is `crc_steer`. Off, every damaged body the
/// consumer decodes is ACCEPTED and survives to par2 repair - which on a
/// set with no recovery capacity is the job failing. On, each one is
/// requeued after claim and refetched from the peer.
#[tokio::test(flavor = "multi_thread")]
async fn crc_steer_ab_prices_the_damage_it_routes_away() {
    async fn leg(steer: bool) -> (usize, usize) {
        let data: Vec<u8> = (0..240_000u32).map(|i| (i >> 3) as u8).collect();
        let mk = || {
            let mut articles = std::collections::HashMap::new();
            let segs = crate::mock::make_file_articles("s.bin", &data, 8_000, "ab", &mut articles);
            (articles, segs)
        };
        let (arts_a, segs) = mk();
        let (arts_b, _) = mk();
        let ids: Vec<ArticleReq> = segs
            .iter()
            .map(|(id, _, part)| ArticleReq {
                id: format!("<{id}>").into(),
                age_days: 0,
                part: *part,
                file: u32::MAX,
            })
            .collect();
        let a = crate::mock::MockServer::start(
            arts_a,
            crate::mock::Chaos {
                corrupt_every: 1,
                ..Default::default()
            },
        )
        .await;
        let b = crate::mock::MockServer::start(arts_b, Default::default()).await;
        let cfg = PoolConfig {
            crc_steer: steer,
            window: 2,
            ..Default::default()
        };
        let servers = vec![payout_server(&a, 3, cfg.clone()), payout_server(&b, 1, cfg)];
        let (_, done, bad, _, _) = payout_leg_steered(servers, ids).await;
        (done, bad)
    }

    let (off_done, off_bad) = leg(false).await;
    let (on_done, on_bad) = leg(true).await;
    println!(
        "crc_steer A/B over {off_done} articles in a total corrupt storm:\n  \
         steer off: {off_bad} damaged bodies OWNED - they survive the decode and reach par2\n  \
         steer on : {on_bad} damaged bodies owned, the rest refetched from the clean peer"
    );

    assert_eq!(
        off_done, on_done,
        "both legs must deliver the whole release"
    );
    assert!(
        off_bad > 0,
        "the storm never bit with the steer off - the rig is measuring nothing"
    );
    assert_eq!(
        on_bad, 0,
        "the steer must route every damaged body away from the consumer"
    );
}

/// TODO 114, split-brain through the consumer seam (`crc_steer`).
/// The consumer reports the DECODED
/// part number; the expected-part comparison (the load-bearing
/// identity check - these bodies PASS their own pcrc32) happens in
/// the pool, which knows the requested part (`Work::part`).
#[tokio::test(flavor = "multi_thread")]
async fn crc_steer_covers_split_brain_from_the_consumer_seam() {
    let data: Vec<u8> = (0..320_000u32).map(|i| (i >> 2) as u8).collect();
    let mk_maps = || {
        let mut articles = std::collections::HashMap::new();
        let segs = crate::mock::make_file_articles("v.bin", &data, 8_000, "vb", &mut articles);
        (articles, segs)
    };
    let (arts_a, segs) = mk_maps();
    let (arts_b, _) = mk_maps();
    let swap: std::collections::HashMap<String, String> = [5, 11, 17, 23, 29, 35]
        .into_iter()
        .map(|i| (format!("<{}>", segs[i].0), format!("<{}>", segs[i + 1].0)))
        .collect();
    let ids: Vec<ArticleReq> = segs
        .iter()
        .map(|(id, _, part)| ArticleReq {
            id: format!("<{id}>").into(),
            age_days: 0,
            part: *part,
            file: u32::MAX,
        })
        .collect();
    let a = crate::mock::MockServer::start(
        arts_a,
        crate::mock::Chaos {
            swap,
            ..Default::default()
        },
    )
    .await;
    let b = crate::mock::MockServer::start(arts_b, Default::default()).await;
    let cfg = PoolConfig {
        crc_steer: true,
        window: 2,
        ..Default::default()
    };
    let servers = vec![payout_server(&a, 3, cfg.clone()), payout_server(&b, 1, cfg)];
    let (_, done, bad, wrong, notes) = payout_leg_steered(servers, ids).await;
    println!("consumer-steer split-brain: {wrong} wrong of {done} owned");
    assert_eq!(done, segs.len());
    assert_eq!(bad, 0, "split-brain bodies must PASS pcrc32");
    assert_eq!(wrong, 0, "consumer steer accepted wrong bodies: {notes:?}");
    assert!(
        notes.iter().any(|n| n.contains("wrong article")),
        "no part-mismatch steer was ever noted: {notes:?}"
    );
}

/// M4-59 - articles whose yEnc header declares the out-of-spec
/// `part=0` while the NZB numbers its segments from 1.
///
/// MEASURED on the 30 Aug 2026 baseline, before `yenc::declared_part`
/// existed: every such article was steered as "valid body for the wrong
/// article (part mismatch)" and refetched from the other server, so a
/// post that was never damaged was fetched TWICE. Nothing was lost
/// (`done` = every article, `bad` = 0), which is what falsifies the
/// row's predicted "silent drop or a sparse hole"; the cost is wire.
///
/// WHAT THE ROW IS AND IS NOT. A fully 0-BASED poster (parts 0..n-1
/// against segments 1..n) is a different animal and is NOT fixed here:
/// its later articles declare real part numbers that are genuinely off
/// by one, and the F-09 synthesized-numbering latch is the mechanism
/// for that. Measured on the same baseline, that shape steered all 20
/// articles and latched on the LAST one - the latch stands down only
/// when a REFETCH of an already-steered id agrees, and with a window of
/// 2 every id is steered before any refetch returns. That lateness is a
/// property of the latch, not of the zero, and is left alone
/// deliberately: it is a judgement about how eagerly a whole file's
/// identity gate may be given up, which is not this row's to make.
///
/// THE "ALL 20" ABOVE IS TRUE OF A 20-ARTICLE FILE AND OF NOTHING
/// ELSE - re-measured 30 Aug 2026, and the correction is the point.
/// "The whole file was fetched twice" reads as a cost that scales with
/// the FILE. It does not. The window that gets steered is the
/// pipeline's depth - fleet x window, plus whatever sits in the
/// consumer's decode queue - and it is the same window whatever the
/// file's length, which is why the two pins below measure the shape
/// this one cannot. See `a_zero_based_files_steer_cost_is_the_pipeline_
/// depth_not_the_file` and `a_zero_based_post_re_earns_the_same_verdict_
/// once_per_file`.
///
/// `crc_steer_covers_split_brain_from_the_consumer_seam` above is the
/// CONTROL: bodies that really are the wrong article still steer. So a
/// red here is the zero, not the gate.
#[tokio::test(flavor = "multi_thread")]
async fn a_part_zero_header_does_not_steer_the_article() {
    let data: Vec<u8> = (0..48_000u32).map(|i| (i >> 2) as u8).collect();
    let art = 8_000usize;
    // Every article declares `part=0` - a writer that never fills the
    // field while `=ypart` carries the real offsets - and the NZB
    // numbers its segments 1..n as every NZB does.
    let mk = || {
        let mut arts = std::collections::HashMap::new();
        let mut segs = Vec::new();
        for (i, chunk) in data.chunks(art).enumerate() {
            let a = crate::yenc::encode(
                "z.bin",
                data.len() as u64,
                Some((0, 0)),
                (i * art) as u64 + 1,
                chunk,
            );
            let id = format!("pz-{i}@mock");
            arts.insert(format!("<{id}>"), a.clone());
            segs.push((id, a.len() as u64, i as u32 + 1));
        }
        (arts, segs)
    };
    let (arts_a, segs) = mk();
    let (arts_b, _) = mk();
    let ids: Vec<ArticleReq> = segs
        .iter()
        .map(|(id, _, part)| ArticleReq {
            id: format!("<{id}>").into(),
            age_days: 0,
            part: *part,
            file: 0,
        })
        .collect();
    let a = crate::mock::MockServer::start(arts_a, Default::default()).await;
    let b = crate::mock::MockServer::start(arts_b, Default::default()).await;
    let cfg = PoolConfig {
        crc_steer: true,
        window: 2,
        ..Default::default()
    };
    let servers = vec![payout_server(&a, 3, cfg.clone()), payout_server(&b, 1, cfg)];
    let (_, done, bad, _, notes) = payout_leg_steered(servers, ids).await;
    assert_eq!(done, segs.len(), "every article must still be delivered");
    assert_eq!(bad, 0, "these bodies pass their own pcrc32");
    let steers = notes.iter().filter(|n| n.contains("wrong article")).count();
    assert_eq!(
        steers, 0,
        "an out-of-spec part=0 must not be read as a part number: {notes:?}"
    );
}

/// yEnc leniency shape 7: a file whose articles' `=ybegin part=` numbers
/// disagree with the NZB's segment numbering, while `=ypart` carries the
/// real offsets and every pcrc32 passes - REVERSED (n..1) and OFFSET (+5).
/// Placement never reads the part number (`Decoded::offset` is `=ypart
/// begin=`), so what is left to pin is that the split-brain gate neither
/// loses an article nor spins: on one server a mismatch has no peer and is
/// delivered as is (`a_part_mismatch_is_never_re_asked_from_the_same_server`
/// is the serial pin); on two servers carrying the same numbering - every
/// server posting a file spells it the same way - the refetch comes back
/// with the same "wrong" part and the F-09 latch stands the gate down. The
/// cost there is bounded steers, never a lost article. Placement of the
/// bytes is pinned at the decoder (`yenc::leniency_tests`). Research note:
/// research/YENC-LENIENCY-FIXTURES-2026-10-11.md.
#[tokio::test(flavor = "multi_thread")]
async fn yenc_part_numbers_that_disagree_with_the_nzb_still_deliver() {
    let data: Vec<u8> = (0..48_000u32).map(|i| ((i * 7) >> 3) as u8).collect();
    let art = 8_000usize;
    let n = data.len().div_ceil(art) as u32;
    let mk = |tag: &str, yenc_part: &dyn Fn(u32) -> u32| {
        let mut arts = std::collections::HashMap::new();
        let mut ids = Vec::new();
        for (i, chunk) in data.chunks(art).enumerate() {
            let a = crate::yenc::encode(
                "p.bin",
                data.len() as u64,
                Some((yenc_part(i as u32 + 1), n + 5)),
                (i * art) as u64 + 1,
                chunk,
            );
            let id = format!("<{tag}-{i}@mock>");
            arts.insert(id.clone(), a);
            ids.push(ArticleReq {
                id: id.into(),
                age_days: 0,
                part: i as u32 + 1,
                file: 0,
            });
        }
        (arts, ids)
    };
    let reversed = move |p: u32| n + 1 - p;
    let offset = |p: u32| p + 5;
    for (label, numbering) in [
        ("reversed", &reversed as &dyn Fn(u32) -> u32),
        ("offset +5", &offset),
    ] {
        let cfg = PoolConfig {
            crc_steer: true,
            window: 2,
            ..Default::default()
        };
        // One server: nowhere to steer.
        let (arts, ids) = mk("one", numbering);
        let a = crate::mock::MockServer::start(arts, Default::default()).await;
        let (_, done, bad, _, _) =
            payout_leg_steered(vec![payout_server(&a, 3, cfg.clone())], ids).await;
        assert_eq!(
            done, n as usize,
            "{label}, one server: every article delivered"
        );
        assert_eq!(bad, 0, "{label}, one server: every body passes its pcrc32");

        // Two servers, same numbering on both.
        let (arts_a, ids) = mk("two", numbering);
        let (arts_b, _) = mk("two", numbering);
        let a = crate::mock::MockServer::start(arts_a, Default::default()).await;
        let b = crate::mock::MockServer::start(arts_b, Default::default()).await;
        let servers = vec![payout_server(&a, 3, cfg.clone()), payout_server(&b, 1, cfg)];
        let (_, done, bad, _, notes) = payout_leg_steered(servers, ids).await;
        assert_eq!(
            done, n as usize,
            "{label}, two servers: every article delivered"
        );
        assert_eq!(bad, 0, "{label}, two servers: every body passes its pcrc32");
        // Structural, as `a_zero_based_files_steer_cost_is_the_pipeline_depth_not_the_file`
        // pins it: the gate fired and the latch stood it down exactly once.
        // The steer COUNT is that test's pipeline depth (measured here,
        // 11 Oct 2026, 30-article file: 5 to 20 steers) and is not pinned.
        let steers = notes.iter().filter(|n| n.contains("wrong article")).count();
        let standdown = notes.iter().filter(|n| n.contains("synthesized")).count();
        assert!(
            steers > 0,
            "{label}: no steer fired - the rig measures nothing"
        );
        assert_eq!(
            standdown, 1,
            "{label}: the latch must stand the gate down: {notes:?}"
        );
    }
}

/// TODO 114 anti-wedge: `crc_steer` on a SINGLE-server config, where
/// `other_can_take` can never say yes. The run must TERMINATE with
/// every id owned: the deferred `complete_one` settles at the
/// consumer's verdict, so a finalize that never fired would hang the
/// fetch with pending > 0 forever. That is what this leg is for and it
/// is unchanged.
///
/// What changed on 31 Aug 2026 is the second half, which used to assert
/// that nothing was refetched ("steered with nowhere to go"). A peerless
/// fleet now re-asks the DELIVERER under the run's `REASK_WASTE_CAP`
/// budget - see `note_decoded` and
/// `research/CORRUPT-BODY-NO-SECOND-ASK-2026-08-31.md` - so refetch
/// notes here are the new behaviour rather than a wedge, and what has to
/// be pinned instead is that they stay BOUNDED. The exact-count pins for
/// the rule itself live at `pool::steer_seam_tests` and at
/// `integration::steer_rig`, which run a serial pipeline; this leg is
/// deliberately concurrent, so it asserts the shape and not the count.
#[tokio::test(flavor = "multi_thread")]
async fn crc_steer_single_server_delivers_as_is_and_terminates() {
    let data: Vec<u8> = (0..160_000u32).map(|i| (i >> 2) as u8).collect();
    let mut articles = std::collections::HashMap::new();
    let segs = crate::mock::make_file_articles("l.bin", &data, 8_000, "ls", &mut articles);
    let ids: Vec<ArticleReq> = segs
        .iter()
        .map(|(id, _, part)| ArticleReq {
            id: format!("<{id}>").into(),
            age_days: 0,
            part: *part,
            file: u32::MAX,
        })
        .collect();
    let a = crate::mock::MockServer::start(
        articles,
        crate::mock::Chaos {
            corrupt_every: 3,
            ..Default::default()
        },
    )
    .await;
    let cfg = PoolConfig {
        crc_steer: true,
        window: 2,
        ..Default::default()
    };
    let servers = vec![payout_server(&a, 2, cfg)];
    let (_, done, bad, wrong, notes) = payout_leg_steered(servers, ids).await;
    println!("consumer-steer single-server: {bad} damaged of {done} owned");
    assert_eq!(done, segs.len(), "run must terminate with every id owned");
    assert_eq!(wrong, 0);
    let refetched = notes.iter().filter(|n| n.contains("refetching")).count();
    assert!(
        bad + refetched >= 3,
        "the storm never bit ({bad} corrupt, {refetched} re-asked) - rig broken"
    );
    assert!(
        refetched <= done,
        "{refetched} re-asks for {done} articles - one per id is the bound, \
         so this is a steer loop: {notes:?}"
    );
}

/// TODO 114 second-bad-copy bound: BOTH servers corrupt everything
/// they serve, `crc_steer` on. Each id steers exactly once
/// (`Shared::crc_retried`), the refetched copy is also bad, and
/// the consumer owns it - damage delivered, run terminates, no
/// steer loop. Mirrors "exactly like the knob being off" from the
/// shipped gate's contract.
#[tokio::test(flavor = "multi_thread")]
async fn crc_steer_second_bad_copy_is_owned_not_looped() {
    let data: Vec<u8> = (0..160_000u32).map(|i| (i >> 2) as u8).collect();
    let mk_maps = || {
        let mut articles = std::collections::HashMap::new();
        let segs = crate::mock::make_file_articles("m.bin", &data, 8_000, "mb", &mut articles);
        (articles, segs)
    };
    let (arts_a, segs) = mk_maps();
    let (arts_b, _) = mk_maps();
    let ids: Vec<ArticleReq> = segs
        .iter()
        .map(|(id, _, part)| ArticleReq {
            id: format!("<{id}>").into(),
            age_days: 0,
            part: *part,
            file: u32::MAX,
        })
        .collect();
    let chaos = crate::mock::Chaos {
        corrupt_every: 1,
        ..Default::default()
    };
    let a = crate::mock::MockServer::start(arts_a, chaos.clone()).await;
    let b = crate::mock::MockServer::start(arts_b, chaos).await;
    let cfg = PoolConfig {
        crc_steer: true,
        window: 2,
        ..Default::default()
    };
    let servers = vec![payout_server(&a, 2, cfg.clone()), payout_server(&b, 2, cfg)];
    let (_, done, bad, _, _) = payout_leg_steered(servers, ids).await;
    println!("consumer-steer both-bad: {bad} damaged of {done} owned");
    assert_eq!(done, segs.len(), "run must terminate with every id owned");
    assert_eq!(
        bad,
        segs.len(),
        "every id's second copy is also corrupt and must be owned as-is"
    );
}

/// F-09 shape, first half (30 Aug 2026): the part latch's steer cost is
/// the PIPELINE's depth, not the FILE's length.
///
/// The F-09 write-up measured a 20-article 0-based file, saw every
/// article steered, and recorded it as "the whole file was fetched
/// twice". That sentence is true of a 20-article file and misleading
/// about every other one, and the difference decides whether the latch
/// is worth changing at all. The latch stands down when a REFETCH of an
/// already-steered id comes back agreeing, so what gets steered is
/// whatever was already decoded when that verdict lands: articles in
/// flight (fleet x window) plus articles buffered awaiting the
/// consumer's decode verdict. That is a CONSTANT, and the whole file
/// only when the file is shorter than it.
///
/// MEASURED on this rig (4 connections, window 2, an mpsc depth of 64
/// in `payout_leg_steered`) at three lengths, three runs each: 20
/// articles -> 19 steers; 50 -> 25/26/35; 100 -> 25/26/35; 200 ->
/// 22/28/38. Flat from 50 articles up.
///
/// THE ASSERTION IS STRUCTURAL AND NOT A REGRESSION LINE. The steer
/// count is scheduler-dependent and moves run to run, so what is pinned
/// is only that it is bounded well below the article count - the bound
/// itself is structural (nothing can be steered that has not been
/// delivered, and the consumer channel is bounded at 64), so the
/// generous ceiling here cannot go soft under load. A red means the
/// latch has stopped standing down at all, which is the failure worth
/// catching.
#[tokio::test(flavor = "multi_thread")]
async fn a_zero_based_files_steer_cost_is_the_pipeline_depth_not_the_file() {
    let nseg: u32 = 200;
    let art = 8_000usize;
    let data: Vec<u8> = (0..(nseg * art as u32)).map(|i| (i >> 2) as u8).collect();
    // Fully 0-BASED poster: yEnc parts 0..n-1, NZB segments 1..n.
    let mk = || {
        let mut arts = std::collections::HashMap::new();
        let mut ids: Vec<ArticleReq> = Vec::new();
        for (i, chunk) in data.chunks(art).enumerate() {
            let a = crate::yenc::encode(
                "zb.bin",
                data.len() as u64,
                Some((i as u32, nseg)),
                (i * art) as u64 + 1,
                chunk,
            );
            let id = format!("<zb-{i}@mock>");
            arts.insert(id.clone(), a);
            ids.push(ArticleReq {
                id: id.into(),
                age_days: 0,
                part: i as u32 + 1,
                file: 0,
            });
        }
        (arts, ids)
    };
    let (arts_a, ids) = mk();
    let (arts_b, _) = mk();
    let a = crate::mock::MockServer::start(arts_a, Default::default()).await;
    let b = crate::mock::MockServer::start(arts_b, Default::default()).await;
    let cfg = PoolConfig {
        crc_steer: true,
        window: 2,
        ..Default::default()
    };
    let servers = vec![payout_server(&a, 3, cfg.clone()), payout_server(&b, 1, cfg)];
    let (_, done, bad, _, notes) = payout_leg_steered(servers, ids).await;
    let steers = notes.iter().filter(|n| n.contains("wrong article")).count();
    let standdown = notes.iter().filter(|n| n.contains("synthesized")).count();
    println!("F-09 depth: {steers} steers over {nseg} articles, {standdown} stand-downs");
    assert_eq!(done, nseg as usize, "every article must still be delivered");
    assert_eq!(bad, 0, "these bodies pass their own pcrc32");
    assert_eq!(standdown, 1, "the latch must stand this file's gate down");
    assert!(
        steers > 0,
        "no part-mismatch steer fired - the rig is measuring nothing: {notes:?}"
    );
    assert!(
        steers <= 100,
        "{steers} steers over {nseg} articles - the latch is no longer bounded by \
         the pipeline's depth, which is the whole finding this pins"
    );
}

/// F-09 shape, second half (30 Aug 2026): the same verdict is
/// independently re-earned ONCE PER FILE, and that is where the cost
/// actually lives.
///
/// `PartLatch::off` is keyed by [`Work::file`] - F-09 narrowed it from
/// per-run to per-file so that "one mislabelled file must not switch
/// off the wrong-part check for every other file in the job". The cost
/// of that narrowing is this: a poster who numbers from zero numbers
/// EVERY file from zero, and every file pays its own adjudication
/// window before the latch will say so again. When the file is SHORTER
/// than that window - which a release's par2 volumes all are - the
/// window is the whole file, and the "fetched twice" the F-09 write-up
/// reported for one 20-article file is the real steady state for the
/// whole set.
///
/// MEASURED, 40 files of 3 articles from one 0-based post: 80 steers
/// over 120 articles, 67% extra payload, and the identical verdict
/// earned 40 separate times. Stable across runs, because with three
/// articles per file essentially every article is steered before its
/// file's verdict can land.
///
/// This test asserts the STRUCTURE and not the payload number: one
/// stand-down per file is exact and scheduler-independent, and it is
/// the fact that a fix would change. Whether the run should generalise
/// an already-earned verdict across a post's files is a judgement about
/// how eagerly the gate may be given up and is deliberately NOT made
/// here.
///
/// WHAT A WRONGLY-OWNED BODY COSTS, if anyone weighs that judgement
/// later: less than it looks, and nothing in the tree said so. The
/// consumer places a decoded body at the offset the body's OWN yEnc
/// header declares and never at the one the NZB implied, so a misfiled
/// body owned with the gate off lands where it really belongs and the
/// article that was asked for leaves a HOLE - which the verifier sees
/// and par2 repairs. Within one file this gate avoids a repair; it is
/// not the last line before bad bytes. (A misfile from ANOTHER file is
/// corruption, and the gate never saw those anyway - it compares the
/// part number inside the expected slot and nothing else.)
#[tokio::test(flavor = "multi_thread")]
async fn a_zero_based_post_re_earns_the_same_verdict_once_per_file() {
    let nfiles: u32 = 40;
    let per: u32 = 3;
    let art = 8_000usize;
    let data: Vec<u8> = (0..(per * art as u32)).map(|i| (i >> 2) as u8).collect();
    let mk = || {
        let mut arts = std::collections::HashMap::new();
        let mut ids: Vec<ArticleReq> = Vec::new();
        for f in 0..nfiles {
            for (i, chunk) in data.chunks(art).enumerate() {
                let a = crate::yenc::encode(
                    &format!("z{f}.bin"),
                    data.len() as u64,
                    Some((i as u32, per)),
                    (i * art) as u64 + 1,
                    chunk,
                );
                let id = format!("<mf-{f}-{i}@mock>");
                arts.insert(id.clone(), a);
                ids.push(ArticleReq {
                    id: id.into(),
                    age_days: 0,
                    part: i as u32 + 1,
                    file: f,
                });
            }
        }
        (arts, ids)
    };
    let (arts_a, ids) = mk();
    let (arts_b, _) = mk();
    let total = ids.len();
    let a = crate::mock::MockServer::start(arts_a, Default::default()).await;
    let b = crate::mock::MockServer::start(arts_b, Default::default()).await;
    let cfg = PoolConfig {
        crc_steer: true,
        window: 2,
        ..Default::default()
    };
    let servers = vec![payout_server(&a, 3, cfg.clone()), payout_server(&b, 1, cfg)];
    let (_, done, bad, _, notes) = payout_leg_steered(servers, ids).await;
    let steers = notes.iter().filter(|n| n.contains("wrong article")).count();
    let standdown = notes.iter().filter(|n| n.contains("synthesized")).count();
    println!(
        "F-09 per-file: {steers} steers over {total} articles ({}% extra), \
         {standdown} stand-downs for {nfiles} files",
        100 * steers / total
    );
    assert_eq!(done, total, "every article must still be delivered");
    assert_eq!(bad, 0, "these bodies pass their own pcrc32");
    // THE RUN-WIDE ARM IS WHAT THIS BRANCH CHANGES, and this assertion
    // is the before/after. On main the answer is `nfiles` - the same
    // verdict independently re-earned once per file, which is where the
    // 66% went. Here it is `RUN_WIDE_AFTER`: the post says it twice and
    // is believed for the rest of the run.
    assert_eq!(
        standdown,
        queue::RUN_WIDE_AFTER,
        "the run-wide arm must earn its verdict exactly {} times and then stop \
         paying: {standdown} stand-downs for {nfiles} files",
        queue::RUN_WIDE_AFTER
    );
    // And once it has, nothing more is steered. That is the arm's whole
    // promise, stated exactly: this rig's collector reports verdicts one
    // at a time, so every steer after the run-wide note would be a body
    // the arm let through. Without the arm the note never appears.
    //
    // It replaced `steers < total / 2`, which measured the RUNNER: how
    // many fetched bodies the consumer still owed when the second
    // verdict landed. The 9 Nov 2026 nightly windows-one-process run
    // read 80 steers with both stand-downs earned and the arm working,
    // and a collector starved on purpose here reads 50-80 at the
    // harness's 64-deep queue and 80 at 8 - a starved consumer, not the
    // latch, sets that number. The println above still reports it.
    let run_wide = notes
        .iter()
        .position(|n| n.contains("part gate off for the rest of the run"))
        .unwrap_or_else(|| panic!("the run-wide arm never took: {notes:?}"));
    let late: Vec<&String> = notes[run_wide..]
        .iter()
        .filter(|n| n.contains("wrong article"))
        .collect();
    assert!(
        late.is_empty(),
        "{} steers AFTER the run-wide stand-down - the arm is not cutting the \
         per-file adjudication windows, which is its whole purpose: {late:?}",
        late.len()
    );
}

/// The run-wide part latch, both sides priced (F-09 follow-up).
///
/// The rig is a post that is HALF honest: three files numbered from
/// zero, which earn their per-file stand-downs legitimately, and then
/// one file numbered correctly in which server A misfiles six ids -
/// serving the NEXT article's body under the asked-for id. A genuine
/// split-brain, in a file whose numbering is not in question.
///
/// THE WIN is the first assertion: the verdict is earned
/// [`queue::RUN_WIDE_AFTER`] times and not once per file.
///
/// THE LOSS is the second, and it is asserted rather than described so
/// that nobody meets it by surprise: once the run arm takes, the last
/// file's wrong-part check is simply OFF, so ALL SIX misfiled bodies are
/// owned where main steers 4-6 of them. The loss is total for the files
/// the arm reaches, not partial.
///
/// Per section 4 of the F-09 cost write-up each of those six is a HOLE
/// that par2 repairs and not corrupt bytes, because the consumer places
/// a body at the offset the body's own yEnc header declares. That is
/// what makes the trade arguable; it does not make it free.
///
/// The zero is deterministic and not a knife edge: the queue runs
/// file-then-offset and the three 0-based files are 120 articles ahead
/// of the victim's, so the arm is long since on by the time any of its
/// ids is decoded. A red on the second assertion means the arm has
/// stopped arming, which changes what the first one is measuring too.
#[tokio::test(flavor = "multi_thread")]
async fn run_wide_part_latch_prices_both_sides() {
    let per: u32 = 40;
    let victim: u32 = 3;
    let art = 8_000usize;
    let data: Vec<u8> = (0..(per * art as u32)).map(|i| (i >> 2) as u8).collect();
    let mk = || {
        let mut arts = std::collections::HashMap::new();
        let mut ids: Vec<ArticleReq> = Vec::new();
        for f in 0..=victim {
            let zero_based = f < victim;
            for (i, chunk) in data.chunks(art).enumerate() {
                let p = if zero_based { i as u32 } else { i as u32 + 1 };
                let a = crate::yenc::encode(
                    &format!("z{f}.bin"),
                    data.len() as u64,
                    Some((p, per)),
                    (i * art) as u64 + 1,
                    chunk,
                );
                let id = format!("<mx-{f}-{i}@mock>");
                arts.insert(id.clone(), a);
                ids.push(ArticleReq {
                    id: id.into(),
                    age_days: 0,
                    part: i as u32 + 1,
                    file: f,
                });
            }
        }
        (arts, ids)
    };
    let (arts_a, ids) = mk();
    let (arts_b, _) = mk();
    let swapped = [5usize, 11, 17, 23, 29, 35];
    let swap: std::collections::HashMap<String, String> = swapped
        .into_iter()
        .map(|i| {
            (
                format!("<mx-{victim}-{i}@mock>"),
                format!("<mx-{victim}-{}@mock>", i + 1),
            )
        })
        .collect();
    let total = ids.len();
    let a = crate::mock::MockServer::start(
        arts_a,
        crate::mock::Chaos {
            swap,
            ..Default::default()
        },
    )
    .await;
    let b = crate::mock::MockServer::start(arts_b, Default::default()).await;
    let cfg = PoolConfig {
        crc_steer: true,
        window: 2,
        ..Default::default()
    };
    let servers = vec![payout_server(&a, 3, cfg.clone()), payout_server(&b, 1, cfg)];
    let (_, done, bad, _, notes) = payout_leg_steered(servers, ids).await;
    let vtag = format!("mx-{victim}-");
    let vsteers = notes
        .iter()
        .filter(|n| n.contains("wrong article") && n.contains(&vtag))
        .count();
    let runwide = notes
        .iter()
        .filter(|n| n.contains("rest of the run"))
        .count();
    let standdown = notes.iter().filter(|n| n.contains("synthesized")).count();
    println!(
        "F-09 run-wide: {standdown} per-file stand-downs, {runwide} run-wide, \
         {vsteers} of {} split-brain bodies steered in the honest file",
        swapped.len()
    );
    assert_eq!(done, total, "every article must still be delivered");
    assert_eq!(bad, 0, "every one of these bodies passes its own pcrc32");
    assert_eq!(
        runwide, 1,
        "the run-wide arm must arm exactly once: {notes:?}"
    );
    assert_eq!(
        standdown,
        queue::RUN_WIDE_AFTER,
        "THE WIN: the verdict is earned {} times, not once per file",
        queue::RUN_WIDE_AFTER
    );
    assert_eq!(
        vsteers, 0,
        "THE LOSS, and it is the price of the win rather than a defect: with the \
         run arm on, a genuine split-brain in a later file is OWNED and not \
         steered. main steers 4 to 6 of these six. If this is ever not 0 the arm \
         has stopped arming - fix that, do not relax this"
    );
}

/// Hot-path cost of the shared wire ledger (TODO 313 item 1).
///
/// The gate this measures runs once per pipeline top-up, so per
/// DISPATCHED ARTICLE - roughly 800 KB of network, decode and disk work
/// each. The fix adds one atomic add and one `fetch_update` beside the
/// two counters the path already had (the pool's own counter and the
/// `memgauge` mirror), and moves the gate's load from the pool's
/// counter to the shared one. The `before` arm here is that old
/// sequence written out, because the shipped `charge_wire` now does
/// both halves whether or not a ledger is shared - a pool with no
/// ledger owns a private one - so comparing shared against private
/// would compare a path with itself.
///
/// The contended arm runs 24 threads on ONE `Shared`, which is the
/// shape a fleet produces: every worker has always hammered this one
/// cacheline. It is a ceiling rather than a forecast - 24 threads doing
/// nothing but charging is a rate no fleet reaches, since a real
/// worker's next charge waits on an article.
///
/// Rig discipline (memory topic `nzbfast-n13-steer-settle-fusion-nogo`):
/// run it IDLE and read the per-op figure, never the wall clock.
/// Ignored, and no CI job runs it: a threshold on an atomic increment
/// would measure whatever else the box is doing.
///
/// Measured 2 Sep 2026, M5 Max, debug, best of three interleaved rounds
/// per arm, four runs, on a box carrying other lanes' builds (load ~13,
/// so these are an upper bound; the four runs agreed to under 1.5 ns):
///
/// | threads | before      | after       | delta |
/// |---------|-------------|-------------|-------|
/// | 1       | ~21 ns/op   | ~33 ns/op   | +11   |
/// | 24      | ~148 ns/op  | ~169 ns/op  | +21   |
///
/// A dispatched article carries ~800 KB, which is ~6.5 ms of a 1 Gbit
/// line, so +21 ns at the contended ceiling is about three millionths
/// of one percent of what it admits. The doubled ceiling it buys back
/// is 32 MB on the budget floor.
#[test]
#[ignore = "hot-path price check (~5 s) - run IDLE with --ignored"]
fn wire_charge_stays_off_the_hot_path() {
    // Both arms move the process-global memory gauges (`memgauge::CUR`
    // and `PEAK`) millions of times, so take the module's serializer
    // FIRST - it drops last, after everything this test touches - or a
    // gauge test running beside it reads this rig's charges as its own.
    let _serial = crate::memgauge::one_gauge_test_at_a_time();
    const OPS: u64 = 200_000;
    // A cap nothing reaches, spelled as a real number rather than
    // u64::MAX so the gate's comparison is the one the pool makes.
    const NEVER: u64 = 1 << 62;
    // The pre-fix sequence, verbatim: one counter, the gauge mirror,
    // and a gate that reads the pool's own bytes.
    let before = |sh: &Arc<Shared>| {
        std::hint::black_box(sh.inflight_body_bytes.load(Ordering::Acquire) >= NEVER);
        sh.inflight_body_bytes
            .fetch_add(EST_BODY_BYTES, Ordering::AcqRel);
        crate::memgauge::add(crate::memgauge::Sub::WireEst, EST_BODY_BYTES);
        crate::memgauge::sub(crate::memgauge::Sub::WireEst, EST_BODY_BYTES);
        let _ = sh
            .inflight_body_bytes
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                Some(v.saturating_sub(EST_BODY_BYTES))
            });
    };
    let after = |sh: &Arc<Shared>| {
        std::hint::black_box(sh.wire_over_cap(NEVER));
        sh.charge_wire();
        sh.release_wire(1);
    };
    let bench = |threads: usize, shipped: bool| -> f64 {
        let srv = crate::pool::inline_tests::one_server()[0].0.clone();
        let cfg = PoolConfig {
            inflight_cap: NEVER,
            wire_charge: Some(WireCharge::new()),
            ..PoolConfig::default()
        };
        let (sh, _) = Shared::new(vec![ArticleReq::fresh("<r@x>")], &[(srv, cfg)]);
        // Warm up before the clock starts: first touch of a fresh
        // cacheline and the thread spawns themselves are noise the
        // measurement must not carry.
        for _ in 0..10_000 {
            after(&sh);
        }
        let start = Instant::now();
        std::thread::scope(|s| {
            for _ in 0..threads {
                let sh = sh.clone();
                let (before, after) = (&before, &after);
                s.spawn(move || {
                    for _ in 0..OPS {
                        if shipped {
                            after(&sh);
                        } else {
                            before(&sh);
                        }
                    }
                });
            }
        });
        start.elapsed().as_nanos() as f64 / (OPS as usize * threads) as f64
    };
    // Three interleaved rounds, best of each arm: a box that is not
    // truly idle shows up as a slow round, and the minimum is the one
    // figure a stray build cannot inflate.
    for threads in [1, 24] {
        let (mut old, mut new) = (f64::MAX, f64::MAX);
        for _ in 0..3 {
            old = old.min(bench(threads, false));
            new = new.min(bench(threads, true));
        }
        println!(
            "wire charge, {threads} thread(s): before {old:.1} ns/op, \
             after {new:.1} ns/op, delta {:.1} ns",
            new - old
        );
    }
}

/// Sweep 9 Nov 2026 (C, pool.rs): `finished` fires from the completion
/// that lands `pending` on zero, so a run BORN at zero - an empty
/// request list, or every article outside every server's retention -
/// never fired it. Its workers still retired, but the drain marker the
/// graph reads never went down and the join deadline that bounds a
/// straggler never armed. The marker is the visible half, so it is the
/// one pinned.
#[tokio::test(flavor = "multi_thread")]
async fn a_run_born_with_nothing_pending_still_reports_it_drained() {
    let srv = crate::mock::MockServer::start(
        std::collections::HashMap::new(),
        crate::mock::Chaos::default(),
    )
    .await;
    let (_, done, notes) = payout_leg(
        vec![payout_server(&srv, 2, PoolConfig::default())],
        Vec::new(),
    )
    .await;
    assert_eq!(done, 0);
    assert!(
        notes.iter().any(|n| n.contains("nothing left to download")),
        "an empty run drained and must say so: {notes:?}"
    );
}
