//! 20 Nov 2026 sweep pool-nntp-1: the flap breaker counts EPISODES, not
//! dead sockets, and only clamps a server beside one that is carrying
//! the load.
//!
//! The breaker retires every worker but one keeper for the rest of the
//! run, and nothing ever re-spawns them. It used to push one entry per
//! dead established session, so ONE correlated event - a path blackhole
//! longer than the stall bound, a laptop waking with every socket reset,
//! a provider frontend restart - put six or more entries in the window
//! of every server with six or more connections at once. And the clamp's
//! only other test was "some other server has a live worker", which the
//! other victim of the same event passes. So a fleet-wide blip clamped
//! EVERY server to one connection for the rest of the job.
//!
//! What these pin: deaths of sessions that were all up before the first
//! counted death of an event are one episode; a server whose sessions
//! keep dying after fresh dials still trips at the old threshold; and a
//! flapping sibling does not license the clamp.

use super::*;

/// Hold `n` established sessions on server `idx`, the way `session_loop`
/// does once a dial lands.
fn establish(sh: &Shared, idx: usize, n: usize) -> Vec<SessionTally<'_>> {
    (0..n).map(|_| SessionTally::up(sh, idx)).collect()
}

#[test]
fn one_correlated_event_is_one_flap_episode() {
    let servers = vec![
        (server("a"), PoolConfig::default()),
        (server("b"), PoolConfig::default()),
    ];
    let (sh, _) = Shared::new(fresh(&["<a@x>"]), &servers);
    // Thirty sessions up and serving when the path goes away...
    let held = establish(&sh, 0, 30);
    // ...and every one of them dies inside the same second, before any
    // redial can land (the path is still down).
    for _ in 0..30 {
        sh.note_flap(0);
    }
    drop(held);
    assert!(
        !sh.is_flapping(0),
        "thirty sockets lost to one event are one episode, not thirty \
         deaths - counting them clamped a healthy server for the run"
    );
}

#[test]
fn a_server_whose_fresh_sessions_keep_dying_still_trips() {
    let (sh, _) = Shared::new(fresh(&["<a@x>"]), &[(server("s"), PoolConfig::default())]);
    // The shape the breaker exists for: dial, serve, die, dial again.
    for i in 0..FLAP_DEATHS {
        assert!(!sh.is_flapping(0), "tripped early at death {i}");
        let t = SessionTally::up(&sh, 0);
        sh.note_flap(0);
        drop(t);
    }
    assert!(
        sh.is_flapping(0),
        "{FLAP_DEATHS} deaths of freshly dialled sessions is the flap"
    );
}

#[test]
fn a_redial_after_the_event_opens_the_next_episode() {
    let (sh, _) = Shared::new(fresh(&["<a@x>"]), &[(server("s"), PoolConfig::default())]);
    let old = establish(&sh, 0, 10);
    for _ in 0..10 {
        sh.note_flap(0); // one episode
    }
    drop(old);
    // Every later death of a session dialled after it counts again.
    for _ in 0..FLAP_DEATHS - 2 {
        let t = SessionTally::up(&sh, 0);
        sh.note_flap(0);
        drop(t);
    }
    assert!(!sh.is_flapping(0), "one episode plus four is five");
    let t = SessionTally::up(&sh, 0);
    sh.note_flap(0);
    drop(t);
    assert!(sh.is_flapping(0));
}

/// The fleet-wide case from the other side: both servers really are
/// losing sessions after fresh dials (a flaky local link), so each one
/// is flapping. Clamping either to one keeper "so the other servers
/// carry on" retires half the fleet in favour of a server that is
/// failing the same way - a lone flapping server keeps its fleet for
/// exactly that reason, and so does a pair of them.
#[tokio::test]
async fn a_flapping_sibling_does_not_license_the_clamp() {
    let servers = vec![
        (server("a"), PoolConfig::default()),
        (server("b"), PoolConfig::default()),
    ];
    let (sh, _) = Shared::new(fresh(&["<a@x>"]), &servers);
    for idx in 0..2 {
        for _ in 0..FLAP_DEATHS {
            let t = SessionTally::up(&sh, idx);
            sh.note_flap(idx);
            drop(t);
        }
        assert!(sh.is_flapping(idx));
    }
    sh.alive[0].store(5, Ordering::Release);
    sh.alive[1].store(5, Ordering::Release);
    assert!(!sh.other_live(0), "b is flapping too - it carries nothing");
    assert!(!sh.other_live(1), "and so is a");
    let cfg = PoolConfig::default();
    for idx in 0..2 {
        let ctx = ctx_for(&servers, idx);
        for _ in 0..3 {
            let mut keeper = false;
            let mut none = None;
            assert!(
                claim_flap_keeper(&cfg, ctx, &sh, &mut keeper, &mut none).await,
                "server {idx} was clamped beside a server that is failing too"
            );
            assert!(!keeper, "no clamp means no keeper slot spent");
        }
    }
}
