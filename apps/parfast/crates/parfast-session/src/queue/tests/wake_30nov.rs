//! The 30 Nov 2026 sweep's queue regression (item 64): a host wake
//! installed on one thread while a job is being queued on another. A
//! child of `queue::tests`, so `tmp` and the job builders are in scope;
//! in a file of its own for `queue.rs`'s size ceiling.

use super::*;

/// Item 64 of the 30 Nov 2026 sweep: `set_wake` is documented as
/// callable from ANY thread, and one landing while a `submit` on
/// another thread stood between reading the wake and inserting the
/// job lost that job: the submit had read the OLD wake (none here),
/// the install walked a table the job was not in yet, and the job's
/// publisher never rang the host.
///
/// The submit is parked in exactly that window. The install is then
/// given a bounded chance to finish before the submit is released -
/// with the fix it cannot, because it waits on the table the submit
/// holds, and that wait is the fix. A lost wake would HANG a test
/// that waited on it, so every wait here is a `recv_timeout` behind a
/// `Barrier`, and nothing is joined.
#[test]
fn a_wake_installed_during_a_submit_reaches_the_new_job() {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    let d = tmp("qwake-submit");
    let s = Arc::new(Session::new(None));
    s.set_queue_paused(true);
    s.inner.submit_held.store(true, Ordering::SeqCst);

    let (id_tx, id_rx) = mpsc::channel();
    let submitter = Arc::clone(&s);
    let spec = checksum_job(&d, 1);
    std::thread::spawn(move || {
        let _ = id_tx.send(submitter.submit(spec));
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    while !s.inner.submit_parked.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline, "the submit never parked");
        std::thread::sleep(Duration::from_millis(1));
    }

    let (rang_tx, rang_rx) = mpsc::channel::<()>();
    let rang_tx = Mutex::new(rang_tx);
    let (set_tx, set_rx) = mpsc::channel();
    let gate = Arc::new(std::sync::Barrier::new(2));
    let installer = Arc::clone(&s);
    let started = Arc::clone(&gate);
    std::thread::spawn(move || {
        started.wait();
        installer.set_wake(Some(Arc::new(move || {
            let _ = rang_tx.lock().unwrap_or_else(|p| p.into_inner()).send(());
        })));
        let _ = set_tx.send(());
    });
    gate.wait();
    // Long enough for an install that does not wait on the table to
    // finish inside the window; one that does wait stays blocked.
    let early = set_rx.recv_timeout(Duration::from_millis(300)).is_ok();
    s.inner.submit_held.store(false, Ordering::SeqCst);
    let id = id_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("the submit returned");
    if !early {
        set_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("set_wake returned once the submit let go");
    }
    // Drain whatever the install itself caused, then ring the new
    // job's OWN publisher and nothing else.
    while rang_rx.try_recv().is_ok() {}
    let publisher = Arc::clone(
        &s.inner
            .jobs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&id)
            .expect("the job is in the table")
            .publisher,
    );
    publisher.update(|_| {});
    assert!(
        rang_rx.recv_timeout(Duration::from_secs(5)).is_ok(),
        "the new job's publisher never rang the wake installed beside its submit \
         (install finished inside the window: {early})"
    );
    let _ = std::fs::remove_dir_all(&d);
}
