//! What a relaunch finds in the store (18 Nov 2026 Mythos whole-tree
//! sweep B189 and B196, and the two older restore tests moved here from
//! `queue.rs` beside them). A child of `queue::tests`, so `tmp`, `until`
//! and `checksum_job` are in scope; in a file of its own for `queue.rs`'s
//! size ceiling.

use super::*;
use std::sync::mpsc;

/// Hold every job whose spec names a path under `dir` at the top of its
/// worker, BEFORE the worker publishes `running`, until the returned
/// sender is dropped or sent to. The first receiver hears each start.
/// Keyed on the path for the reason `mythos_18nov::park_at_start` gives.
fn hold_at_start(dir: &Path) -> (runner::SeamGuard, mpsc::Receiver<()>, mpsc::Sender<()>) {
    let dir = dir.to_path_buf();
    let (started_tx, started_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let started_tx = Mutex::new(started_tx);
    let release_rx = Mutex::new(release_rx);
    let guard = runner::RUN_SEAM.add(Arc::new(move |job: &Job| {
        let JobSpec::ChecksumCreate { checksum_create } = &job.spec else {
            return;
        };
        if !checksum_create.output.starts_with(&dir) {
            return;
        }
        let _ = started_tx.lock().unwrap().send(());
        let _ = release_rx.lock().unwrap().recv();
    }));
    (guard, started_rx, release_tx)
}

/// B189: a job that was RUNNING when the process went away comes back
/// `interrupted`, by the route a real kill takes. The store is copied
/// while the worker is held, with the session still alive - so no
/// `Session::drop` write and no finishing worker's write reach the copy,
/// which is exactly what a kill -9, a crash or a Cmd-Q leaves.
///
/// Before the fix nothing persisted a start: the copy still said
/// `queued`, the reopened job came back Queued, and the scheduler re-ran
/// it at launch with nobody asking.
#[test]
fn a_job_running_at_a_kill_is_restored_interrupted() {
    let d = tmp("relaunch-b189");
    let store = d.join("queue.json");
    let (guard, started, release) = hold_at_start(&d);
    let s = Session::new(None);
    s.open_store(&store).expect("open store");
    let id = s.submit(checksum_job(&d, 1));
    started
        .recv_timeout(std::time::Duration::from_secs(20))
        .expect("the scheduler started the job");
    // The worker is held before its first publish, so the LIVE state is
    // still `queued` here: what the store says is the scheduler's own
    // write, not the worker's.
    let killed = d.join("killed.json");
    std::fs::copy(&store, &killed).expect("copy the store as a kill leaves it");
    let text = std::fs::read_to_string(&killed).unwrap();
    assert!(
        text.contains("\"running\""),
        "the store does not say the started job is running:\n{text}"
    );
    let after = Session::new(None);
    after.set_queue_paused(true);
    assert_eq!(after.open_store(&killed).expect("reopen"), 1);
    assert_eq!(
        after.snapshot().jobs[0].state,
        JobState::Interrupted,
        "a job a process owned must come back interrupted, never queued"
    );
    drop(after);
    let _ = release.send(());
    until(&s, "the held job to finish", |q| {
        q.jobs.iter().any(|j| j.id == id && j.state.finished())
    });
    drop(guard);
    drop(s);
    let _ = std::fs::remove_dir_all(&d);
}

/// B196: a paused queue stays paused across a relaunch, and nothing it
/// held starts on the way in.
#[test]
fn a_paused_queue_is_still_paused_after_a_relaunch() {
    let d = tmp("relaunch-b196");
    let store = d.join("queue.json");
    let id = {
        let s = Session::new(None);
        s.open_store(&store).expect("open store");
        s.set_queue_paused(true);
        s.submit(checksum_job(&d, 1))
    };
    // NOT paused before the open: the store alone has to hold it.
    let s = Session::new(None);
    assert_eq!(s.open_store(&store).expect("reopen"), 1);
    assert!(s.snapshot().paused, "the queue came back unpaused");
    // Several scheduler passes (it comes round every 100 ms).
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert_eq!(
        s.job(id).expect("the job").state,
        JobState::Queued,
        "a held job started at launch"
    );
    s.set_queue_paused(false);
    until(&s, "the resumed job to finish", |q| {
        q.jobs
            .iter()
            .any(|j| j.id == id && j.state == JobState::Done)
    });
    drop(s);
    // And the resume is stored too: the next launch runs nothing held.
    let again = Session::new(None);
    again.open_store(&store).expect("reopen");
    assert!(!again.snapshot().paused);
    let _ = std::fs::remove_dir_all(&d);
}

/// The control for the test above: the same store with the pause taken
/// OUT of it (the shape every store had before B196) shows the job
/// starting in the second session, so that test can see a launch-time
/// start at all.
#[test]
fn an_unpaused_restored_queue_runs_its_queued_job() {
    let d = tmp("relaunch-b196-control");
    let store = d.join("queue.json");
    let id = {
        let s = Session::new(None);
        s.open_store(&store).expect("open store");
        s.set_queue_paused(true);
        s.submit(checksum_job(&d, 1))
    };
    let mut v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&store).unwrap()).unwrap();
    assert_eq!(v["queue_paused"], serde_json::json!(true), "{v}");
    v.as_object_mut().unwrap().remove("queue_paused");
    std::fs::write(&store, v.to_string()).unwrap();
    let s = Session::new(None);
    assert_eq!(s.open_store(&store).expect("reopen"), 1);
    assert!(!s.snapshot().paused);
    until(&s, "the restored job to run", |q| {
        q.jobs
            .iter()
            .any(|j| j.id == id && j.state == JobState::Done)
    });
    let _ = std::fs::remove_dir_all(&d);
}

/// The table survives a restart, and a job that was RUNNING comes
/// back interrupted rather than pretending to still be running.
#[test]
fn the_queue_persists_and_a_running_job_comes_back_interrupted() {
    let d = tmp("qstore");
    let store = d.join("queue.json");
    {
        let s = Session::new(None);
        s.open_store(&store).expect("open store");
        s.set_queue_paused(true);
        s.submit(checksum_job(&d, 1));
        // Force the shape a crash leaves: a snapshot that says
        // running, with no process behind it.
        let j = s.snapshot().jobs[0].clone();
        assert_eq!(j.state, JobState::Queued);
    }
    // Rewrite the stored state to `running`: the shape a kill -9
    // mid-job leaves since `start_due` writes the start through
    // (B189). Before that it was NOT what a kill left - the store
    // still said `queued` - and this test, which manufactures the
    // state, could not see it; `relaunch` takes the real route.
    let text = std::fs::read_to_string(&store).expect("stored");
    std::fs::write(&store, text.replace("\"queued\"", "\"running\"")).expect("rewrite");

    let s = Session::new(None);
    s.set_queue_paused(true);
    let n = s.open_store(&store).expect("reopen");
    assert_eq!(n, 1);
    assert_eq!(s.snapshot().jobs[0].state, JobState::Interrupted);
    let _ = std::fs::remove_dir_all(&d);
}

/// Gemini 4 sweep PF-20: a restored id is wire data. `i64::MAX` made
/// `max + 1` overflow (a debug panic, a release wrap to `i64::MIN`);
/// it is re-issued instead, and the next job's id is still fresh.
#[test]
fn an_id_at_the_top_of_the_range_is_reissued_on_restore() {
    let d = tmp("qstore-maxid");
    let store = d.join("queue.json");
    {
        let s = Session::new(None);
        s.open_store(&store).expect("open store");
        s.set_queue_paused(true);
        s.submit(checksum_job(&d, 1));
    }
    let mut v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&store).unwrap()).unwrap();
    v["jobs"][0]["snapshot"]["id"] = serde_json::json!(i64::MAX);
    std::fs::write(&store, v.to_string()).unwrap();

    let s = Session::new(None);
    s.set_queue_paused(true);
    assert_eq!(s.open_store(&store).expect("reopen"), 1);
    let restored = s.snapshot().jobs[0].id;
    assert!(RESTORED_ID_RANGE.contains(&restored), "{restored}");
    let next = s.submit(checksum_job(&d, 2));
    assert!(next > restored, "{next} after {restored}");
    let _ = std::fs::remove_dir_all(&d);
}

/// 19 Nov 2026 sweep F04: a scheduler pass that read the pause and the
/// settings BEFORE `open_store` restored them, and looked at the table
/// after, started a job the store holds paused - under default settings.
/// The pass is parked in exactly that window here (the race otherwise
/// needs the scheduler's 100 ms tick to land inside the open), the store
/// is opened, and the pass let go: the held job stays queued.
#[test]
fn a_scheduler_pass_mid_open_does_not_start_a_held_job() {
    let d = tmp("relaunch-f04");
    let store = d.join("queue.json");
    let id = {
        let s = Session::new(None);
        s.open_store(&store).expect("open store");
        s.set_queue_paused(true);
        s.submit(checksum_job(&d, 1))
    };
    let s = Session::new(None);
    s.inner.start_due_held.store(true, Ordering::SeqCst);
    s.inner.kick();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !s.inner.start_due_parked.load(Ordering::SeqCst) {
        assert!(
            std::time::Instant::now() < deadline,
            "no scheduler pass parked"
        );
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    assert_eq!(s.open_store(&store).expect("reopen"), 1);
    s.inner.start_due_held.store(false, Ordering::SeqCst);
    std::thread::sleep(std::time::Duration::from_millis(400));
    assert_eq!(
        s.job(id).expect("the job").state,
        JobState::Queued,
        "a pass that straddled the open started a held job"
    );
    let _ = std::fs::remove_dir_all(&d);
}

// The store-reading tests below moved here from `queue.rs` on 19 Nov
// 2026, for its size ceiling, beside the other restore tests.

/// A3: a store that cannot be read is never written over - the
/// path used to be armed before the parse, so the next submit renamed
/// a fresh table over it - and it does not stop persistence for good
/// either: a zero-length or torn file is kept aside, byte for byte,
/// and the queue is saved afresh at the real path.
#[test]
fn a_torn_store_is_kept_aside_and_the_queue_is_saved_afresh() {
    for torn in ["{ not json", ""] {
        let d = tmp("qbad-armed");
        let store = d.join("queue.json");
        std::fs::write(&store, torn).expect("write");
        let s = Session::new(None);
        s.set_queue_paused(true);
        assert!(s.open_store(&store).is_err());
        s.submit(checksum_job(&d, 1));
        let kept = set_aside_files(&d);
        assert_eq!(kept.len(), 1, "{torn:?}: {kept:?}");
        assert_eq!(
            std::fs::read_to_string(d.join(&kept[0])).expect("kept"),
            torn,
            "the unreadable file was not kept as it was"
        );
        let saved: Persisted =
            serde_json::from_str(&std::fs::read_to_string(&store).expect("saved afresh"))
                .expect("a whole table");
        assert_eq!(saved.jobs.len(), 1, "{torn:?}");
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// A3's second shape: a queue written by a NEWER build is refused by
/// its version even when this build could parse it, and left alone.
#[test]
fn a_store_from_a_newer_build_is_refused_by_its_version() {
    let d = tmp("qnewer");
    let store = d.join("queue.json");
    let newer = format!(
        r#"{{"version":{},"settings":{{}},"jobs":[]}}"#,
        PERSISTED_VERSION + 1
    );
    std::fs::write(&store, &newer).expect("write");
    let s = Session::new(None);
    s.set_queue_paused(true);
    let e = s.open_store(&store).expect_err("a newer format is refused");
    assert!(e.contains("newer"), "{e}");
    s.submit(checksum_job(&d, 1));
    assert_eq!(std::fs::read_to_string(&store).expect("there"), newer);
    assert!(set_aside_files(&d).is_empty(), "a newer store was moved");
    // ...and a newer store THIS build cannot even parse is still known
    // to be newer by its version alone.
    let newer_shape = format!(
        r#"{{"version":{},"jobs":"a shape from the future"}}"#,
        PERSISTED_VERSION + 1
    );
    std::fs::write(&store, &newer_shape).expect("write");
    let s = Session::new(None);
    s.set_queue_paused(true);
    assert!(s.open_store(&store).expect_err("refused").contains("newer"));
    s.submit(checksum_job(&d, 1));
    assert_eq!(std::fs::read_to_string(&store).expect("there"), newer_shape);
    assert!(set_aside_files(&d).is_empty());
    let _ = std::fs::remove_dir_all(&d);
}

/// A store opened AFTER a submit keeps the live job: a restored id
/// that collides takes a fresh one, and the counter never rewinds.
#[test]
fn opening_a_store_after_a_submit_keeps_the_live_job() {
    let d = tmp("qrewind");
    let store = d.join("queue.json");
    {
        let s = Session::new(None);
        s.set_queue_paused(true);
        s.open_store(&store).expect("open");
        s.submit(checksum_job(&d, 1));
        s.submit(checksum_job(&d, 1));
    }
    let s = Session::new(None);
    s.set_queue_paused(true);
    let live = s.submit(checksum_job(&d, 2));
    assert_eq!(s.open_store(&store).expect("reopen"), 3);
    let snap = s.snapshot();
    let mut ids: Vec<i64> = snap.jobs.iter().map(|j| j.id).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 3, "an id was reused: {:?}", snap.jobs);
    assert!(s.job(live).is_some(), "the live job was replaced");
    let next = s.submit(checksum_job(&d, 1));
    assert!(
        ids.iter().all(|&i| next > i),
        "the counter rewound: {next} vs {ids:?}"
    );
    let _ = std::fs::remove_dir_all(&d);
}
