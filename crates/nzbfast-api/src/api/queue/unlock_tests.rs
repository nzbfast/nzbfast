//! The unlock outcomes, end to end through the real post-processing lane,
//! the real archive code and the API dispatcher (18 Nov 2026 sweep, F01
//! and F06).
//!
//! A sibling file rather than an inline `mod`, like `custody_tests`
//! beside it and for the same reason (TODO 106 size gate).
//!
//! Each case feeds the lane a synthetic fetch result and then reads the
//! answer back the two ways it matters: the files on disk, and the
//! `status` the SAB `history` mode publishes, which is what an *arr acts
//! on.

use crate::api::{ApiCtx, dispatch};
use crate::testutil::{jv, rec, test_daemon};
use nzbfast_daemon::daemon::Daemon;
use nzbfast_daemon::job::{Job, JobState};
use nzbfast_daemon::postproc::{PostprocLane, PostprocTicket};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

/// The password every fixture archive below is locked with.
const PW: &str = "zippy";
const MOVIE: &[u8] = b"regression fixture movie";

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nzbfast-unlockq-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("temp dir");
    d
}

/// A ZipCrypto zip holding one member, locked with [`PW`].
fn locked_zip(name: &str, data: &[u8]) -> Vec<u8> {
    use nzbkit::zip::fixtures::{Encrypt, Spec, zip_of};
    zip_of(&[Spec {
        encrypt: Some(Encrypt::ZipCrypto { password: PW }),
        ..Spec::deflated(name, data)
    }])
}

/// A locked zip whose only member is a TAR holding the movie: the
/// password opens the zip and exposes a layer the unlock walk does not
/// take, which is the ladder's named "still packed" refusal.
fn locked_zip_over_tar() -> Vec<u8> {
    use nzbkit::tar::fixtures::{Spec, tar_of};
    locked_zip("inner.tar", &tar_of(&[Spec::file("main.mkv", MOVIE)]))
}

fn api(d: &Arc<Daemon>, mode: &str, body: Option<Value>) -> Value {
    let mut req: nzbfast_http::Request = nzbfast_http::TestRequest::new()
        .with_method(nzbfast_http::Method::Post)
        .into();
    let ctx = ApiCtx {
        cfg_path: &d.cfg_path,
        host_hdr: "",
        base: "",
        ua_hdr: "",
        bootstrap_apikey: false,
        via_add_only: false,
    };
    let mut body = body.map(|b| serde_json::to_vec(&b).expect("body"));
    dispatch(d, &mut req, &Default::default(), mode, &ctx, &mut body).expect("an answer")
}

/// The `status` the SAB history mode publishes for `id`.
fn published_status(d: &Arc<Daemon>, id: &str) -> Value {
    let h = api(d, "history", None);
    h["history"]["slots"]
        .as_array()
        .expect("slots")
        .iter()
        .find(|s| s["nzo_id"] == id)
        .unwrap_or_else(|| panic!("{id} is not in history: {h}"))["status"]
        .clone()
}

/// Wait (bounded) for `job` to be parked in history with no tail on it.
async fn settled(d: &Arc<Daemon>, job: &Arc<Mutex<Job>>) {
    for _ in 0..1500 {
        let parked = d
            .history
            .lock()
            .unwrap()
            .iter()
            .any(|j| Arc::ptr_eq(j, job));
        if parked && !job.lock().unwrap().finalizing {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("the job never settled into history");
}

/// Hand `job` to the real post-processing lane with a synthetic fetch
/// outcome (`fail` = the engine's failure sentence), and wait for it.
async fn run(d: &Arc<Daemon>, job: &Arc<Mutex<Job>>, fail: Option<&str>) {
    d.queue.lock().unwrap().push_back(job.clone());
    let fail = fail.map(str::to_owned);
    PostprocLane::new(d.clone())
        .submit(PostprocTicket {
            job: job.clone(),
            fetch: tokio::spawn(async move {
                match fail {
                    Some(f) => Err(anyhow::anyhow!(f)),
                    None => Ok(()),
                }
            }),
            verifier: None,
            shaper: None,
            resume_route: None,
            log_mark: 0,
            dl_bytes: 1000,
            dl_secs: 1.0,
            on_disk_bytes: 1000,
            index_job_guard: d.begin_index_job(),
            insurance: false,
            #[cfg(feature = "indexer")]
            oracle_samples: vec![],
            prov_facts: vec![],
            prov_post_unix: 0,
        })
        .await;
    settled(d, job).await;
}

fn quiet(d: &Arc<Daemon>) {
    d.identity_lookup.store(false, Ordering::Relaxed);
    d.auto_rename.store(false, Ordering::Relaxed);
}

/// Every file under `dir`, relative, with its bytes - the "manifest" a
/// folder the job must not touch is compared against.
fn manifest(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
        .expect("read dir")
        .flatten()
        .map(|e| {
            (
                e.file_name().to_string_lossy().into_owned(),
                std::fs::read(e.path()).expect("read"),
            )
        })
        .collect();
    out.sort();
    out
}

/// F01: a replacement downloaded beside a previous completed result,
/// whose password opens its zip only to expose a TAR the unlock cannot
/// take, must leave the previous result exactly as it was and must not
/// publish Completed.
///
/// The rollback used to restore the previous copy and then point every
/// later step at the CANONICAL directory, which by then held the old
/// download again - so keep-media-only swept the old download's
/// `notes.nfo` and the refused replacement was named over it. And a
/// named refusal left `needs_pw` false, so the row filed Completed with a
/// reason saying the payload was still packed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_replacement_leaves_the_previous_download_alone_and_fails() {
    let dir = tmp("refusedrepl");
    let d = test_daemon(&dir);
    quiet(&d);
    d.rename.media_only.store(true, Ordering::Relaxed);
    let canon = dir.join("out").join("Movie.2024.1080p-GRP");
    let fresh = dir.join("out").join("Movie.2024.1080p-GRP.2");
    std::fs::create_dir_all(&canon).unwrap();
    std::fs::create_dir_all(&fresh).unwrap();
    std::fs::write(canon.join("old.mkv"), b"good movie").unwrap();
    std::fs::write(canon.join("notes.nfo"), b"belongs to previous download").unwrap();
    std::fs::write(fresh.join("outer.zip"), locked_zip_over_tar()).unwrap();
    let before = manifest(&canon);
    d.history
        .lock()
        .unwrap()
        .push(rec("previous", json!({"out_dir": canon})));
    let job = jv(
        "test-replacement",
        "Movie.2024.1080p-GRP",
        json!({"out_dir": fresh, "replaces": canon, "state": "Downloading",
               "password": PW, "nzb_path": dir.join("x.nzb")}),
    );
    run(&d, &job, None).await;

    assert_eq!(
        manifest(&canon),
        before,
        "the previous completed download was changed by a replacement that failed"
    );
    assert!(
        fresh.join("inner.tar").exists(),
        "the refused replacement's payload must stay in its own sibling folder"
    );
    {
        let j = job.lock().unwrap();
        assert_eq!(
            j.out_dir, fresh,
            "the record must name where the payload is"
        );
        assert_eq!(j.state, JobState::Failed, "reason {:?}", j.fail_message);
        assert!(
            j.fail_message.contains("still packed"),
            "the reason must say why: {:?}",
            j.fail_message
        );
    }
    assert_eq!(published_status(&d, "test-replacement"), "Failed");
    let _ = std::fs::remove_dir_all(&dir);
}

/// F01's control: a replacement whose password delivers the media takes
/// the canonical name, and the previous copy is retired.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_successful_replacement_still_takes_the_canonical_folder() {
    let dir = tmp("goodrepl");
    let d = test_daemon(&dir);
    quiet(&d);
    let canon = dir.join("out").join("Movie.2024.1080p-GRP");
    let fresh = dir.join("out").join("Movie.2024.1080p-GRP.2");
    std::fs::create_dir_all(&canon).unwrap();
    std::fs::create_dir_all(&fresh).unwrap();
    std::fs::write(canon.join("old.mkv"), b"good movie").unwrap();
    std::fs::write(fresh.join("media.zip"), locked_zip("main.mkv", MOVIE)).unwrap();
    d.history
        .lock()
        .unwrap()
        .push(rec("previous", json!({"out_dir": canon})));
    let job = jv(
        "test-goodrepl",
        "Movie.2024.1080p-GRP",
        json!({"out_dir": fresh, "replaces": canon, "state": "Downloading",
               "password": PW, "nzb_path": dir.join("x.nzb")}),
    );
    run(&d, &job, None).await;

    assert_eq!(std::fs::read(canon.join("main.mkv")).unwrap(), MOVIE);
    assert!(!canon.join("old.mkv").exists(), "the old copy is retired");
    assert!(!fresh.exists(), "the sibling folder was handed over");
    {
        let j = job.lock().unwrap();
        assert_eq!(j.state, JobState::Completed, "reason {:?}", j.fail_message);
        assert_eq!(j.out_dir, canon);
    }
    assert_eq!(published_status(&d, "test-goodrepl"), "Completed");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The engine's own unpack-failure sentence: the one failure an unlock
/// answers (`get::tail`).
const UNPACK_FAILED: &str = "an archive in the output directory could not be unpacked - the \
                             verified files are still in the output directory";
/// A local failure a password does NOT answer.
const STOPPED: &str = "stopped by user";

/// F06: park a failed job on a locked zip, then answer it through
/// `set_password` - the correct password alone, or a wrong one first -
/// and return the published status plus whether the media arrived.
async fn manual_unlock(tag: &str, cause: &str, wrong_first: bool) -> (Value, JobState, String) {
    let dir = tmp(tag);
    let d = test_daemon(&dir);
    quiet(&d);
    let out = dir.join("out").join("payload");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("media.zip"), locked_zip("main.mkv", MOVIE)).unwrap();
    let id = format!("test-manual-{tag}");
    let job = jv(
        &id,
        "payload",
        json!({"out_dir": out, "state": "Downloading", "nzb_path": dir.join("x.nzb")}),
    );
    run(&d, &job, Some(cause)).await;
    assert!(
        job.lock().unwrap().password_required,
        "{tag}: the failed job must ask for the password"
    );
    let tries: &[&str] = if wrong_first {
        &["incorrect", PW]
    } else {
        &[PW]
    };
    for pw in tries {
        let v = api(
            &d,
            "set_password",
            Some(json!({"value": id, "password": pw})),
        );
        assert_eq!(v["unpacking"], true, "{tag}: {v}");
        for _ in 0..1500 {
            if !job.lock().unwrap().finalizing {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(
            !job.lock().unwrap().finalizing,
            "{tag}: the unlock never settled"
        );
    }
    assert_eq!(
        std::fs::read(out.join("main.mkv")).unwrap(),
        MOVIE,
        "{tag}: the correct password must deliver the media"
    );
    let (state, why) = {
        let j = job.lock().unwrap();
        assert!(!j.password_required, "{tag}: the lock is answered");
        (j.state, j.fail_message.clone())
    };
    let status = published_status(&d, &id);
    let _ = std::fs::remove_dir_all(&dir);
    (status, state, why)
}

/// F06: an unpack failure that the correct password answers files
/// Completed whichever order the passwords came in. It used to stay
/// Failed when the right password came first, because the manual arm
/// judged the engine's sentence rather than the cause the automatic
/// ladder judges.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_manual_unlock_of_an_unpack_failure_completes_in_either_order() {
    for wrong_first in [false, true] {
        let tag = format!("unpack-{wrong_first}");
        let (status, state, why) = manual_unlock(&tag, UNPACK_FAILED, wrong_first).await;
        assert_eq!(state, JobState::Completed, "{tag}: reason {why:?}");
        assert!(why.is_empty(), "{tag}: a stale reason survived: {why:?}");
        assert_eq!(status, "Completed", "{tag}");
    }
}

/// F06: a failure the password does not answer stays Failed, with its
/// own reason, whichever order the passwords came in. A wrong password
/// first used to overwrite the reason, and the correct one then judged
/// the overwrite and promoted the job to Completed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_manual_unlock_keeps_an_unrelated_failure_in_either_order() {
    for wrong_first in [false, true] {
        let tag = format!("stopped-{wrong_first}");
        let (status, state, why) = manual_unlock(&tag, STOPPED, wrong_first).await;
        assert_eq!(state, JobState::Failed, "{tag}: reason {why:?}");
        assert!(
            why.contains(STOPPED),
            "{tag}: the original reason must come back: {why:?}"
        );
        assert_eq!(status, "Failed", "{tag}");
    }
}

/// 18 Nov 2026 Mythos sweep B103: a retried locked job goes back to the
/// QUEUE with `password_required` still up (the finish tail re-derives
/// it). A password for it is a password for the live run, not an
/// unlock of a history record: it must answer true, reach the run
/// through the hub, and drop the wants-a-password badge. It used to be
/// refused with "just deleted or retried" because the flag alone was
/// read as "this is a history record".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_password_for_a_queued_flagged_job_reaches_the_live_run() {
    let dir = tmp("queued-flagged");
    let d = test_daemon(&dir);
    quiet(&d);
    let id = "test-queued-flagged";
    let job = jv(
        id,
        "payload",
        json!({"out_dir": dir.join("out"), "state": "Downloading",
               "password_required": true, "nzb_path": dir.join("x.nzb")}),
    );
    assert!(job.lock().unwrap().password_required, "fixture premise");
    d.queue.lock().unwrap().push_back(job.clone());
    *d.active_stream.lock().unwrap() = Some(id.to_owned());
    *d.hub.password_wanted.lock().unwrap() = Some(id.to_owned());
    let v = api(
        &d,
        "set_password",
        Some(json!({"value": id, "password": PW})),
    );
    assert_eq!(v["status"], true, "{v}");
    assert_ne!(
        v["unpacking"], true,
        "a queued job is not unlocked here: {v}"
    );
    assert!(!job.lock().unwrap().finalizing, "no unlock may be raised");
    assert_eq!(job.lock().unwrap().password.as_deref(), Some(PW));
    assert_eq!(
        *d.hub.late_password.lock().unwrap(),
        Some((id.to_owned(), PW.to_owned())),
        "the live run must be handed the password"
    );
    assert_eq!(*d.hub.password_wanted.lock().unwrap(), None);
    let _ = std::fs::remove_dir_all(&dir);
}

/// B103 control: the fix keys the unlock on the record being in
/// HISTORY, so a flagged history record must still be unlocked by the
/// same call - the change must not have turned every set_password into
/// a plain store.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flagged_history_record_still_takes_the_unlock_branch() {
    let dir = tmp("history-flagged");
    let d = test_daemon(&dir);
    quiet(&d);
    let out = dir.join("out").join("payload");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("media.zip"), locked_zip("main.mkv", MOVIE)).unwrap();
    let id = "test-history-flagged";
    let job = jv(
        id,
        "payload",
        json!({"out_dir": out, "state": "Downloading", "nzb_path": dir.join("x.nzb")}),
    );
    run(&d, &job, Some(UNPACK_FAILED)).await;
    assert!(job.lock().unwrap().password_required, "fixture premise");
    let v = api(
        &d,
        "set_password",
        Some(json!({"value": id, "password": PW})),
    );
    assert_eq!(v["unpacking"], true, "a history record is unlocked: {v}");
    for _ in 0..1500 {
        if !job.lock().unwrap().finalizing {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(std::fs::read(out.join("main.mkv")).unwrap(), MOVIE);
    let _ = std::fs::remove_dir_all(&dir);
}

/// N-API-01 (19 Nov 2026 Neon sweep): park a failed locked job, give the
/// daemon a completed-move destination, answer the lock through
/// `set_password`, and report what the unlock owed the mover: the
/// record's `move_pending`, how many jobs it queued for the mover lane
/// (which no test daemon runs, so a queued job stays visible), and the
/// state it settled in.
async fn unlock_with_a_move_destination(
    tag: &str,
    cause: &str,
    write_through: bool,
) -> (bool, usize, JobState) {
    let dir = tmp(tag);
    let d = test_daemon(&dir);
    quiet(&d);
    let out = dir.join("out").join("payload");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("media.zip"), locked_zip("main.mkv", MOVIE)).unwrap();
    let id = format!("test-move-{tag}");
    let job = jv(
        &id,
        "payload",
        json!({"out_dir": out, "state": "Downloading", "nzb_path": dir.join("x.nzb"),
               "write_through": write_through}),
    );
    run(&d, &job, Some(cause)).await;
    assert!(
        job.lock().unwrap().password_required,
        "{tag}: fixture premise"
    );
    assert_eq!(
        job.lock().unwrap().write_through,
        write_through,
        "{tag}: premise"
    );
    *d.move_completed.write().unwrap() = Some(dir.join("done"));
    let v = api(
        &d,
        "set_password",
        Some(json!({"value": id, "password": PW})),
    );
    assert_eq!(v["unpacking"], true, "{tag}: {v}");
    for _ in 0..1500 {
        if !job.lock().unwrap().finalizing {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        !job.lock().unwrap().finalizing,
        "{tag}: the unlock never settled"
    );
    // The flag drops before the enqueue now; give the tail a moment to
    // reach the enqueue it may still be about to make.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let (pending, state) = {
        let j = job.lock().unwrap();
        (j.move_pending, j.state)
    };
    let queued = d.mover_q.lock().unwrap().len();
    let _ = std::fs::remove_dir_all(&dir);
    (pending, queued, state)
}

/// N-API-01: a WRITE-THROUGH job is already at its destination, and its
/// `out_dir` is outside the download root, so the mover would fall back
/// to `category/<folder>` and relocate a shared `Show/Season NN` folder.
/// The completion tail never hands such a job to the mover; the manual
/// unlock used to, unconditionally.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_manual_unlock_of_a_write_through_job_owes_the_mover_nothing() {
    let (pending, queued, state) = unlock_with_a_move_destination("wt", UNPACK_FAILED, true).await;
    assert_eq!(state, JobState::Completed);
    assert!(!pending, "a write-through job must not owe a move");
    assert_eq!(queued, 0, "a write-through job must not reach the mover");
}

/// N-API-01, the second shape: a job that failed for a reason the
/// password does not answer stays Failed, and a Failed record owes no
/// move. It used to be stamped `move_pending` into the history store,
/// where the mover clears it in memory only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_manual_unlock_of_an_unrelated_failure_owes_the_mover_nothing() {
    let (pending, queued, state) = unlock_with_a_move_destination("stop", STOPPED, false).await;
    assert_eq!(state, JobState::Failed);
    assert!(!pending, "a Failed record must not owe a move");
    assert_eq!(queued, 0, "a Failed record must not reach the mover");
}

/// N-API-01 control: an ordinary (not write-through) job that the
/// password completes still owes its move, so the gates above did not
/// turn every unlock into a no-move.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_manual_unlock_that_completes_still_owes_its_move() {
    let (pending, queued, state) =
        unlock_with_a_move_destination("plain", UNPACK_FAILED, false).await;
    assert_eq!(state, JobState::Completed);
    assert!(pending, "a completed unlock owes its move");
    assert_eq!(queued, 1, "and hands it to the mover");
}
