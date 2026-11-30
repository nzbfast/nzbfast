//! The queue-level regressions of the Mythos 18 Nov 2026 parfast sweep
//! (items M12, M17, M48, M50, M51, M53; lane ids G-F2, H-F4, H-N1, G-F7, G-F9, G-F10,
//! G-F13). A child of `queue::tests`, so `tmp`, `until`, `checksum_job` and
//! `built_set` are in scope. In a file of its own for `queue.rs`'s size
//! ceiling.

use super::*;
use crate::job::{BlockSpec, CreateSpec, PathMode, RecoverySpec, UnicodePolicy, VolumeSpec};

/// Park every job whose spec names a path under `dir` at its FIRST gate,
/// with a worker holding it: the hook pauses the job as its worker starts,
/// so it reports `paused` while it is running and holds its slot.
///
/// Tests used to get this by pausing a QUEUED job, which the scheduler then
/// started anyway. Since G-F9 a paused queued job is held out of the pick,
/// so a test that wants a parked WORKER asks for one. Keyed on the path and
/// not the id: the seam is process-global and every session hands out ids
/// from 1.
pub(super) fn park_at_start(dir: &Path) -> runner::SeamGuard {
    let dir = dir.to_path_buf();
    runner::RUN_SEAM.add(Arc::new(move |job: &Job| {
        let path = match &job.spec {
            JobSpec::Create { create } => create.output.clone(),
            JobSpec::Verify { verify } => verify.par2.clone(),
            JobSpec::Repair { repair } => repair.par2.clone(),
            JobSpec::ChecksumCreate { checksum_create } => checksum_create.output.clone(),
            JobSpec::ChecksumVerify { checksum_verify } => checksum_verify.file.clone(),
            JobSpec::PostingSet { posting_set } => posting_set.output_dir.clone(),
        };
        if path.starts_with(&dir) {
            job.control.set_paused(true);
        }
    }))
}

fn finished(s: &Session, id: i64, what: &str) -> JobSnapshot {
    until(s, what, |q| {
        q.jobs.iter().any(|j| j.id == id && j.state.finished())
    });
    s.job(id).expect("the job")
}

fn create_over(dir: &Path, names: &[String], block: Option<BlockSpec>) -> JobSpec {
    JobSpec::Create {
        create: CreateSpec {
            sources: names
                .iter()
                .map(|n| Source {
                    path: dir.join(n),
                    recursive: false,
                })
                .collect(),
            path_mode: PathMode::Basename,
            base_path: None,
            block,
            recovery: Some(RecoverySpec::Percent { percent: 5.0 }),
            output: dir.join("set.par2"),
            volumes: VolumeSpec::Pow2,
            first_recovery_block: 0,
            comment: String::new(),
            overwrite: false,
            std_naming: false,
            unicode: UnicodePolicy::Auto,
            perf: Default::default(),
        },
    }
}

fn verify_of(par2: &Path) -> JobSpec {
    serde_json::from_value(serde_json::json!({
        "kind": "verify",
        "verify": { "par2": par2 },
    }))
    .expect("a verify spec")
}

/// M12 (G-F2), through the real runner and the real CLI create: the
/// hosts' default block count of 2000 over 2,001 non-empty files. The
/// pane sent it as `-b2000`, which the CLI refuses ("Block count (2000)
/// cannot be smaller than the number of files(2001).", exit 3) where it
/// accepts the same count as the default it is, so the job failed. Now it
/// is Done, and the set it wrote verifies whole.
#[test]
fn a_default_create_over_2001_files_is_done_and_verifies() {
    let d = tmp("mythos-2001");
    let names: Vec<String> = (0..2001).map(|i| format!("p{i:04}.bin")).collect();
    for (i, n) in names.iter().enumerate() {
        std::fs::write(d.join(n), (i as u32).to_le_bytes()).expect("member");
    }
    let s = Session::new(None);
    let id = s.submit(create_over(
        &d,
        &names,
        Some(BlockSpec::Count {
            count: crate::settings::Settings::default().create.block_count,
        }),
    ));
    let job = finished(&s, id, "the 2,001-file create");
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    let r = job.result.as_ref().expect("a result");
    assert_eq!(r.exit_code, Some(0), "{r:?}");
    assert!(
        r.written.iter().any(|w| w.name == "set.par2" && w.size > 0),
        "{r:?}"
    );
    assert!(!job.command.contains(" -b"), "{}", &job.command[..120]);

    // The bytes: a verify of what it wrote finds every member whole.
    let v = s.submit(verify_of(&d.join("set.par2")));
    let v = finished(&s, v, "the verify of the 2,001-file set");
    assert_eq!(v.state, JobState::Done, "{:?}", v.error);
    let survey = v.survey.as_ref().expect("a survey");
    assert_eq!(survey.verdict, Verdict::Complete, "{survey:?}");
    assert_eq!(survey.files.len(), 2001);
    assert_eq!(v.result.as_ref().and_then(|r| r.exit_code), Some(0));
    let _ = std::fs::remove_dir_all(&d);
}

/// M48 (G-F7): a create waiting behind a running job is not WALKED every
/// scheduler tick. At concurrency 1 with the slot held by a parked job
/// that is not a pairing create, the answer is "not yet" whatever the
/// create's shape is, and the scheduler used to expand the create's whole
/// source list ten times a second to learn that.
#[test]
fn a_create_waiting_behind_a_running_job_is_not_walked_every_tick() {
    let d = tmp("mythos-walk");
    let ahead = d.join("ahead");
    std::fs::create_dir_all(&ahead).expect("dir");
    let s = Session::new(None);
    let park = park_at_start(&ahead);
    let first = s.submit(checksum_job(&ahead, 1));
    until(&s, "the first job to hold the slot", |q| {
        q.jobs
            .iter()
            .any(|j| j.id == first && j.state == JobState::Paused)
    });
    std::fs::write(d.join("only.bin"), vec![3u8; 30_000]).expect("member");
    let waiting = s.submit(create_over(&d, &["only.bin".to_string()], None));
    let walks = || {
        pairing::SHAPE_READS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|p| **p == d.join("set.par2"))
            .count()
    };
    // Eight scheduler ticks and more.
    std::thread::sleep(std::time::Duration::from_millis(900));
    assert_eq!(
        s.job(waiting).expect("the create").state,
        JobState::Queued,
        "concurrency 1 started a second job"
    );
    assert_eq!(
        walks(),
        0,
        "the waiting create was walked while it could not start"
    );
    drop(park);
    assert!(s.set_job_paused(first, false));
    let job = finished(&s, waiting, "the create once the slot is free");
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert!(walks() <= 2, "walked {} times", walks());
    let _ = std::fs::remove_dir_all(&d);
}

/// M50 (G-F9): pausing a QUEUED job holds it. It shows `paused` at once
/// (it used to stay `queued`, so no host could show or resume it), the job
/// behind it runs first, and it runs once resumed. It used to be started
/// anyway and park in the only slot, stalling everything behind it.
#[test]
fn pausing_a_queued_job_holds_it_and_the_next_one_runs() {
    let d = tmp("mythos-hold");
    let (a_dir, b_dir) = (d.join("a"), d.join("b"));
    for p in [&a_dir, &b_dir] {
        std::fs::create_dir_all(p).expect("dir");
    }
    let s = Session::new(None);
    s.set_queue_paused(true);
    let a = s.submit(checksum_job(&a_dir, 1));
    let b = s.submit(checksum_job(&b_dir, 1));
    assert!(s.set_job_paused(a, true));
    assert_eq!(s.job(a).expect("a").state, JobState::Paused);
    s.set_queue_paused(false);
    let job_b = finished(&s, b, "the job behind the held one");
    assert_eq!(job_b.state, JobState::Done, "{:?}", job_b.error);
    let held = s.job(a).expect("a");
    assert_eq!(held.state, JobState::Paused, "{held:?}");
    assert!(!a_dir.join("out.sha256").exists(), "the held job ran");
    // Resumed, it is queued again and runs.
    assert!(s.set_job_paused(a, false));
    let job_a = finished(&s, a, "the resumed job");
    assert_eq!(job_a.state, JobState::Done, "{:?}", job_a.error);
    assert!(a_dir.join("out.sha256").exists());
    let _ = std::fs::remove_dir_all(&d);
}

/// M50 (G-F9), the relaunch half: a held job is written through as held,
/// so a relaunch (a killed app's included) restores it HELD: `paused`, not
/// run, and not finished either, so a resume runs it (review item 7: it
/// used to come back `interrupted`, which counts as finished and can only
/// be submitted again).
#[test]
fn a_held_job_is_not_run_by_a_relaunch() {
    let d = tmp("mythos-hold-store");
    let store = d.join("queue.json");
    let id = {
        let s = Session::new(None);
        s.set_queue_paused(true);
        s.open_store(&store).expect("store");
        let id = s.submit(checksum_job(&d, 1));
        assert!(s.set_job_paused(id, true));
        // Read off the FILE with the session alive: a killed app gets no
        // last write on the way out, so the hold must already be there.
        let v: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&store).expect("store")).expect("json");
        assert_eq!(v["jobs"][0]["snapshot"]["state"], "paused", "{v}");
        id
    };
    let s = Session::new(None);
    s.open_store(&store).expect("reopen");
    // The QUEUE's pause above is scaffolding, and since B196 it is stored
    // and comes back too; resumed here, so what holds the job below is
    // the job's own hold and nothing else.
    assert!(s.snapshot().paused, "the queue pause is restored (B196)");
    s.set_queue_paused(false);
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_eq!(s.job(id).expect("restored").state, JobState::Paused);
    assert!(
        !d.join("out.sha256").exists(),
        "the relaunch ran a held job"
    );
    assert!(s.set_job_paused(id, false), "a restored held job resumes");
    let job = finished(&s, id, "the resumed job");
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert!(d.join("out.sha256").exists());
    let _ = std::fs::remove_dir_all(&d);
}

/// M53 (G-F13): a repair over a set that needed nothing reports the
/// verify's verdict for it, `complete`, and says it rebuilt nothing. Control:
/// a damaged set still reports `repaired`.
#[test]
fn a_repair_of_an_intact_set_reports_complete_and_a_damaged_one_repaired() {
    for damaged in [false, true] {
        let (d, s) = built_set(&format!("mythos-repair-{damaged}"));
        if damaged {
            let p = d.join("bravo.bin");
            let mut bytes = std::fs::read(&p).expect("member");
            bytes[100] ^= 0xFF;
            std::fs::write(&p, bytes).expect("damage");
        }
        let id = s.submit(
            serde_json::from_value(serde_json::json!({
                "kind": "repair",
                "repair": { "par2": d.join("set.par2"), "keep_damaged": false },
            }))
            .expect("a repair spec"),
        );
        let job = finished(&s, id, "the repair");
        assert_eq!(job.state, JobState::Done, "{:?}", job.error);
        let survey = job.survey.as_ref().expect("a survey");
        let r = job.result.as_ref().expect("a result");
        if damaged {
            assert_eq!(survey.verdict, Verdict::Repaired, "{survey:?}");
            assert_eq!(r.repaired_files, 1);
        } else {
            assert_eq!(survey.verdict, Verdict::Complete, "{survey:?}");
            assert_eq!(r.repaired_files, 0);
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// M51 (G-F10): a checksum verify does not OPEN a fifo the manifest
/// names. Opening one for reading blocks until a writer appears, forever,
/// in a call no cancel interrupts, so the job never finished and held the
/// queue. Now the fifo is Missing and the ordinary file beside it is
/// checked as before.
#[cfg(unix)]
#[test]
fn a_checksum_verify_does_not_open_a_fifo_the_manifest_names() {
    let d = tmp("mythos-fifo");
    std::fs::write(d.join("real.bin"), b"hello").expect("real");
    let made = std::process::Command::new("mkfifo")
        .arg(d.join("pipe"))
        .status()
        .expect("mkfifo runs");
    assert!(made.success(), "mkfifo");
    let crc = format!("{:08x}", nzbkit::yenc_simd::crc32(b"hello", 0));
    std::fs::write(
        d.join("sums.sfv"),
        format!("real.bin {crc}\npipe 00000000\n"),
    )
    .expect("manifest");
    let s = Session::new(None);
    let id = s.submit(JobSpec::ChecksumVerify {
        checksum_verify: ChecksumVerifySpec {
            file: d.join("sums.sfv"),
        },
    });
    let job = finished(&s, id, "the checksum verify over a fifo");
    let c = job
        .result
        .as_ref()
        .and_then(|r| r.checksum.as_ref())
        .expect("a checksum result");
    assert_eq!((c.ok, c.mismatch, c.missing), (1, 0, 1), "{c:?}");
    assert_eq!(c.entries[1].name, "pipe");
    assert_eq!(c.entries[1].status, crate::checksum::RowStatus::Missing);
    let _ = std::fs::remove_dir_all(&d);
}

/// Rewrite every packet of a PAR2 file: `edit` sees each packet's TYPE and
/// BODY and answers the body to keep, or `None` to drop the packet; the
/// packet MD5 is recomputed, so the result is a well-formed file whose
/// content says what `edit` made it say.
fn rewrite_packets(path: &Path, mut edit: impl FnMut(&[u8], &[u8]) -> Option<Vec<u8>>) {
    use md5::Digest as _;
    let bytes = std::fs::read(path).expect("par2");
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 64 <= bytes.len() {
        let len = u64::from_le_bytes(bytes[at + 8..at + 16].try_into().unwrap()) as usize;
        let (set_id, kind) = (&bytes[at + 32..at + 48], &bytes[at + 48..at + 64]);
        let body = &bytes[at + 64..at + len];
        if let Some(body) = edit(kind, body) {
            let mut h = md5::Md5::new();
            h.update(set_id);
            h.update(kind);
            h.update(&body);
            out.extend_from_slice(b"PAR2\0PKT");
            out.extend_from_slice(&(64 + body.len() as u64).to_le_bytes());
            out.extend_from_slice(&h.finalize());
            out.extend_from_slice(set_id);
            out.extend_from_slice(kind);
            out.extend_from_slice(&body);
        }
        at += len;
    }
    std::fs::write(path, out).expect("rewrite");
}

/// M17 (H-F4, H-N1): a hostile index declaring two members of 2^63 bytes
/// each, with no IFSC packet to bound them. The CLI loads and verifies
/// such a set (it saturates the total); the session summed the lengths
/// with a plain `.sum()`, which PANICKED in a debug build, so the job
/// failed `internal`, and wrapped in a release one. The verify's rate,
/// declared bytes over a few milliseconds, reached `u64::MAX`, past what
/// either host decodes, and was persisted. Now the job finishes as a
/// verify, every number in its snapshot and in the store fits an i64, and
/// a finished job carries no rate at all.
#[test]
fn a_set_declaring_members_past_i64_finishes_with_every_number_on_the_wire() {
    let d = tmp("mythos-huge");
    let store = d.join("queue.json");
    for n in ["a.bin", "b.bin"] {
        std::fs::write(d.join(n), vec![5u8; 10_000]).expect("member");
    }
    let s = Session::new(None);
    s.open_store(&store).expect("store");
    let mut spec = create_over(&d, &["a.bin".into(), "b.bin".into()], None);
    if let JobSpec::Create { create } = &mut spec {
        create.recovery = Some(RecoverySpec::Count { count: 0 });
    }
    let c = s.submit(spec);
    assert_eq!(finished(&s, c, "the create").state, JobState::Done);
    let index = d.join("set.par2");
    rewrite_packets(&index, |kind, body| {
        if kind.starts_with(b"PAR 2.0\0IFSC") {
            return None;
        }
        let mut body = body.to_vec();
        if kind.starts_with(b"PAR 2.0\0FileDesc") {
            body[48..56].copy_from_slice(&(1u64 << 63).to_le_bytes());
        }
        Some(body)
    });
    let v = s.submit(verify_of(&index));
    let job = finished(&s, v, "the verify of the hostile set");
    assert_ne!(
        job.error.as_ref().map(|e| e.code.as_str()),
        Some("internal"),
        "the verify panicked: {:?}",
        job.error
    );
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert_eq!(job.rate_bytes_per_s, None, "a finished job carries no rate");
    fn fits(v: &serde_json::Value) -> bool {
        match v {
            serde_json::Value::Number(n) => n.is_i64() || n.is_f64(),
            serde_json::Value::Array(a) => a.iter().all(fits),
            serde_json::Value::Object(o) => o.values().all(fits),
            _ => true,
        }
    }
    let snap = serde_json::to_value(&job).expect("json");
    assert!(fits(&snap), "a number past i64 in {snap}");
    drop(s);
    let stored: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&store).expect("the store")).expect("json");
    assert!(fits(&stored), "a number past i64 in the store");
    let _ = std::fs::remove_dir_all(&d);
}

/// M17 (H-F4), the restore half: a store written before the bound, holding
/// a rate of `u64::MAX`, is bounded as it is loaded. Neither host could
/// decode the queue it came back in, so the job could not even be seen to
/// be removed.
#[test]
fn a_restored_store_with_a_rate_past_i64_is_bounded() {
    let d = tmp("mythos-restore-rate");
    let store = d.join("queue.json");
    let id = {
        let s = Session::new(None);
        s.open_store(&store).expect("store");
        let id = s.submit(checksum_job(&d, 1));
        finished(&s, id, "the job");
        id
    };
    let mut v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&store).expect("store")).expect("json");
    v["jobs"][0]["snapshot"]["rate_bytes_per_s"] = serde_json::json!(u64::MAX);
    v["jobs"][0]["snapshot"]["elapsed_ms"] = serde_json::json!(u64::MAX);
    std::fs::write(&store, serde_json::to_vec(&v).expect("json")).expect("write");
    let s = Session::new(None);
    s.set_queue_paused(true);
    s.open_store(&store).expect("reopen");
    let snap = s.job(id).expect("the restored job");
    assert_eq!(snap.rate_bytes_per_s, Some(i64::MAX as u64));
    assert_eq!(snap.elapsed_ms, i64::MAX as u64);
    let _ = std::fs::remove_dir_all(&d);
}

/// Second wave, after the CLI's M41 refusals: NO RECOVERY is spelt `-c0`,
/// and a zero thread count or memory limit is unset. The CLI refuses `-r0`
/// and `-rk0` ("Redundancy and Redundancysize not set.", exit 3, as
/// par2cmdline does) and `-t0` / `-m0`, and the planner passed a 0% (or a
/// percentage that rounds to it) and a 0 knob straight through, so the job
/// failed; a 0-byte target was priced as ONE block. Now each finishes Done
/// with an index-only set that verifies, under every volume scheme.
#[test]
fn no_recovery_is_an_index_only_set_and_a_zero_knob_is_unset() {
    let cases = [
        RecoverySpec::Percent { percent: 0.0 },
        RecoverySpec::Percent { percent: 0.4 },
        RecoverySpec::Size { size: 0 },
    ];
    let schemes = [
        VolumeSpec::Pow2,
        VolumeSpec::None,
        VolumeSpec::Uniform {
            files: Some(4),
            blocks_per_file: None,
            file_size: None,
        },
    ];
    let s = Session::new(None);
    for (i, recovery) in cases.iter().enumerate() {
        for (j, volumes) in schemes.iter().enumerate() {
            let d = tmp(&format!("mythos-norec-{i}-{j}"));
            std::fs::write(d.join("a.bin"), vec![1u8; 20_000]).expect("member");
            let mut spec = create_over(&d, &["a.bin".to_string()], None);
            if let JobSpec::Create { create } = &mut spec {
                create.recovery = Some(*recovery);
                create.volumes = volumes.clone();
                create.perf.threads = Some(0);
                create.perf.memory_mb = Some(0);
            }
            let id = s.submit(spec);
            let job = finished(&s, id, "the no-recovery create");
            let what = format!("{recovery:?} {volumes:?}: {}", job.command);
            assert_eq!(job.state, JobState::Done, "{what}: {:?}", job.error);
            for bad in ["-r0", "-rk0", "-t0", "-m0"] {
                assert!(
                    !job.command.split(' ').any(|a| a == bad),
                    "{what} spells {bad}"
                );
            }
            assert!(job.command.split(' ').any(|a| a == "-c0"), "{what}");
            let r = job.result.as_ref().expect("a result");
            let names: Vec<&str> = r.written.iter().map(|w| w.name.as_str()).collect();
            assert_eq!(names, ["set.par2"], "{what}");
            let v = s.submit(verify_of(&d.join("set.par2")));
            let v = finished(&s, v, "the verify of the index-only set");
            assert_eq!(v.state, JobState::Done, "{what}: {:?}", v.error);
            assert_eq!(
                v.result.as_ref().and_then(|r| r.exit_code),
                Some(0),
                "{what}"
            );
            assert_eq!(
                v.survey.as_ref().map(|m| m.verdict),
                Some(Verdict::Complete),
                "{what}"
            );
            let _ = std::fs::remove_dir_all(&d);
        }
    }
}

/// A create over one folder, the way the mac pane adds a dropped folder:
/// recursive, Basename mode, the set written inside it.
fn folder_create(dir: &Path) -> JobSpec {
    let mut spec = create_over(dir, &[], None);
    if let JobSpec::Create { create } = &mut spec {
        create.sources = vec![Source {
            path: dir.to_path_buf(),
            recursive: true,
        }];
    }
    spec
}

fn verified_names(s: &Session, par2: &Path) -> Vec<String> {
    let v = s.submit(verify_of(par2));
    let v = finished(s, v, "the verify");
    assert_eq!(v.state, JobState::Done, "{:?}", v.error);
    let m = v.survey.as_ref().expect("a survey");
    assert_eq!(m.verdict, Verdict::Complete, "{m:?}");
    let mut names: Vec<String> = m.files.iter().map(|f| f.name.clone()).collect();
    names.sort();
    names
}

/// M11 (G-F1, G-F3, G-N2; decision D4), through the real runner and CLI: a
/// dropped folder holding a version-control folder, a dot-file and an old
/// `.par2` finishes DONE, protects exactly the ordinary files, and SAYS
/// what it left out, with counts, on the result. The walk used to enter
/// `.git/`, the planner passed `.git/config` to the CLI as a typed member,
/// and the CLI refused the whole create at exit 3; the dot-file and the
/// `.par2` were dropped with nothing said.
#[test]
fn a_folder_with_a_dot_folder_is_done_and_says_what_it_left_out() {
    let d = tmp("mythos-m11-walk");
    std::fs::create_dir_all(d.join(".git")).expect("dot folder");
    std::fs::create_dir_all(d.join("sub")).expect("sub");
    for (p, n) in [
        ("a.bin", 9_000usize),
        ("sub/b.bin", 7_000),
        (".git/config", 300),
        (".env", 40),
        ("old.par2", 500),
    ] {
        std::fs::write(d.join(p), vec![(n % 251) as u8; n]).expect("fixture");
    }
    let s = Session::new(None);
    let id = s.submit(folder_create(&d));
    let job = finished(&s, id, "the folder create");
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    let w = &job.result.as_ref().expect("a result").warnings;
    assert!(
        w.iter()
            .any(|l| l.starts_with("2 hidden item(s)") && l.contains(".git") && l.contains(".env")),
        "{w:?}"
    );
    assert!(
        w.iter()
            .any(|l| l.starts_with("1 .par2 file(s)") && l.contains("old.par2")),
        "{w:?}"
    );
    assert_eq!(
        verified_names(&s, &d.join("set.par2")),
        ["a.bin", "sub/b.bin"]
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// M11 (G-F3; decision D4): a dot-file and a `.par2` the user NAMES are
/// protected, as par2cmdline protects them, and the set verifies them. They
/// used to be dropped with nothing in the preview or the result.
#[test]
fn a_named_dot_file_and_a_named_par2_are_protected_and_verify() {
    let d = tmp("mythos-m11-named");
    for (p, n) in [("a.bin", 9_000usize), (".env", 40), ("old.par2", 500)] {
        std::fs::write(d.join(p), vec![(n % 251) as u8; n]).expect("fixture");
    }
    let s = Session::new(None);
    let id = s.submit(create_over(
        &d,
        &[".env".into(), "old.par2".into(), "a.bin".into()],
        None,
    ));
    let job = finished(&s, id, "the named create");
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    assert!(
        job.result.as_ref().expect("result").warnings.is_empty(),
        "{job:?}"
    );
    assert_eq!(
        verified_names(&s, &d.join("set.par2")),
        [".env", "a.bin", "old.par2"]
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// M11 (G-F1; decision D1): a name the set cannot find again under the
/// CLI's read-back test (`member_out_name`, `NamePolicy::Declared`) is LEFT
/// OUT, counted, when a walk found it, and the job is Done over the rest;
/// NAMED, it is refused before anything is written, as the CLI refuses it.
/// A bidi override is such a name on every platform. It used to fail the
/// whole create at exit 3 either way, with the preview showing it covered.
#[test]
fn a_name_the_set_cannot_find_again_is_left_out_when_walked_and_refused_when_named() {
    let d = tmp("mythos-m11-unholdable");
    let odd = "a\u{202e}gpj.bin";
    std::fs::write(d.join("a.bin"), vec![4u8; 9_000]).expect("member");
    std::fs::write(d.join(odd), vec![5u8; 900]).expect("odd");
    let s = Session::new(None);
    let id = s.submit(folder_create(&d));
    let job = finished(&s, id, "the walked create");
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    let w = &job.result.as_ref().expect("result").warnings;
    assert!(
        w.iter()
            .any(|l| l.starts_with("1 file(s) in the folders you chose are NOT protected")),
        "{w:?}"
    );
    assert_eq!(verified_names(&s, &d.join("set.par2")), ["a.bin"]);

    let named = tmp("mythos-m11-unholdable-named");
    std::fs::write(named.join("a.bin"), vec![4u8; 9_000]).expect("member");
    std::fs::write(named.join(odd), vec![5u8; 900]).expect("odd");
    let id = s.submit(create_over(&named, &["a.bin".into(), odd.into()], None));
    let job = finished(&s, id, "the named create");
    assert_eq!(job.state, JobState::Failed);
    assert_eq!(
        job.error.as_ref().map(|e| e.code.as_str()),
        Some("unprotectable_name"),
        "{:?}",
        job.error
    );
    assert!(!named.join("set.par2").exists(), "nothing is written");
    for p in [&d, &named] {
        let _ = std::fs::remove_dir_all(p);
    }
}

/// Review item 4 (M48): a create over a FOLDER waiting behind a running
/// SINGLE-FILE create is not walked every tick either. The first fix bailed
/// only when nothing running could pair, and a running single-file create
/// always can, so the folder was still expanded ten times a second and
/// then refused by the slot count. Full, a create starts only by pairing,
/// and a folder source cannot pair.
#[test]
fn a_folder_create_waiting_behind_a_single_file_create_is_not_walked() {
    let d = tmp("mythos-walk-single");
    let ahead = d.join("ahead");
    let folder = d.join("folder");
    for p in [&ahead, &folder] {
        std::fs::create_dir_all(p).expect("dir");
    }
    for i in 0..20 {
        std::fs::write(folder.join(format!("f{i}.bin")), vec![i as u8; 2_000]).expect("member");
    }
    let s = Session::new(None);
    let park = park_at_start(&ahead);
    let first = s.submit(one_file_create(&ahead, "big"));
    until(&s, "the single-file create to hold the slot", |q| {
        q.jobs
            .iter()
            .any(|j| j.id == first && j.state == JobState::Paused)
    });
    let waiting = s.submit(folder_create(&folder));
    let walks = || {
        pairing::SHAPE_READS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|p| **p == folder.join("set.par2"))
            .count()
    };
    std::thread::sleep(std::time::Duration::from_millis(900));
    assert_eq!(s.job(waiting).expect("the create").state, JobState::Queued);
    assert_eq!(
        walks(),
        0,
        "the folder create was walked while it could not start"
    );
    drop(park);
    assert!(s.set_job_paused(first, false));
    let job = finished(&s, waiting, "the folder create once the slot is free");
    assert_eq!(job.state, JobState::Done, "{:?}", job.error);
    let _ = std::fs::remove_dir_all(&d);
}
