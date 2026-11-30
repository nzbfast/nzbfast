//! The runner regressions of the Mythos 18 Nov 2026 parfast sweep
//! (items M17, M49, M52; lane ids H-F4, H-N1, G-F8, G-F11, G-F15).

use super::*;
use crate::checksum::{self, Row, RowStatus};
use crate::job::ChecksumVerifySpec;

fn tmp(tag: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!(
        "parfast-session-runner-mythos-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("temp dir");
    p
}

fn queued(kind: JobKind) -> Arc<Publisher> {
    Publisher::new(JobSnapshot::queued(
        1,
        kind,
        "2026-11-18T00:00:00Z".into(),
        false,
    ))
}

/// M49 (G-F8): a job waiting on the knob lock is a job a host can CANCEL.
/// Above concurrency 1 the queue starts a second job that waits here for
/// the first, and the wait was a blocking `write()`: Cancel answered OK and
/// nothing changed until the job ahead let go, which a paused job ahead
/// never does. The lock is held here by the test, standing in for that job.
#[test]
fn a_job_waiting_on_the_knob_lock_is_cancellable_and_says_what_it_waits_for() {
    let d = tmp("knob-wait");
    std::fs::write(d.join("sums.sfv"), "missing.bin 00000000\n").expect("manifest");
    let knobs = KnobLock::new();
    let ahead = knobs.0.write().expect("the job ahead holds the lock");
    let job = Arc::new(Job {
        spec: JobSpec::ChecksumVerify {
            checksum_verify: ChecksumVerifySpec {
                file: d.join("sums.sfv"),
            },
        },
        control: Control::new(),
        publisher: queued(JobKind::ChecksumVerify),
        knobs: Arc::clone(&knobs),
        settings: Settings::default(),
        shared: false,
    });
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = {
        let job = Arc::clone(&job);
        std::thread::spawn(move || {
            run(&job);
            let _ = tx.send(());
        })
    };
    let deadline = Instant::now() + std::time::Duration::from_secs(20);
    while !job
        .publisher
        .get()
        .phase_text
        .contains("Waiting for the job ahead")
    {
        assert!(Instant::now() < deadline, "{:?}", job.publisher.get());
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    // A pause while waiting shows as `paused`, and a resume undoes it.
    job.control.set_paused(true);
    while job.publisher.get().state != JobState::Paused {
        assert!(Instant::now() < deadline, "{:?}", job.publisher.get());
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    job.control.set_paused(false);
    job.control.cancel();
    let ended = rx.recv_timeout(std::time::Duration::from_secs(10));
    // Let the worker go whatever happened, so a failure cannot hang the
    // process.
    drop(ahead);
    ended.expect("a cancel did not end the wait on the knob lock");
    worker.join().expect("worker");
    assert_eq!(job.publisher.get().state, JobState::Cancelled);
    let _ = std::fs::remove_dir_all(&d);
}

/// M17 (H-F4): every snapshot the publisher holds fits both hosts'
/// contracts, whatever a sink wrote into it: sizes, rates and times an
/// `i64`, counts an `i32`, progress a finite fraction.
#[test]
fn the_publisher_bounds_every_number_for_the_wire() {
    let p = queued(JobKind::Verify);
    p.update(|s| {
        s.rate_bytes_per_s = Some(u64::MAX);
        s.eta_ms = Some(u64::MAX);
        s.progress = f64::NAN;
        s.result = Some(JobResult {
            repaired_files: usize::MAX,
            written: vec![WrittenFile {
                name: "x".into(),
                size: u64::MAX,
            }],
            ..Default::default()
        });
    });
    let s = p.get();
    assert_eq!(s.rate_bytes_per_s, Some(i64::MAX as u64));
    assert_eq!(s.eta_ms, Some(i64::MAX as u64));
    assert_eq!(s.progress, 0.0);
    let r = s.result.expect("result");
    assert_eq!(r.repaired_files, i32::MAX as usize);
    assert_eq!(r.written[0].size, i64::MAX as u64);
    // And a snapshot handed in whole, as a restored one is.
    let mut raw = JobSnapshot::queued(2, JobKind::Verify, "t".into(), false);
    raw.rate_bytes_per_s = Some(u64::MAX);
    assert_eq!(
        Publisher::new(raw).get().rate_bytes_per_s,
        Some(i64::MAX as u64)
    );
}

/// M17 (H-N1): the declared total SATURATES. Two FileDescs of 2^63 bytes
/// each overflowed `.sum()`: a panic in a debug build, a wrap to 0 in a
/// release one.
#[test]
fn declared_bytes_saturate() {
    let file = |length: u64| nzbkit::par2::Par2File {
        file_id: [0; 16],
        name: String::new(),
        length,
        md5: [0; 16],
        md5_16k: [0; 16],
        blocks: Vec::new(),
    };
    assert_eq!(declared_bytes(&[file(1 << 63), file(1 << 63)]), u64::MAX);
    assert_eq!(declared_bytes(&[file(3), file(4)]), 7);
}

/// M52 (G-F15): a checksum verify's rows are capped in the result, every
/// non-OK row kept ahead of any OK one and the counts left whole. 200,000
/// OK rows and three bad ones keep the three, fill the rest of the cap with
/// OK rows in file order, and say how many were left out.
#[test]
fn checksum_rows_are_capped_keeping_every_bad_one() {
    let row = |i: usize, status: RowStatus| Row {
        name: format!("f{i}"),
        expected: "00".into(),
        actual: "00".into(),
        status,
    };
    let rows: Vec<Row> = (0..200_003)
        .map(|i| match i {
            5 | 150_000 => row(i, RowStatus::Missing),
            199_999 => row(i, RowStatus::Mismatch),
            _ => row(i, RowStatus::Ok),
        })
        .collect();
    let (kept, omitted) = checksum::cap_rows(rows);
    assert_eq!(kept.len(), checksum::ENTRY_ROWS_CAP);
    assert_eq!(omitted, 200_003 - checksum::ENTRY_ROWS_CAP);
    let bad: Vec<&str> = kept
        .iter()
        .filter(|r| r.status != RowStatus::Ok)
        .map(|r| r.name.as_str())
        .collect();
    assert_eq!(bad, ["f5", "f150000", "f199999"]);
    // In file order: f5 sits between f4 and f6.
    assert_eq!(kept[5].name, "f5");
    // Control: under the cap nothing moves.
    let small: Vec<Row> = (0..10).map(|i| row(i, RowStatus::Ok)).collect();
    let (kept, omitted) = checksum::cap_rows(small.clone());
    assert_eq!((kept, omitted), (small, 0));

    // And the snapshot carries the cap: serialized, a 10,000-row result is
    // a few MB at most, never the tens of MB 200,000 rows were.
    let mut s = JobSnapshot::queued(1, JobKind::ChecksumVerify, "t".into(), false);
    s.result = Some(JobResult {
        checksum: Some(ChecksumResult {
            ok: 200_000,
            entries: checksum::cap_rows((0..200_000).map(|i| row(i, RowStatus::Ok)).collect()).0,
            entries_omitted: 190_000,
            ..Default::default()
        }),
        ..Default::default()
    });
    let json = serde_json::to_string(&s).expect("json");
    assert!(json.len() < 2 << 20, "{} bytes", json.len());
    assert!(json.contains("\"entries_omitted\":190000"));
}

/// M52 (G-F11): when the seeking frame fails, `describe_set` reads the
/// `.par2` whole only when it is small. A damaged multi-GB recovery volume
/// was read into memory in full, for display data alone. A sparse file
/// past the cap is declined without a read; a small unparseable one is
/// still read (the control: the counter does move).
#[test]
fn describe_set_never_reads_a_large_volume_whole() {
    let d = tmp("describe-cap");
    let big = d.join("big.vol000+100.par2");
    let f = std::fs::File::create(&big).expect("big");
    f.set_len(DESCRIBE_WHOLE_READ_CAP + 1)
        .expect("sparse length");
    drop(f);
    let small = d.join("small.par2");
    std::fs::write(&small, vec![0u8; 4096]).expect("small");
    let reads = || DESCRIBE_WHOLE_READS.with(|n| n.get());
    let before = reads();
    assert_eq!(describe_set(&big), None);
    assert_eq!(reads(), before, "a volume past the cap was read whole");
    assert_eq!(describe_set(&small), None);
    assert_eq!(reads(), before + 1, "a small index is still read whole");
    let _ = std::fs::remove_dir_all(&d);
}

/// Review item 2 (M49): WRITERS ARE PREFERRED. A write-side job waiting
/// for the knob lock keeps a read-side job (a single-file create the queue
/// started shared) from taking it past the waiter: the waiter only polls,
/// so the `RwLock` never queued it, and read-side jobs started after it
/// overtook it. Here a held READ guard stands in for the create ahead; a
/// writer waits behind it; a second reader started afterwards must wait
/// too, and the writer goes first once the guard is dropped.
#[test]
fn a_waiting_writer_is_not_overtaken_by_a_later_reader() {
    let d = tmp("writer-first");
    std::fs::write(d.join("sums.sfv"), "missing.bin 00000000\n").expect("manifest");
    let knobs = KnobLock::new();
    let ahead = knobs
        .0
        .read()
        .expect("the create ahead holds the read side");
    let job = |shared: bool| {
        Arc::new(Job {
            spec: JobSpec::ChecksumVerify {
                checksum_verify: ChecksumVerifySpec {
                    file: d.join("sums.sfv"),
                },
            },
            control: Control::new(),
            publisher: queued(JobKind::ChecksumVerify),
            knobs: Arc::clone(&knobs),
            settings: Settings::default(),
            shared,
        })
    };
    let (writer, reader) = (job(false), job(true));
    let spawn = |j: &Arc<Job>| {
        let j = Arc::clone(j);
        std::thread::spawn(move || run(&j))
    };
    let w = spawn(&writer);
    let deadline = Instant::now() + std::time::Duration::from_secs(20);
    while !writer
        .publisher
        .get()
        .phase_text
        .contains("Waiting for the job ahead")
    {
        assert!(Instant::now() < deadline, "{:?}", writer.publisher.get());
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let r = spawn(&reader);
    std::thread::sleep(std::time::Duration::from_millis(400));
    let overtook = reader.publisher.get().state.finished();
    drop(ahead);
    w.join().expect("writer");
    r.join().expect("reader");
    assert!(
        !overtook,
        "a reader started after a waiting writer took the lock first"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// Review item 8a (M51): the open itself does not block on a fifo. A look
/// at the name before an ordinary open leaves a window in which a fifo
/// swapped in still blocks; `open_ordinary` opens non-blocking and judges
/// the OPENED handle, so a fifo is refused at once.
#[cfg(unix)]
#[test]
fn opening_a_fifo_for_a_digest_does_not_block() {
    let d = tmp("fifo-open");
    let fifo = d.join("pipe");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo runs");
    assert!(made.success());
    let (tx, rx) = std::sync::mpsc::channel();
    let at = fifo.clone();
    std::thread::spawn(move || {
        let _ = tx.send(checksum::open_ordinary(&at).is_err());
    });
    let refused = rx.recv_timeout(std::time::Duration::from_secs(5));
    if refused.is_err() {
        // Free the blocked open so the process can end.
        let _ = std::fs::OpenOptions::new().write(true).open(&fifo);
    }
    assert_eq!(
        refused,
        Ok(true),
        "the open of a fifo blocked or was accepted"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// Review item 8b (M52): a checksum file past `MANIFEST_READ_CAP` is
/// refused before it is read, rather than read whole and parsed. A sparse
/// file stands in for the large manifest.
#[test]
fn a_checksum_file_past_the_read_cap_is_refused_unread() {
    let d = tmp("manifest-cap");
    let big = d.join("huge.sha256");
    let f = std::fs::File::create(&big).expect("manifest");
    f.set_len(checksum::MANIFEST_READ_CAP + 1).expect("sparse");
    drop(f);
    let job = Job {
        spec: JobSpec::ChecksumVerify {
            checksum_verify: ChecksumVerifySpec { file: big.clone() },
        },
        control: Control::new(),
        publisher: queued(JobKind::ChecksumVerify),
        knobs: KnobLock::new(),
        settings: Settings::default(),
        shared: false,
    };
    run(&job);
    let s = job.publisher.get();
    assert_eq!(s.state, JobState::Failed);
    assert_eq!(
        s.error.as_ref().map(|e| e.code.as_str()),
        Some("too_large"),
        "{s:?}"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// 19 Nov 2026 sweeps N-APP-02 / F28: the checksum file ITSELF was read
/// with a plain `metadata` + `std::fs::read`, under the knob lock's write
/// guard. A fifo's `metadata` length is 0, so it passed the cap and the
/// read blocked forever on a writerless fifo - uncancellable, holding the
/// lock every later job waits on. It is opened through `open_ordinary`
/// now, and refused at once.
#[cfg(unix)]
#[test]
fn a_checksum_verify_of_a_fifo_fails_at_once() {
    let d = tmp("verify-fifo");
    let fifo = d.join("sums.sfv");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo runs");
    assert!(made.success());
    let job = Arc::new(Job {
        spec: JobSpec::ChecksumVerify {
            checksum_verify: ChecksumVerifySpec { file: fifo.clone() },
        },
        control: Control::new(),
        publisher: queued(JobKind::ChecksumVerify),
        knobs: KnobLock::new(),
        settings: Settings::default(),
        shared: false,
    });
    let (tx, rx) = std::sync::mpsc::channel();
    {
        let job = Arc::clone(&job);
        std::thread::spawn(move || {
            run(&job);
            let _ = tx.send(());
        });
    }
    let ended = rx.recv_timeout(std::time::Duration::from_secs(5));
    if ended.is_err() {
        // Free the blocked read so the process can end.
        let _ = std::fs::OpenOptions::new().write(true).open(&fifo);
    }
    assert!(ended.is_ok(), "the verify blocked on the fifo");
    let s = job.publisher.get();
    assert_eq!(s.state, JobState::Failed, "{s:?}");
    let _ = std::fs::remove_dir_all(&d);
}

/// 19 Nov 2026 parfast sweep F33 (1): a repair opened through a VOLUME
/// (`Movie.vol0+1.par2`) took `Movie.vol0+1` as the set's base, so the
/// purge's before-list missed `Movie.par2` and every other volume, and
/// the result said "purged" over an index still on disk.
#[test]
fn a_set_opened_through_a_volume_lists_the_whole_set() {
    let d = tmp("f33-volume-stem");
    for n in [
        "Movie.par2",
        "Movie.vol0+1.par2",
        "Movie.vol1+2.par2",
        "Movie.mkv",
    ] {
        std::fs::write(d.join(n), b"x").expect("file");
    }
    let names = |index: &str| -> Vec<String> {
        recovery_files_on_disk(&d.join(index))
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect()
    };
    let whole = ["Movie.par2", "Movie.vol0+1.par2", "Movie.vol1+2.par2"];
    assert_eq!(names("Movie.par2"), whole);
    assert_eq!(names("Movie.vol0+1.par2"), whole);
    assert_eq!(names("Movie.VOL1-2.PAR2"), whole);
    let _ = std::fs::remove_dir_all(&d);
}

/// F33 (2): on a case-insensitive volume (APFS's default, NTFS) the set
/// `movie.par2` IS `Movie.par2`, and the exact-case base match missed it:
/// a create without Overwrite failed `create_failed` where it should have
/// been refused `exists`, and a purge reported "not purged" over an index
/// it had deleted. A file is a member under another case only when the
/// requested spelling opens the SAME file, so a case-sensitive volume -
/// where the two are different files, or one is absent - is unchanged.
#[test]
fn a_set_member_under_another_case_counts_only_when_it_is_the_same_file() {
    let d = tmp("f33-case");
    std::fs::write(d.join("Movie.par2"), b"x").expect("index");
    std::fs::write(d.join("Movie.vol0+1.par2"), b"x").expect("volume");
    let insensitive = d.join("MOVIE.PAR2").exists();
    let found = recovery_files_on_disk(&d.join("movie.par2"));
    if insensitive {
        assert_eq!(found.len(), 2, "{found:?}");
    } else {
        assert!(found.is_empty(), "{found:?}");
    }
    // Never a different set that only shares letters.
    std::fs::write(d.join("Movies.par2"), b"x").expect("neighbour");
    assert!(
        !recovery_files_on_disk(&d.join("movie.par2"))
            .iter()
            .any(|p| p.ends_with("Movies.par2"))
    );
    let _ = std::fs::remove_dir_all(&d);
}
