//! Unit tests for [`crate::disk`].
//!
//! Split out of `disk.rs` on 22 Aug 2026: the file was at 2,990 raw
//! lines against the size gate's 3,000 ceiling, with 922 of them this
//! module, so no production change could land in it at all. Same
//! ratchet, and the same seam, as `smart.rs` -> `smart/tests.rs` and
//! `pool.rs` -> `pool/rig_tests.rs` before it. A pure move: nothing
//! here changed, and `use super::*` still names `disk`.

use super::*;

/// C1: the RAM-aware drop-behind default. The threshold itself is a
/// measured crossover (see the main.rs call site); what these rows
/// pin is the SHAPE - tighter-of-two source selection, the boundary
/// landing on "2 GiB is on, above is off", and a failed probe
/// reading as a big box rather than a small one.
#[test]
fn drop_cache_auto_is_memory_tiered() {
    let g = 1u64 << 30;
    // Small boxes: on. Roomy boxes: off.
    assert!(drop_cache_auto_for(Some(g), None));
    assert!(drop_cache_auto_for(Some(2 * g), None)); // boundary: on
    assert!(!drop_cache_auto_for(Some(2 * g + 1), None));
    assert!(!drop_cache_auto_for(Some(32 * g), None));
    // A 1 GB docker limit on a 32 GB host is a small box (the
    // cgroup, not the metal, is where reclaim pressure lives).
    assert!(drop_cache_auto_for(Some(32 * g), Some(g)));
    // A roomy limit does not shrink a roomy host into the slow arm.
    assert!(!drop_cache_auto_for(Some(32 * g), Some(16 * g)));
    // cgroup-only reading (host RAM probe failed): the limit decides.
    assert!(drop_cache_auto_for(None, Some(g)));
    // Both probes failed: not small - keep the big-box default.
    assert!(!drop_cache_auto_for(None, None));
}

/// The pacer's watermark step: the stride rule as measured on 6 Aug,
/// plus the completion rule that closes the small-file blind spot
/// (see `pace_step`). Each row is one write_at's view of the world.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn pace_step_strides_and_flushes_small_files_once() {
    const MB: u64 = 1 << 20;
    const PARKED: u64 = u64::MAX;
    // (written, covered, due, size, stride); covered == written in
    // the duplicate-free rows.
    // Big file mid-write: crossing the watermark advances it a stride.
    assert_eq!(
        pace_step(16 * MB, 16 * MB, 16 * MB, 500 * MB, 32 * MB),
        Some(48 * MB)
    );
    // Below the watermark, not complete: nothing fires.
    assert_eq!(
        pace_step(15 * MB, 15 * MB, 16 * MB, 500 * MB, 32 * MB),
        None
    );
    // The blind spot: an 8 MB file never reaches the 16 MB watermark,
    // so completion is its ONE flush - and it parks the watermark.
    assert_eq!(
        pace_step(8 * MB, 8 * MB, 16 * MB, 8 * MB, 32 * MB),
        Some(PARKED)
    );
    // Parked stays parked: a duplicate article after completion (or
    // any later write) must not flush again.
    assert_eq!(pace_step(9 * MB, 8 * MB, PARKED, 8 * MB, 32 * MB), None);
    // A stride crossing that IS the completion parks in one step
    // rather than scheduling a watermark nothing will ever cross.
    assert_eq!(
        pace_step(48 * MB, 48 * MB, 48 * MB, 48 * MB, 32 * MB),
        Some(PARKED)
    );
    // Review 7 Aug M3: duplicate/repair spans push `written` past
    // `size` while unique coverage still has a gap - the watermark
    // must KEEP STRIDING (never park), or the genuine tail writes
    // unpaced and the burst the pacer exists to prevent comes back
    // on exactly the jobs with rewrites.
    assert_eq!(
        pace_step(80 * MB, 72 * MB, 80 * MB, 80 * MB, 32 * MB),
        Some(112 * MB),
        "aggregate traffic reaching size is not completion"
    );
    assert_eq!(
        pace_step(90 * MB, 79 * MB, 112 * MB, 80 * MB, 32 * MB),
        None
    );
    // ...and the park lands when unique coverage really completes.
    assert_eq!(
        pace_step(96 * MB, 80 * MB, 112 * MB, 80 * MB, 32 * MB),
        Some(PARKED)
    );
    // Unknown size (0): no completion rule, the stride still paces.
    assert_eq!(pace_step(8 * MB, 8 * MB, 16 * MB, 0, 32 * MB), None);
    assert_eq!(
        pace_step(16 * MB, 16 * MB, 16 * MB, 0, 32 * MB),
        Some(48 * MB)
    );
    // A saturated stride (parse_pace_mb turns an absurd env value
    // into u64::MAX) must not overflow the next watermark - it
    // parks, it does not wrap into a per-write flush storm.
    assert_eq!(
        pace_step(16 * MB, 16 * MB, 16 * MB, 0, PARKED),
        Some(PARKED)
    );
    assert_eq!(
        pace_step(16 * MB, 16 * MB, 16 * MB, 0, PARKED - 16 * MB),
        Some(PARKED)
    );
}

/// Fault-injecting writer for the disk-full halt rig: forwards to a
/// real [`FileWriter`] until `budget` bytes have been accepted, then
/// every write fails with `StorageFull` - the shape of a volume that
/// filled mid-download.
struct FaultWriter {
    inner: FileWriter,
    budget: AtomicU64,
}

impl FaultWriter {
    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        let left = self.budget.load(Ordering::Relaxed);
        if (data.len() as u64) > left {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "No space left on device (injected)",
            ));
        }
        self.budget.fetch_sub(data.len() as u64, Ordering::Relaxed);
        self.inner.write_at(offset, data)
    }
}

/// The rig itself: writes land until the injected volume fills, the
/// failure carries `StorageFull`, and `storage_exhausted` classifies
/// it - which is exactly the signal the decode consumers halt on.
#[test]
fn fault_writer_storage_full_after_n_bytes_classifies() {
    let dir = std::env::temp_dir().join(format!("nzbfast-faultw-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("fills.bin");
    let w = FaultWriter {
        inner: FileWriter::create(&path, 16).unwrap(),
        budget: AtomicU64::new(8),
    };
    w.write_at(0, b"abcd").unwrap();
    w.write_at(4, b"efgh").unwrap();
    let e = w.write_at(8, b"ijkl").unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::StorageFull, "{e}");
    assert!(storage_exhausted(&e), "{e}");
    // What landed before the fill is intact - the journal's resume
    // contract rests on that.
    assert_eq!(&std::fs::read(&path).unwrap()[..8], b"abcdefgh");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn storage_exhausted_kinds_and_raw_codes() {
    for kind in [
        io::ErrorKind::StorageFull,
        io::ErrorKind::QuotaExceeded,
        io::ErrorKind::ReadOnlyFilesystem,
        io::ErrorKind::WriteZero,
    ] {
        assert!(storage_exhausted(&io::Error::new(kind, "x")), "{kind:?}");
    }
    assert!(!storage_exhausted(&io::Error::new(
        io::ErrorKind::PermissionDenied,
        "x"
    )));
    assert!(!storage_exhausted(&io::Error::other("x")));
    #[cfg(unix)]
    {
        // ENOSPC and EROFS classify; 112 is EHOSTDOWN here, NOT
        // Windows' ERROR_DISK_FULL - the platform trap this gate
        // exists for.
        assert!(storage_exhausted(&io::Error::from_raw_os_error(28)));
        assert!(storage_exhausted(&io::Error::from_raw_os_error(30)));
        assert!(!storage_exhausted(&io::Error::from_raw_os_error(112)));
    }
    #[cfg(windows)]
    {
        assert!(storage_exhausted(&io::Error::from_raw_os_error(112)));
        assert!(storage_exhausted(&io::Error::from_raw_os_error(39)));
        assert!(!storage_exhausted(&io::Error::from_raw_os_error(28)));
    }
}

/// TODO 358 item 6, one errno per assertion: EACCES, EPERM and EISDIR
/// are the destination refusing the write, and classify as
/// [`WriteHalt::Refused`] - never as exhaustion, whose verdict ("out of
/// disk space") would send the user to the wrong fix. Both by KIND (what
/// std's syscall wrappers hand back) and by raw code (an error built with
/// `from_raw_os_error` carries only the number).
#[test]
fn destination_refused_kinds_and_raw_codes() {
    // EACCES and EPERM share std's kind; EISDIR has its own.
    for kind in [io::ErrorKind::PermissionDenied, io::ErrorKind::IsADirectory] {
        let e = io::Error::new(kind, "x");
        assert!(destination_refused(&e), "{kind:?}");
        assert!(!storage_exhausted(&e), "{kind:?}");
        assert_eq!(write_halt(&e), Some(WriteHalt::Refused), "{kind:?}");
    }
    // Exhaustion stays exhaustion, and an ordinary failure halts nothing.
    assert_eq!(
        write_halt(&io::Error::new(io::ErrorKind::StorageFull, "x")),
        Some(WriteHalt::Exhausted)
    );
    for kind in [
        io::ErrorKind::NotFound,
        io::ErrorKind::Interrupted,
        io::ErrorKind::TimedOut,
        io::ErrorKind::InvalidData,
    ] {
        let e = io::Error::new(kind, "x");
        assert!(!destination_refused(&e), "{kind:?}");
        assert_eq!(write_halt(&e), None, "{kind:?}");
    }
    assert_eq!(write_halt(&io::Error::other("x")), None);
    #[cfg(unix)]
    {
        // EACCES.
        let e = io::Error::from_raw_os_error(libc::EACCES);
        assert!(destination_refused(&e), "{e}");
        assert_eq!(write_halt(&e), Some(WriteHalt::Refused), "{e}");
        // EPERM.
        let e = io::Error::from_raw_os_error(libc::EPERM);
        assert!(destination_refused(&e), "{e}");
        assert_eq!(write_halt(&e), Some(WriteHalt::Refused), "{e}");
        // EISDIR.
        let e = io::Error::from_raw_os_error(libc::EISDIR);
        assert!(destination_refused(&e), "{e}");
        assert_eq!(write_halt(&e), Some(WriteHalt::Refused), "{e}");
        // The literals the raw-code arm matches ARE these numbers here.
        assert_eq!((libc::EPERM, libc::EACCES, libc::EISDIR), (1, 13, 21));
        // 5 is EIO on Unix: Windows' ERROR_ACCESS_DENIED number must not
        // make a failing disk read as a permissions problem.
        assert_eq!(write_halt(&io::Error::from_raw_os_error(libc::EIO)), None);
    }
    #[cfg(windows)]
    {
        // ERROR_ACCESS_DENIED, which is also Windows' answer for opening
        // a directory as a file; 13 is ERROR_INVALID_DATA here.
        let e = io::Error::from_raw_os_error(5);
        assert_eq!(write_halt(&e), Some(WriteHalt::Refused), "{e}");
        assert_eq!(write_halt(&io::Error::from_raw_os_error(13)), None);
    }
}

/// The real syscalls rather than hand-built errors: opening a payload
/// leaf through the output writer where a directory occupies the name
/// (EISDIR) or the folder denies writes (EACCES) produces an error the
/// halt classifier calls a refusal.
#[cfg(unix)]
#[test]
fn a_real_refused_output_open_classifies_as_refused() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("nzbkit-refused-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // EISDIR: a directory where the payload's file must go.
    std::fs::create_dir_all(dir.join("payload.bin")).unwrap();
    let e = FileWriter::create(&dir.join("payload.bin"), 16)
        .err()
        .expect("a directory in the way refuses the open");
    assert_eq!(write_halt(&e), Some(WriteHalt::Refused), "{e}");

    // EACCES: a folder with no write permission. Skipped under root,
    // which the permission bits do not bind.
    let ro = dir.join("ro");
    std::fs::create_dir_all(&ro).unwrap();
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o500)).unwrap();
    // SAFETY: geteuid takes no arguments and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        let e = FileWriter::create(&ro.join("payload.bin"), 16)
            .err()
            .expect("a read-only folder refuses the open");
        assert_eq!(write_halt(&e), Some(WriteHalt::Refused), "{e}");
    }
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::remove_dir_all(&dir).ok();
}

/// [`bomb_verdict`] must survive every wrapper the verdict travels
/// inside before an extraction ladder reads it.
///
/// The refusal is raised at a writer and consumed two crates away: a
/// chased group turns it into `chase failed: {e}` (chase.rs) and the
/// disk pass carries it up an anyhow chain. Matching the whole sentence
/// would have missed both, and missing it is silent - the ladder just
/// runs the next unpacker, which on 22 Aug 2026 was an external unrar
/// with no budget and a disk it then filled.
#[test]
fn the_bomb_verdict_is_recognised_through_its_wrappers() {
    assert!(bomb_verdict(BOMB_VERDICT));
    assert!(bomb_verdict(&format!("chase failed: {BOMB_VERDICT}")));
    assert!(bomb_verdict(&format!("parsing volumes: {BOMB_VERDICT}")));
    assert!(bomb_verdict(&io::Error::other(BOMB_VERDICT).to_string()));
    // Ordinary demote reasons, which must keep their ladder.
    for why in [
        "compressed or encrypted entries",
        "inner file failed its stored CRC",
        "held-bytes cap: header stash",
        "chase failed: worker died",
        // A real disk that filled under an unbudgeted write is NOT this
        // verdict: nothing refused it, so retrying after freeing space
        // is exactly the right move and the ladder stays open.
        "No space left on device (os error 28)",
    ] {
        assert!(!bomb_verdict(why), "'{why}' would lose its unpack ladder");
    }
}

/// `read_covered_at` serves written bytes and refuses a hole - the
/// distinction a plain pread cannot make, since a sparse hole and a run
/// of written zeros read identically. The mapped container path reads
/// through this so a racing reader gets an error it can retry instead of
/// zeros it will hash (research/MEASURED-2026-09-03-zip-mapped-damaged-container-races.md,
/// "Race 2").
#[test]
fn read_covered_at_refuses_a_hole_a_plain_pread_would_serve_as_zeros() {
    let dir = std::env::temp_dir().join(format!("nzbfast-covread-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("holey.bin");
    let w = FileWriter::create(&path, 12).unwrap();
    // A written run of ZEROS either side of a real hole: the bytes and
    // the hole are byte-identical on read, so only coverage separates
    // them and this test would pass vacuously without them.
    w.write_at(0, &[0u8; 4]).unwrap();
    w.write_at(8, &[0u8; 4]).unwrap();

    let mut buf = [0xAAu8; 4];
    w.read_covered_at(&mut buf, 0).unwrap();
    assert_eq!(buf, [0u8; 4], "written zeros are data and must be served");

    let mut buf = [0xAAu8; 4];
    let e = w.read_covered_at(&mut buf, 4).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::NotFound, "{e}");
    // The unguarded read is what shipped, and it cannot tell the two
    // apart - which is the defect, recorded here so a future reader does
    // not "simplify" the guard away.
    let mut buf = [0xAAu8; 4];
    w.read_at(&mut buf, 4).unwrap();
    assert_eq!(buf, [0u8; 4], "a plain pread serves the hole as zeros");

    // A range STRADDLING the hole fails too - partial coverage is not
    // coverage.
    let mut buf = [0xAAu8; 8];
    assert_eq!(
        w.read_covered_at(&mut buf, 0).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A parked writer keeps its bytes and its identity, refuses writes while
/// it is parked, and comes back usable. The refusal is the point: a write
/// that landed while an external par2 owned the file would be overwritten
/// by the repair without a word.
#[test]
fn park_refuses_writes_then_unpark_restores_the_writer() {
    let dir = std::env::temp_dir().join(format!("nzbfast-park-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("payload.bin");
    let w = FileWriter::create(&path, 8).unwrap();
    w.write_at(0, b"abcd").unwrap();

    w.park().unwrap();
    let e = w.write_at(4, b"efgh").unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::NotConnected, "{e}");
    let mut buf = [0u8; 4];
    assert_eq!(
        w.read_at(&mut buf, 0).unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    // Parked syncs are a no-op, not a failure: park() already synced, so
    // erroring here would fail a job whose bytes are all safely on disk.
    w.sync().unwrap();
    // The bytes written before parking reached disk, and the file itself
    // is untouched - that is what the external tool repairs against.
    assert_eq!(&std::fs::read(&path).unwrap()[..4], b"abcd");

    w.unpark().unwrap();
    w.unpark().unwrap(); // idempotent - error paths may double-unpark
    w.write_at(4, b"efgh").unwrap();
    w.read_at(&mut buf, 4).unwrap();
    assert_eq!(&buf, b"efgh");
    assert_eq!(&std::fs::read(&path).unwrap()[..8], b"abcdefgh");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The soak 11 Aug shape (sab3287-stall): PAR2 deobfuscation renames the
/// file on disk while the writer's handle is open, then the external-par2
/// fallback parks and unparks. Without `note_renamed`, unpark reopens the
/// CREATION path, gets ENOENT, and the whole job dies with "reopening our
/// output handles after the external par2" - on the success path too,
/// throwing away a completed repair.
#[test]
fn unpark_follows_a_published_rename() {
    let dir = std::env::temp_dir().join(format!("nzbfast-repark-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let obfuscated = dir.join("cb124762578234ca");
    let real = dir.join("yay.part04.rar");
    let w = FileWriter::create(&obfuscated, 8).unwrap();
    w.write_at(0, b"abcd").unwrap();

    // The publish: on-disk rename under the live handle.
    std::fs::rename(&obfuscated, &real).unwrap();
    w.note_renamed(real.clone());
    assert_eq!(w.current_path(), real);

    w.park().unwrap();
    w.unpark().unwrap();
    w.write_at(4, b"efgh").unwrap();
    assert_eq!(&std::fs::read(&real).unwrap()[..8], b"abcdefgh");
    let _ = std::fs::remove_dir_all(&dir);
}

/// X5-06/08/19 OWED item 6 (31 Aug 2026): [`FileWriter::unpark`] is a
/// by-name REOPEN, and it happens at the one moment in a job when
/// something else has been renaming inodes around - the external par2
/// has just run, and `park_for_repair` closed our handle on purpose so
/// it could. The row said this had no fixture. It does now, and it is
/// two questions rather than one.
///
/// It cannot land bytes OUTSIDE the output directory the way X5-06 and
/// X5-08 could, because it never creates - what it could do is bind the
/// writer to a foreign inode, so every later `write_at` and every
/// reader admitted after the repair would be talking to somebody else's
/// file while the job reported success.
#[cfg(unix)]
#[test]
fn unpark_refuses_an_alias_that_appeared_while_parked() {
    const SENTINEL: &[u8] = b"nothing in the job may touch this inode\n";
    let dir = std::env::temp_dir().join(format!("nzbfast-unparkalias-{}", std::process::id()));
    std::fs::remove_dir_all(&dir).ok();
    let out = dir.join("out");
    let outside = dir.join("outside");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    let sentinel = outside.join("sentinel.bin");
    std::fs::write(&sentinel, SENTINEL).unwrap();

    let path = out.join("payload.bin");
    let w = FileWriter::create(&path, 8).unwrap();
    w.write_at(0, b"abcd").unwrap();
    w.park().unwrap();

    // The window par2 owns: our handle is closed and only the name is
    // left. Something replaces the name with a link out of the job.
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&sentinel, &path).unwrap();
    let e = w.unpark().unwrap_err();
    assert!(
        e.to_string().contains("an alias is in the way"),
        "unexpected error: {e}"
    );
    assert!(
        w.write_at(4, b"efgh").is_err(),
        "a refused unpark must stay parked"
    );
    assert_eq!(
        std::fs::read(&sentinel).unwrap(),
        SENTINEL,
        "unpark bound the writer to an inode outside the job"
    );

    // And the reason `Existing` is its own mode rather than `Keep`: a
    // file that has GONE is `NotFound`, never an empty one created here
    // and handed back as the repaired payload.
    std::fs::remove_file(&path).unwrap();
    let e = w.unpark().unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::NotFound, "{e}");
    assert!(
        !path.exists(),
        "unpark created the file it was told was missing"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// The whole point on Windows: while parked, an EXCLUSIVE open of the file
/// succeeds. That is exactly what par2cmdline does, and a handle we still
/// held made it report the target missing and decline to repair.
#[cfg(windows)]
#[test]
fn a_parked_file_can_be_opened_exclusively() {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;
    // share mode 0 - what par2cmdline asks for.
    let exclusive = |p: &Path| OpenOptions::new().read(true).share_mode(0).open(p);

    let dir = std::env::temp_dir().join(format!("nzbfast-excl-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("payload.bin");
    let w = FileWriter::create(&path, 4).unwrap();
    w.write_at(0, b"abcd").unwrap();

    assert!(exclusive(&path).is_err(), "a live writer must block par2");
    w.park().unwrap();
    drop(exclusive(&path).expect("a parked writer must let par2 in"));
    w.unpark().unwrap();
    assert!(exclusive(&path).is_err(), "unpark must retake the handle");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Sweep 8, M4: entering an EXTERNAL repair takes custody of the
/// file, and a reader admitted after it must be reading the
/// repaired bytes, not racing the child that is writing them.
///
/// The plain end-of-job `park` must NOT claim custody - `postproc`
/// parks the outputs of every finished job and never unparks them,
/// so a claim there would lock every later reader out of a finished
/// job's files for good. That half is the second assertion.
#[test]
fn an_external_repair_takes_custody_of_the_file_and_hands_it_back() {
    let dir = std::env::temp_dir().join(format!("nzbfast-custody-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("payload.bin");
    let w = Arc::new(FileWriter::create(&path, 8).unwrap());
    w.write_at(0, b"abcdefgh").unwrap();

    // Ordinary admission, and the handle follows current_path.
    let (_f, lease) = w.open_read().expect("a live file admits readers");
    assert!(!lease.revoked());
    assert!(!w.under_repair());
    drop(lease);

    w.park_for_repair().unwrap();
    assert!(w.under_repair(), "the external tool owns the file");

    // A PROBE arriving mid-repair does not wait at all (bug sweep
    // 22 Aug 2026): it has a "not yet" to give.
    let t0 = std::time::Instant::now();
    let kind = w.try_open_read().map(|_| ()).unwrap_err().kind();
    assert_eq!(kind, std::io::ErrorKind::ResourceBusy);
    assert!(t0.elapsed() < std::time::Duration::from_millis(100));

    // A reader arriving mid-repair WAITS for it rather than being
    // told the file is gone - par2cmdline on a repairable set is
    // seconds, and a player that seeks into one wants its bytes.
    let w2 = w.clone();
    let unparker = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(150));
        w2.unpark().unwrap();
    });
    let t0 = std::time::Instant::now();
    let (_f, lease) = w.open_read().expect("admitted once the repair is done");
    assert!(
        t0.elapsed() >= std::time::Duration::from_millis(100),
        "the open must have waited out the repair, not raced the child"
    );
    assert!(!lease.revoked());
    assert!(!w.under_repair());
    unparker.join().unwrap();
    drop(lease);

    // The end-of-job park is a handle release, not a repair.
    w.park().unwrap();
    assert!(!w.under_repair(), "a cleanup park must not claim custody");
    w.open_read()
        .expect("a finished job's outputs stay readable forever");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Review finding F-21 (22 Aug 2026): `open_read` used to admit a reader under
/// the custody gate, RELEASE the gate, and only then open the path. A
/// repair claiming custody in that gap owned the file before the
/// descriptor existed - and Unix repair does not drain readers, so the
/// open landed on whatever inode the child had mid-rewrite, bytes
/// nobody had published. The fix opens UNDER the gate: the descriptor
/// is ordered before any later `repairing = true`, so a reader admitted
/// before the claim always holds the pre-repair inode and hears about
/// the repair through its lease like every other survivor.
///
/// The seam (`open_barrier`, consumed by one trip) parks the reader at
/// the open; on the fixed code the parked reader HOLDS the gate, so the
/// repair's claim waits and the rewrite cannot start until the
/// descriptor exists. The child rewrites the way par2cmdline really
/// does - damaged target renamed aside, fresh bytes on a NEW inode - so
/// which inode the reader's descriptor holds is the whole verdict.
#[test]
fn a_reader_admitted_before_a_repair_never_opens_the_childs_inode() {
    let dir = std::env::temp_dir().join(format!("nzbfast-f21-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("payload.bin");
    let w = Arc::new(FileWriter::create(&path, 8).unwrap());
    w.write_at(0, b"old-old!").unwrap();

    let entered = Arc::new(std::sync::Barrier::new(2));
    let released = Arc::new(std::sync::Barrier::new(2));
    w.custody.st.lock_ok().open_barrier = Some((entered.clone(), released.clone()));
    let reader = {
        let w = w.clone();
        std::thread::spawn(move || w.open_read())
    };
    entered.wait(); // admitted, standing at the open
    // The external repair arrives NOW and rewrites the target the way
    // par2cmdline does: rename the damaged file aside, fresh inode in
    // its place. On the fixed code the claim waits for the gate the
    // parked reader holds; on the pre-fix shape it all completes while
    // the reader stands there.
    let repair = {
        let w = w.clone();
        let path = path.clone();
        std::thread::spawn(move || {
            w.park_for_repair().unwrap();
            std::fs::rename(&path, path.with_extension("bin.1")).unwrap();
            std::fs::write(&path, b"mid-rew!").unwrap();
        })
    };
    // Long enough that the repair thread has certainly reached the
    // gate (fixed) or finished its rewrite (pre-fix shape).
    std::thread::sleep(std::time::Duration::from_millis(150));
    released.wait();
    let (f, lease) = reader
        .join()
        .unwrap()
        .expect("the admitted reader gets its handle");
    let mut buf = [0u8; 8];
    read_exact_at(&f, &mut buf, 0).unwrap();
    assert_eq!(
        &buf, b"old-old!",
        "the descriptor must be the pre-repair inode, not the child's half-written one"
    );
    repair.join().unwrap();
    // And the ordinary survivor contract still holds from here: the
    // repair finishes, the generation moves, the lease says reopen.
    w.unpark().unwrap();
    assert!(
        lease.needs_reopen(),
        "a reader that predates the repair is told to rebind"
    );
    drop(lease);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Sweep 8, M5b: par2cmdline does not repair in place, so a reader
/// that kept its handle across the repair is holding the DAMAGED
/// file - and M5 has just told it those bytes are good.
///
/// This is the rename par2cmdline really does (`<name>` -> `<name>.1`,
/// repaired data written fresh at `<name>`), and the assertions are
/// the contract `LiveRangeReader::rebind` is written against: no
/// reopen before the repair, none DURING it (the inode in place then
/// is nobody's), one afterwards, and none again once it is taken.
/// The integration half is `nzbfast`'s `stream_repair.rs`, which
/// needs a real par2 and skips without one - so this is the leg that
/// runs everywhere.
#[test]
fn a_reader_follows_an_external_repair_onto_its_new_inode() {
    let dir = std::env::temp_dir().join(format!("nzbfast-rebind-{}", std::process::id()));
    let job = dir.join("Some.Release.2026");
    std::fs::create_dir_all(&job).unwrap();
    let path = job.join("payload.bin");
    let w = FileWriter::create(&path, 8).unwrap();
    w.write_at(0, b"abcd0000").unwrap();

    // The player, reading the file with its hole still in it.
    let (old_handle, lease) = w.open_read().unwrap();
    let mut buf = [0u8; 8];
    read_exact_at(&old_handle, &mut buf, 0).unwrap();
    assert_eq!(&buf, b"abcd0000");
    assert!(!lease.needs_reopen(), "nothing has repaired anything yet");

    w.park_for_repair().unwrap();
    assert!(
        !lease.needs_reopen(),
        "mid-repair the file on disk is the child's, not ours"
    );
    // par2cmdline, to the letter: the damaged target is renamed
    // aside and the repaired data goes to a NEW inode.
    std::fs::rename(&path, job.join("payload.bin.1")).unwrap();
    std::fs::write(&path, b"abcdefgh").unwrap();
    w.unpark().unwrap();

    // The writer never noticed - it reopened by current_path.
    w.read_at(&mut buf, 0).unwrap();
    assert_eq!(&buf, b"abcdefgh");
    // The reader did, and its old handle is still the damaged file:
    // without the reopen this is what the response serves, over a
    // span M5 has just published as covered.
    read_exact_at(&old_handle, &mut buf, 0).unwrap();
    assert_eq!(&buf, b"abcd0000");
    assert!(lease.needs_reopen(), "the repair moved the file under us");

    // A reader that arrives AFTER the repair is already current.
    let (_f, fresh) = w.open_read().unwrap();
    assert!(!fresh.needs_reopen());

    // The end-of-job park is a handle release, not a repair: it may
    // neither invent a rebind nor swallow the one still owed.
    w.park().unwrap();
    w.unpark().unwrap();
    assert!(!fresh.needs_reopen(), "a cleanup park is not a repair");
    assert!(lease.needs_reopen(), "the pending rebind survives a park");

    // postproc, moving the finished job's folder out from under
    // `current_path` - which tracks the FILE's publish rename and
    // knows nothing about this one. A reopen that went by name
    // would ENOENT here, leave the response on the damaged inode,
    // and the whole fix would come down to whether the player read
    // again in the ~200 ms before the move (measured 22 Aug 2026 -
    // it did not, and the test failed on exactly that).
    //
    // Windows has no captured handle to fall back FROM: its readers
    // were revoked before the child ran.
    #[cfg(not(windows))]
    {
        std::fs::rename(&job, dir.join("Some Release 2026")).unwrap();
        assert!(!w.current_path().exists(), "the by-path reopen is doomed");
    }

    let new_handle = w.reopen_read(&lease).unwrap();
    read_exact_at(&new_handle, &mut buf, 0).unwrap();
    assert_eq!(&buf, b"abcdefgh", "the reopen must land on the repair");
    assert!(!lease.needs_reopen(), "one repair, one reopen");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Sweep 8, M4, the Windows half and the reason the lease exists:
/// par2cmdline opens its targets with share mode 0, so a live range
/// response holding its own handle on the inode made a repairable
/// file report as missing. The lease is revoked on entry to repair
/// and the reader ends its response; `park_for_repair` waits for
/// the handle to go before the child is spawned.
#[cfg(windows)]
#[test]
fn a_revoked_reader_lets_the_external_tool_in() {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;
    let exclusive = |p: &Path| OpenOptions::new().read(true).share_mode(0).open(p);

    let dir = std::env::temp_dir().join(format!("nzbfast-revoke-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("payload.bin");
    let w = Arc::new(FileWriter::create(&path, 4).unwrap());
    w.write_at(0, b"abcd").unwrap();

    // The player: holds the handle until its lease is revoked,
    // exactly as `LiveRangeReader::read` does.
    let (f, lease) = w.open_read().unwrap();
    let reader = std::thread::spawn(move || {
        while !lease.revoked() {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        drop(f);
        drop(lease);
    });

    w.park_for_repair().unwrap();
    drop(exclusive(&path).expect("the repair must get an exclusive open"));
    reader.join().unwrap();
    w.unpark().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Sweep 8, M5: bytes an EXTERNAL tool wrote have to reach the
/// coverage map, or a live reader goes on treating repaired bytes
/// as a hole - waiting them out and then zero-filling over them.
/// They must NOT reach `written`, which counts physical writes
/// through this handle and feeds the job's disk rate.
#[test]
fn external_repair_coverage_publishes_without_charging_the_write_rate() {
    let dir = std::env::temp_dir().join(format!("nzbfast-extcov-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("payload.bin");
    let w = FileWriter::create(&path, 1024).unwrap();
    w.write_at(0, &[1u8; 256]).unwrap();
    w.write_at(768, &[1u8; 256]).unwrap();
    assert!(!w.covered(256, 512), "the middle is a hole");
    let wrote = w.written();

    // par2cmdline fills the hole outside the writer, then verifies.
    w.note_repaired(0, 1024);
    assert!(w.covered(0, 1024), "a verified repair covers the file");
    assert_eq!(
        w.written(),
        wrote,
        "an external tool's bytes are not this handle's write rate"
    );
    // Idempotent: a second pass over the same set republishes
    // nothing and cannot double-count.
    w.note_repaired(0, 1024);
    assert!(w.covered(0, 1024));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The probe must never answer `Rotational` for something it could not
/// identify - an unknown answer clamps nothing, a wrong "spinning"
/// answer would throttle an SSD, a RAID array or an SMB share.
#[test]
fn storage_probe_never_guesses_rotational() {
    assert_eq!(
        detect_storage(Path::new("/nonexistent-nzbfast-probe")),
        Storage::Unknown
    );
    let here = detect_storage(Path::new("."));
    // A checkout on an SMB/NFS share is a real configuration (and the
    // one this probe gained a variant for), so the non-Linux arm allows
    // `Network` beside `Unknown` - what it still refuses is a guessed
    // `Rotational`.
    #[cfg(not(target_os = "linux"))]
    assert!(
        matches!(here, Storage::Unknown | Storage::Network),
        "only Linux exposes the rotational flag, got {here:?}"
    );
    #[cfg(target_os = "linux")]
    assert!(
        matches!(
            here,
            Storage::Solid | Storage::Unknown | Storage::Rotational | Storage::Network
        ),
        "{here:?}"
    );
}

/// The pacing-stride mapping: MB in, bytes out, 0 = explicitly off,
/// unset/garbage = defer to the process default. Through the pure
/// seam so the suite never mutates shared process env.
#[test]
fn pace_stride_parses_mb_zero_and_garbage() {
    assert_eq!(parse_pace_mb(Some("32")), Some(32 << 20));
    assert_eq!(parse_pace_mb(Some(" 8 ")), Some(8 << 20));
    assert_eq!(parse_pace_mb(Some("0")), Some(0), "0 is OFF, not unset");
    assert_eq!(parse_pace_mb(Some("lots")), None);
    assert_eq!(parse_pace_mb(Some("")), None);
    assert_eq!(parse_pace_mb(None), None);
    // Absurd values saturate instead of wrapping back under the cap.
    assert_eq!(parse_pace_mb(Some("18446744073709551615")), Some(u64::MAX));
}

/// The operator override names a profile in both directions, so a
/// misdetected array or a network mount can be corrected. Anything
/// else - unset, `auto`, a typo - defers to the probe.
#[test]
fn storage_override_maps_both_directions_and_defers_otherwise() {
    assert_eq!(
        storage_override(Some("rotational")),
        Some(Storage::Rotational)
    );
    assert_eq!(storage_override(Some("hdd")), Some(Storage::Rotational));
    assert_eq!(storage_override(Some("ssd")), Some(Storage::Solid));
    assert_eq!(storage_override(Some("solid")), Some(Storage::Solid));
    assert_eq!(storage_override(Some("auto")), None);
    assert_eq!(storage_override(Some("SSD")), None, "match is exact");
    assert_eq!(storage_override(None), None);
}

/// The clamp fires only for a spinning disk on a NAS-class box. Every
/// other combination must pass the caller's choice through untouched -
/// throttling a big box, an SSD, or storage we failed to identify would
/// cost real throughput (1 decoder is a third of 4 on fast hardware).
#[test]
fn rotational_clamp_only_bites_nas_class_boxes() {
    let d = |class| StorageProbe {
        class,
        direct_dev: true,
    };
    assert_eq!(decoders_for_storage(d(Storage::Rotational), 4, 4), 1);
    assert_eq!(decoders_for_storage(d(Storage::Rotational), 2, 8), 1);
    // Big box: a rotational device here is usually a wide array.
    assert_eq!(decoders_for_storage(d(Storage::Rotational), 8, 4), 4);
    assert_eq!(decoders_for_storage(d(Storage::Rotational), 32, 4), 4);
    // Never clamp on anything we did not positively identify as spinning.
    assert_eq!(decoders_for_storage(d(Storage::Unknown), 2, 4), 4);
    // A network mount reported `Unknown` here until `Network` was split
    // out on 3 Sep 2026 for the read-side cache policy. The clamp rule
    // must not have changed under those mounts: a NAS-class box writing
    // to an SMB share keeps all four decoders, exactly as before.
    assert_eq!(decoders_for_storage(d(Storage::Network), 2, 4), 4);
    assert_eq!(decoders_for_storage(d(Storage::Network), 32, 8), 8);
    assert_eq!(decoders_for_storage(d(Storage::Solid), 2, 4), 4);
    // Already serial, or explicitly asked for one: nothing to say.
    assert_eq!(decoders_for_storage(d(Storage::Rotational), 2, 1), 1);
}

/// A `Rotational` the probe reached only through the MOUNT TABLE does
/// not clamp, and that is the whole of TODO 325's stand-down: closing
/// the anonymous-device hole made this class visible on btrfs and ZFS,
/// where the copy-on-write allocator and not our `pwrite` offset decides
/// where a block lands, and where no box on this fleet can measure the
/// clamp anyway. Everything else about the rule is unchanged, so the
/// same NAS-class box on ext4 still clamps.
#[test]
fn the_decoder_clamp_stays_on_the_directly_probed_device() {
    let via_mount = StorageProbe {
        class: Storage::Rotational,
        direct_dev: false,
    };
    assert_eq!(decoders_for_storage(via_mount, 2, 4), 4);
    assert_eq!(decoders_for_storage(via_mount, 4, 8), 8);
    // The same box, same class, read off the device itself.
    assert_eq!(
        decoders_for_storage(
            StorageProbe {
                direct_dev: true,
                ..via_mount
            },
            2,
            4
        ),
        1
    );
    // The operator's own way in stays open: `probe_storage` marks an
    // `NZBFAST_STORAGE` answer `direct_dev`, so `=rotational` still
    // reaches this clamp. Asserted at `storage_override`'s own test
    // rather than here - reading the variable would race every other
    // test in this process.
}

/// The two readings of the probe are one probe: `detect_storage` is
/// exactly `probe_storage(..).class` for whatever this box is, so a
/// caller that wants only the class cannot get a different answer from
/// one that wants both.
#[test]
fn the_thin_and_wide_readings_of_the_probe_agree() {
    for p in [Path::new("."), Path::new("/nonexistent-nzbfast-probe")] {
        assert_eq!(detect_storage(p), probe_storage(p).class, "{p:?}");
    }
    assert!(
        probe_storage(Path::new("/nonexistent-nzbfast-probe")).direct_dev,
        "a path with nothing to probe took no fallback"
    );
}

/// The spill path needs room for one writer per volume; the stock macOS
/// 256 is not enough for a 431-volume job.
///
/// Unix only, because the limit it is about is. Windows has no
/// RLIMIT_NOFILE: `std::fs::File` there is a Win32 HANDLE from
/// `CreateFileW`, and handles are bounded by kernel memory (millions),
/// not by a per-process soft cap anyone can raise. The CRT's own
/// 512-descriptor table is a different thing that Rust does not use. So
/// there is nothing to raise and `raise_fd_limit` reports 0 - which this
/// test asserted was "too low for the spill path", the reading that made
/// it fail the first time the suite ran on Windows.
#[cfg(unix)]
#[test]
fn fd_limit_is_raised_above_the_stock_soft_cap() {
    let got = raise_fd_limit();
    assert!(got >= 1024, "fd limit {got} too low for the spill path");
    // Idempotent: a second call must not lower what we already have.
    assert!(raise_fd_limit() >= got);
}

/// The other half of the contract above: on Windows the call must be a
/// harmless no-op rather than something that reports a limit the caller
/// might then size the spill path against.
#[cfg(windows)]
#[test]
fn fd_limit_is_a_no_op_where_there_is_no_such_limit() {
    assert_eq!(
        raise_fd_limit(),
        0,
        "nothing to raise on Windows - say so, don't invent one"
    );
}

/// Whichever branch `preallocate_capped` takes (raw fallocate where
/// the Linux fs supports it, plain set_len on macOS/tmpfs/zfs), the
/// observable contract is the same: the file spans `size` at create
/// and resume, and writes land at their offsets.
#[test]
fn preallocation_yields_correct_length_on_both_paths() {
    let dir = std::env::temp_dir().join(format!("nzbfast-prealloc-{}", std::process::id()));
    let path = dir.join("out.bin");

    let w = FileWriter::create(&path, 300_000).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 300_000);
    w.write_at(299_990, &[7u8; 10]).unwrap();
    w.sync().unwrap();
    drop(w);

    // Resume must keep the earlier bytes and still span `size`.
    let w = FileWriter::create_resume(&path, 300_000).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 300_000);
    let mut tail = [0u8; 10];
    w.read_at(&mut tail, 299_990).unwrap();
    assert_eq!(tail, [7u8; 10]);
    drop(w);

    // Zero-size files skip fallocate (EINVAL on len 0) but must
    // still truncate.
    let w = FileWriter::create(&path, 0).unwrap();
    drop(w);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// BUG (HIGH): the in-stream extractor preallocated an
/// attacker-declared size. An inner file's `unpacked_size` is a RAR
/// header vint the poster controls, and on Linux `preallocate_capped`
/// is a real `fallocate` - so a few-hundred-KB post declaring terabytes
/// genuinely reserved the victim's free space until the finish-time
/// gates demoted the set. The ceiling bounds the RESERVATION.
#[test]
fn a_declared_size_past_the_ceiling_reserves_only_the_ceiling() {
    let dir = std::env::temp_dir().join(format!("nzbfast-cap-{}", std::process::id()));
    let path = dir.join("bomb.bin");
    const HUGE: u64 = 8 << 40; // 8 TiB "declared"
    const POSTED: u64 = 1 << 20; // what the NZB actually posted

    let w = FileWriter::create_capped(&path, HUGE, POSTED).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().len(),
        POSTED,
        "an attacker-declared size must not reserve past the posted ceiling"
    );
    // CRITICAL: `size` itself is NOT clamped - create_resume's stale
    // truncation and the reported extracted size both read it.
    assert_eq!(w.size, HUGE);
    // And the cap is a reservation bound, not a write bound: writing
    // past it extends the file normally.
    w.write_at(POSTED + 4096, &[9u8; 8]).unwrap();
    let mut got = [0u8; 8];
    w.read_at(&mut got, POSTED + 4096).unwrap();
    assert_eq!(got, [9u8; 8]);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), POSTED + 4104);
    drop(w);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// THE test that matters: a wrong fix here silently de-optimises
/// every real download. A legitimate file that fits under the posted
/// ceiling must still be reserved IN FULL, on both create paths.
#[test]
fn a_legitimate_size_under_the_ceiling_still_preallocates_in_full() {
    let dir = std::env::temp_dir().join(format!("nzbfast-cap-ok-{}", std::process::id()));
    let path = dir.join("movie.bin");
    const SIZE: u64 = 4_000_000;
    const POSTED: u64 = 64_000_000;

    let w = FileWriter::create_capped(&path, SIZE, POSTED).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().len(),
        SIZE,
        "a legitimate file under the ceiling must be preallocated in full"
    );
    assert_eq!(w.size, SIZE);
    drop(w);

    let w = FileWriter::create_resume_capped(&path, SIZE, POSTED).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), SIZE);
    drop(w);

    // Exactly at the ceiling is legitimate too (STORE unpacks 1:1, and
    // the posted count carries yEnc overhead on top).
    let w = FileWriter::create_capped(&path, POSTED, POSTED).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), POSTED);
    drop(w);

    // No ceiling set = byte-for-byte the old behaviour.
    let w = FileWriter::create_capped(&path, SIZE, u64::MAX).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), SIZE);
    drop(w);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The ceiling must never cost a resumed job its bytes: on the resume
/// path it may not shrink the file below what is already there, and
/// the stale-longer-file trim (down to `size`, which only ever frees
/// space) still has to happen.
#[test]
fn the_ceiling_never_shrinks_a_resumed_file() {
    let dir = std::env::temp_dir().join(format!("nzbfast-cap-res-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("out.bin");

    // 400 KB already on disk, a 1 KB ceiling, 8 TB declared: the
    // existing bytes stay.
    std::fs::write(&path, vec![0xAAu8; 400_000]).unwrap();
    let w = FileWriter::create_resume_capped(&path, 8 << 40, 1024).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 400_000);
    let mut head = [0u8; 4];
    w.read_at(&mut head, 0).unwrap();
    assert_eq!(head, [0xAA; 4]);
    drop(w);

    // Stale file LONGER than `size`: still trimmed to exactly `size`
    // even under a smaller ceiling - that shrinks, so it reserves
    // nothing.
    std::fs::write(&path, vec![0xAAu8; 500_000]).unwrap();
    let w = FileWriter::create_resume_capped(&path, 300_000, 1024).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 300_000);
    drop(w);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// BUG (MEDIUM): the decompression-bomb guard was installed only on
/// the disk and post-pass sinks, so it covered the fallback and not
/// the default in-stream path. The budget now rides the FileWriter,
/// and is SHARED - a bomb split over many inner files gets one
/// allowance, not one each.
#[test]
fn the_extract_budget_is_shared_and_charges_only_new_bytes() {
    let dir = std::env::temp_dir().join(format!("nzbfast-budget-{}", std::process::id()));
    let budget = std::sync::Arc::new(WriteBudget::new(1000));

    let a = FileWriter::create(&dir.join("a.bin"), 4096)
        .unwrap()
        .with_budget(budget.clone());
    let b = FileWriter::create(&dir.join("b.bin"), 4096)
        .unwrap()
        .with_budget(budget.clone());

    a.write_at(0, &[1u8; 600]).unwrap();
    assert_eq!(budget.used(), 600);
    // A repair span REWRITING bytes already counted must not be
    // charged twice - otherwise a healing job trips its own guard.
    a.write_at(0, &[2u8; 600]).unwrap();
    a.write_at(100, &[3u8; 200]).unwrap();
    assert_eq!(budget.used(), 600, "rewrites must not be charged");
    // Partial overlap charges only the new tail.
    a.write_at(500, &[4u8; 200]).unwrap();
    assert_eq!(budget.used(), 700);

    // The SECOND file draws on the same allowance and trips it.
    let e = b.write_at(0, &[5u8; 400]).unwrap_err();
    assert_eq!(
        e.to_string(),
        BOMB_VERDICT,
        "the verdict is a contract the extraction ladder reads back"
    );
    assert!(bomb_verdict(&e.to_string()), "unexpected error: {e}");
    // And it classifies as storage exhaustion, which is what makes
    // the consumer HALT the fetch on the first trip instead of
    // downloading and writing every remaining article past the
    // ceiling while counting each one as a decode/write error.
    assert!(
        storage_exhausted(&e),
        "a budget breach must halt the fetch: {e}"
    );

    // A writer with no budget is never charged (plain download slots).
    let c = FileWriter::create(&dir.join("c.bin"), 4096).unwrap();
    c.write_at(0, &[6u8; 100_000]).unwrap();
    drop((a, b, c));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// TODO 37 med1: a writer whose file is UNLINKED hands its charge back.
///
/// The drop-behind trim spills a chased archive's consumed prefix into
/// that archive's own path, and at depth > 0 that writer carries the
/// extraction budget - correctly, since the spill occupies the volume
/// beside the payload. But a chase that succeeds DELETES the spill
/// (`drop_slot_file`), and with no credit the bytes went on counting
/// for the rest of the job: several nested archives in one job could
/// refuse a legitimate extract as a decompression bomb. `abandon` is
/// the one statement every disown-and-unlink path makes
/// (`drop_slot_file`, `abandon_slot`, `delete_group_out_files`), so the
/// release rides it.
#[test]
fn abandoning_a_writer_credits_its_bytes_back_to_the_extract_budget() {
    let dir = std::env::temp_dir().join(format!("nzbfast-budget-rel-{}", std::process::id()));
    let budget = std::sync::Arc::new(WriteBudget::new(1000));

    let spill = FileWriter::create(&dir.join("inner.7z"), 4096)
        .unwrap()
        .with_budget(budget.clone());
    let out = FileWriter::create(&dir.join("F.bin"), 4096)
        .unwrap()
        .with_budget(budget.clone());

    spill.write_at(0, &[1u8; 600]).unwrap();
    out.write_at(0, &[2u8; 300]).unwrap();
    assert_eq!(budget.used(), 900);

    // The chase succeeded: the spilled prefix is unlinked, and only the
    // payload is still on the volume.
    spill.abandon();
    let _ = std::fs::remove_file(&spill.path);
    assert_eq!(budget.used(), 300, "the unlinked spill still counts");

    // Idempotent - `abandon` is sticky and is reached twice on some
    // demote paths (a slot abandoned, then its group swept).
    spill.abandon();
    assert_eq!(budget.used(), 300);

    // And the allowance really is back: what the spill had spent would
    // have tripped the guard before the credit.
    out.write_at(300, &[3u8; 600]).unwrap();
    assert_eq!(budget.used(), 900);
    let e = out.write_at(900, &[4u8; 200]).unwrap_err();
    assert!(bomb_verdict(&e.to_string()), "unexpected error: {e}");

    drop((spill, out));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `abandon_close` is the disown-and-unlink primitive: it must flag the
/// writer abandoned AND close the shared OS handle for every Arc clone
/// at once, and hand back the CURRENT path for the unlink.
///
/// The close is the load-bearing half, and it is why a bare `abandon()`
/// before an unlink was a disk leak: the handle lives in shared state,
/// clones of the Arc (the stream picker's snapshot, `routed_plain`, a
/// pending spill) outlive the slot, and on unix an unlinked file with
/// any live descriptor keeps its blocks. On the 30 Aug 2026 live
/// incident that pinned a 51.2 GB preallocated .mkv for over four
/// hours after its chase was demoted.
#[test]
fn abandon_close_closes_the_shared_handle_for_every_clone() {
    let dir = std::env::temp_dir().join(format!("nzbfast-abandon-close-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("movie.mkv");
    let w = std::sync::Arc::new(FileWriter::create(&path, 4096).unwrap());
    w.write_at(0, &[7u8; 64]).unwrap();
    // The stream picker's shape: a clone taken before the demote.
    let viewer = w.clone();

    let gone = w.abandon_close();
    assert_eq!(gone, path, "unrenamed writer unlinks its creation path");
    std::fs::remove_file(&gone).unwrap();

    assert!(viewer.is_abandoned(), "the flag reaches every clone");
    // The handle is CLOSED for the clone too - a read through the
    // shared state answers NotConnected, exactly as a parked writer
    // does, instead of quietly serving the unlinked inode.
    let mut buf = [0u8; 8];
    let e = viewer.read_at(&mut buf, 0).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::NotConnected, "{e}");
    // And a write through the clone cannot resurrect it.
    let e = viewer.write_at(64, &[1u8; 8]).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::NotConnected, "{e}");

    drop((w, viewer));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// And the unlink target follows a verified-name publish: after
/// `note_renamed` the creation name is ENOENT, so an unlink aimed there
/// would miss while the real file survived as a false artifact -
/// `abandon_close` must answer the CURRENT path.
#[test]
fn abandon_close_returns_the_renamed_path() {
    let dir = std::env::temp_dir().join(format!("nzbfast-abandon-renamed-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let created = dir.join("aGVsbG8.mkv");
    let published = dir.join("Real.Name.mkv");
    let w = FileWriter::create(&created, 64).unwrap();
    std::fs::rename(&created, &published).unwrap();
    w.note_renamed(published.clone());

    let gone = w.abandon_close();
    assert_eq!(gone, published);
    std::fs::remove_file(&gone).unwrap();
    drop(w);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A stale file LONGER than `size` at the resume path must be shrunk
/// to exactly `size` - fallocate never shrinks, so this pins the
/// unconditional set_len that precedes it (trailing garbage past
/// `size` would otherwise ship to the user for unparred files).
#[test]
fn create_resume_truncates_stale_longer_file() {
    let dir = std::env::temp_dir().join(format!("nzbfast-resume-trunc-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("out.bin");

    std::fs::write(&path, vec![0xAAu8; 500_000]).unwrap();
    let w = FileWriter::create_resume(&path, 300_000).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 300_000);
    // Bytes inside [0, size) survive the resume.
    let mut head = [0u8; 10];
    w.read_at(&mut head, 0).unwrap();
    assert_eq!(head, [0xAAu8; 10]);
    drop(w);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn out_of_order_writes_assemble_correctly() {
    let dir = std::env::temp_dir().join(format!("nzbfast-disk-test-{}", std::process::id()));
    let path = dir.join("out.bin");
    let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();

    let w = FileWriter::create(&path, data.len() as u64).unwrap();
    // Write the second half first, then the first.
    w.write_at(60_000, &data[60_000..]).unwrap();
    w.write_at(0, &data[..60_000]).unwrap();
    assert_eq!(w.written(), data.len() as u64);
    w.sync().unwrap();

    assert_eq!(std::fs::read(&path).unwrap(), data);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// note_written keeps `intervals` sorted, disjoint, and adjacency-
/// merged. Fuzz it against a brute-force byte-set oracle across
/// overlapping, adjacent, gap-filling and out-of-order spans.
#[test]
fn note_written_merges_like_a_byte_set() {
    let path = std::env::temp_dir().join(format!("nzbfast-iv-{}.bin", std::process::id()));
    let w = FileWriter::create(&path, 512).unwrap();
    let mut oracle = vec![false; 512];
    // A deterministic LCG picks spans; includes adjacency (b==c) and
    // full overlaps.
    let mut state = 0x1234_5678u64;
    let mut rng = || {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        (state >> 33) as usize
    };
    for _ in 0..2000 {
        let a = rng() % 500;
        let l = 1 + rng() % 40;
        let b = (a + l).min(512);
        w.note_written(a as u64, (b - a) as u64);
        for x in a..b {
            oracle[x] = true;
        }
        // Coverage must exactly match the oracle for a few probes.
        for _ in 0..4 {
            let qa = rng() % 500;
            let ql = 1 + rng() % 30;
            let qb = (qa + ql).min(512);
            let want = oracle[qa..qb].iter().all(|&c| c);
            assert_eq!(
                w.covered(qa as u64, (qb - qa) as u64),
                want,
                "covered({qa},{qb}) disagrees with oracle"
            );
        }
    }
    // The interval list must be sorted, disjoint and non-adjacent.
    let iv = w.intervals.lock().unwrap();
    for pair in iv.windows(2) {
        assert!(pair[0].1 < pair[1].0, "not disjoint/sorted: {iv:?}");
    }
    for &(s, e) in iv.iter() {
        assert!(s < e, "empty interval {iv:?}");
    }
    drop(iv);
    let _ = std::fs::remove_file(&path);
}

/// M4-66 (30 Aug 2026): the leading-dot trim was a many-to-one collapse
/// of two names that are both legal and distinct EVERYWHERE - Windows
/// folds trailing dots, never leading ones - so a PAR2 set declaring
/// `.movie.mkv` and `movie.mkv` had two payloads and one on-disk name.
/// The e2e half is `crates/nzbfast/tests/e2e_norar3/mod.rs`, which is
/// where the cost was measured; this is the rule it rests on.
#[test]
fn a_leading_dot_no_longer_collides_with_the_undotted_name() {
    // The row's own shape, both platform arms.
    for win in [false, true] {
        assert_ne!(
            sanitize_filename_for(".movie.mkv", win),
            sanitize_filename_for("movie.mkv", win),
            "leading-dot twin collapsed (windows={win})"
        );
        assert_eq!(sanitize_filename_for(".movie.mkv", win), "_movie.mkv");
        assert_eq!(sanitize_filename_for("movie.mkv", win), "movie.mkv");
    }
    // The whole RUN maps, one `_` per dot, so the depths stay distinct
    // from each other as well as from the bare name. Collapsing to a
    // single dot (or a single `_`) would re-create the same defect one
    // character over.
    let names = ["movie.mkv", ".movie.mkv", "..movie.mkv", "...movie.mkv"];
    let out: std::collections::HashSet<String> =
        names.iter().map(|n| sanitize_filename(n)).collect();
    assert_eq!(
        out.len(),
        names.len(),
        "a leading-dot depth collapsed: {out:?}"
    );
    // Visible, and portable: never hidden, and `_` is legal everywhere.
    // A dotfile is FURNITURE to this product - `smart::nzbname::
    // is_furniture` refuses to call one the main payload, `repair.rs`
    // skips it when scanning for unclaimed files, and `identity.rs`
    // will not take it as a release name - so preserving the dot would
    // have traded a name collision for an invisibility bug.
    for n in names {
        assert!(
            !sanitize_filename(n).starts_with('.'),
            "{n:?} landed hidden"
        );
    }
}

/// The TRAILING half of the same trim is deliberately UNCHANGED: Windows
/// really does fold `evil. ` onto `evil`, so a stable portable name has
/// to strip there, and mapping it to `_` would break the extension
/// (`movie.mkv.` -> `movie.mkv_`). That asymmetry is the whole scope of
/// M4-66; the trailing-dot and trailing-space collisions are M4-99 and
/// M4-80, which are their own rows and NOT fixed here. This pin exists
/// so that stays true by measurement rather than by intention.
#[test]
fn the_trailing_trim_is_untouched_by_the_leading_dot_mapping() {
    assert_eq!(sanitize_filename("Movie.mkv."), "Movie.mkv");
    assert_eq!(sanitize_filename("Movie.mkv "), "Movie.mkv");
    assert_eq!(sanitize_filename("Movie.mkv\u{a0}"), "Movie.mkv");
    assert_eq!(sanitize_filename("evil. "), "evil");
    // ...including the interleaved shape the old alternating trim chain
    // could not reach a fixed point on.
    assert_eq!(sanitize_filename("Movie.mkv . . "), "Movie.mkv");
}

/// M4-67 (30 Aug 2026): `char::is_control()` is general category Cc
/// only, so every Cf format character reached disk. U+202E is the sharp
/// one - it REORDERS the display, so the bytes end `.exe` and the
/// listing ends `.jpg` - and the zero-width family is the quiet one.
#[test]
fn format_characters_are_neutralised_like_control_characters() {
    // The RLO attack, exactly as the row spells it.
    assert_eq!(sanitize_filename("readme\u{202e}gpj.exe"), "readme_gpj.exe");
    // Zero-width twins are two files a person cannot tell apart; after
    // this they are one name, which the collision machinery can see.
    assert_eq!(sanitize_filename("movie\u{200b}.mkv"), "movie_.mkv");
    assert_eq!(sanitize_filename("mo\u{feff}vie.mkv"), "mo_vie.mkv");
    assert_eq!(sanitize_filename("mo\u{ad}vie.mkv"), "mo_vie.mkv");
    // The tag block is wholly invisible on every renderer.
    assert_eq!(sanitize_filename("a\u{e0041}b"), "a_b");
    // A name that is nothing BUT format characters still has to become
    // something openable rather than empty.
    assert_eq!(sanitize_filename("\u{202e}\u{200b}"), "__");
    // Ordinary names are untouched, including non-ASCII ones - this is
    // not a fold to ASCII.
    for n in [
        "Movie.mkv",
        "Fi\u{e9}vre.2024.mkv",
        "\u{41c}\u{43e}\u{441}\u{43a}\u{432}\u{430}.mkv",
    ] {
        assert_eq!(sanitize_filename(n), n, "{n:?} was altered");
    }
}

#[test]
fn sanitize() {
    assert_eq!(sanitize_filename("a/b\\c.rar"), "a_b_c.rar");
    // M4-66: the leading dots are MAPPED, not deleted - one `_` each -
    // so this no longer collides with a poster's plain "hidden". The
    // surrounding whitespace still goes.
    assert_eq!(sanitize_filename("  ..hidden  "), "__hidden");
    assert_eq!(sanitize_filename(""), "unnamed");
    // Traversal neutralisation (bug sweep: category/stem build the
    // download path). The result must be a single component - no
    // separators survive, so `join` can never escape the base.
    for s in ["../../../../tmp/pwned", "/tmp/abs", "..\\..\\win", "a/../b"] {
        let out = sanitize_filename(s);
        assert!(
            !out.contains('/') && !out.contains('\\'),
            "{s:?} -> {out:?}"
        );
        assert!(!out.starts_with('.'), "{s:?} -> {out:?}");
    }
    // Dots separated by spaces. The trim chain is not a fixed point:
    // stripping the outer dots exposes whitespace, and trimming THAT
    // exposes interior dots, so these used to come out as ".." and "." -
    // a component that escapes its parent, with `remove_dir_all` on the
    // delete-with-files path pointed at it. No separator is involved, so
    // the loop above never caught them.
    for s in [". .. .", ".. .. ..", ". . .", " .. ", "...", ". ."] {
        assert_eq!(sanitize_filename(s), "unnamed", "{s:?} escaped");
    }
    // ...and the same names as an on-disk path component stay contained.
    for s in [". .. .", ". . ."] {
        let joined = std::path::Path::new("/srv/dl").join(sanitize_filename(s));
        assert_eq!(joined, std::path::Path::new("/srv/dl/unnamed"), "{s:?}");
    }
    // A drive prefix is a separator too, on Windows. `Path::join` DISCARDS
    // the base when the joined name carries a prefix, so "C:evil.dll" wrote
    // outside the download dir entirely (into the cwd on C: - for the
    // installed app, the directory holding nzbfast.exe, i.e. first in the
    // DLL search order). "x.mkv:s" is the NTFS alternate-data-stream half:
    // the bytes go into the stream and the visible file is left 0 bytes.
    // Asserted through the `_for` seam so this holds on Unix CI too.
    for s in ["C:evil.dll", "payload.mkv:hidden", "\\\\?\\C:\\x", "C:/x"] {
        let out = sanitize_filename_for(s, true);
        assert!(!out.contains(':'), "{s:?} -> {out:?}");
        assert!(
            std::path::Path::new(&out).components().count() == 1,
            "not a single component: {s:?} -> {out:?}"
        );
    }
    // Unix keeps ':' - it is legal there and common in release names.
    assert_eq!(
        sanitize_filename_for("Movie: The Sequel.mkv", false),
        "Movie: The Sequel.mkv"
    );
    // F15: the rest of the Win32/NTFS illegal set. These carry no path
    // meaning - they simply make the create FAIL, because NTFS validates
    // the leaf name and NtCreateFile answers STATUS_OBJECT_NAME_INVALID
    // (ERROR_INVALID_NAME, 123), which `winbind::create_at` propagates
    // out of `FileWriter::create_under`. A poster-declared "Who Are
    // You?.flac" is an ordinary music/TV name, so before this the
    // DOWNLOAD of that slot failed on Windows with an OS error. Asserted
    // through the `_for` seam so it holds on the Mac and Linux boxes.
    for s in [
        "Who Are You?.flac",
        "What*.mkv",
        "\"quoted\".mkv",
        "a<b>c.mkv",
        "a|b.mkv",
    ] {
        let out = sanitize_filename_for(s, true);
        assert!(
            !out.contains(['<', '>', '"', '|', '?', '*']),
            "{s:?} -> {out:?}"
        );
        assert!(
            std::path::Path::new(&out).components().count() == 1,
            "not a single component: {s:?} -> {out:?}"
        );
    }
    assert_eq!(
        sanitize_filename_for("Who Are You?.flac", true),
        "Who Are You_.flac"
    );
    // ...and the counter-arm: all six are legal and ordinary on unix, so
    // widening the map to every platform would corrupt a legitimate name.
    for s in [
        "Who Are You?.flac",
        "What*.mkv",
        "\"quoted\".mkv",
        "a<b>c.mkv",
        "a|b.mkv",
    ] {
        assert_eq!(sanitize_filename_for(s, false), s, "{s:?} was altered");
    }
    // Control characters (incl. embedded NUL/newline/tab) are replaced.
    let ctl = sanitize_filename("ev\u{7}il\nname\t.mkv");
    assert!(
        !ctl.chars().any(|c| c.is_control()),
        "control char survived: {ctl:?}"
    );
    // Trailing dot/space that Windows would strip.
    assert_eq!(sanitize_filename("evil. "), "evil");
    // Windows reserved device names get a prefix so File::create can't
    // open a device; real names with those as a substring are untouched.
    assert_eq!(sanitize_filename("CON"), "_CON");
    assert_eq!(sanitize_filename("con.txt"), "_con.txt");
    assert_eq!(sanitize_filename("COM1"), "_COM1");
    assert_eq!(sanitize_filename("LPT9.dat"), "_LPT9.dat");
    assert_eq!(sanitize_filename("COM0"), "COM0"); // not a real device
    assert_eq!(sanitize_filename("console.log"), "console.log"); // substring only
    assert_eq!(sanitize_filename("company"), "company");
    // Unicode superscript device names that Windows folds to COM1/LPT1.
    assert_eq!(sanitize_filename("COM\u{B9}"), "_COM\u{B9}");
    assert_eq!(sanitize_filename("LPT\u{B2}.dat"), "_LPT\u{B2}.dat");
    // Trailing-$ console/clock device handles.
    assert_eq!(sanitize_filename("CLOCK$"), "_CLOCK$");
    assert_eq!(sanitize_filename("CONIN$"), "_CONIN$");
    assert_eq!(sanitize_filename("CONOUT$"), "_CONOUT$");
}

/// A §94 A in-place REPLAY charges the extraction budget without
/// writing, and that charge was not recorded in the writer's own tally
/// - so `abandon` refunded nothing for it and the next container in the
/// job was refused with BOMB_VERDICT over bytes no longer on the
/// volume. `note_covered` now mirrors `write_at`'s ordering.
#[test]
fn a_replayed_range_is_credited_back_when_its_writer_is_abandoned() {
    let dir = std::env::temp_dir().join(format!("nzbfast-budget-replay-{}", std::process::id()));
    let budget = std::sync::Arc::new(WriteBudget::new(1000));

    let spill = FileWriter::create(&dir.join("inner.7z"), 4096)
        .unwrap()
        .with_budget(budget.clone());
    let out = FileWriter::create(&dir.join("F.bin"), 4096)
        .unwrap()
        .with_budget(budget.clone());

    // The bytes are already at this offset from the interrupted run, so
    // the resume publishes coverage instead of rewriting them.
    spill.note_covered(0, 600).unwrap();
    assert_eq!(budget.used(), 600);
    // A replay of the same range is not charged twice.
    spill.note_covered(0, 600).unwrap();
    assert_eq!(budget.used(), 600);

    spill.abandon();
    let _ = std::fs::remove_file(&spill.path);
    assert_eq!(budget.used(), 0, "the replayed bytes must be refunded");

    // And the allowance really is usable again by the next container.
    out.write_at(0, &[1u8; 900]).unwrap();
    assert_eq!(budget.used(), 900);

    drop((spill, out));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// [`chunk_len`] clamps in u64, so a span of 4 GiB or more still yields
/// positive progress.
///
/// The assertions that matter are the 32-bit ones, and they are written
/// so they hold on EVERY target: `chunk_len(4 GiB, 64 KiB)` must be
/// 64 KiB, not 0. The narrow-first spelling this helper replaces -
/// `(remaining as usize).min(cap)` - answers 0 there wherever `usize` is
/// 32 bits, which is the shipped armv7 beta, and 0 is either an infinite
/// loop (a decrementing reader makes no progress) or a false EOF (every
/// consumer in this tree reads `Ok(0)` as the end of the source).
///
/// Nothing here can fail on a 64-bit host by construction, which is
/// exactly why the class went unseen: this test earns its keep under
/// nightly's armv7-cross job, and as the one place the contract is
/// written down as executable text.
#[test]
fn chunk_len_clamps_in_u64_so_a_huge_span_still_makes_progress() {
    const G4: u64 = 1u64 << 32;
    const BUF: usize = 64 << 10;

    assert_eq!(super::chunk_len(G4, BUF), BUF, "exactly 4 GiB");
    assert_eq!(super::chunk_len(G4 * 3, BUF), BUF, "a multiple of 4 GiB");
    assert_eq!(super::chunk_len(G4 + 7, BUF), BUF, "just past 4 GiB");
    assert_eq!(super::chunk_len(u64::MAX, BUF), BUF);

    // The near-miss the class funnels through: a remaining span whose
    // low 32 bits are small still hands back those bytes, and the NEXT
    // call - now on an exact multiple - must not answer zero.
    assert_eq!(super::chunk_len(G4 + 7, BUF), BUF);
    assert_eq!(super::chunk_len(7, BUF), 7);

    // Ordinary spans are untouched.
    assert_eq!(super::chunk_len(0, BUF), 0, "an empty span takes nothing");
    assert_eq!(super::chunk_len(100, BUF), 100);
    assert_eq!(super::chunk_len(BUF as u64 + 1, BUF), BUF);
    assert_eq!(super::chunk_len(500, 0), 0, "an empty buffer takes nothing");
}

/// W4-14 (30 Aug 2026): [`copy_file_cow`] is a CLONE where the volume
/// has one and a plain copy where it does not, and the caller cannot
/// tell which ran - so what is pinned is the part that must hold on
/// every arm. Deliberately NOT asserted: that a clone happened. This
/// runs on APFS here, on ext4 in CI and on NTFS on the Windows shards,
/// and a test demanding a reflink would be red on two of the three
/// while saying nothing about correctness.
#[test]
fn copy_file_cow_reproduces_the_bytes_on_every_arm() {
    let dir = std::env::temp_dir().join(format!("nzbfast-cowcopy-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("src.bin");
    // Past one clone extent and not a round number of them.
    let data: Vec<u8> = (0..300_007u32)
        .map(|i| (i.wrapping_mul(37) >> 3) as u8)
        .collect();
    std::fs::write(&src, &data).unwrap();

    let dst = dir.join("dst.bin");
    assert_eq!(copy_file_cow(&src, &dst).unwrap(), data.len() as u64);
    assert!(
        std::fs::read(&dst).unwrap() == data,
        "clone/copy lost bytes"
    );

    // The clone and the copy must not share a future: a write through
    // one destination is invisible to the source. On a reflink that is
    // the copy-on-write itself doing the work, which is the one
    // property the fan-out caller's correctness rests on.
    std::fs::write(&dst, b"overwritten").unwrap();
    assert!(
        std::fs::read(&src).unwrap() == data,
        "the source moved under a clone"
    );

    // An empty source is a real case here (a zero-length FileDesc's
    // sibling), and clonefile/FICLONE both accept one.
    let esrc = dir.join("empty.bin");
    let edst = dir.join("empty-copy.bin");
    std::fs::write(&esrc, b"").unwrap();
    assert_eq!(copy_file_cow(&esrc, &edst).unwrap(), 0);
    assert!(edst.exists() && std::fs::metadata(&edst).unwrap().len() == 0);

    // A missing source is an error on both arms, never a silent empty
    // destination - the caller stats first, so reaching this means the
    // file vanished mid-settle.
    let gone = dir.join("nope.bin");
    assert!(copy_file_cow(&gone, &dir.join("nope-copy.bin")).is_err());

    std::fs::remove_dir_all(&dir).ok();
}

/// X5-06/08/19 OWED item 4 (31 Aug 2026): [`copy_file_cow`]'s
/// destination is BOUND on every arm, so the rule X5-07 had to spell a
/// second time at its own call site is now the one `relpath` already
/// spelled.
///
/// The defect being pinned is `std::fs::copy`'s, and it was measured
/// red once already: it FOLLOWS a symlink at its destination, so a
/// dangling link planted at the copy's name created the file it pointed
/// at - outside the job's output directory, under a log line saying the
/// bytes had been verified.
#[cfg(unix)]
#[test]
fn copy_file_cow_refuses_an_alias_at_its_destination() {
    let dir = std::env::temp_dir().join(format!("nzbfast-cowbind-{}", std::process::id()));
    std::fs::remove_dir_all(&dir).ok();
    let out = dir.join("out");
    let outside = dir.join("outside");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    let src = out.join("src.bin");
    std::fs::write(&src, b"payload").unwrap();

    // A DANGLING link at the destination's name. `Path::exists` answers
    // false for this and `std::fs::copy` wrote straight through it.
    let elsewhere = outside.join("elsewhere.bin");
    let dst = out.join("copy.bin");
    std::os::unix::fs::symlink(&elsewhere, &dst).unwrap();
    assert!(copy_file_cow(&src, &dst).is_err());
    assert!(
        !elsewhere.exists(),
        "the copy followed a dangling alias out of the output directory"
    );
    std::fs::remove_file(&dst).unwrap();

    // A live link at the destination, over a file that must not move.
    const SENTINEL: &[u8] = b"nothing in the job may touch this inode\n";
    let sentinel = outside.join("sentinel.bin");
    std::fs::write(&sentinel, SENTINEL).unwrap();
    std::os::unix::fs::symlink(&sentinel, &dst).unwrap();
    assert!(copy_file_cow(&src, &dst).is_err());
    assert_eq!(std::fs::read(&sentinel).unwrap(), SENTINEL);
    std::fs::remove_file(&dst).unwrap();

    // The PARENT swapped for a link, which is the X5-08 half.
    let deep = out.join("sub");
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::remove_dir(&deep).unwrap();
    std::os::unix::fs::symlink(&outside, &deep).unwrap();
    let e = copy_file_cow(&src, &deep.join("copy.bin")).unwrap_err();
    assert!(
        e.to_string().contains("not a real directory"),
        "unexpected error: {e}"
    );
    assert!(!outside.join("copy.bin").exists());

    // And the documented contract - the destination must not exist - is
    // a MECHANISM now rather than a note to the caller.
    let taken = out.join("taken.bin");
    std::fs::write(&taken, b"somebody else's").unwrap();
    let e = copy_file_cow(&src, &taken).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists, "{e}");
    assert_eq!(std::fs::read(&taken).unwrap(), b"somebody else\'s");

    std::fs::remove_dir_all(&dir).ok();
}

/// `write_article_at` is the article-delivery door: it must stay silent
/// for a disjoint write and for a duplicate that agrees with what is
/// already there, and latch only when two deliveries CONTRADICT each
/// other. The three cases drive the method directly, so a change to the
/// peek, the read-back or the compare shows here rather than only at the
/// far end of an e2e run.
#[test]
fn write_article_at_latches_only_a_contradiction() {
    let dir = std::env::temp_dir().join(format!("nzbfast-artconf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    // (a) DISJOINT: the shape every well-formed post has. Nothing to
    // compare, nothing latched.
    let w = FileWriter::create(&dir.join("disjoint.bin"), 8).unwrap();
    w.write_article_at(0, b"abcd").unwrap();
    w.write_article_at(4, b"efgh").unwrap();
    assert!(
        !w.had_rewrite(),
        "disjoint article ranges are not a rewrite at all"
    );
    assert_eq!(
        w.conflicting_rewrite_span(),
        None,
        "a disjoint write must never latch a conflict"
    );

    // (b) IDENTICAL OVERLAP: a same-article hedge or tail duplicate
    // re-delivering bytes already on disk. `had_rewrite` sees it - that
    // is what forces the set-covered read-back - but it is harmless, so
    // the conflict latch must stay clear.
    let w = FileWriter::create(&dir.join("agree.bin"), 8).unwrap();
    w.write_article_at(0, b"abcdefgh").unwrap();
    w.write_article_at(2, b"cdef").unwrap();
    assert!(w.had_rewrite(), "the range really was written twice");
    assert_eq!(
        w.conflicting_rewrite_span(),
        None,
        "a duplicate that agrees with the bytes on disk is not a contradiction"
    );

    // (c) DIFFERING OVERLAP: two deliveries claim [2, 6) and disagree.
    // The span is latched by its FILE offset and length, which is what
    // lets the refusal name the bytes; and the write still happens, so
    // nothing about the existing on-disk behaviour moves.
    let path = dir.join("conflict.bin");
    let w = FileWriter::create(&path, 8).unwrap();
    w.write_article_at(0, b"abcdefgh").unwrap();
    w.write_article_at(2, b"ZZZZ").unwrap();
    assert!(
        w.had_conflicting_rewrite(),
        "two deliveries disagreeing about one range is exactly the conflict"
    );
    assert_eq!(
        w.conflicting_rewrite_span(),
        Some((2, 4)),
        "the latch names the contested range so settle can quote it"
    );
    let mut got = [0u8; 8];
    w.read_at(&mut got, 0).unwrap();
    assert_eq!(
        &got, b"abZZZZgh",
        "latching a conflict must not suppress the write - which copy lands is \
         settle's problem, and refusing here would only put it back on arrival order"
    );

    // A second, DIFFERENT contradiction does not move the record: the
    // first range is the one the refusal quotes.
    w.write_article_at(6, b"QQ").unwrap();
    assert_eq!(
        w.conflicting_rewrite_span(),
        Some((2, 4)),
        "the first contested range wins the record"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------- stage
//
// The write-coalescing window (round 41). Every test here drives
// [`FileWriter`] directly and pins one half of the contract the window
// has to keep: FEWER CALLS, and NOTHING ELSE MOVES.

/// One scratch directory per staging test, swept by the shared guard -
/// see `crate::testscratch`.
fn stage_dir(tag: &str) -> crate::testscratch::ScratchDir {
    crate::testscratch::ScratchDir::attach(
        &std::env::temp_dir().join(format!("nzbfast-{tag}-{}", std::process::id())),
    )
}

/// The point of the window, stated as a number: a run of contiguous
/// articles becomes ONE positioned write, and the bytes on disk are the
/// same bytes the unwindowed writer would have left.
///
/// Both arms run in this one process against the same input, so the
/// comparison cannot be an artifact of a latched environment variable
/// (`without_coalescing` is the control - see it).
#[test]
fn coalescing_turns_a_run_of_articles_into_one_write() {
    // The window's charge is a PROCESS gauge, and `cargo test --lib`
    // runs this whole crate in one process (CONTRIBUTING.md's one-process
    // oracle): every FileWriter-level staging test takes this guard so
    // no two of them can have runs open at the same instant, which is
    // what `staged_bytes_are_charged_to_the_gauge_and_released` reads.
    let _gauge = crate::memgauge::one_gauge_test_at_a_time();

    let dir = stage_dir("coalesce-one-write");
    let art = vec![7u8; 4096];
    let n = 16u64;

    let w = FileWriter::create(&dir.join("on.bin"), n * art.len() as u64)
        .unwrap()
        .coalescing(true);
    let _busy = w.hold_busy();
    for i in 0..n {
        w.write_article_at(i * art.len() as u64, &art).unwrap();
    }
    w.sync().unwrap();
    let on = w.writes();

    let c = FileWriter::create(&dir.join("off.bin"), n * art.len() as u64)
        .unwrap()
        .coalescing(false);
    let _busyc = c.hold_busy();
    for i in 0..n {
        c.write_article_at(i * art.len() as u64, &art).unwrap();
    }
    c.sync().unwrap();
    let off = c.writes();

    assert_eq!(off, n, "the control still issues one write per article");
    assert_eq!(
        on, 1,
        "sixteen contiguous articles inside one window are one write"
    );
    assert_eq!(
        std::fs::read(dir.join("on.bin")).unwrap(),
        std::fs::read(dir.join("off.bin")).unwrap(),
        "coalescing may change WHEN bytes land, never WHICH"
    );
}

/// Out-of-order arrival is the NORMAL case across sixteen connections,
/// and the window's answer to it is a second run rather than a write -
/// the whole difference between this design and the single-run one that
/// measured as coalescing nothing. Whatever it holds still lands, in the
/// right places.
#[test]
fn a_gap_opens_a_second_run_rather_than_forcing_a_write() {
    // The window's charge is a PROCESS gauge, and `cargo test --lib`
    // runs this whole crate in one process (CONTRIBUTING.md's one-process
    // oracle): every FileWriter-level staging test takes this guard so
    // no two of them can have runs open at the same instant, which is
    // what `staged_bytes_are_charged_to_the_gauge_and_released` reads.
    let _gauge = crate::memgauge::one_gauge_test_at_a_time();

    let dir = stage_dir("coalesce-gap");
    // Declared larger than what is written, so the completion rule (an
    // article that finishes the file flushes at once) stays out of it.
    let w = FileWriter::create(&dir.join("gap.bin"), 1 << 20)
        .unwrap()
        .coalescing(true);
    let _busy = w.hold_busy();
    w.write_article_at(0, b"aaaa").unwrap();
    // Not the run's next byte: a SECOND run opens beside the first.
    w.write_article_at(8, b"cccc").unwrap();
    assert_eq!(w.writes(), 0, "a gap costs a run, not a write");
    // And the article that fills it makes the three one run, so the
    // whole span is a single write when it goes out.
    w.write_article_at(4, b"bbbb").unwrap();
    w.sync().unwrap();
    assert_eq!(
        w.writes(),
        1,
        "twelve bytes delivered out of order by three articles, one write"
    );
    let mut got = [0u8; 12];
    w.read_at(&mut got, 0).unwrap();
    assert_eq!(&got, b"aaaabbbbcccc");
}

/// The rule every reader in the tree depends on: a STAGED byte is not a
/// covered byte. Publishing coverage early would tell the live verifier,
/// the streaming frontier and §296's early publish that a hole is
/// payload - which is the one failure mode this design must not have.
#[test]
fn a_staged_span_is_never_published_as_covered() {
    // The window's charge is a PROCESS gauge, and `cargo test --lib`
    // runs this whole crate in one process (CONTRIBUTING.md's one-process
    // oracle): every FileWriter-level staging test takes this guard so
    // no two of them can have runs open at the same instant, which is
    // what `staged_bytes_are_charged_to_the_gauge_and_released` reads.
    let _gauge = crate::memgauge::one_gauge_test_at_a_time();

    let dir = stage_dir("coalesce-cover");
    let w = FileWriter::create(&dir.join("cov.bin"), 8)
        .unwrap()
        .coalescing(true);
    let _busy = w.hold_busy();
    w.write_article_at(0, b"abcd").unwrap();
    assert_eq!(
        w.written(),
        0,
        "nothing has been written through the handle yet"
    );
    // `covered` flushes an OVERLAPPING run rather than answering false
    // about bytes it is holding, so ask about a range that does not
    // touch it.
    assert!(!w.covered(4, 4), "the untouched half is still a hole");
    // And the answer for the staged range itself is true only because
    // asking WROTE it.
    assert!(w.covered(0, 4));
    assert_eq!(w.written(), 4, "asking about the range wrote the run out");
}

/// Every door that hands back BYTES flushes first: the writer's own
/// pread, and the raw descriptor `open_read` gives a live reader (which
/// reads the inode, so nothing downstream could flush for it).
#[test]
fn every_read_back_door_sees_staged_bytes() {
    // The window's charge is a PROCESS gauge, and `cargo test --lib`
    // runs this whole crate in one process (CONTRIBUTING.md's one-process
    // oracle): every FileWriter-level staging test takes this guard so
    // no two of them can have runs open at the same instant, which is
    // what `staged_bytes_are_charged_to_the_gauge_and_released` reads.
    let _gauge = crate::memgauge::one_gauge_test_at_a_time();

    let dir = stage_dir("coalesce-read");
    let w = FileWriter::create(&dir.join("r.bin"), 8)
        .unwrap()
        .coalescing(true);
    let _busy = w.hold_busy();
    w.write_article_at(0, b"abcdefgh").unwrap();

    let mut got = [0u8; 4];
    w.read_at(&mut got, 2).unwrap();
    assert_eq!(&got, b"cdef", "read_at must not read under a staged run");

    let w2 = FileWriter::create(&dir.join("r2.bin"), 8)
        .unwrap()
        .coalescing(true);
    let _busy2 = w2.hold_busy();
    w2.write_article_at(0, b"12345678").unwrap();
    let (f, _lease) = w2.open_read().unwrap();
    let mut got = [0u8; 8];
    read_exact_at(&f, &mut got, 0).unwrap();
    assert_eq!(
        &got, b"12345678",
        "a live reader's own handle sees them too"
    );
}

/// A run that fails to land at a door with no caller to tell (the flush
/// inside `prefix_hash`, `gate_enter`, `note_repaired`) is KEPT and handed
/// to the next door that has one (sweep 30 Nov 2026, item 28). Before,
/// the run was retired, nothing was left staged, and `sync` answered Ok
/// over it. The failure here is the extraction bomb budget tripping
/// inside the deferred flush, which is exactly the error that must abort
/// the job and was the one being dropped.
#[test]
fn a_deferred_flush_failure_reaches_the_next_close_door() {
    // The window's charge is a PROCESS gauge, and `cargo test --lib`
    // runs this whole crate in one process (CONTRIBUTING.md's one-process
    // oracle): every FileWriter-level staging test takes this guard so
    // no two of them can have runs open at the same instant, which is
    // what `staged_bytes_are_charged_to_the_gauge_and_released` reads.
    let _gauge = crate::memgauge::one_gauge_test_at_a_time();

    let dir = stage_dir("coalesce-deferred-err");
    let budget = std::sync::Arc::new(WriteBudget::new(2));
    // Declared larger than what is written so the completion rule stays
    // out of it, and held busy so the last-one-out flush does too: the
    // run is still open when `prefix_hash` is asked.
    let w = FileWriter::create(&dir.join("bomb.bin"), 1 << 20)
        .unwrap()
        .coalescing(true)
        .with_budget(budget)
        .with_prefix_hash();
    let busy = w.hold_busy();
    w.write_article_at(0, b"abcd")
        .expect("staged, so nothing is charged yet");
    assert_eq!(w.staged_bytes(), 4, "the run is open");
    // The door with no caller to tell: its flush trips the budget.
    let _ = w.prefix_hash();
    assert_eq!(w.staged_bytes(), 0, "the failed run was retired");
    drop(busy);
    let err = w
        .sync()
        .expect_err("the failed run must reach the next close door");
    assert_eq!(
        err.kind(),
        io::ErrorKind::StorageFull,
        "the kept error is the budget's own: {err}"
    );
    // Handed out ONCE: the door that reported it has consumed it.
    w.sync()
        .expect("a kept error is reported once, not forever");
}

/// The kept error is STICKY across the read doors (review of sweep 30
/// Nov 2026 item 28). A `/stream` or preview probe opens the in-progress
/// file as `open_read().ok()?`, so a read door that handed the kept
/// error out and cleared it would lose it before the job's own close
/// door looked. The read doors fail, and the close door still reports.
#[test]
fn a_deferred_flush_failure_survives_a_read_door_that_drops_it() {
    let _gauge = crate::memgauge::one_gauge_test_at_a_time();

    let dir = stage_dir("coalesce-deferred-sticky");
    let budget = std::sync::Arc::new(WriteBudget::new(2));
    let w = FileWriter::create(&dir.join("bomb.bin"), 1 << 20)
        .unwrap()
        .coalescing(true)
        .with_budget(budget)
        .with_prefix_hash();
    let busy = w.hold_busy();
    w.write_article_at(0, b"abcd")
        .expect("staged, so nothing is charged yet");
    let _ = w.prefix_hash();
    assert_eq!(w.staged_bytes(), 0, "the failed run was retired");
    // The probe's shape: the read door's answer is thrown away.
    let probe = w.try_open_read();
    assert!(probe.is_err(), "a read door over a lost run fails too");
    let _ = probe.ok();
    drop(busy);
    let err = w
        .sync()
        .expect_err("a read door must not consume the kept error");
    assert_eq!(
        err.kind(),
        io::ErrorKind::StorageFull,
        "the close door gets the budget's own error: {err}"
    );
    w.sync()
        .expect("the close door that reported it has consumed it");
}

/// A writer that is simply DROPPED - a slot torn down on an error path -
/// still lands its run; a writer that was ABANDONED throws it away,
/// because the file it belongs to has been unlinked.
///
/// Both files are declared far larger than what is written, so the
/// COMPLETION rule (an article that finishes the file writes at once)
/// stays out of it and the close doors are what is being tested.
#[test]
fn drop_lands_the_run_and_abandon_close_throws_it_away() {
    // The window's charge is a PROCESS gauge, and `cargo test --lib`
    // runs this whole crate in one process (CONTRIBUTING.md's one-process
    // oracle): every FileWriter-level staging test takes this guard so
    // no two of them can have runs open at the same instant, which is
    // what `staged_bytes_are_charged_to_the_gauge_and_released` reads.
    let _gauge = crate::memgauge::one_gauge_test_at_a_time();

    let dir = stage_dir("coalesce-drop");
    let kept = dir.join("kept.bin");
    {
        let w = FileWriter::create(&kept, 1 << 20).unwrap().coalescing(true);
        let busy = w.hold_busy();
        w.write_article_at(0, b"keep").unwrap();
        // The guard releases without flushing, so the run is still open
        // when the writer goes out of scope - which is the whole point.
        drop(busy);
    }
    assert_eq!(
        std::fs::read(&kept).unwrap()[..4],
        b"keep"[..],
        "the belt behind every close door"
    );

    let gone = dir.join("gone.bin");
    let w = FileWriter::create(&gone, 1 << 20).unwrap().coalescing(true);
    let busy = w.hold_busy();
    w.write_article_at(0, b"gone").unwrap();
    drop(busy);
    let path = w.abandon_close();
    assert_eq!(path, gone);
    assert_eq!(
        w.writes(),
        0,
        "an unlinked file's run is the one run this module discards"
    );
    // NP-10: a discarded run is never written, so its articles' gate
    // entries are struck here or they leak.
    assert!(
        w.article_gate.lock_ok().inflight.is_empty(),
        "discarding a run strikes its articles' in-flight entries"
    );
}

/// The per-run cap is what closes a run, an article at least as big as
/// a whole run never enters the window at all (coalescing it would buy a
/// copy and no call), and a gap FILLED LATE makes two runs one write -
/// the property the single-run first cut lacked and the ladder measured
/// as coalescing nothing at all.
#[test]
fn the_window_merges_across_a_late_gap_and_is_bounded() {
    use super::stage::WriteStage;
    // Staging MINTS run buffers from the process-global `RUN_POOL`, and
    // `a_run_of_runs_costs_one_allocation_and_no_realloc` asserts an
    // exact equality over that pool's `mints` counter. `cargo test` runs
    // this crate in ONE process with a thread per test, so a staging test
    // that skips this guard races that assertion from another thread -
    // measured at 6 failures in 200 rounds of `disk::tests::` alone,
    // and far likelier in the full-crate run the `unit-one-process` job
    // makes on every push. The guard costs nothing here: these tests
    // assert over their own `WriteStage`, not over a gauge.
    let _g = crate::memgauge::one_gauge_test_at_a_time();
    let (cap, run) = (4096, 1024);
    let mut st = WriteStage::default();
    // The shipped window arms only once a file has proved it is fed fast
    // enough for a run to fill; a test driving `offer` directly says so.
    st.arm_for_test();

    // Two runs opened out of order by two connections, with a hole
    // between them - the shape sixteen connections actually produce.
    let (out, held) = st.offer(
        0,
        &[1u8; 200],
        super::stage::Caps {
            file: cap,
            run,
            max_article: run,
            age: std::time::Duration::ZERO,
        },
    );
    assert!(out.is_empty() && held);
    let (out, held) = st.offer(
        400,
        &[3u8; 200],
        super::stage::Caps {
            file: cap,
            run,
            max_article: run,
            age: std::time::Duration::ZERO,
        },
    );
    assert!(out.is_empty() && held);
    assert_eq!(st.spans(), vec![(0, 200), (400, 600)]);

    // The article that fills the hole joins them into ONE run.
    let (out, held) = st.offer(
        200,
        &[2u8; 200],
        super::stage::Caps {
            file: cap,
            run,
            max_article: run,
            age: std::time::Duration::ZERO,
        },
    );
    assert!(out.is_empty() && held);
    assert_eq!(
        st.spans(),
        vec![(0, 600)],
        "a gap filled late is what makes two writes into one"
    );

    // Growing past the per-run cap closes it.
    let (out, held) = st.offer(
        600,
        &[4u8; 500],
        super::stage::Caps {
            file: cap,
            run,
            max_article: run,
            age: std::time::Duration::ZERO,
        },
    );
    assert!(held);
    assert_eq!(out.len(), 1);
    assert_eq!((out[0].start, out[0].end()), (0, 1100));
    assert!(st.spans().is_empty());

    // An article at least as big as a run is never staged.
    let (out, held) = st.offer(
        2000,
        &[5u8; 1024],
        super::stage::Caps {
            file: cap,
            run,
            max_article: run,
            age: std::time::Duration::ZERO,
        },
    );
    assert!(!held && out.is_empty());
}

/// **THE RUN-BUFFER POOL, STATED AS THE TWO NUMBERS IT WAS BUILT FOR.**
/// Sixteen consecutive runs cost ONE allocation between them, and not one
/// of them reallocates.
///
/// Both halves are what
/// `research/SMALL-ARTICLE-MEMCPY-2026-09-16.md` section 6a asked for. A
/// run used to open at `run_cap.min(data.len() * 4)`, so a 128 KB article
/// opened a 512 KiB run, grew past it and copied half of every run's
/// bytes a second time - 2.03% of a small-article download's on-CPU
/// samples, 28% of the window's mem-op cycles on the x86 rig - and every
/// run was also a fresh `malloc` and `free` of about a megabyte, whose
/// first touch is a page fault (minor faults moved 87% when the window
/// was switched off entirely).
///
/// `mints` is the allocation half and it is the counter that has to be
/// read for it: [`stage::pool_owned`] is a NET figure and reads the same
/// whether a run reused a buffer or minted one and freed the last.
/// `owned` is the realloc half - a run that grows past its buffer calls
/// `RunPool::regrew`, so a reverted reserve shows up here as growth with
/// the run count and not as a single buffer.
#[test]
fn a_run_of_runs_costs_one_allocation_and_no_realloc() {
    use super::stage::WriteStage;
    // The pool and both counters are PROCESS-wide and `cargo test --lib`
    // runs this crate in one process - the same guard, for the same
    // reason, as every staging test above.
    let _g = crate::memgauge::one_gauge_test_at_a_time();
    let (cap, run_cap, art) = (4 << 20, 1 << 20, 128 << 10);
    let caps = super::stage::Caps {
        file: cap,
        run: run_cap,
        max_article: 256 << 10,
        age: std::time::Duration::ZERO,
    };
    let mut st = WriteStage::default();
    st.arm_for_test();
    let data = vec![3u8; art];

    // Warm the free list, so the counters below are read against a pool
    // that is in its steady state rather than its first moment.
    let mut off = 0u64;
    for _ in 0..(run_cap / art) {
        let (out, held) = st.offer(off, &data, caps);
        assert!(held);
        off += art as u64;
        drop(out);
    }

    let (mints, owned) = (super::stage::pool_mints(), super::stage::pool_owned());
    let runs = 16u64;
    let mut taken = 0u64;
    for _ in 0..(runs * (run_cap / art) as u64) {
        let (out, held) = st.offer(off, &data, caps);
        assert!(held, "a 128 KB article is inside the staging bound");
        off += art as u64;
        taken += out.len() as u64;
        // Dropping a `StagedRun` is what a written run does, and it is
        // what hands the buffer back.
        drop(out);
    }
    assert_eq!(taken, runs, "the run cap is what closes a run");
    assert_eq!(
        super::stage::pool_mints(),
        mints,
        "{runs} runs in a row must reuse the buffer, not allocate one each"
    );
    assert_eq!(
        super::stage::pool_owned(),
        owned,
        "and none of them may grow past the buffer it was minted at"
    );
}

/// The accounting decision, executed: `WriteStage` charges the STAGED
/// BYTES and `WriteStageReserve` charges the run buffer's slack, so
/// **the two together are exactly the capacity the pool owns** and
/// neither is a lie.
///
/// This is the half `research/SMALL-ARTICLE-MEMCPY-2026-09-16.md`
/// section 6a warned about. Reserving a run's full size at the open -
/// the naive form of the fix - would have left the gauge reading
/// `data.len()` while up to four times that was resident, which is
/// precisely the unattributed remainder the gauges exist to prevent.
///
/// The sum is asserted ABSOLUTELY and the staged half as a delta, which
/// is the other way round from most gauge tests here and is deliberate:
/// the free list PERSISTS between tests in a `cargo test --lib` process,
/// so a run that reuses a buffer moves no capacity at all and a delta on
/// the slack alone reads as a NEGATIVE number. The identity is immune to
/// that by construction, and it is also the stronger statement.
#[test]
fn the_reserve_gauge_carries_the_run_buffers_unused_capacity() {
    use super::stage::WriteStage;
    use crate::memgauge::{Sub, cur};
    let _g = crate::memgauge::one_gauge_test_at_a_time();
    let caps = super::stage::Caps {
        file: 4 << 20,
        run: 1 << 20,
        max_article: 256 << 10,
        age: std::time::Duration::ZERO,
    };
    let art = 128usize << 10;
    let accounted = || cur(Sub::WriteStage) + cur(Sub::WriteStageReserve);

    let staged0 = cur(Sub::WriteStage);
    assert_eq!(
        accounted(),
        super::stage::pool_owned(),
        "staged + slack is the pool's capacity, before anything is staged"
    );

    let mut st = WriteStage::default();
    st.arm_for_test();
    let (out, held) = st.offer(0, &vec![7u8; art], caps);
    assert!(held && out.is_empty());
    assert_eq!(
        cur(Sub::WriteStage) - staged0,
        art as u64,
        "the staged bytes are the window's charge, and its caps bound THEM"
    );
    assert_eq!(
        accounted(),
        super::stage::pool_owned(),
        "and the rest of the buffer is resident too, so it is reported"
    );

    // A window dropped with a run open returns both halves: the bytes are
    // lost (the caller's business), the BUFFER is not.
    drop(st);
    assert_eq!(
        cur(Sub::WriteStage),
        staged0,
        "the charge follows the bytes"
    );
    assert_eq!(
        accounted(),
        super::stage::pool_owned(),
        "a returned buffer is all slack, and still the pool's"
    );
}

/// At the pool's ceiling the window declines to open a run, which is the
/// same answer the three bounds above it give and is never a failure -
/// the article takes the positioned write it would have taken anyway.
///
/// Driven by asking for a run larger than the pool's whole budget rather
/// than by an environment variable, because [`stage::run_pool_cap`] is
/// latched on first use like every other knob here and a test cannot move
/// it without deciding the value for every test that runs after it.
#[test]
fn a_run_the_pool_cannot_afford_is_simply_not_staged() {
    use super::stage::WriteStage;
    let _g = crate::memgauge::one_gauge_test_at_a_time();
    let huge = super::stage::run_pool_cap() as usize + (1 << 20);
    let caps = super::stage::Caps {
        file: usize::MAX,
        run: huge,
        max_article: huge,
        age: std::time::Duration::ZERO,
    };
    let mut st = WriteStage::default();
    st.arm_for_test();
    let before = super::stage::pool_owned();
    let (out, held) = st.offer(0, &[1u8; 4096], caps);
    assert!(
        !held && out.is_empty(),
        "no buffer, no run - and the caller writes the article itself"
    );
    assert_eq!(
        super::stage::pool_owned(),
        before,
        "a refused mint must not charge the pool for what it did not allocate"
    );
    assert!(st.spans().is_empty());
}

/// The window is a memory budget item, so it is charged and released
/// like one - `mem_floor` must not grow an unattributed term the moment
/// this lands (round 14's whole lane).
#[test]
fn staged_bytes_are_charged_to_the_gauge_and_released() {
    // Same guard every staging test above takes, for the reason given
    // there: this one reads the gauge ABSOLUTELY.
    let _g = crate::memgauge::one_gauge_test_at_a_time();
    let dir = stage_dir("coalesce-gauge");
    // Declared LARGER than what is written: an article that completes
    // the file is flushed at once by the completion rule, and this test
    // is about the run that is still open.
    let w = FileWriter::create(&dir.join("g.bin"), 8192)
        .unwrap()
        .coalescing(true);
    let _busy = w.hold_busy();
    let before = crate::memgauge::cur(crate::memgauge::Sub::WriteStage);
    w.write_article_at(0, &[9u8; 4096]).unwrap();
    assert_eq!(w.staged_bytes(), 4096, "the run is open and holding");
    // A DELTA, never the absolute gauge: this is a process counter and
    // `cargo test --lib` runs the whole crate in one process, so a
    // test that reads it absolutely is reading every other test's
    // charges too - which is exactly how this one flaked there while
    // passing under nextest, where each test owns a process.
    assert_eq!(
        crate::memgauge::cur(crate::memgauge::Sub::WriteStage) - before,
        4096,
        "an open run is held memory and says so"
    );
    w.sync().unwrap();
    assert_eq!(w.staged_bytes(), 0);
    assert_eq!(
        crate::memgauge::cur(crate::memgauge::Sub::WriteStage),
        before,
        "and the charge follows the bytes out"
    );
}

/// The window, driven the way sixteen connections drive it: a file's
/// articles offered in a SHUFFLED order, with the runs written out
/// wherever the window says so, reassembled at the end. Every byte must
/// come back exactly once and at its own offset.
///
/// Broad coverage of the window under disorder. It is NOT what pins the
/// index bug below - measured: with that bug restored, all six shuffles
/// still pass, because the ordering it needs does not arise here.
#[test]
fn the_window_reassembles_every_byte_under_shuffled_arrival() {
    use super::stage::WriteStage;
    // Every staging test takes this guard, gauge or no gauge: offering
    // bytes mints from the process-global `RUN_POOL`, which
    // `a_run_of_runs_costs_one_allocation_and_no_realloc` asserts an
    // exact count over from another thread of the same process.
    let _g = crate::memgauge::one_gauge_test_at_a_time();
    let (cap, run_cap) = (64 * 1024, 8 * 1024);
    let art = 1500usize;
    let n = 400usize;
    // A cheap deterministic shuffle: a stride coprime with `n` visits
    // every article exactly once in an order that is nothing like
    // ascending, and a different stride per round is a different order.
    for stride in [7usize, 13, 31, 97, 173, 199] {
        let mut st = WriteStage::default();
        // The shipped window arms only once a file has proved it is fed
        // fast enough for a run to fill; a test driving `offer` directly
        // says so.
        st.arm_for_test();
        let mut disk = vec![0u8; n * art];
        let wrote = |disk: &mut Vec<u8>, r: &super::stage::StagedRun| {
            let at = r.start as usize;
            disk[at..at + r.buf.len()].copy_from_slice(&r.buf);
        };
        for k in 0..n {
            let i = (k * stride) % n;
            let data = vec![(i % 251) as u8; art];
            let (runs, held) = st.offer(
                (i * art) as u64,
                &data,
                super::stage::Caps {
                    file: cap,
                    run: run_cap,
                    max_article: run_cap,
                    age: std::time::Duration::ZERO,
                },
            );
            for r in &runs {
                wrote(&mut disk, r);
            }
            if !held {
                // The caller's own write, exactly as `write_article_at`
                // issues it when the window has no room.
                let at = i * art;
                disk[at..at + art].copy_from_slice(&data);
            }
        }
        for r in &st.take_all() {
            wrote(&mut disk, r);
        }
        for i in 0..n {
            assert_eq!(
                disk[i * art..(i + 1) * art],
                vec![(i % 251) as u8; art][..],
                "stride {stride}: article {i} did not come back at its own offset"
            );
        }
    }
}

/// The merge that shifts the Vec UNDER the index doing the merging.
///
/// A run is joined to the one that continues it by `Vec::remove`, which
/// shifts every LATER index down by one - so when the removed run sat
/// BEFORE the growing one, the growing one's index is now stale. The
/// first multi-run cut shadowed that index instead of correcting it,
/// took the wrong run out, and off the end of the Vec panicked the
/// decode worker holding the window. What that looks like from outside
/// is not a crash: it is a pool that wedges with articles outstanding
/// and reports "0 decode/write errors" while the wire sits idle -
/// measured on the round 23 ladder as 166.9 s blocked on the write side
/// and two files left incomplete.
///
/// The ordering it needs is specific, which is why the shuffled test
/// above does not find it: a run must be opened AHEAD of another, the
/// earlier run opened second, and the article between them must then
/// close the gap from below.
#[test]
fn a_merge_that_removes_an_earlier_run_keeps_the_growing_one() {
    use super::stage::WriteStage;
    // Every staging test takes this guard, gauge or no gauge: offering
    // bytes mints from the process-global `RUN_POOL`, which
    // `a_run_of_runs_costs_one_allocation_and_no_realloc` asserts an
    // exact count over from another thread of the same process.
    let _g = crate::memgauge::one_gauge_test_at_a_time();
    let (cap, run_cap) = (64 * 1024, 8 * 1024);
    let mut st = WriteStage::default();
    // The shipped window arms only once a file has proved it is fed fast
    // enough for a run to fill; a test driving `offer` directly says so.
    st.arm_for_test();
    // Index 0: the run AHEAD.
    let (out, held) = st.offer(
        300,
        &[3u8; 100],
        super::stage::Caps {
            file: cap,
            run: run_cap,
            max_article: run_cap,
            age: std::time::Duration::ZERO,
        },
    );
    assert!(out.is_empty() && held);
    // Index 1: the run BEHIND it, opened second.
    let (out, held) = st.offer(
        100,
        &[1u8; 100],
        super::stage::Caps {
            file: cap,
            run: run_cap,
            max_article: run_cap,
            age: std::time::Duration::ZERO,
        },
    );
    assert!(out.is_empty() && held);
    // Extends index 1 up to 300, so the run at index 0 is what
    // continues it - the `j < i` case.
    let (out, held) = st.offer(
        200,
        &[2u8; 100],
        super::stage::Caps {
            file: cap,
            run: run_cap,
            max_article: run_cap,
            age: std::time::Duration::ZERO,
        },
    );
    assert!(out.is_empty() && held);
    assert_eq!(
        st.spans(),
        vec![(100, 400)],
        "three articles delivered back-to-front are one run, and one write"
    );
    let runs = st.take_all();
    assert_eq!(runs.len(), 1);
    assert_eq!((runs[0].start, runs[0].end()), (100, 400));
    assert_eq!(&runs[0].buf[..100], &[1u8; 100]);
    assert_eq!(&runs[0].buf[100..200], &[2u8; 100]);
    assert_eq!(&runs[0].buf[200..], &[3u8; 100]);
}

/// THE POSTCONDITION, stated at the writer where the three `extract/`
/// tests reach it: with the window ON and no feeding signal raised, an
/// article delivered and then read back BY PATH is there.
///
/// This is the property round 41 built `articles_in_flight` for and the
/// one round 44's feeding signal had to preserve rather than trade
/// away. It preserves it by CONSTRUCTION and not by argument: the signal
/// is an `Arc<AtomicBool>` a caller has to hand the writer, so a caller
/// that never mentions it - every library user, every test, and the
/// three `extract/` tests that write one article and `std::fs::read` the
/// output - keeps exactly the rule it had, and this test is that
/// sentence executed.
#[test]
fn an_unfed_writer_still_answers_a_by_path_read_after_one_article() {
    let _gauge = crate::memgauge::one_gauge_test_at_a_time();
    let dir = stage_dir("unfed-postcondition");
    let art = vec![3u8; 4096];
    let p = dir.join("one.bin");
    let w = FileWriter::create(&p, 1 << 20).unwrap().coalescing(true);
    w.write_article_at(0, &art).unwrap();
    assert_eq!(
        w.staged_bytes(),
        0,
        "no signal was raised, so the article that left the file idle wrote the run"
    );
    assert_eq!(
        std::fs::read(&p).unwrap()[..art.len()],
        art[..],
        "the bytes are readable by path the instant write_article_at returns"
    );
}

/// THE SIGNAL, and the size of what it recovers. Round 41 measured the
/// gap: `articles_in_flight` is an INFERENCE, and a fast decoder drives
/// it to zero between arrivals, so a file that is being fed hard looks
/// idle between every pair of articles and the run goes out for nothing.
///
/// Both arms run here in one process over the same articles, delivered
/// one at a time exactly as a decode thread delivers them - no
/// `hold_busy`, because pinning a virtual article in flight is precisely
/// the thing the signal replaces.
#[test]
fn the_feeding_signal_holds_a_run_across_the_idle_the_counter_infers() {
    let _gauge = crate::memgauge::one_gauge_test_at_a_time();
    let dir = stage_dir("feeding-signal");
    let art = vec![9u8; 4096];
    let n = 16u64;
    let size = n * art.len() as u64;

    // FED: the engine's promise is up, so a gap in the in-flight count
    // is not evidence of anything and the run survives it.
    let (w, sig) = FileWriter::create(&dir.join("fed.bin"), size)
        .unwrap()
        .coalescing(true)
        .fed();
    for i in 0..n {
        w.write_article_at(i * art.len() as u64, &art).unwrap();
    }
    let fed = w.writes();

    // UNFED: the same articles, the same window, the rule round 41
    // shipped - and this is the number that made it not worth turning on.
    let c = FileWriter::create(&dir.join("unfed.bin"), size)
        .unwrap()
        .coalescing(true);
    for i in 0..n {
        c.write_article_at(i * art.len() as u64, &art).unwrap();
    }
    let unfed = c.writes();

    assert_eq!(
        unfed, n,
        "without the signal every article leaves an idle file behind it and writes"
    );
    assert!(
        fed < unfed,
        "the signal is the whole lever: {fed} writes fed against {unfed} unfed"
    );

    // Whatever it held still lands, and lands the same. The fed writer's
    // last article completes the file, so the completion rule has
    // already written it - `sync` is the belt, not the mechanism.
    sig.store(false, std::sync::atomic::Ordering::Relaxed);
    w.sync().unwrap();
    c.sync().unwrap();
    assert_eq!(
        std::fs::read(dir.join("fed.bin")).unwrap(),
        std::fs::read(dir.join("unfed.bin")).unwrap(),
        "the signal may change WHEN bytes land, never WHICH"
    );
}

/// A FED file whose last article has arrived is written AT ONCE, without
/// waiting for anyone to lower the signal. That is the completion rule
/// (`covered + staged >= size`), and it is what makes the signal safe
/// for every by-path reader that matters: settle's read-back, the native
/// repair's PAR2 scan, the unpack step and §296's early publish all read
/// FINISHED files, and a finished file is never holding bytes.
#[test]
fn a_fed_file_that_completes_is_written_without_lowering_the_signal() {
    let _gauge = crate::memgauge::one_gauge_test_at_a_time();
    let dir = stage_dir("fed-completion");
    let art = vec![5u8; 4096];
    let n = 8u64;
    let size = n * art.len() as u64;
    let p = dir.join("done.bin");
    let (w, _sig) = FileWriter::create(&p, size).unwrap().coalescing(true).fed();
    for i in 0..n {
        w.write_article_at(i * art.len() as u64, &art).unwrap();
    }
    assert_eq!(
        w.staged_bytes(),
        0,
        "the article that completed the file wrote the rest of it"
    );
    assert_eq!(
        std::fs::read(&p).unwrap().len() as u64,
        size,
        "and a by-path reader sees the whole file with the signal still raised"
    );
}

/// The doors do not care about the signal. A FED writer still writes its
/// runs out before answering a read, promising durability, or being torn
/// down - which is the rule `stage`'s header states and the signal must
/// not weaken.
#[test]
fn every_door_still_flushes_a_fed_writer() {
    let _gauge = crate::memgauge::one_gauge_test_at_a_time();
    let dir = stage_dir("fed-doors");
    let art = vec![6u8; 4096];
    // A file DECLARED far larger than what arrives, so the completion
    // rule cannot be what does the flushing here.
    let big = 1 << 20;

    let (w, _s1) = FileWriter::create(&dir.join("read.bin"), big)
        .unwrap()
        .coalescing(true)
        .fed();
    w.write_article_at(0, &art).unwrap();
    assert!(w.staged_bytes() > 0, "the signal is holding the run");
    let mut got = vec![0u8; art.len()];
    w.read_at(&mut got, 0).unwrap();
    assert_eq!(got, art, "read_at answers with the staged bytes");
    assert_eq!(w.staged_bytes(), 0, "and it answered by writing them");

    let (w2, _s2) = FileWriter::create(&dir.join("path.bin"), big)
        .unwrap()
        .coalescing(true)
        .fed();
    w2.write_article_at(0, &art).unwrap();
    assert!(w2.staged_bytes() > 0);
    w2.flush_staged().unwrap();
    assert_eq!(
        std::fs::read(dir.join("path.bin")).unwrap()[..art.len()],
        art[..],
        "flush_staged is the door the engine opens for every by-path reader"
    );

    // `sync_plain` is a durability door too: the extractor's finish runs
    // it over every output and then ONE `sync_barrier` through the last
    // live handle, so a run it left staged was never fsynced and reached
    // disk only at `Drop`, after the barrier, with its error swallowed
    // (Gemini 14 Oct 2026 sweep M4).
    let plain = dir.join("plain.bin");
    let (w4, _s4) = FileWriter::create(&plain, big)
        .unwrap()
        .coalescing(true)
        .fed();
    w4.write_article_at(0, &art).unwrap();
    assert!(w4.staged_bytes() > 0);
    assert!(w4.sync_plain().unwrap(), "a live writer answers true");
    assert_eq!(w4.staged_bytes(), 0, "sync_plain wrote the run first");
    assert_eq!(
        std::fs::read(&plain).unwrap()[..art.len()],
        art[..],
        "and the bytes it promised durable are on disk before the drop"
    );

    let dropped = dir.join("drop.bin");
    {
        let (w3, _s3) = FileWriter::create(&dropped, big)
            .unwrap()
            .coalescing(true)
            .fed();
        w3.write_article_at(0, &art).unwrap();
        assert!(w3.staged_bytes() > 0);
    }
    assert_eq!(
        std::fs::read(&dropped).unwrap()[..art.len()],
        art[..],
        "a fed writer that is simply dropped still writes what it held"
    );
}

/// THE AGE BOUND, and the invariant it is there for. The journal states
/// that "a kill loses at most `BATCH_AGE` of placements, refetched on
/// resume, never corrupting anything". A placement record is queued when
/// the article completes; if the article's BYTES were still in a run
/// when the record landed, a kill leaves a landed record naming bytes
/// that are not on disk and a resume replays a hole as payload.
///
/// `stage::STAGE_MAX_AGE_DEFAULT` is that same `BATCH_AGE`, so a run
/// cannot outlive the record for it. Checked on ARRIVAL at the file
/// rather than by a timer thread, because a file that stops receiving
/// articles is already covered by the completion rule, by every door, by
/// `flush_staged` and by `Drop`.
#[test]
fn a_run_older_than_the_age_bound_is_written_on_the_next_arrival() {
    let _gauge = crate::memgauge::one_gauge_test_at_a_time();
    let dir = stage_dir("stage-age");
    let art = vec![4u8; 4096];
    let p = dir.join("aged.bin");
    let (w, _sig) = FileWriter::create(&p, 1 << 20)
        .unwrap()
        .coalescing(true)
        .fed()
        .0
        .staging_age(std::time::Duration::from_millis(15))
        .fed();
    w.write_article_at(0, &art).unwrap();
    assert!(w.staged_bytes() > 0, "the signal is holding the run");
    std::thread::sleep(std::time::Duration::from_millis(35));
    // A SECOND, DISJOINT article: it cannot extend the first run, so
    // nothing but the age rule can be what writes it out.
    w.write_article_at(1 << 16, &art).unwrap();
    assert_eq!(
        std::fs::read(&p).unwrap()[..art.len()],
        art[..],
        "the expired run went to disk when the next article arrived"
    );
}

/// THE §217 RESUME MARK SURVIVES THE WINDOW, and the two things that
/// make it survive are both round 44's.
///
/// `PrefixHash` advances only on a write landing exactly at its hashed
/// end and FREEZES on one landing ahead of it. That puts a coalescing
/// window on a collision course with it twice over: a run's bytes are
/// not on disk when the mark is read, and a flush that wrote a file's
/// open runs oldest-first would hand the hash a hole and stop it at the
/// first run out of sequence. Round 41 could not see either - with the
/// window's default at 0 there was never a run to flush - and turning it
/// on in round 44 took
/// `e2e_chaseresume::a_forfeited_7z_chase_resumes_its_member_on_disk`
/// red with "the 7z arm wrote no ledger, so the member re-extracted from
/// byte zero".
///
/// So [`FileWriter::prefix_hash`] is a DOOR like every other one on this
/// writer - it reads a property OF the bytes, so it writes them out
/// first - and [`stage::WriteStage::take_all`] takes its runs in
/// ASCENDING OFFSET order, which is the order the hash can advance over.
/// The arrival order here is IN ORDER, which is exactly the shape §217's
/// mark is for: the chase's member sinks decode sequentially, and a
/// sequential writer is the only one whose hash ever advances at all
/// (an out-of-order arrival freezes it with or without the window, which
/// is the pre-existing rule and not something this round moved).
#[test]
fn the_resume_mark_survives_bytes_held_in_the_window() {
    let _gauge = crate::memgauge::one_gauge_test_at_a_time();
    let dir = stage_dir("hash-through-window");
    let art = vec![2u8; 4096];
    let n = 8usize;
    let size = (n * art.len()) as u64;
    let p = dir.join("hashed.bin");
    // DECLARED far larger than what arrives, so the writer's completion
    // rule cannot be what flushes the run - a forfeit takes its mark
    // over a PARTIAL member by definition, and that is the only case in
    // which the mark is worth anything.
    let (w, _sig) = FileWriter::create(&p, 1 << 20)
        .unwrap()
        .coalescing(true)
        .with_prefix_hash()
        .fed();
    for i in 0..n {
        w.write_article_at((i * art.len()) as u64, &art).unwrap();
    }
    let (len, _crc) = w
        .prefix_hash()
        .expect("the hash is armed and must not be poisoned by the window");
    assert_eq!(
        len, size,
        "the mark must cover the whole contiguous prefix - a short one is the ledger \
         entry that made a forfeited member re-extract from byte zero"
    );
    assert_eq!(
        std::fs::read(&p).unwrap()[..size as usize],
        art.repeat(n)[..],
        "and reading the mark wrote every byte it describes"
    );
}

/// THE ORDER [`stage::WriteStage::take_all`] TAKES ITS RUNS IN, pinned
/// as an OUTCOME rather than as a Vec comparison: a window holding two
/// DISJOINT runs whose birth order is not their offset order, and the
/// resume mark read over it.
///
/// `PrefixHash` advances only on a write landing exactly at its hashed
/// end and FREEZES on one landing ahead, so the two orders give two
/// different marks over the same bytes on disk:
///
/// - ASCENDING (shipped): the low run lands at the hashed end and
///   advances it; the high run then lands past the hole and freezes it.
///   The mark is the low run - everything genuinely contiguous from
///   byte zero.
/// - BIRTH order: the high run lands FIRST, freezes the hash at zero,
///   and the low run - which is contiguous from byte zero and is the
///   one thing a resume could have trusted - can never be observed.
///   The mark is 0, which `settle_resume_ledger` reads as "nothing
///   about this file can be proven" and answers by DELETING it.
///
/// **This test is the only thing in the tree that separates the two
/// orders, which is why it is here** (17 Sep 2026,
/// `research/WSTAGE-TAKEALL-ORDER-INTEGRATION-2026-09-17.md`). The
/// ordering was measured against the whole e2e suite with the window
/// forced on: 457/457 pass with the sort reverted, and so do the
/// 1,629 tests of this crate's own lib. The reason is structural and
/// not a gap in the fixtures - the only reader of a prefix hash is
/// `extract::resume::settle_resume_ledger`, whose writers are all
/// `ChaseSink`s driven by `io::copy`, so every mark the product
/// actually READS is taken over a file written STRICTLY ASCENDING,
/// where the two orders are the same order. The e2e suite does produce
/// windows of out-of-order runs on prefix-hashed writers (three
/// fixtures do), and not one of them is ever asked for its mark.
///
/// So the sort is insurance against the day a mapped or routed member -
/// which IS written out of order, by articles arriving across
/// connections - becomes resume-eligible. Do not delete it because
/// nothing above the unit level reds: that is the measurement, not a
/// licence.
#[test]
fn a_window_of_disjoint_runs_is_flushed_low_first_so_the_mark_survives() {
    let _gauge = crate::memgauge::one_gauge_test_at_a_time();
    let dir = stage_dir("takeall-offset-order");
    let art = 4096usize;
    let low = vec![7u8; art];
    let high = vec![9u8; art];
    let p = dir.join("outoforder.bin");
    // Declared far larger than what arrives, for the reason the test
    // above gives: a mark is only ever worth anything over a PARTIAL
    // file, and a completion rule that flushed for us would take the
    // experiment away.
    let (w, _sig) = FileWriter::create(&p, 1 << 20)
        .unwrap()
        .coalescing(true)
        .with_prefix_hash()
        .fed();
    // BORN HIGH FIRST. Both spans are far below the 1 MiB run cap and
    // the 4 MiB file cap, so both stay OPEN; the hole at
    // [4096, 8192) is what stops them merging into one run, which
    // would freeze the hash by the `merged` rule instead and prove
    // nothing about order.
    w.write_article_at(2 * art as u64, &high).unwrap();
    w.write_article_at(0, &low).unwrap();
    let (len, crc) = w
        .prefix_hash()
        .expect("the hash is armed and nothing rewrote hashed bytes");
    assert_eq!(
        len, art as u64,
        "the mark must cover the low run: a window flushed in BIRTH order writes the \
         high run first, freezes the hash at zero, and hands the resume ledger a mark \
         of 0 - which deletes the file instead of resuming from it"
    );
    assert_eq!(
        crc,
        crc32fast::hash(&low),
        "and the mark's crc is the low run's"
    );
    // Both runs reached disk either way: the order decides what may be
    // CLAIMED about them, never whether they landed.
    let on_disk = std::fs::read(&p).unwrap();
    assert_eq!(&on_disk[..art], &low[..], "the low run must be on disk");
    assert_eq!(
        &on_disk[2 * art..3 * art],
        &high[..],
        "and so must the high one"
    );
}

/// THE SECOND SITE OF THE SAME ORDER RULE, and the one
/// [`stage::WriteStage::take_all`]'s sort does not reach.
///
/// `take_all` hands its runs out in ascending offset order because
/// `PrefixHash` advances only on a write landing exactly at its hashed
/// end. But `take_all` is not the only producer of a flush batch:
/// `write_article_at` builds one out of `take_expired`, then whatever
/// `offer`'s make-room loop displaced, then - last - the run the
/// incoming article closed. That last run can be the LOWEST in the
/// batch, so the batch is descending however the victims were chosen,
/// and the victim rule (`min_by_key(|r| r.born)`, the run least likely
/// to grow) is not what decides it. `FileWriter::flush_runs` therefore
/// sorts the whole batch, which is the one site every producer passes
/// through.
///
/// The shape below is the cheapest one that builds a descending batch:
/// a high run born first, a low run grown to one article short of the
/// run cap, and then the article that both trips the per-file cap (so
/// the high run is evicted) and closes the low run (so it is appended
/// behind it).
///
/// Against the code as it was before this test, the mark read 0 -
/// which `settle_resume_ledger` reads as "nothing about this file can
/// be proven" and answers by DELETING the partial.
#[test]
fn an_eviction_batch_is_flushed_low_first_so_the_mark_survives() {
    let _gauge = crate::memgauge::one_gauge_test_at_a_time();
    let dir = stage_dir("evict-offset-order");
    let art = 4096usize;
    // The per-file cap IS the run cap at this size (`Caps::sized` clamps
    // the run to the window), so eight articles fill either.
    let cap = 8 * art;
    let p = dir.join("evictorder.bin");
    // Declared far larger than what arrives: the completion rule flushes
    // a file whose covered + staged bytes reach its size, and a flush we
    // did not ask for would take the experiment away.
    let (w, _sig) = FileWriter::create(&p, 1 << 20)
        .unwrap()
        .coalescing(true)
        .staging_cap(cap)
        // THE AGE RULE OUT OF THE EXPERIMENT (zero = unbounded, see
        // `stage::Caps::age`). The shipped bound is 100 ms and this test
        // builds its batch in microseconds, so it is not a slack being
        // widened - it is a second producer of flushed runs
        // (`take_expired`) that would otherwise take the high run out
        // early on a stalled box and grade a batch this test did not
        // build. The structural assertions below would catch that as a
        // failure rather than pass it, which is the wrong kind of red.
        .staging_age(std::time::Duration::ZERO)
        .with_prefix_hash()
        .fed();
    // BORN FIRST, AND HIGH - so it is the make-room loop's victim.
    let high_at = 16 * art as u64;
    let high = vec![9u8; art];
    w.write_article_at(high_at, &high).unwrap();
    // The low run, grown to one article short of the run cap. Each of
    // these extends run L rather than opening a new one, so nothing is
    // displaced and nothing is closed.
    let mut low = Vec::new();
    for i in 0..7 {
        let a = vec![(i + 1) as u8; art];
        w.write_article_at((i * art) as u64, &a).unwrap();
        low.extend_from_slice(&a);
        assert_eq!(
            w.staged_bytes(),
            ((i + 2) * art) as u64,
            "the high run and the low one must both still be OPEN"
        );
    }
    // THE ARTICLE THAT BUILDS THE BATCH. Holding both runs plus this
    // article is over the per-file cap, so the loop evicts the
    // oldest-born run - the HIGH one - and pushes it first; then this
    // article takes the low run to the run cap and it is pushed behind
    // it. Descending, in one batch, with both writes still to come.
    let last = vec![8u8; art];
    w.write_article_at(7 * art as u64, &last).unwrap();
    low.extend_from_slice(&last);
    assert_eq!(
        w.staged_bytes(),
        0,
        "both runs left the window in that one call - if either is still \
         held this test is no longer building the batch it grades"
    );
    let (len, crc) = w
        .prefix_hash()
        .expect("the hash is armed and nothing rewrote hashed bytes");
    assert_eq!(
        len, cap as u64,
        "the mark must cover the low run: a batch written in the order it \
         was DISPLACED writes the high run first, freezes the hash at zero, \
         and hands the resume ledger a mark of 0 - which deletes the file \
         instead of resuming from it"
    );
    assert_eq!(
        crc,
        crc32fast::hash(&low),
        "and the mark's crc is the low run's"
    );
    // Both runs reached disk either way: the order decides what may be
    // CLAIMED about them, never whether they landed.
    let on_disk = std::fs::read(&p).unwrap();
    assert_eq!(&on_disk[..cap], &low[..], "the low run must be on disk");
    assert_eq!(
        &on_disk[high_at as usize..high_at as usize + art],
        &high[..],
        "and so must the high one"
    );
}

/// GH #71: the end-of-job release hands the descriptor back even when
/// the sync that precedes it FAILS - which is the whole difference
/// between [`FileWriter::release`] and [`FileWriter::park`], and the
/// only reason both exist.
///
/// Park's early return on a sync error is correct for park's caller: an
/// external par2 is about to rewrite those bytes, and letting it open a
/// file whose last writes are still in our buffers is worse than
/// declining. At the end of a job there is no such tool and no later
/// write, so the same early return only leaks the descriptor for the
/// life of the writer.
///
/// **The leak is invisible on a local disk and user-visible on NFS**,
/// which is why it took a field report to find: `sync_data` essentially
/// never fails on local storage, and NFS is also the one place where a
/// still-open descriptor changes what `unlink` DOES - it silly-renames
/// the file to `.nfs*` instead of removing it, so a delete-with-files
/// leaves the directory standing with our own handles named inside it.
///
/// The failure is injected rather than waited for: a pipe's write end
/// is a `File` whose sync cannot succeed on either unix target, so this
/// reaches `release`'s error branch deterministically and in-process.
/// The writer keeps its real `path` throughout - only the handle it
/// would sync is unsyncable. The ERROR KIND is deliberately not
/// asserted: macOS answers EBADF from `F_FULLFSYNC` and linux EINVAL
/// from `fdatasync`, and which one arrives is not what this pins.
#[cfg(unix)]
#[test]
fn release_hands_back_the_handle_even_when_the_sync_fails() {
    use std::os::fd::FromRawFd;

    let dir = std::env::temp_dir().join(format!("nzbfast-release-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    // A writer over a real path whose HANDLE is a pipe: everything the
    // writer knows about itself is unchanged, and the sync it does on
    // its way out cannot succeed. The read end rides back with it so the
    // caller can drop both together and neither fd leaks or double-closes.
    let unsyncable = |leaf: &str| -> (FileWriter, File) {
        let w = FileWriter::create(&dir.join(leaf), 4).unwrap();
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `fds` is a two-element array of the exact type
        // `pipe(2)` fills, and the call is checked below before either
        // element is read.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe()");
        // SAFETY: both descriptors are freshly returned by that `pipe`
        // and owned by nothing else, which is what `from_raw_fd`
        // requires. Each is wrapped exactly once, so ownership is
        // unique and the close happens once - the read end when the
        // caller drops it, the write end when `release` clears the cell.
        let (read_end, write_end) =
            unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) };
        *w.file.write_ok() = Some(write_end);
        (w, read_end)
    };

    // The control: an ordinary writer releases cleanly and ends closed.
    let ok = FileWriter::create(&dir.join("payload.bin"), 4).unwrap();
    ok.write_at(0, b"abcd").unwrap();
    ok.release().unwrap();
    assert!(
        ok.file.read_ok().is_none(),
        "a clean release must end with the descriptor handed back"
    );

    // And the arm that matters.
    let (w, _r) = unsyncable("unsyncable.bin");
    w.release()
        .expect_err("a pipe cannot be synced - the injection did not take");
    assert!(
        w.file.read_ok().is_none(),
        "the descriptor is still held after a failed sync: this is the leak \
         GH #71 reported, and the reason release() is not park()"
    );

    // Park is the other contract, pinned here so a future edit that
    // collapses the two has to argue with a test rather than a comment.
    let (p, _r2) = unsyncable("parked.bin");
    p.park().expect_err("same injection, same failure");
    assert!(
        p.file.read_ok().is_some(),
        "park KEEPS the handle when the sync fails - that is its contract, \
         and release exists because it is the wrong one at end of job"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// [`FileWriter::out_name_rel`] memoizes the out_dir-relative CREATION
/// name, and every way of getting a stale or wrong answer out of that
/// memo is checked here rather than assumed - a wrong answer does not
/// fail anything loudly, it silently mis-maps a seek
/// (research/FILEWRITER-RELNAME-CACHE-2026-09-16.md).
///
/// Three arms, each of which fails on a different mis-implementation:
/// caching the BARE name rather than the tree-relative one; ignoring the
/// `root` the question was asked about; and following
/// [`FileWriter::note_renamed`], which the callers of this deliberately
/// do NOT want (they compare against the creation path, and the one
/// that wants the live path asks `current_path`).
#[test]
fn out_name_rel_memo_answers_what_out_name_of_would() {
    let dir = std::env::temp_dir().join(format!("nzbfast-relname-{}", std::process::id()));
    let other = dir.join("elsewhere");
    std::fs::create_dir_all(dir.join("VIDEO_TS")).unwrap();
    std::fs::create_dir_all(&other).unwrap();
    let created = dir.join("VIDEO_TS").join("x.vob");
    let w = FileWriter::create(&created, 8).unwrap();

    // Tree-preserved, not the bare leaf - and the same answer twice, so
    // the memoized read is checked and not only the resolving one.
    assert_eq!(w.out_name_rel(&dir), "VIDEO_TS/x.vob");
    assert_eq!(w.out_name_rel(&dir), "VIDEO_TS/x.vob");
    // A different root is a different question. Answering it from a memo
    // keyed on the first root would hand back "VIDEO_TS/x.vob" here.
    assert_eq!(
        w.out_name_rel(&other),
        crate::disk::out_name_of(&other, &created)
    );
    // ...and asking the memoized root again still answers correctly.
    assert_eq!(w.out_name_rel(&dir), "VIDEO_TS/x.vob");

    // A published rename moves the FILE, not the creation path, and this
    // accessor answers about the creation path by contract.
    let published = dir.join("VIDEO_TS").join("real.vob");
    std::fs::rename(&created, &published).unwrap();
    w.note_renamed(published.clone());
    assert_eq!(w.current_path(), published);
    assert_eq!(w.out_name_rel(&dir), "VIDEO_TS/x.vob");
    assert_eq!(
        w.out_name_rel(&dir),
        crate::disk::out_name_of(&dir, &w.path)
    );

    // ...and the same for a writer whose FIRST ask comes after the
    // rename, so the answer is resolved rather than replayed. Without
    // this arm a memo built from `current_path` passes the whole test:
    // above, the memo was populated while the two paths still agreed.
    let late_created = dir.join("VIDEO_TS").join("late.vob");
    let late_published = dir.join("VIDEO_TS").join("late-real.vob");
    let lw = FileWriter::create(&late_created, 8).unwrap();
    std::fs::rename(&late_created, &late_published).unwrap();
    lw.note_renamed(late_published);
    assert_eq!(lw.out_name_rel(&dir), "VIDEO_TS/late.vob");

    let _ = std::fs::remove_dir_all(&dir);
}

/// GitHub #99: the macOS SMB client refuses `F_FULLFSYNC` on a read-only
/// descriptor (EACCES) and on a directory (ENOTSUP), and every move to a
/// share died on its first file. Drive the decision with those errnos
/// injected, since no box here has an smbfs share to refuse for real.
#[cfg(unix)]
#[test]
fn refused_full_sync_falls_back_to_plain_fsync() {
    use std::cell::Cell;
    use std::io;
    for errno in [libc::EACCES, libc::ENOTSUP, libc::EOPNOTSUPP] {
        let plain_ran = Cell::new(false);
        let r = full_sync_or_plain(
            || Err(io::Error::from_raw_os_error(errno)),
            || {
                plain_ran.set(true);
                Ok(())
            },
        );
        assert!(
            r.is_ok(),
            "errno {errno}: the fallback's answer is the answer"
        );
        assert!(plain_ran.get(), "errno {errno} must fall back to fsync");
    }

    // The fallback's OWN failure is reported, not swallowed: falling back
    // must never turn a flush that failed twice into a success.
    let r = full_sync_or_plain(
        || Err(io::Error::from_raw_os_error(libc::EACCES)),
        || Err(io::Error::from_raw_os_error(libc::EIO)),
    );
    assert_eq!(r.unwrap_err().raw_os_error(), Some(libc::EIO));

    // A real failure of the full flush is NOT retried weaker: EIO and
    // ENOSPC mean the bytes did not land, and plain fsync saying Ok on a
    // second try would hand the mover a destination to delete the
    // source against.
    for errno in [libc::EIO, libc::ENOSPC] {
        let r = full_sync_or_plain(
            || Err(io::Error::from_raw_os_error(errno)),
            || panic!("errno {errno} must not fall back"),
        );
        assert_eq!(r.unwrap_err().raw_os_error(), Some(errno));
    }

    // And a full flush that works is the whole answer: no second call.
    let r = full_sync_or_plain(|| Ok(()), || panic!("full sync succeeded"));
    assert!(r.is_ok());
}

/// The real handle path on this box's own filesystem: a read-only file
/// descriptor and a directory descriptor both flush. On APFS that is the
/// full flush succeeding; it is the shape the mover hands over.
#[cfg(unix)]
#[test]
fn sync_handle_flushes_read_only_and_directory_descriptors() {
    let dir = std::env::temp_dir().join(format!("nzbkit-sync-handle-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("f.bin");
    std::fs::write(&p, b"payload").unwrap();
    sync_handle(&File::open(&p).unwrap()).unwrap();
    sync_handle(&File::open(&dir).unwrap()).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Sweep 9 Nov 2026 (C, disk.rs:2027): a write through a clone after
/// `abandon_close` failed with "parked for an external tool", which is
/// the PARK's text - the engine counts that as a failed article and the
/// error is what a reader of the job's record sees, sending them after
/// a repair that never ran. Same kind (callers branch on it), honest
/// words; and a real park still says park.
#[test]
fn a_write_after_abandon_close_does_not_claim_a_park() {
    let dir = std::env::temp_dir().join(format!("nzbfast-abandon-text-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("gone.bin");
    let w = std::sync::Arc::new(FileWriter::create(&path, 4096).unwrap());
    let late = w.clone();
    let gone = w.abandon_close();
    std::fs::remove_file(&gone).unwrap();
    let e = late.write_at(0, &[1u8; 8]).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::NotConnected);
    assert!(
        !e.to_string().contains("parked") && e.to_string().contains("discarded"),
        "{e}"
    );

    let kept = dir.join("kept.bin");
    let p = FileWriter::create(&kept, 4096).unwrap();
    p.park().unwrap();
    let e = p.write_at(0, &[1u8; 8]).unwrap_err();
    assert!(e.to_string().contains("parked for an external tool"), "{e}");
    drop((w, late, p));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Sweep 9 Nov 2026 (C, disk/coverage.rs:72): an empty range has no
/// byte that could be missing. It was answered by whether some span
/// happened to touch `off`, so at a hole - or on a file nothing has
/// been written to - `covered(off, 0)` was false, and a reader that
/// waits on coverage waited its whole deadline for nothing.
#[test]
fn an_empty_range_is_always_covered() {
    let dir = std::env::temp_dir().join(format!("nzbfast-cover-empty-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let w = FileWriter::create(&dir.join("e.bin"), 4096).unwrap();
    assert!(w.covered(0, 0), "nothing written, nothing asked");
    w.write_at(0, &[7u8; 64]).unwrap();
    assert!(w.covered(1000, 0), "an empty range at a hole");
    assert!(
        !w.covered(1000, 1),
        "a one-byte range at the same hole is not"
    );
    drop(w);
    std::fs::remove_dir_all(&dir).unwrap();
}
