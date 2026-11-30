//! The engine-repair robustness findings of the 18 Nov 2026 Mythos
//! parfast sweep (fix lane L2): M05, M13, M20, M21, M22, M23 and M36,
//! each through the real directory entry points where one reaches it.
//! The finder and verifier entries are `C-F3`..`C-F7`, `D-F2` and `D-F3`
//! in `research/sweep-2026-11-18-mythos-parfast/`.
//!
//! A CHILD of `unit_tests` for `padded_windows`' two reasons: the fixture
//! helpers, and that file's size-gate headroom.

use super::*;

/// Every regular file directly in `dir`, by name, with its bytes. Unix
/// only, like every test that reads it (they lock or chmod files).
#[cfg(unix)]
fn contents(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| {
            (
                e.file_name().to_string_lossy().into_owned(),
                std::fs::read(e.path()).unwrap_or_default(),
            )
        })
        .collect();
    v.sort();
    v
}

fn target(dir: &Path, name: &str, fid: u8) -> Target {
    Target {
        file: Par2File {
            file_id: [fid; 16],
            name: name.into(),
            length: 64,
            md5: [0u8; 16],
            md5_16k: [0u8; 16],
            blocks: Vec::new(),
        },
        path: dir.join(name),
        first_slice: fid as usize,
        n_slices: 1,
        present: vec![false],
        intact: false,
        exists: false,
        resume: None,
        md5_unfinished: false,
    }
}

fn empty_report() -> RepairReport {
    RepairReport {
        blocks_rebuilt: 0,
        blocks_adopted: 0,
        adopted_from: Vec::new(),
        files_patched: Vec::new(),
        files_created: Vec::new(),
        files_renamed: Vec::new(),
        consumed_sources: Vec::new(),
        per_file: Vec::new(),
    }
}

fn no_whole() -> adopt::WholeMatches {
    adopt::WholeMatches {
        renames: Vec::new(),
        targets: HashSet::new(),
        cands: HashSet::new(),
    }
}

/// A path no rename can land on, on every platform: a non-empty
/// directory (the A24 fixture's trick, so no fault injection is needed).
fn occupy(path: &Path) {
    std::fs::create_dir_all(path.join("occupied")).unwrap();
    std::fs::write(path.join("occupied").join("x"), b"x").unwrap();
}

/// M05. The FIRST rename lands and the SECOND fails: the second temp -
/// which on a swapped pair is the only copy of a member's bytes the
/// first landing left - must survive, and the error must say where it
/// is. Its A24 sibling (`temp_cleanup::a_failed_rename_cleans_up_the_
/// temps_it_never_reached`), where the FIRST rename fails and every
/// temp is removed, is the control and still holds.
#[test]
fn a_failed_rename_after_a_landing_keeps_its_temp_and_the_ones_after_it() {
    let dir = tmpdir("m05-land");
    occupy(&dir.join("b.bin"));
    let tmp_a = dir.join(".a.bin.nzbfast-repair.0.tmp");
    let tmp_b = dir.join(".b.bin.nzbfast-repair.0.tmp");
    let tmp_c = dir.join(".c.bin.nzbfast-repair.0.tmp");
    std::fs::write(&tmp_a, [1u8; 64]).unwrap();
    std::fs::write(&tmp_b, [2u8; 64]).unwrap();
    std::fs::write(&tmp_c, [3u8; 64]).unwrap();
    let targets = vec![
        target(&dir, "a.bin", 0),
        target(&dir, "b.bin", 1),
        target(&dir, "c.bin", 2),
    ];
    let mut damaged = vec![0, 1, 2];
    let mut report = empty_report();
    let err = land_rebuilds(
        vec![(tmp_a, 0), (tmp_b.clone(), 1), (tmp_c.clone(), 2)],
        no_whole(),
        &[],
        &mut damaged,
        &targets,
        None,
        &mut report,
    )
    .expect_err("a rename the filesystem refuses fails a set that is not short");
    assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), [1u8; 64]);
    assert_eq!(
        std::fs::read(&tmp_b).expect("the failed rename's temp was deleted after a landing"),
        [2u8; 64]
    );
    assert_eq!(
        std::fs::read(&tmp_c).expect("a temp the loop never reached was deleted after a landing"),
        [3u8; 64]
    );
    let text = err.to_string();
    assert!(
        text.contains(".b.bin.nzbfast-repair.0.tmp") && text.contains("b.bin"),
        "the error must name the kept temp: {text}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// M05, review follow-up (18 Nov 2026): on a SHORT set a failed rename
/// is not the end of the loop - `status::publish_failed` answers Ok and
/// the later renames still land - so "nothing has moved yet" is not a
/// reason to delete the FIRST failure's temp: the rename after it can
/// land over the very file that temp was rebuilt from. The delete is
/// decided after the loop now. The failure here is the FIRST rename,
/// the landing the SECOND; the set is short.
#[test]
fn a_short_set_keeps_a_failed_temp_when_a_later_rename_lands() {
    let dir = tmpdir("m05-short");
    occupy(&dir.join("a.bin"));
    let tmp_a = dir.join(".a.bin.nzbfast-repair.0.tmp");
    let tmp_b = dir.join(".b.bin.nzbfast-repair.0.tmp");
    std::fs::write(&tmp_a, [1u8; 64]).unwrap();
    std::fs::write(&tmp_b, [2u8; 64]).unwrap();
    let targets = vec![target(&dir, "a.bin", 0), target(&dir, "b.bin", 1)];
    let mut damaged = vec![0, 1];
    let mut report = empty_report();
    land_rebuilds(
        vec![(tmp_a.clone(), 0), (tmp_b, 1)],
        no_whole(),
        &[],
        &mut damaged,
        &targets,
        Some(0),
        &mut report,
    )
    .expect("a short set's failed publish is a member that does not land");
    assert_eq!(std::fs::read(dir.join("b.bin")).unwrap(), [2u8; 64]);
    assert_eq!(
        std::fs::read(&tmp_a).expect("a later landing followed, so the failed temp must stay"),
        [1u8; 64]
    );
    let _ = std::fs::remove_dir_all(&dir);

    // Control: nothing lands after the failure, so nothing has moved and
    // the temp is the A24 cleanup's to remove, short set or not.
    let dir = tmpdir("m05-short-none");
    occupy(&dir.join("a.bin"));
    occupy(&dir.join("b.bin"));
    let tmp_a = dir.join(".a.bin.nzbfast-repair.0.tmp");
    let tmp_b = dir.join(".b.bin.nzbfast-repair.0.tmp");
    std::fs::write(&tmp_a, [1u8; 64]).unwrap();
    std::fs::write(&tmp_b, [2u8; 64]).unwrap();
    let mut damaged = vec![0, 1];
    land_rebuilds(
        vec![(tmp_a.clone(), 0), (tmp_b.clone(), 1)],
        no_whole(),
        &[],
        &mut damaged,
        &targets_in(&dir),
        Some(0),
        &mut empty_report(),
    )
    .expect("short set");
    assert!(
        !tmp_a.exists() && !tmp_b.exists(),
        "no landing, no kept temp"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

fn targets_in(dir: &Path) -> Vec<Target> {
    vec![target(dir, "a.bin", 0), target(dir, "b.bin", 1)]
}

/// Clears `chflags uchg` on drop, so a failing assertion cannot leave
/// an immutable file in the test's temp directory.
#[cfg(target_os = "macos")]
struct Unlock(PathBuf);

#[cfg(target_os = "macos")]
impl Drop for Unlock {
    fn drop(&mut self) {
        let _ = std::process::Command::new("chflags")
            .arg("nouchg")
            .arg(&self.0)
            .status();
    }
}

#[cfg(target_os = "macos")]
fn lock(path: &Path) -> Unlock {
    let ok = std::process::Command::new("chflags")
        .arg("uchg")
        .arg(path)
        .status()
        .unwrap()
        .success();
    assert!(ok, "chflags uchg {}", path.display());
    Unlock(path.to_path_buf())
}

/// M05 through the engine, as the sweep reproduced it: two members with
/// SWAPPED names, so each target's bytes are the other's file and both
/// are rebuilt through temps; the member landed SECOND is made
/// unreplaceable (`chflags uchg`, standing in for a Windows sharing
/// violation). The first rename overwrites the only on-disk copy of the
/// second member's bytes, so the second temp must survive the failure.
/// An engine caller has no `.1` backups to fall back on - this test has
/// none either, so a deleted temp is a member gone.
///
/// The control is the same tree with the FIRST-landed member locked:
/// nothing has moved when its rename fails, so nothing is lost before
/// the fix or after it.
#[cfg(target_os = "macos")]
#[test]
fn a_swapped_pair_whose_second_landing_fails_keeps_both_members_bytes() {
    let a = payload(BS * 3, 0x5a01);
    let b = payload(BS * 5, 0x5a02);
    let files: &[(&str, &[u8])] = &[("a.bin", &a), ("b.bin", &b)];
    for (lock_name, tag) in [("b.bin", "m05-second"), ("a.bin", "m05-first")] {
        let dir = tmpdir(tag);
        std::fs::write(dir.join("set.par2"), par2_index(SET, BS, files)).unwrap();
        std::fs::write(dir.join("a.bin"), &b).unwrap();
        std::fs::write(dir.join("b.bin"), &a).unwrap();
        let guard = lock(&dir.join(lock_name));
        let err = repair_dir(&dir).expect_err("the locked member cannot be replaced");
        assert!(matches!(err, RepairError::Io(_)), "{lock_name}: {err:?}");
        drop(guard);
        let on_disk = contents(&dir);
        for (name, want) in [("a.bin", &a), ("b.bin", &b)] {
            assert!(
                on_disk.iter().any(|(_, bytes)| bytes == want),
                "locking {lock_name}: {name}'s bytes exist nowhere in the directory any more: {:?}",
                on_disk
                    .iter()
                    .map(|(n, b)| (n, b.len()))
                    .collect::<Vec<_>>()
            );
        }
        // And the rerun, lock lifted, finds what was kept and finishes -
        // with no recovery data at all in this set to fall back on.
        match repair_dir(&dir) {
            Ok(RepairStatus::Repaired(_)) => {}
            other => panic!("locking {lock_name}: the rerun did not repair: {other:?}"),
        }
        assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), a, "{lock_name}");
        assert_eq!(std::fs::read(dir.join("b.bin")).unwrap(), b, "{lock_name}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// M05 review follow-up, through the door the DAEMON's late-set pass
/// uses (`repair_dir_set_with_donors_scoped_as` with `patch_existing`):
/// the swapped pair again, in a set that is SHORT on a third member, so
/// the publish carries on past a failed rename. Locking the member that
/// lands FIRST used to lose the other's bytes: its temp was deleted as
/// "nothing has moved", then the second rename landed over the file it
/// was rebuilt from. Both lock orders, then the lock lifted and the same
/// call run again, which lands both from what was kept.
#[cfg(target_os = "macos")]
#[test]
fn a_short_swapped_pair_keeps_both_members_bytes_whichever_landing_fails() {
    let a = payload(BS * 3, 0x5b01);
    let b = payload(BS * 5, 0x5b02);
    let c = payload(BS * 2, 0x5b03);
    let files: &[(&str, &[u8])] = &[("a.bin", &a), ("b.bin", &b), ("c.bin", &c)];
    let door = |dir: &Path| {
        repair_dir_set_with_donors_scoped_as(
            dir,
            &SET,
            &[],
            PacketScope::Flat,
            true,
            None,
            RetentionCaller::default(),
        )
    };
    for (lock_name, tag) in [("a.bin", "m05s-first"), ("b.bin", "m05s-second")] {
        let dir = tmpdir(tag);
        std::fs::write(dir.join("set.par2"), par2_index(SET, BS, files)).unwrap();
        std::fs::write(dir.join("a.bin"), &b).unwrap();
        std::fs::write(dir.join("b.bin"), &a).unwrap();
        let guard = lock(&dir.join(lock_name));
        let got = door(&dir);
        drop(guard);
        assert!(
            matches!(got, Ok(RepairStatus::Unrepairable { .. })),
            "locking {lock_name}: c.bin is gone with no parity, so the set is short: {got:?}"
        );
        let on_disk = contents(&dir);
        for (name, want) in [("a.bin", &a), ("b.bin", &b)] {
            assert!(
                on_disk.iter().any(|(_, bytes)| bytes == want),
                "locking {lock_name}: {name}'s bytes exist nowhere in the directory any more: {:?}",
                on_disk
                    .iter()
                    .map(|(n, b)| (n, b.len()))
                    .collect::<Vec<_>>()
            );
        }
        let _ = door(&dir);
        assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), a, "{lock_name}");
        assert_eq!(std::fs::read(dir.join("b.bin")).unwrap(), b, "{lock_name}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// M22. A damaged member that is READ-ONLY (0444) in a writable
/// directory is repaired, through a temp renamed over it, where the
/// in-place patch failed `Permission denied`. The control is the same
/// member in a directory the repair cannot write: it must still fail,
/// and leave the member exactly as it was.
#[cfg(unix)]
#[test]
fn a_read_only_damaged_member_is_repaired_through_a_temp() {
    use std::os::unix::fs::PermissionsExt;
    let a = payload(BS * 4, 0x2201);
    let files: &[(&str, &[u8])] = &[("a.bin", &a)];
    for writable_dir in [true, false] {
        let dir = tmpdir(&format!("m22-{writable_dir}"));
        std::fs::write(dir.join("set.par2"), par2_index(SET, BS, files)).unwrap();
        std::fs::write(
            dir.join("set.vol0+2.par2"),
            par2_volume(SET, BS, files, &[0, 1]),
        )
        .unwrap();
        let mut damaged = a.clone();
        damaged[BS + 3] ^= 0xff;
        let member = dir.join("a.bin");
        std::fs::write(&member, &damaged).unwrap();
        std::fs::set_permissions(&member, std::fs::Permissions::from_mode(0o444)).unwrap();
        if std::fs::OpenOptions::new()
            .write(true)
            .open(&member)
            .is_ok()
        {
            eprintln!("skipping: this user can write a 0444 file");
            return;
        }
        if !writable_dir {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        }
        let got = repair_dir(&dir);
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755));
        if writable_dir {
            match got {
                Ok(RepairStatus::Repaired(r)) => assert_eq!(r.blocks_rebuilt, 1),
                other => {
                    panic!("a 0444 member in a writable dir: expected Repaired, got {other:?}")
                }
            }
            assert_eq!(std::fs::read(&member).unwrap(), a, "repaired bytes");
            // ...and still READ-ONLY: the rebuild is a new inode, and it
            // carries the member's permission bits (M22 review).
            let mode = std::fs::metadata(&member).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o444, "the repaired member's mode is {mode:o}");
        } else {
            assert!(
                matches!(got, Err(RepairError::Io(_))),
                "an unwritable directory still refuses: {got:?}"
            );
            assert_eq!(
                std::fs::read(&member).unwrap(),
                damaged,
                "the member is untouched"
            );
            assert_eq!(
                contents(&dir).len(),
                3,
                "no temp outlived the refusal: {:?}",
                contents(&dir).iter().map(|(n, _)| n).collect::<Vec<_>>()
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The two-member fixture M20 and M21 share: `a.bin` deleted (4 blocks
/// owed), `b.bin` intact, and two recovery volumes of four slices each,
/// either of which repairs it alone. Unix only, like both its tests.
#[cfg(unix)]
fn two_volume_set(tag: &str) -> (PathBuf, Vec<u8>) {
    let dir = tmpdir(tag);
    let a = payload(BS * 4, 0x2101);
    let b = payload(BS * 4, 0x2102);
    let files: &[(&str, &[u8])] = &[("a.bin", &a), ("b.bin", &b)];
    std::fs::write(dir.join("set.par2"), par2_index(SET, BS, files)).unwrap();
    std::fs::write(
        dir.join("set.vol0+4.par2"),
        par2_volume(SET, BS, files, &[0, 1, 2, 3]),
    )
    .unwrap();
    std::fs::write(
        dir.join("set.vol4+4.par2"),
        par2_volume(SET, BS, files, &[4, 5, 6, 7]),
    )
    .unwrap();
    std::fs::write(dir.join("b.bin"), &b).unwrap();
    (dir, a)
}

/// 0o000 on `path`, or `false` when this user reads it anyway (root, and
/// some CI legs), where a test of an unreadable file has nothing to bite.
#[cfg(unix)]
fn make_unreadable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
    std::fs::read(path).is_err()
}

#[cfg(unix)]
fn make_readable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644));
}

/// M21. One unreadable recovery volume is a volume that contributes
/// nothing, not a failed catalog: the set the OTHER volume repairs is
/// repaired, and an intact set beside an unreadable volume is intact.
/// The control: when the unreadable file is the only holder of the
/// set's critical packets (these fixtures' volumes carry recovery slices
/// only), there is no Main packet and the repair still refuses.
#[cfg(unix)]
#[test]
fn an_unreadable_recovery_volume_contributes_nothing_instead_of_failing() {
    let (dir, a) = two_volume_set("m21-short");
    let vol = dir.join("set.vol4+4.par2");
    if !make_unreadable(&vol) {
        eprintln!("skipping: this user can read a 0o000 file");
        make_readable(&vol);
        return;
    }
    let got = repair_dir(&dir);
    make_readable(&vol);
    match got {
        Ok(RepairStatus::Repaired(r)) => assert_eq!(r.blocks_rebuilt, 4),
        other => panic!("the readable volume repairs the set alone, got {other:?}"),
    }
    assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), a);
    let _ = std::fs::remove_dir_all(&dir);

    // Intact set, unreadable volume: the reference and `v` say correct.
    let (dir, a) = two_volume_set("m21-clean");
    std::fs::write(dir.join("a.bin"), &a).unwrap();
    let vol = dir.join("set.vol4+4.par2");
    assert!(make_unreadable(&vol));
    let got = repair_dir(&dir);
    make_readable(&vol);
    assert!(
        matches!(got, Ok(RepairStatus::NoDamage)),
        "an intact set beside an unreadable volume: {got:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);

    // Control: the unreadable file is the only holder of the criticals.
    let (dir, _) = two_volume_set("m21-index");
    let index = dir.join("set.par2");
    assert!(make_unreadable(&index));
    let got = repair_dir(&dir);
    make_readable(&index);
    assert!(
        matches!(got, Err(RepairError::NoMainPacket)),
        "with its only Main packet unreadable the set is still refused: {got:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// M20. An unreadable file in the repair's own directory that is NOT
/// one of the set's members is skipped by the adoption scan - the
/// reference skips it - instead of aborting a repair that needs nothing
/// from it. The control is the boundary the fix keeps: an unreadable
/// file that IS a member still fails the repair.
#[cfg(unix)]
#[test]
fn an_unreadable_unrelated_file_does_not_abort_the_repair() {
    let (dir, a) = two_volume_set("m20-unrelated");
    // Two of them: one the sliding scan opens, and one exactly a missing
    // member's length, which the whole-file probe opens first.
    let junk = dir.join("unrelated.log");
    let same_len = dir.join("same-length.bin");
    std::fs::write(&junk, payload(9_999, 0x2001)).unwrap();
    std::fs::write(&same_len, payload(BS * 4, 0x2002)).unwrap();
    if !make_unreadable(&junk) || !make_unreadable(&same_len) {
        eprintln!("skipping: this user can read a 0o000 file");
        make_readable(&junk);
        make_readable(&same_len);
        return;
    }
    let got = repair_dir(&dir);
    make_readable(&junk);
    make_readable(&same_len);
    match got {
        Ok(RepairStatus::Repaired(r)) => assert_eq!(r.blocks_rebuilt, 4),
        other => panic!("an unrelated unreadable file aborted the repair: {other:?}"),
    }
    assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), a);
    let _ = std::fs::remove_dir_all(&dir);

    // Control: the unreadable file is a declared member.
    let (dir, _) = two_volume_set("m20-member");
    let member = dir.join("b.bin");
    assert!(make_unreadable(&member));
    let got = repair_dir(&dir);
    make_readable(&member);
    assert!(
        got.is_err(),
        "an unreadable MEMBER still fails the repair: {got:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// M23. Two members with IDENTICAL bytes, both gone, one copy on disk
/// under another name: the parfast CLI's door repairs both in ONE run
/// (the match serves its twin by copy), where it used to say "not
/// possible" and repair on the identical second run. The control is the
/// same tree through a door that is not the CLI's, even one LABELLED
/// as parfast's: the daemon's duplicate-descriptor rule (one target per match, the capped
/// materializer is the caller's) is unchanged, and the set stays short.
#[test]
fn twin_members_are_both_served_by_one_renamed_copy_on_the_cli_door() {
    let twin = payload(BS * 3, 0x2301);
    let other = payload(BS * 2, 0x2302);
    let files: &[(&str, &[u8])] = &[("a.bin", &twin), ("b.bin", &twin), ("c.bin", &other)];
    for cli in [true, false] {
        let dir = tmpdir(&format!("m23-{cli}"));
        std::fs::write(dir.join("set.par2"), par2_index(SET, BS, files)).unwrap();
        std::fs::write(
            dir.join("set.vol0+1.par2"),
            par2_volume(SET, BS, files, &[0]),
        )
        .unwrap();
        std::fs::write(dir.join("x.dat"), &twin).unwrap();
        std::fs::write(dir.join("c.bin"), &other).unwrap();
        // The CLI door itself, not a daemon door wearing its label: twin
        // serving keys on `DirContext::cli`, which only a CLI door sets
        // (18 Nov 2026 review - the site is a census label).
        let got = if cli {
            repair_dir_set_declared_as(
                &dir,
                &SET,
                &[],
                RetentionCaller::new(CallerSite::ParfastRepair),
            )
        } else {
            repair_dir_as(&dir, RetentionCaller::new(CallerSite::ParfastRepair))
        };
        if cli {
            match got {
                Ok(RepairStatus::Repaired(_)) => {}
                other => panic!("the CLI door repairs both twins in one run, got {other:?}"),
            }
            assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), twin);
            assert_eq!(std::fs::read(dir.join("b.bin")).unwrap(), twin);
        } else {
            assert!(
                matches!(got, Ok(RepairStatus::Unrepairable { .. })),
                "off the CLI door a match still serves one target: {got:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// M36, the wording: the budget's message names whoever set it, so a
/// `-m256` user is not sent to an environment variable they never set.
#[test]
fn the_solve_budget_message_names_who_set_the_budget() {
    use crate::par2repair::reconstruct::solve_budget_set_by_from;
    assert!(solve_budget_set_by_from(true, true).contains("NZBFAST_REPAIR_SOLVE_BUDGET"));
    let person = solve_budget_set_by_from(false, true);
    assert!(
        person.contains("-m") && !person.contains("NZBFAST"),
        "{person}"
    );
    let host = solve_budget_set_by_from(false, false);
    assert!(
        host.contains("by default") && !host.contains("NZBFAST"),
        "{host}"
    );
}

/// M36, the numbers, through the disk driver: an UNSTRUCTURED selection
/// whose `m x m` matrix alone is over the solve budget is refused - that
/// is deliberate - and the refusal reports the SET's block size. It
/// reported the slab width the plan had cut the sweep to (2 B) instead,
/// because the only check that fired was the per-sweep one.
#[test]
fn a_dense_refusal_reports_the_sets_block_size_not_the_slabs() {
    use crate::par2repair::reconstruct::ForcedSolveBudget;
    let (m, present) = (40usize, 8usize);
    let data = payload((m + present) * BS, 0x3601);
    let files: &[(&str, &[u8])] = &[("a.bin", &data)];
    let dir = tmpdir("m36-dense");
    std::fs::write(dir.join("set.par2"), par2_index(SET, BS, files)).unwrap();
    // 0..=41 less 3: no consecutive run of 40 and no progression, so the
    // selection is Gauss-Jordan's - the dense arm and its matrix.
    let exps: Vec<u32> = (0..=m as u32 + 1).filter(|&e| e != 3).collect();
    std::fs::write(dir.join("set.vol.par2"), par2_volume(SET, BS, files, &exps)).unwrap();
    let mut damaged = data.clone();
    for blk in 0..m {
        damaged[blk * BS] ^= 0x5a;
    }
    std::fs::write(dir.join("a.bin"), &damaged).unwrap();
    // The matrix is 4 * 40^2 = 6,400 bytes: over this budget whatever the
    // slab width, which is the case no slab can cure.
    let _b = ForcedSolveBudget::set(4096);
    let got = repair_dir(&dir);
    drop(_b);
    match got {
        Err(RepairError::SolveBudget {
            m: got_m,
            block_size,
            ..
        }) => {
            assert_eq!(got_m, m);
            assert_eq!(block_size, BS, "the set's block size, not a slab's width");
        }
        other => panic!("expected the dense arm's SolveBudget refusal, got {other:?}"),
    }
    assert_eq!(
        std::fs::read(dir.join("a.bin")).unwrap(),
        damaged,
        "nothing written"
    );
    let _ = std::fs::remove_dir_all(&dir);

    // Control: the same set under a budget the matrix FITS, with too
    // little left beside it for the whole window. That is the slab
    // plan's case, not a refusal: it repairs, a few bytes of each block
    // per sweep, and did before the fix too.
    let dir = tmpdir("m36-slabbed");
    std::fs::write(dir.join("set.par2"), par2_index(SET, BS, files)).unwrap();
    std::fs::write(dir.join("set.vol.par2"), par2_volume(SET, BS, files, &exps)).unwrap();
    std::fs::write(dir.join("a.bin"), &damaged).unwrap();
    let _b = ForcedSolveBudget::set(8192);
    let got = repair_dir(&dir);
    drop(_b);
    assert!(
        matches!(got, Ok(RepairStatus::Repaired(_))),
        "a dense set whose matrix fits slabs to the budget and repairs: {got:?}"
    );
    assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), data);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The retained windows a reconstruct over `slices` closed mid-feed
/// under `budget`, with one feed handle whose batch is one block - so
/// the batch boundary is the feeder's charge rule and nothing else - and
/// the slices it rebuilt.
fn ntt_windows(
    slices: &[Vec<u8>],
    bs: usize,
    missing: &[usize],
    budget: usize,
) -> (Vec<usize>, Vec<Vec<u8>>) {
    ntt_windows_via(FeedPath::Feeder, slices, bs, missing, budget)
}

/// Which of the three ways into the fold worker a reconstruct is fed by.
#[derive(Clone, Copy)]
enum FeedPath {
    /// A [`Feeder`] handle, the drivers' parallel readers.
    Feeder,
    /// [`Reconstructor::feed`], the adoption feed's door.
    Direct,
    /// [`Reconstructor::send_batch`] with every present slice in ONE
    /// batch assembled outside, the way the verify pass's retained
    /// corpus arrives.
    Retained,
}

/// [`ntt_windows`] through `path`, whose batch limit is one block on
/// every path - so a batch boundary is that path's charge rule and
/// nothing else.
fn ntt_windows_via(
    path: FeedPath,
    slices: &[Vec<u8>],
    bs: usize,
    missing: &[usize],
    budget: usize,
) -> (Vec<usize>, Vec<Vec<u8>>) {
    use crate::par2repair::reconstruct::NTT_WINDOW_CHARGES;
    let padded: Vec<Vec<u8>> = slices
        .iter()
        .map(|s| {
            let mut v = s.clone();
            v.resize(bs, 0);
            v
        })
        .collect();
    let recovery: Vec<(u32, Vec<u8>)> = (0..missing.len() as u32)
        .map(|e| (e, generate_recovery(&padded, bs, e)))
        .collect();
    let mut rec = Reconstructor::new_with_path(
        bs,
        slices.len(),
        missing,
        &recovery,
        SyndromePath::NttForce(budget),
    )
    .unwrap();
    rec.batch_capacity = bs;
    let present = || {
        slices
            .iter()
            .enumerate()
            .filter(|(i, _)| !missing.contains(i))
    };
    match path {
        FeedPath::Feeder => {
            let mut feeder = rec.feeder(1 << 20);
            feeder.max_batch = bs;
            for (i, s) in present() {
                feeder.feed(i, s);
            }
        }
        FeedPath::Direct => {
            for (i, s) in present() {
                rec.feed(i, s);
            }
        }
        FeedPath::Retained => {
            let logs = input_base_logs(slices.len()).unwrap();
            let mut one = linalg::FeedBatch::with_capacity(0);
            for (i, s) in present() {
                one.push(logs[i], s);
            }
            rec.send_batch(one);
        }
    }
    let (out, report) = rec.finish_reported();
    assert!(report.ntt_used, "the windows must transform");
    for (c, &j) in missing.iter().enumerate() {
        assert_eq!(out[c], padded[j], "slice {j} rebuilt wrong");
    }
    let charges = NTT_WINDOW_CHARGES
        .lock_ok()
        .iter()
        .filter(|(b, _)| *b == budget)
        .map(|&(_, c)| c)
        .collect();
    (charges, out)
}

/// M13. Many TAILS at a large block size: every short slice costs the
/// NTT a whole zero-padded block, and neither the feeder nor the worker
/// counted that before deciding where a window ends - the feeder flushed
/// on arena bytes (a 4 KiB batch held 256 tails and charged 1 MiB) and
/// the worker pushed a batch before comparing. Now no window charges
/// more than its budget.
///
/// The full-slice control holds the bound the brief states, budget plus
/// one block, and held it before the fix too: with whole blocks a batch
/// IS one block, so the old push-then-compare overshot by at most that.
#[test]
fn an_ntt_window_never_charges_past_its_budget_on_a_set_of_tails() {
    let bs = 4096usize;
    let mut slices: Vec<Vec<u8>> = (0..600).map(|i| payload(16, 0x1300 + i)).collect();
    slices.extend((0..300).map(|i| payload(bs, 0x1d00 + i)));
    let missing: Vec<usize> = (0..6).map(|i| 600 + i * 41).collect();
    // A budget no other test uses: the charge record is process-wide.
    let budget = 5 * bs + 1234;
    let (charges, _) = ntt_windows(&slices, bs, &missing, budget);
    assert!(
        charges.len() >= 2,
        "the corpus must split into windows: {charges:?}"
    );
    let worst = charges.iter().copied().max().unwrap_or(0);
    assert!(
        worst <= budget,
        "a window charged {worst} bytes against a {budget}-byte budget ({} windows)",
        charges.len()
    );

    // Control: whole blocks only.
    let full: Vec<Vec<u8>> = (0..300).map(|i| payload(bs, 0x1e00 + i)).collect();
    let missing: Vec<usize> = (0..6).map(|i| i * 41).collect();
    let budget = 5 * bs + 2345;
    let (charges, _) = ntt_windows(&full, bs, &missing, budget);
    assert!(charges.len() >= 2, "{charges:?}");
    let worst = charges.iter().copied().max().unwrap_or(0);
    assert!(worst <= budget + bs, "{worst} against {budget} + {bs}");
}

/// The M13 residual: the two feed paths that are not a [`Feeder`] -
/// [`Reconstructor::feed`] and [`Reconstructor::send_batch`], the verify
/// pass's retained batches - held to the same bound, so no path into the
/// worker can build one batch of tails that is a whole oversized window
/// by itself. Each with a full-slice control, which neither path ever
/// overshot by more than one block.
#[test]
fn every_feed_path_bounds_an_ntt_window_on_a_set_of_tails() {
    let bs = 4096usize;
    for (path, tag) in [(FeedPath::Direct, 1usize), (FeedPath::Retained, 2)] {
        let mut slices: Vec<Vec<u8>> = (0..600).map(|i| payload(16, 0x1400 + i)).collect();
        slices.extend((0..300).map(|i| payload(bs, 0x1f00 + i)));
        let missing: Vec<usize> = (0..6).map(|i| 600 + i * 41).collect();
        // Budgets no other test uses: the charge record is process-wide.
        let budget = 5 * bs + 3000 + tag;
        let (charges, _) = ntt_windows_via(path, &slices, bs, &missing, budget);
        assert!(charges.len() >= 2, "path {tag}: {charges:?}");
        let worst = charges.iter().copied().max().unwrap_or(0);
        assert!(
            worst <= budget,
            "path {tag}: a window charged {worst} bytes against a {budget}-byte budget"
        );

        let full: Vec<Vec<u8>> = (0..300).map(|i| payload(bs, 0x2f00 + i)).collect();
        let missing: Vec<usize> = (0..6).map(|i| i * 41).collect();
        let budget = 5 * bs + 4000 + tag;
        let (charges, _) = ntt_windows_via(path, &full, bs, &missing, budget);
        let worst = charges.iter().copied().max().unwrap_or(0);
        assert!(
            worst <= budget + bs,
            "path {tag}: {worst} against {budget} + {bs}"
        );
    }
}
