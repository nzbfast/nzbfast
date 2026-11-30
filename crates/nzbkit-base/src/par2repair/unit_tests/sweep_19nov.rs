//! The shared-engine findings of the 19 Nov 2026 read-only sweeps (the
//! `N-PAR-*` and `F*` ids), each through the narrowest entry point that
//! reaches it.
//!
//! A CHILD of `unit_tests` for `padded_windows`' two reasons: the fixture
//! helpers, and that file's size-gate headroom.

use super::*;

/// N-PAR-02 / F01. An identified member that is a SYMLINK is rebuilt
/// through a temp renamed over the link, never patched through it: the
/// in-place open followed the link and truncated and rewrote the file it
/// pointed at, outside the repair directory. Both shapes that reach the
/// in-place arm: one damaged block, and every block intact plus trailing
/// bytes (the resize).
#[cfg(unix)]
#[test]
fn an_identified_symlinked_member_is_replaced_and_its_target_left_alone() {
    let a = payload(BS * 4, 0x1901);
    let files: &[(&str, &[u8])] = &[("a.bin", &a)];
    for oversized in [false, true] {
        let root = tmpdir(&format!("npar02-{oversized}"));
        let dir = root.join("set");
        let outside = root.join("outside");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(dir.join("set.par2"), par2_index(SET, BS, files)).unwrap();
        std::fs::write(
            dir.join("set.vol0+2.par2"),
            par2_volume(SET, BS, files, &[0, 1]),
        )
        .unwrap();
        let mut victim = a.clone();
        if oversized {
            victim.extend_from_slice(&[0xde; 3 * BS]);
        } else {
            victim[BS + 3] ^= 0xff;
            victim.extend_from_slice(&[0xde; 2 * BS]);
        }
        let target = outside.join("victim.dat");
        std::fs::write(&target, &victim).unwrap();
        std::os::unix::fs::symlink(&target, dir.join("a.bin")).unwrap();
        let got = repair_dir(&dir);
        assert!(
            matches!(got, Ok(RepairStatus::Repaired(_))),
            "oversized={oversized}: {got:?}"
        );
        assert!(
            std::fs::read(&target).unwrap() == victim,
            "oversized={oversized}: the link's target outside the set was written"
        );
        let md = std::fs::symlink_metadata(dir.join("a.bin")).unwrap();
        assert!(
            md.file_type().is_file(),
            "oversized={oversized}: the link was not replaced by a regular file"
        );
        assert!(
            std::fs::read(dir.join("a.bin")).unwrap() == a,
            "repaired bytes"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}

/// N-PAR-03 / F12. The fast tier never computes the whole-file MD5, so a
/// damaged verdict on a member of exactly its declared length is an IFSC
/// verdict, "not proven" - the same tri-state the chain pass reports
/// with `md5_unfinished`. Reported as finished, the M4-69 arbitration in
/// `repair_dir_set_inner` (which gates on the flag) never ran on the
/// default tier, and a byte-exact member whose IFSC lies about one block
/// failed as `Unrepairable` on a set with no recovery to spare. The flag
/// is what arbitration reads; `md5_matches` then settles it.
#[test]
fn the_fast_tier_leaves_a_byte_exact_ifsc_denial_unproven() {
    let dir = tmpdir("npar03");
    for bs in [BS, verify::RESUME_MIN_BLOCK] {
        let data = payload(bs * 4, 0x1903);
        let mut meta = meta_for("a.bin", &data, bs);
        // A lying IFSC entry (valid packet, wrong block CRC).
        meta.blocks[1].crc32 ^= 1;
        let path = dir.join("a.bin");
        std::fs::write(&path, &data).unwrap();
        let out = verify_pass1_tiered(&path, &meta, bs, 2, true).unwrap();
        assert!(
            !out.intact && !out.clean,
            "bs={bs}: the IFSC denies a block"
        );
        assert!(
            out.md5_unfinished,
            "bs={bs}: the fast tier answered a FileDesc verdict it never computed"
        );
        assert!(
            md5_matches(&path, &meta).unwrap(),
            "bs={bs}: arbitration flips it"
        );
        // Control: a member that is NOT its declared length has nothing a
        // finished digest could prove, so the flag stays down.
        std::fs::write(&path, &data[..data.len() - 1]).unwrap();
        let short = verify_pass1_tiered(&path, &meta, bs, 2, true).unwrap();
        assert!(
            !short.md5_unfinished,
            "bs={bs}: a short member is not arbitrable"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// F51. A block the IFSC cannot speak to - the reserved UNPROVEN cell, or
/// past the end of a short IFSC - is not a block the IFSC DENIED, so it
/// must not stop the whole-file MD5: the digest is the only proof such a
/// member has. Stopped there (at `bs >= RESUME_MIN_BLOCK`, where the
/// early stop applies), an intact member came back "damaged, unproven",
/// and `parfast r` rebuilt bytes it already had or failed outright.
#[test]
fn an_unproven_ifsc_cell_does_not_stop_the_whole_file_md5() {
    let dir = tmpdir("f51");
    let bs = verify::RESUME_MIN_BLOCK;
    let data = payload(bs * 4, 0x1951);
    let path = dir.join("a.bin");
    std::fs::write(&path, &data).unwrap();
    let full = meta_for("a.bin", &data, bs);
    let mut short = full.clone();
    short.blocks.truncate(2);
    let mut zeroed = full.clone();
    zeroed.blocks[2] = BlockCheck::UNPROVEN;
    for (what, meta) in [("short IFSC", &short), ("UNPROVEN cell", &zeroed)] {
        let out = verify_pass1_tiered(&path, meta, bs, 1, false).unwrap();
        assert!(
            !out.md5_unfinished,
            "{what}: the digest stopped on no denial"
        );
        assert!(
            out.intact && out.clean,
            "{what}: the intact member is unproven"
        );
    }
    // Control: a block the IFSC DOES deny still stops the digest.
    let mut damaged = data.clone();
    damaged[2 * bs + 5] ^= 0xff;
    std::fs::write(&path, &damaged).unwrap();
    let out = verify_pass1_tiered(&path, &short, bs, 1, false).unwrap();
    assert!(!out.intact, "control: the damaged member is not intact");
    let out = verify_pass1_tiered(&path, &full, bs, 1, false).unwrap();
    assert!(
        out.md5_unfinished,
        "control: a denied block stops the digest"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// F11. Two identical missing members and TWO identical copies on disk
/// under other names: each copy is renamed onto one member, which is
/// what a single copy per member has always been. Twin serving (M23) is
/// for when there are fewer copies than twins; letting the first copy
/// serve both before the second was even tried wrote the payload twice
/// and left both copies stranded beside the members.
#[test]
fn distinct_copies_are_renamed_before_one_serves_a_twin() {
    let twin = payload(BS * 3, 0x1911);
    let files: &[(&str, &[u8])] = &[("a.bin", &twin), ("b.bin", &twin)];
    let dir = tmpdir("f11");
    std::fs::write(dir.join("set.par2"), par2_index(SET, BS, files)).unwrap();
    std::fs::write(dir.join("h1.dat"), &twin).unwrap();
    std::fs::write(dir.join("h2.dat"), &twin).unwrap();
    let got = repair_dir_set_declared_as(
        &dir,
        &SET,
        &[],
        RetentionCaller::new(CallerSite::ParfastRepair),
    );
    let Ok(RepairStatus::Repaired(r)) = got else {
        panic!("expected Repaired, got {got:?}");
    };
    let mut renamed = r.files_renamed.clone();
    renamed.sort();
    assert_eq!(renamed, ["a.bin", "b.bin"], "both members by rename");
    assert!(!dir.join("h1.dat").exists() && !dir.join("h2.dat").exists());
    assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), twin);
    assert_eq!(std::fs::read(dir.join("b.bin")).unwrap(), twin);
    let _ = std::fs::remove_dir_all(&dir);
}

/// F53. A multi-slab repair whose LATER slab alone ran the NTT still
/// records it: the probe is what decides the fold retry after a
/// whole-file verify failure, and only slab 0 used to be noted.
#[test]
fn a_later_slabs_ntt_is_recorded_on_the_probe() {
    let mut probe = fastpar::NttProbe::default();
    for (selected, used) in [(false, false), (true, true), (false, false)] {
        probe.note_selected(selected);
        probe.note_used(used);
    }
    assert!(
        probe.selected && probe.used,
        "slab 1's transform is remembered"
    );
    let mut probe = fastpar::NttProbe::default();
    probe.note_selected(false);
    probe.note_used(false);
    assert!(!probe.selected && !probe.used, "control: no slab, no NTT");
}

/// F54. Under NTT retention neither the construction's batch nor a feed
/// handle's may be bigger than the window budget: a batch over the budget
/// is transformed alone, as one window past it. The control is the fold
/// path, whose batch is the feed shape's as before.
#[test]
fn feed_batches_are_clamped_to_the_ntt_budget() {
    let bs = 4096usize;
    let slices: Vec<Vec<u8>> = (0..64).map(|i| payload(bs, 0x1954 + i)).collect();
    let missing = [3usize, 9];
    let recovery: Vec<(u32, Vec<u8>)> = (0..2u32)
        .map(|e| (e, generate_recovery(&slices, bs, e)))
        .collect();
    let budget = 5 * bs + 77;
    let rec = Reconstructor::new_with_path(
        bs,
        slices.len(),
        &missing,
        &recovery,
        SyndromePath::NttForce(budget),
    )
    .unwrap();
    assert!(
        rec.batch_capacity <= budget,
        "{} > {budget}",
        rec.batch_capacity
    );
    let feeder = rec.feeder(1 << 22);
    assert!(
        feeder.max_batch <= budget,
        "{} > {budget}",
        feeder.max_batch
    );
    drop(feeder);
    drop(rec);
    let fold =
        Reconstructor::new_with_path(bs, slices.len(), &missing, &recovery, SyndromePath::Fold)
            .unwrap();
    assert!(
        fold.batch_capacity > budget,
        "control: the fold keeps its batch"
    );
}

/// F14, the functional guard over the narrowed read: recovery slices
/// whose `RecvSlic` bodies are PADDED far past the block (any length at
/// or above it is admitted), one per volume, still repair - the
/// selection now reads a slice's own block rather than its padding, and
/// does so with at most `cpu_workers()` reader threads. (The memory and
/// thread bounds themselves are not asserted here: a process-wide peak
/// is not something a unit test sharing the process can measure.)
#[test]
fn padded_recovery_slices_across_many_volumes_still_repair() {
    let a = payload(BS * 4, 0x1914);
    let files: &[(&str, &[u8])] = &[("a.bin", &a)];
    let dir = tmpdir("f14");
    std::fs::write(dir.join("set.par2"), par2_index(SET, BS, files)).unwrap();
    let slices = global_slices(files, BS);
    for e in 0..4u32 {
        let mut body = e.to_le_bytes().to_vec();
        body.extend_from_slice(&generate_recovery(&slices, BS, e));
        body.extend_from_slice(&[0x5a; 8 * BS]);
        std::fs::write(
            dir.join(format!("set.vol{e}+1.par2")),
            pkt(SET, par2::TYPE_RECVSLIC, &body),
        )
        .unwrap();
    }
    let got = repair_dir(&dir);
    assert!(
        matches!(got, Ok(RepairStatus::Repaired(_))),
        "a wholly missing member from four padded slices: {got:?}"
    );
    assert!(
        std::fs::read(dir.join("a.bin")).unwrap() == a,
        "repaired bytes"
    );
    assert!(catalog::reader_threads(10_000) <= crate::mem::cpu_workers());
    assert_eq!(catalog::reader_threads(0), 1);
    let _ = std::fs::remove_dir_all(&dir);
}
