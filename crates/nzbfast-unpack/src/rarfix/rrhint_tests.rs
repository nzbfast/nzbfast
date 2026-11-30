//! The damaged-volume hint on the recovery-record rung (TODO §11 (b)):
//! what the hinted pass opens, what it leaves alone, and that a wrong
//! hint costs a second pass rather than the repair.

use super::rrhint::{
    DamageHint, RrPassStats, RrStopped, Verdict, rr_repair_volumes, try_rar_rr_repair_hinted,
    try_rar_rr_repair_hinted_why, volume_deadline,
};
use super::*;
use crate::rarfixtures::{self as rf, Member};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nzbfast-rrhint-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn payload(n: u32, seed: u32) -> Vec<u8> {
    (0..n)
        .flat_map(|i| i.wrapping_mul(seed).to_le_bytes())
        .collect()
}

/// A compressed multivolume RAR5 set with a 20% recovery record in every
/// volume. Returns the volume paths in set order.
fn write_rr_set(dir: &std::path::Path, payload: &[u8]) -> Vec<PathBuf> {
    let volumes = rf::compressed_volume_set_with_recovery(
        &[Member::unix(b"inner/data.bin", payload)],
        64 * 1024,
        Some(20),
    );
    assert!(
        volumes.len() >= 4,
        "expected a multivolume set, got {}",
        volumes.len()
    );
    let mut paths = Vec::new();
    for (index, bytes) in volumes.iter().enumerate() {
        let p = dir.join(format!("set.part{:02}.rar", index + 1));
        std::fs::write(&p, bytes).unwrap();
        paths.push(p);
    }
    paths
}

/// Flip a run of bytes in the middle of one volume's payload - 1% of the
/// volume, so the short last volume stays inside its 20% record too.
fn damage(path: &std::path::Path) -> (u64, u64) {
    let mut bytes = std::fs::read(path).unwrap();
    let start = bytes.len() / 3;
    let end = start + (bytes.len() / 100).max(16);
    for b in &mut bytes[start..end] {
        *b ^= 0x5a;
    }
    std::fs::write(path, &bytes).unwrap();
    (start as u64, end as u64)
}

fn size(p: &std::path::Path) -> u64 {
    std::fs::metadata(p).unwrap().len()
}

/// The control every repair leg here opens with: the damage is REAL, so
/// a blind extraction of the set as it stands refuses it. `try_unrar`
/// stages, so a refusal leaves nothing on disk and the repair that
/// follows starts from the same place it would have.
///
/// Without this, a leg proves nothing on a fixture nothing checksums -
/// which is exactly what `Rar50VolumeWriter` built until 22 Aug 2026: a
/// split STORED member carried no CRC anywhere (and the compressed
/// writer stores an incompressible entry, which `payload()` is), so the
/// damaged bytes extracted as a success. Fixed in
/// `vendor/rars/src/rar50/write/volume.rs`; see vendor/rars/VENDORING.md.
/// Revert that row and every call below fails, which is the point of
/// calling it.
fn assert_the_fixture_is_really_damaged(dir: &std::path::Path) {
    assert!(
        !try_unrar(dir, None),
        "the fixture must actually be corrupt - a blind extraction of it \
         succeeded, so nothing this leg goes on to assert about the repair \
         means anything"
    );
    assert!(
        !dir.join("inner").exists(),
        "a refused extraction must leave nothing behind"
    );
}

#[cfg(unix)]
fn set_mode(p: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn hinted_pass_leaves_par2_proven_volumes_unread() {
    let dir = temp_dir("skip");
    let data = payload(100_000, 2246822519);
    let vols = write_rr_set(&dir, &data);
    let bad = 2usize;
    let range = damage(&vols[bad]);
    assert_the_fixture_is_really_damaged(&dir);

    let mut hint = DamageHint::default();
    for (i, v) in vols.iter().enumerate() {
        let ranges = if i == bad { vec![range] } else { Vec::new() };
        hint.insert(v.file_name().unwrap().to_str().unwrap(), size(v), ranges);
    }
    // Every intact volume is made unreadable: a pass that opened one
    // would fail it as a hard failure, so a clean pass is the proof
    // that nothing touched them - on top of the byte count.
    #[cfg(unix)]
    for (i, v) in vols.iter().enumerate() {
        if i != bad {
            set_mode(v, 0o000);
        }
    }
    let stats = rr_repair_volumes(&dir, &vols, None, Some(&hint), None);
    #[cfg(unix)]
    for (i, v) in vols.iter().enumerate() {
        if i != bad {
            set_mode(v, 0o644);
        }
    }
    let intact_bytes: u64 = vols
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != bad)
        .map(|(_, v)| size(v))
        .sum();
    assert_eq!(stats.hard_failures, 0, "{stats:?}");
    assert_eq!(stats.rewritten, 1, "{stats:?}");
    assert_eq!(stats.bytes_scanned, size(&vols[bad]), "{stats:?}");
    assert_eq!(stats.bytes_skipped, intact_bytes, "{stats:?}");
    assert_eq!(stats.skipped.len(), vols.len() - 1);
    assert!(!stats.skipped.contains(&vols[bad]));

    assert!(try_unrar(&dir, None));
    assert_eq!(
        std::fs::read(dir.join("inner").join("data.bin")).unwrap(),
        data
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn blind_pass_scans_every_volume_as_before() {
    let dir = temp_dir("blind");
    let data = payload(100_000, 374761393);
    let vols = write_rr_set(&dir, &data);
    damage(&vols[1]);
    assert_the_fixture_is_really_damaged(&dir);
    let total: u64 = vols.iter().map(|v| size(v)).sum();

    let stats = rr_repair_volumes(&dir, &vols, None, None, None);
    assert_eq!(stats.hard_failures, 0, "{stats:?}");
    // Only the damaged volume is rewritten - the intact ones open their
    // record, prove the prefix, and are counted separately.
    assert_eq!(stats.rewritten, 1, "{stats:?}");
    assert_eq!(stats.intact, vols.len() - 1, "{stats:?}");
    assert!(stats.skipped.is_empty());
    assert_eq!(stats.bytes_skipped, 0);
    assert_eq!(stats.bytes_scanned, total);

    // And the public entry point, which is the blind form.
    assert!(try_rar_rr_repair(&dir, None));
    assert_eq!(
        std::fs::read(dir.join("inner").join("data.bin")).unwrap(),
        data
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn volumes_outside_par2_coverage_get_the_full_pass() {
    let dir = temp_dir("partial");
    let data = payload(100_000, 2654435761);
    let vols = write_rr_set(&dir, &data);
    let n = vols.len();
    // PAR2 spoke for the first half only; the damage is in the second
    // half, where the hint knows nothing.
    let bad = n - 1;
    damage(&vols[bad]);
    assert_the_fixture_is_really_damaged(&dir);
    let mut hint = DamageHint::default();
    for v in &vols[..n / 2] {
        hint.insert(
            v.file_name().unwrap().to_str().unwrap(),
            size(v),
            Vec::new(),
        );
    }
    for v in &vols[n / 2..] {
        assert_eq!(hint.verdict(v), Verdict::Unknown);
    }

    let stats = rr_repair_volumes(&dir, &vols, None, Some(&hint), None);
    let covered: u64 = vols[..n / 2].iter().map(|v| size(v)).sum();
    let uncovered: u64 = vols[n / 2..].iter().map(|v| size(v)).sum();
    assert_eq!(stats.hard_failures, 0, "{stats:?}");
    assert_eq!(
        stats.rewritten + stats.intact,
        n - n / 2,
        "every uncovered volume opened: {stats:?}"
    );
    assert_eq!(stats.rewritten, 1, "{stats:?}");
    assert_eq!(stats.bytes_skipped, covered);
    assert_eq!(stats.bytes_scanned, uncovered);

    assert!(try_unrar(&dir, None));
    assert_eq!(
        std::fs::read(dir.join("inner").join("data.bin")).unwrap(),
        data
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_wrong_hint_costs_a_second_pass_not_the_repair() {
    let dir = temp_dir("wrong");
    let data = payload(100_000, 2246822519);
    let vols = write_rr_set(&dir, &data);
    damage(&vols[1]);
    assert_the_fixture_is_really_damaged(&dir);
    // The hint vouches for EVERY volume, the damaged one included.
    let mut hint = DamageHint::default();
    for v in &vols {
        hint.insert(
            v.file_name().unwrap().to_str().unwrap(),
            size(v),
            Vec::new(),
        );
    }
    assert!(try_rar_rr_repair_hinted(&dir, None, Some(&hint)));
    assert_eq!(
        std::fs::read(dir.join("inner").join("data.bin")).unwrap(),
        data
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn hinted_entry_point_repairs_and_extracts() {
    let dir = temp_dir("entry");
    let data = payload(100_000, 374761393);
    let vols = write_rr_set(&dir, &data);
    let range = damage(&vols[0]);
    assert_the_fixture_is_really_damaged(&dir);
    let mut hint = DamageHint::default();
    for (i, v) in vols.iter().enumerate() {
        let ranges = if i == 0 { vec![range] } else { Vec::new() };
        hint.insert(v.file_name().unwrap().to_str().unwrap(), size(v), ranges);
    }
    assert!(try_rar_rr_repair_hinted(&dir, None, Some(&hint)));
    assert_eq!(
        std::fs::read(dir.join("inner").join("data.bin")).unwrap(),
        data
    );
    assert!(
        !std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().contains("rrtmp")),
        "no repair temp may survive"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_length_mismatch_downgrades_a_named_volume_to_unknown() {
    let dir = temp_dir("length");
    let p = dir.join("set.rar");
    std::fs::write(&p, b"Rar!\x1a\x07\x01\x00 not really").unwrap();
    let mut hint = DamageHint::default();
    hint.insert("set.rar", size(&p) + 1, Vec::new());
    assert_eq!(hint.verdict(&p), Verdict::Unknown);
    hint.insert("set.rar", size(&p), Vec::new());
    assert_eq!(hint.verdict(&p), Verdict::Intact);
    hint.insert("set.rar", size(&p), vec![(0, 4)]);
    assert_eq!(hint.verdict(&p), Verdict::Damaged(vec![(0, 4)]));
    assert_eq!(hint.verdict(&dir.join("other.rar")), Verdict::Unknown);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn from_reports_maps_blocks_to_clipped_byte_ranges() {
    use nzbkit::live::SlotReport;
    let reports = vec![
        (
            0,
            SlotReport {
                par2_name: Some("a.part01.rar".into()),
                total_blocks: 3,
                bad_blocks: vec![0, 2],
                live_blocks: 3,
                readback_blocks: 0,
                length: 2_500,
                prefix_md5: None,
            },
        ),
        (
            1,
            SlotReport {
                par2_name: Some("a.part02.rar".into()),
                total_blocks: 3,
                bad_blocks: Vec::new(),
                live_blocks: 3,
                readback_blocks: 0,
                length: 3_000,
                prefix_md5: None,
            },
        ),
        (
            2,
            SlotReport {
                par2_name: Some("a.nfo".into()),
                total_blocks: 0,
                bad_blocks: vec![0],
                live_blocks: 0,
                readback_blocks: 1,
                length: 77,
                prefix_md5: None,
            },
        ),
        (
            3,
            SlotReport {
                par2_name: None,
                total_blocks: 0,
                bad_blocks: Vec::new(),
                live_blocks: 0,
                readback_blocks: 0,
                length: 0,
                prefix_md5: None,
            },
        ),
    ];
    let hint = DamageHint::from_reports(&reports, 1_000);
    let dir = temp_dir("reports");
    for (name, len) in [
        ("a.part01.rar", 2_500),
        ("a.part02.rar", 3_000),
        ("a.nfo", 77),
    ] {
        std::fs::write(dir.join(name), vec![0u8; len]).unwrap();
    }
    // Last block is short: clipped to the file length.
    assert_eq!(
        hint.verdict(&dir.join("a.part01.rar")),
        Verdict::Damaged(vec![(0, 1_000), (2_000, 2_500)])
    );
    assert_eq!(hint.verdict(&dir.join("a.part02.rar")), Verdict::Intact);
    // No IFSC, MD5 failed: the whole file.
    assert_eq!(
        hint.verdict(&dir.join("a.nfo")),
        Verdict::Damaged(vec![(0, 77)])
    );
    let _ = RrPassStats::default();
    let _ = std::fs::remove_dir_all(&dir);
}

/// The measurement behind the TODO §11 (b) close note: blind pass vs
/// hinted pass over a 24 x 8 MiB stored RAR5 set with one damaged
/// volume. `cargo test --release -p nzbfast --bin nzbfast
/// rr_hint_wall_time -- --ignored --nocapture`.
#[test]
#[ignore]
fn rr_hint_wall_time() {
    let dir = temp_dir("wall");
    let data = payload(24 * 2 * 1024 * 1024, 2654435761);
    let volumes = rf::stored_volume_set_with_recovery(
        &[Member::unix(b"inner/data.bin", &data)],
        8 * 1024 * 1024,
        Some(5),
    );
    let mut vols = Vec::new();
    for (index, bytes) in volumes.iter().enumerate() {
        let p = dir.join(format!("set.part{:02}.rar", index + 1));
        std::fs::write(&p, bytes).unwrap();
        vols.push(p);
    }
    let pristine: Vec<Vec<u8>> = vols.iter().map(|v| std::fs::read(v).unwrap()).collect();
    let bad = vols.len() / 2;
    let restore = |vols: &[PathBuf]| {
        for (v, b) in vols.iter().zip(&pristine) {
            std::fs::write(v, b).unwrap();
        }
        let _ = std::fs::remove_dir_all(dir.join("inner"));
    };
    let mut hint = DamageHint::default();
    let mut range = (0, 0);
    for (i, v) in vols.iter().enumerate() {
        hint.insert(
            v.file_name().unwrap().to_str().unwrap(),
            size(v),
            Vec::new(),
        );
        if i == bad {
            range = damage(v);
        }
    }
    hint.insert(
        vols[bad].file_name().unwrap().to_str().unwrap(),
        size(&vols[bad]),
        vec![range],
    );
    let total: u64 = vols.iter().map(|v| size(v)).sum();
    eprintln!(
        "set: {} volumes, {:.1} MB, volume {} damaged",
        vols.len(),
        total as f64 / 1e6,
        bad + 1
    );
    for round in 0..3 {
        restore(&vols);
        damage(&vols[bad]);
        let t = std::time::Instant::now();
        assert!(try_rar_rr_repair(&dir, None));
        let blind = t.elapsed();
        restore(&vols);
        damage(&vols[bad]);
        let t = std::time::Instant::now();
        assert!(try_rar_rr_repair_hinted(&dir, None, Some(&hint)));
        let hinted = t.elapsed();
        assert_eq!(
            std::fs::read(dir.join("inner").join("data.bin")).unwrap(),
            data
        );
        // And the RR pass on its own, without the extraction both arms pay.
        restore(&vols);
        damage(&vols[bad]);
        let t = std::time::Instant::now();
        let blind_pass = rr_repair_volumes(&dir, &vols, None, None, None);
        let pass_blind = t.elapsed();
        restore(&vols);
        damage(&vols[bad]);
        let t = std::time::Instant::now();
        let hinted_pass = rr_repair_volumes(&dir, &vols, None, Some(&hint), None);
        let pass_hinted = t.elapsed();
        assert_eq!(blind_pass.hard_failures + hinted_pass.hard_failures, 0);
        eprintln!(
            "round {round}: end-to-end blind {blind:.2?} hinted {hinted:.2?} ({:.2}x); RR pass alone blind {pass_blind:.2?} ({:.0} MB read) hinted {pass_hinted:.2?} ({:.0} MB read, {:.0} MB skipped) ({:.1}x)",
            blind.as_secs_f64() / hinted.as_secs_f64(),
            blind_pass.bytes_scanned as f64 / 1e6,
            hinted_pass.bytes_scanned as f64 / 1e6,
            hinted_pass.bytes_skipped as f64 / 1e6,
            pass_blind.as_secs_f64() / pass_hinted.as_secs_f64()
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_damaged_volume_without_a_record_still_fails_the_rung_under_a_hint() {
    let dir = temp_dir("norecord");
    let data = payload(100_000, 2246822519);
    // No recovery record anywhere.
    let volumes = rf::compressed_volume_set(&[Member::unix(b"inner/data.bin", &data)], 64 * 1024);
    let mut vols = Vec::new();
    for (index, bytes) in volumes.iter().enumerate() {
        let p = dir.join(format!("set.part{:02}.rar", index + 1));
        std::fs::write(&p, bytes).unwrap();
        vols.push(p);
    }
    let range = damage(&vols[1]);
    assert_the_fixture_is_really_damaged(&dir);
    let mut hint = DamageHint::default();
    for (i, v) in vols.iter().enumerate() {
        let ranges = if i == 1 { vec![range] } else { Vec::new() };
        hint.insert(v.file_name().unwrap().to_str().unwrap(), size(v), ranges);
    }
    // The intact volumes are skipped, the damaged one has nothing to
    // repair with: that is the old "could not save the set", and the
    // skips must not promote it into an extraction attempt.
    assert!(!try_rar_rr_repair_hinted(&dir, None, Some(&hint)));
    assert!(!dir.join("inner").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A volume named AT the component cap must still reach its recovery
/// record.
///
/// `rr_repair_volume` claims a unique temp beside the volume BEFORE it
/// has looked at the archive at all, and it used to spell that temp
/// `path.with_extension("rrtmp{n}")`. `with_extension` REPLACES, so it
/// grows whenever the new extension is longer than the old, and `.rar`
/// -> `.rrtmp0` always is: a leaf at 255 bytes - which is what
/// `sanitize_out_name` hands back for any long posted name, capping being
/// what produced it - becomes 258, and `create_new` refuses it with
/// `ENAMETOOLONG` (measured on APFS 31 Aug 2026: 255 creates, 256 does
/// not). The whole loop then ran out of candidates and the RR pass gave
/// up on the volume before reading a byte of it.
///
/// Driven through a `.rar` that is NOT an archive, which is exactly what
/// `collect_rar_volumes` hands this function - it takes any `.rar`-suffixed
/// entry - and which puts the answer one step past the temp claim: the
/// error names the SIGNATURE, so reaching it proves the temp was taken.
/// A pre-fix tree cannot get there; it fails at the claim.
#[test]
fn a_volume_named_at_the_cap_gets_past_the_repair_temp_claim() {
    let dir = std::env::temp_dir().join(format!(
        "nzbfast-rrtmpcap-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let name = nzbkit::disk::sanitize_out_name(&format!("{}.rar", "y".repeat(400)));
    assert_eq!(name.len(), 255, "the premise moved");
    let vol = dir.join(&name);
    std::fs::write(&vol, b"not an archive at all").unwrap();

    let e = super::rr_repair_volume(&vol, None).expect_err("nothing here is repairable");
    assert!(
        e.to_string().contains("not a RAR5 volume"),
        "the temp claim must be the step this gets PAST, not the one it \
         dies at: {e}"
    );
    // And the claim cleans up after itself, whatever name it took.
    let strays: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|x| x.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains("rrtmp"))
        .collect();
    assert!(strays.is_empty(), "repair temps left behind: {strays:?}");

    let _ = std::fs::remove_dir_all(&dir);
}

/// The RR pass over an ENCRYPTED set derives its RAR 5 key once, not
/// once per volume (research/RAR-PERF-AUDIT-2026-09-02.md, round 2).
///
/// No counting hook reaches this crate (rars keeps `derive_count`
/// `cfg(test)`-private), so this is a timing: the same header-encrypted
/// ten-volume set opened through one shared session (`rr_repair_volume_in`,
/// the production loop's shape) against one fresh session per volume
/// (`rr_repair_volume`, the pre-fix shape). PBKDF2-HMAC-SHA256 at 2^15
/// rounds is milliseconds even with SHA extensions, so nine of them
/// saved clear the noise of a `-m0` parse by a wide margin. The set
/// carries no recovery record, so every volume answers `NoRecord` and
/// the parse is all the pass does.
///
/// Needs an external `rar` (RAR_BIN, default `rar` on PATH) to write a
/// `-hp` set; skips with a note when there is none. `#[ignore]` because
/// it is a timing, run by hand.
#[test]
#[ignore]
fn encrypted_rr_pass_derives_the_key_once_per_set() {
    let bin = std::env::var("RAR_BIN").unwrap_or_else(|_| "rar".into());
    let dir = temp_dir("enc-once");
    std::fs::write(dir.join("payload.bin"), payload(5 << 20, 0x9e37_79b9)).unwrap();
    let st = std::process::Command::new(&bin)
        .current_dir(&dir)
        .args([
            "a",
            "-m0",
            "-ep",
            "-idq",
            "-v2m",
            "-hpPW",
            "encset.rar",
            "payload.bin",
        ])
        .status();
    let Ok(st) = st else {
        eprintln!("skipping: no `rar` binary (set RAR_BIN)");
        return;
    };
    assert!(st.success(), "rar a failed: {st}");
    let mut vols: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "rar"))
        .collect();
    vols.sort();
    assert!(
        vols.len() >= 10,
        "expected a ten-volume set, got {}",
        vols.len()
    );

    let time = |shared: bool| {
        let t = std::time::Instant::now();
        let mut session = rars::ReadSession::new(rars::ArchiveReadOptions::with_optional_password(
            Some(b"PW"),
        ));
        for v in &vols {
            let r = if shared {
                rr_repair_volume_in(&mut session, v, Some("PW"), None)
            } else {
                rr_repair_volume(v, Some("PW"))
            };
            assert!(
                matches!(r, Ok(RrRepair::NoRecord)),
                "{}: {r:?}",
                v.display()
            );
        }
        t.elapsed()
    };
    // Warm the page cache and the code path once, then pair the arms.
    let _ = time(true);
    let mut per_volume = Vec::new();
    let mut shared = Vec::new();
    for _ in 0..3 {
        per_volume.push(time(false));
        shared.push(time(true));
    }
    let min = |v: &[std::time::Duration]| v.iter().min().copied().unwrap();
    eprintln!(
        "{} volumes: per-volume sessions {:?}, one shared session {:?}",
        vols.len(),
        min(&per_volume),
        min(&shared)
    );
    assert!(
        min(&shared) < min(&per_volume),
        "a shared session must beat a session per volume: {shared:?} vs {per_volume:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ------------------------------- the embedded-recovery-record A/B harness
//
// `#[ignore]`d on purpose, exactly as the `.rev` pair in
// `rarfix_rev_recovery_tests.rs` is: these are benchmark drivers, not
// assertions, and they want a quiet box and a set far larger than a unit
// test should build. They live HERE, beside `write_rr_set`, rather than in
// a `research/` replica, because `rr_repair_volume` is `pub(crate)` and a
// replica measures a copy of the path - the caveat the 16 Sep profile note
// had to carry.
//
// They drive the SECOND `repair_cap()` consumer: `rarfix.rs`'s embedded
// recovery-record repair, `repair_recovery_to_path` plus the raw RAR5
// recovery-chunk scan fallback for headers too damaged to parse. Section 8
// of `research/NZBFAST-REPAIR-SCAN-THREADING-2026-09-16.md` measured only
// the `.rev` fold at the other call site and says at length that nothing
// there is a statement about this path.
//
//   RRSCAN_SET       directory holding the kept set (built once)
//   RRSCAN_WORK      a work copy made of HARD LINKS to it
//   RRSCAN_SIZES     "<count>x<MiB>" for the builder - payload MiB PER
//                    VOLUME, so the volume FILE is that plus its record
//   RRSCAN_RECOVERY  recovery-record percent, default 20
//   RRSCAN_VICTIM    1-based volume to damage, default 1
//   RRSCAN_DAMAGE    payload | headers | none - which prebuilt damaged
//                    variant the work copy links in as the victim
//   RRSCAN_DAMAGE_PCT  damaged run as a percent of the volume, default 1
//   RRSCAN_BUDGET_MIB  process budget; `repair_cap()` is a quarter of it,
//                    clamped to [8 MiB, 512 MiB], so a ladder over the
//                    budget is a ladder over the cap with no production
//                    edit anywhere
//
// The damaged victims are built ONCE into the kept set as `.dmg-payload` /
// `.dmg-headers` siblings and hard-linked in under the volume's real name,
// rather than written fresh per run. That is what makes a cold arm
// possible at all: a victim written by the parent immediately before the
// run is warm in the page cache by construction, and it is the one file
// the repair reads most.

/// Deterministic, incompressible-ish payload, cheap enough to fill a GiB.
/// An xorshift rather than `payload()`'s multiply - the same job, but
/// `payload` allocates through a `flat_map` over 4-byte arrays and is far
/// too slow at this size.
fn rrscan_payload(len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    for chunk in out.chunks_mut(8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let bytes = state.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    out
}

/// The ONE serializer for `nzbkit::mem::PROCESS_BUDGET` among `rarfix`'s
/// tests, taken by every test in this crate that moves it.
///
/// The budget is a process-global: one value for the whole binary. Two
/// `#[ignore]`d benchmark drivers move it - `rrscan_one_repair` below and
/// `rarfix_rev_recovery_tests::revscan_one_repair` - and each is normally
/// run one-per-process by its A/B driver, which is exactly the arrangement
/// that makes the collision invisible: nextest gives every test its own
/// process, so nothing in CI or in an ordinary sweep can show it, and it
/// would surface as a flake under `cargo test -- --include-ignored` with
/// both drivers' env set, on somebody else's push. A lock costs nothing in
/// the one-per-process case and is the only thing that makes the other case
/// correct, so both take it as their FIRST statement and hold it past every
/// read of the value.
///
/// It lives in this test module rather than in a `testseam.rs` of its own
/// only because a new file would need a `mod` line in `rarfix.rs`, which
/// claim `nzbfast-fold-window-land-and-sweep-16sep` holds. A sibling test
/// module reaches it as `super::rrhint_tests::one_budget_test_at_a_time`.
/// If that file is free later, this belongs beside the door it guards.
pub(crate) fn one_budget_test_at_a_time() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    // Poison is nothing here: every taker publishes the budget it wants on
    // the way in, so a panicking predecessor leaves nothing to inherit.
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// Byte-compare two files without holding either in memory.
fn same_bytes(a: &std::path::Path, b: &std::path::Path) -> bool {
    use std::io::Read;
    let (mut fa, mut fb) = match (std::fs::File::open(a), std::fs::File::open(b)) {
        (Ok(fa), Ok(fb)) => (fa, fb),
        _ => return false,
    };
    if fa.metadata().map(|m| m.len()).ok() != fb.metadata().map(|m| m.len()).ok() {
        return false;
    }
    let (mut ba, mut bb) = (vec![0u8; 1 << 20], vec![0u8; 1 << 20]);
    loop {
        let n = match fa.read(&mut ba) {
            Ok(n) => n,
            Err(_) => return false,
        };
        if n == 0 {
            return true;
        }
        if fb.read_exact(&mut bb[..n]).is_err() || ba[..n] != bb[..n] {
            return false;
        }
    }
}

fn rrscan_env(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.into())
}

/// Build the kept set once, with both damaged variants of the victim
/// beside it. `cargo test --release -p nzbfast-unpack --lib --
/// --ignored --exact ...::rrscan_build_set`.
#[test]
#[ignore]
fn rrscan_build_set() {
    let dir = PathBuf::from(std::env::var("RRSCAN_SET").expect("RRSCAN_SET"));
    let spec = rrscan_env("RRSCAN_SIZES", "4x64");
    let (count, mib) = spec.split_once('x').expect("RRSCAN_SIZES=<count>x<MiB>");
    let count: usize = count.parse().unwrap();
    let mib: usize = mib.parse().unwrap();
    let percent: u64 = rrscan_env("RRSCAN_RECOVERY", "20").parse().unwrap();
    let victim: usize = rrscan_env("RRSCAN_VICTIM", "1").parse().unwrap();
    let damage_pct: usize = rrscan_env("RRSCAN_DAMAGE_PCT", "1").parse().unwrap();

    // STORED, not compressed: the payload is incompressible by
    // construction, so compressing it is pure build cost, and a stored
    // member is what a real usenet posting of already-compressed media
    // carries anyway. The repair path under measurement never looks at
    // the member's compression method.
    let data = rrscan_payload(count * mib * 1024 * 1024);
    let volumes = rf::stored_volume_set_with_recovery(
        &[Member::unix(b"inner/data.bin", &data)],
        mib * 1024 * 1024,
        Some(percent),
    );
    assert!(
        volumes.len() >= count,
        "expected at least {count} volumes, got {}",
        volumes.len()
    );

    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut paths = Vec::new();
    for (index, bytes) in volumes.iter().enumerate() {
        let p = dir.join(format!("set.part{:02}.rar", index + 1));
        std::fs::write(&p, bytes).unwrap();
        paths.push(p);
    }
    drop(data);

    // The two damaged variants, built once and never rewritten.
    let target = &paths[victim - 1];
    let clean = std::fs::read(target).unwrap();

    // (a) payload damage: a run in the middle, which the headers survive,
    //     so `read_path` parses and the measured call is
    //     `repair_recovery_to_path`.
    let mut bad = clean.clone();
    let start = bad.len() / 3;
    let end = (start + (bad.len() * damage_pct / 100).max(16)).min(bad.len());
    for b in &mut bad[start..end] {
        *b ^= 0x5a;
    }
    std::fs::write(target.with_extension("rar.dmg-payload"), &bad).unwrap();

    // (b) header damage: everything after the 8-byte RAR5 signature for a
    //     kilobyte, so the parse fails and the measured call is the raw
    //     recovery-chunk scan fallback. The signature is kept because the
    //     fallback refuses a non-RAR5 file outright.
    let mut hdr = clean.clone();
    let stop = 1024.min(hdr.len());
    for b in &mut hdr[8..stop] {
        *b ^= 0xa5;
    }
    std::fs::write(target.with_extension("rar.dmg-headers"), &hdr).unwrap();

    // Prove each variant reaches the branch it is for, HERE rather than in
    // the timed run - the probe reads the file and would warm it.
    let probes = [
        ("payload", target.with_extension("rar.dmg-payload"), true),
        ("headers", target.with_extension("rar.dmg-headers"), false),
    ];
    for (name, path, want_parse) in probes {
        let mut session = rars::ReadSession::new(rars::ArchiveReadOptions::default());
        let parsed = session.read_path(&path).is_ok();
        assert_eq!(
            parsed,
            want_parse,
            "the {name} variant must {} parse, so the run takes the branch it is for",
            if want_parse { "" } else { "NOT" }
        );
        println!(
            "VARIANT {name} parses={parsed} branch={}",
            if parsed {
                "repair_recovery_to_path"
            } else {
                "raw recovery-chunk scan"
            }
        );
    }

    println!(
        "BUILT {} volumes, {} bytes each (payload {mib} MiB + {percent}% record), \
         victim {victim}, damaged run {} bytes ({damage_pct}%)",
        volumes.len(),
        clean.len(),
        end - start
    );
}

/// One timed embedded-recovery repair, in this process. Prints `TOTAL
/// <ms>` and byte-compares the repaired volume against the kept clean
/// original before it reports anything - a fast wrong answer is not a
/// result.
#[test]
#[ignore]
fn rrscan_one_repair() {
    let _serial = one_budget_test_at_a_time();
    let kept = PathBuf::from(std::env::var("RRSCAN_SET").expect("RRSCAN_SET"));
    let work = PathBuf::from(std::env::var("RRSCAN_WORK").expect("RRSCAN_WORK"));
    let victim: usize = rrscan_env("RRSCAN_VICTIM", "1").parse().unwrap();
    let damage = rrscan_env("RRSCAN_DAMAGE", "payload");

    // The arm: publish a process budget so `repair_cap()` lands where the
    // caller wants it. Nothing in production code moves.
    if let Ok(mib) = std::env::var("RRSCAN_BUDGET_MIB") {
        nzbkit::mem::set_process_budget(nzbkit::mem::MemBudget {
            total: mib.parse::<u64>().unwrap() * 1024 * 1024,
        });
    }

    let name = format!("set.part{victim:02}.rar");
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).unwrap();
    for entry in std::fs::read_dir(&kept).unwrap().flatten() {
        let leaf = entry.file_name().to_string_lossy().into_owned();
        // The damaged variants are linked in UNDER THE VICTIM'S NAME
        // below; their own names never appear in the work copy.
        if !leaf.ends_with(".rar") {
            continue;
        }
        if leaf == name && damage != "none" {
            continue;
        }
        std::fs::hard_link(entry.path(), work.join(&leaf)).unwrap();
    }
    if damage != "none" {
        let variant = kept.join(format!("{name}.dmg-{damage}"));
        std::fs::hard_link(&variant, work.join(&name))
            .unwrap_or_else(|e| panic!("no prebuilt {} ({e})", variant.display()));
    }

    let target = work.join(&name);
    // Peak is a HIGH-WATER, so it has to be read the moment the repair
    // returns and before the byte-compare below - which reads two whole
    // volumes and, on the 2 GiB set, was itself the whole of a 4,956 MiB
    // "peak" the first version of this driver reported. The baseline is
    // taken too, so what is published is the repair's own rise over a
    // process that has so far only made hard links.
    let peak_before = nzbkit::mem::peak_rss().unwrap_or(0);
    let start = std::time::Instant::now();
    let outcome = rr_repair_volume(&target, None);
    let elapsed = start.elapsed();
    let peak_after = nzbkit::mem::peak_rss().unwrap_or(0);

    let outcome = outcome.unwrap_or_else(|e| panic!("the repair failed: {e}"));
    if damage == "none" {
        assert!(
            matches!(outcome, RrRepair::PrefixIntact),
            "an undamaged volume must report its prefix intact, got {outcome:?}"
        );
    } else {
        assert!(
            matches!(outcome, RrRepair::Rebuilt),
            "a damaged volume must report a rebuild, got {outcome:?}"
        );
        // STREAMED, 1 MiB at a time, rather than two `fs::read`s: a whole
        // volume in memory twice is what contaminated the peak above, and
        // it would do so again for anyone who moves the reading point.
        assert!(
            same_bytes(&target, &kept.join(&name)),
            "the repaired volume is not byte-identical to the clean original"
        );
    }
    let _ = std::fs::remove_dir_all(&work);
    // CAP is the READBACK of the arm, not a restatement of the env: a
    // budget the production call never consults would leave every arm
    // measuring the same thing and every outcome check would still pass
    // (memory topic `nzbfast-absent-fault-passes-every-outcome-check`).
    // Print what `rarfix.rs:1515` itself would read, from the same call.
    //
    // PEAK is the other half of the question, and for THIS consumer it may
    // be the whole of it: the comment at that call site says the budget is
    // there to keep an 8-20 GB volume repair from going resident, which is
    // a claim about memory and not about wall time. A cap that moves no
    // clock may still be moving this.
    println!(
        "CAP {} PEAK {} BASE {} TOTAL {:.3}",
        nzbkit::mem::process_budget().repair_cap(),
        peak_after,
        peak_before,
        elapsed.as_secs_f64() * 1000.0
    );
}

/// Gemini 14 Oct sweep M10: a bare-numeric RAR set (`movie.001`,
/// `movie.002`, ...) is ONE group for the RR pass, not one group per
/// volume. `release_stem` leaves `movie.001` whole, so the old grouping
/// split the set into singletons and resolved the password per volume -
/// which loses it for a damaged volume whose own crypt record no longer
/// parses. A named set beside it keeps its own group, and a numeric file
/// WITHOUT the RAR magic is not folded into anyone's.
#[test]
fn rr_groups_fold_a_numeric_rar_set_into_one_group() {
    use super::rrhint::rr_groups;
    let dir = temp_dir("numgroups");
    let mut vols = Vec::new();
    for name in [
        "movie.001",
        "movie.002",
        "movie.003",
        "other.part1.rar",
        "other.part2.rar",
    ] {
        let p = dir.join(name);
        std::fs::write(&p, b"Rar!\x1a\x07\x01\x00padding-padding").unwrap();
        vols.push(p);
    }
    let plain = dir.join("notes.004");
    std::fs::write(&plain, b"not an archive at all").unwrap();
    vols.push(plain);

    let groups = rr_groups(&vols);
    let mut sizes: Vec<usize> = groups.values().map(|g| g.len()).collect();
    sizes.sort();
    assert_eq!(sizes, vec![1, 2, 3], "{groups:?}");
    let movie = groups
        .values()
        .find(|g| g.len() == 3)
        .expect("the numeric set is one group");
    assert!(
        movie.iter().all(|p| p
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("movie.")),
        "{movie:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// Issue 115: an unrepairable job sat in Repairing for 14 hours because one
// volume's RR repair never returned, and nothing could stop the pass - not
// a delete, not a clock. These pin the three ways it now ends early.

/// Damage well past the fixture's 20% record, leaving the headers alone so
/// the record is found and REFUSES rather than the volume failing to parse.
fn damage_past_the_record(path: &std::path::Path) {
    let mut bytes = std::fs::read(path).unwrap();
    let (start, end) = (bytes.len() / 10, bytes.len() * 7 / 10);
    for b in &mut bytes[start..end] {
        *b ^= 0x5a;
    }
    std::fs::write(path, &bytes).unwrap();
}

fn repair_temps(dir: &std::path::Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains("rrtmp") || n.contains("rrstage"))
        .collect()
}

#[test]
fn the_pass_stops_at_the_first_volume_it_cannot_repair() {
    // Both callers read one hard failure as "could not save the set", so a
    // volume opened after it is read for nothing. The reported job read 41
    // of them after its first refusal, and the second never came back.
    let dir = temp_dir("stop-first");
    let data = payload(100_000, 2246822519);
    let vols = write_rr_set(&dir, &data);
    damage_past_the_record(&vols[0]);
    damage_past_the_record(&vols[2]);
    let after = std::fs::read(&vols[2]).unwrap();

    let stats = rr_repair_volumes(&dir, &vols, None, None, None);
    assert_eq!(stats.hard_failures, 1, "{stats:?}");
    assert_eq!(stats.stopped, Some(RrStopped::Unrepairable), "{stats:?}");
    assert_eq!(
        stats.bytes_scanned,
        size(&vols[0]),
        "nothing after the refusal is read"
    );
    assert_eq!(
        stats.rewritten + stats.intact + stats.no_record,
        0,
        "{stats:?}"
    );
    assert_eq!(std::fs::read(&vols[2]).unwrap(), after);
    assert!(repair_temps(&dir).is_empty(), "{:?}", repair_temps(&dir));
    assert!(!try_rar_rr_repair(&dir, None));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_cancelled_pass_opens_nothing_and_does_not_extract() {
    let dir = temp_dir("cancelled");
    let data = payload(100_000, 374761393);
    let vols = write_rr_set(&dir, &data);
    damage(&vols[1]);
    let cancel = crate::streamhub::SideCancel::new();
    cancel.cancel();

    let stats = rr_repair_volumes(&dir, &vols, None, None, Some(&cancel));
    assert_eq!(stats.stopped, Some(RrStopped::Cancelled), "{stats:?}");
    assert_eq!(stats.bytes_scanned, 0, "{stats:?}");
    // The same set repairs fine uncancelled, so the refusal below is the
    // cancel and not the fixture.
    assert_eq!(
        try_rar_rr_repair_hinted_why(&dir, None, None, Some(&cancel)),
        Err(None)
    );
    assert!(
        !dir.join("inner").exists(),
        "a cancelled rung must not extract"
    );
    assert!(try_rar_rr_repair(&dir, None));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A "volume" whose open never returns: a FIFO with no writer. Opening it
/// for reading parks the thread at no CPU until something opens the other
/// end - the same signature as the reported hang, with nothing to fix
/// inside the repair, which is the point: what is under test is that the
/// PASS can leave.
#[cfg(unix)]
fn wedged_volume(dir: &std::path::Path) -> PathBuf {
    let p = dir.join("wedged.part01.rar");
    let made = std::process::Command::new("mkfifo")
        .arg(&p)
        .status()
        .unwrap();
    assert!(made.success(), "mkfifo failed");
    p
}

/// Unpark whatever is blocked opening `fifo`, so a walked-away worker can
/// finish and exit instead of outliving the test.
#[cfg(unix)]
fn release(fifo: &std::path::Path) {
    let _ = std::fs::OpenOptions::new().write(true).open(fifo);
}

#[cfg(unix)]
#[test]
fn a_delete_reaches_a_volume_repair_that_never_returns() {
    let dir = temp_dir("wedge-cancel");
    let fifo = wedged_volume(&dir);
    let cancel = std::sync::Arc::new(crate::streamhub::SideCancel::new());
    let (tx, rx) = std::sync::mpsc::channel();
    {
        let (dir, fifo, cancel) = (dir.clone(), fifo.clone(), cancel.clone());
        std::thread::spawn(move || {
            let stats = rr_repair_volumes(&dir, &[fifo], None, None, Some(&cancel));
            let _ = tx.send(stats);
        });
    }
    // Long enough that the worker is inside the open, not before it.
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert!(rx.try_recv().is_err(), "the fixture must actually wedge");
    cancel.cancel();
    let stats = rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("a cancel did not reach a wedged volume repair");
    assert_eq!(stats.stopped, Some(RrStopped::Cancelled), "{stats:?}");
    assert_eq!(
        stats.hard_failures, 0,
        "a cancel is not a failure: {stats:?}"
    );
    release(&fifo);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn a_volume_repair_past_its_deadline_is_given_up() {
    // The deadline itself is minutes; the mechanism is the same at any
    // length, so drive the worker directly with a short one.
    let dir = temp_dir("wedge-deadline");
    let fifo = wedged_volume(&dir);
    let worker = super::rrhint::VolumeWorker::start(dir.clone(), Vec::new(), None).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    {
        let fifo = fifo.clone();
        std::thread::spawn(move || {
            let wait = worker.repair(&fifo, None, std::time::Duration::from_millis(500));
            let _ = tx.send(matches!(wait, super::rrhint::VolumeWait::Wedged));
        });
    }
    let wedged = rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the deadline did not end the wait");
    assert!(wedged, "a repair past its deadline must read as wedged");
    release(&fifo);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_volume_deadline_is_minutes_not_seconds() {
    // A floor for the slow-but-moving case, and growth with the volume.
    assert_eq!(volume_deadline(0).as_secs(), 300);
    assert_eq!(volume_deadline(117 << 20).as_secs(), 417);
    assert!(volume_deadline(4 << 30) > std::time::Duration::from_secs(3600));
}

/// Hold `vol`'s publish at `stage`, returning the two barriers. The caller
/// waits the first (the worker is there) and the second (let it go), and
/// clears the hook once the worker has finished.
fn hold_publish(
    vol: &std::path::Path,
    stage: crate::rarfix::RrStage,
) -> (
    std::sync::Arc<std::sync::Barrier>,
    std::sync::Arc<std::sync::Barrier>,
) {
    let open = std::sync::Arc::new(std::sync::Barrier::new(2));
    let release = std::sync::Arc::new(std::sync::Barrier::new(2));
    crate::rarfix::RR_PUBLISH_BARRIER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push((vol.to_path_buf(), stage, open.clone(), release.clone()));
    (open, release)
}

fn clear_publish_hook(vol: &std::path::Path) {
    crate::rarfix::RR_PUBLISH_BARRIER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retain(|(p, ..)| p != vol);
}

/// 6 Nov 2026 sweep F1: a pass that walked away from a volume is never
/// overwritten by that volume's late repair.
///
/// The worker used to read the walk-away flag once, before flushing its
/// rebuilt temp, and rename unconditionally after the flush. A cancel that
/// landed while the flush blocked returned at once; the job moved on - a
/// retry re-fetched the volume, say - and the flush then finished and the
/// old rebuild was renamed over the newer bytes. This holds the worker
/// between the flush and the publish, cancels, puts a NEW owner's bytes
/// at the path, and lets the worker go: the new bytes must survive and the
/// temp must be gone.
#[test]
fn a_cancelled_volume_repair_never_publishes_after_the_pass_left() {
    let dir = temp_dir("rr-cancel-publish");
    let vols = write_rr_set(&dir, &payload(100_000, 2654435761));
    damage(&vols[1]);
    let vol = vols[1].clone();
    let (open, release) = hold_publish(&vol, crate::rarfix::RrStage::BeforeClaim);

    let worker = super::rrhint::VolumeWorker::start(dir.clone(), vols.clone(), None).unwrap();
    let cancel = std::sync::Arc::new(crate::streamhub::SideCancel::new());
    let (tx, rx) = std::sync::mpsc::channel();
    let owner = {
        let (vol, cancel) = (vol.clone(), cancel.clone());
        std::thread::spawn(move || {
            let wait = worker.repair(&vol, Some(&cancel), std::time::Duration::from_secs(600));
            let _ = tx.send(matches!(wait, super::rrhint::VolumeWait::Cancelled));
            worker
        })
    };
    open.wait(); // rebuilt and flushed, about to decide
    cancel.cancel();
    let cancelled = rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("a cancel during the publish window did not end the wait");
    assert!(cancelled, "the pass must report the cancel");
    // The job has moved on: something else owns this path now.
    let newer = b"Rar!\x1a\x07\x01\x00 a newer owner's bytes".to_vec();
    std::fs::write(&vol, &newer).unwrap();
    release.wait();
    // Dropping the worker hangs up its channel, so its thread finishes
    // the volume it holds and exits; wait for the temp to go.
    drop(owner.join().unwrap());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !repair_temps(&dir).is_empty() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    clear_publish_hook(&vol);
    assert_eq!(
        std::fs::read(&vol).unwrap(),
        newer,
        "the late repair renamed its stale rebuild over the newer owner's volume"
    );
    assert!(repair_temps(&dir).is_empty(), "{:?}", repair_temps(&dir));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The other side of the same arbiter: a publish already CLAIMED is the
/// answer, so a cancel landing in it waits for that one rename and reports
/// the volume rebuilt rather than walking away while it lands.
#[test]
fn a_cancel_during_a_claimed_publish_takes_the_publish_as_the_answer() {
    let dir = temp_dir("rr-publish-wins");
    let data = payload(100_000, 40503);
    let vols = write_rr_set(&dir, &data);
    let pristine = std::fs::read(&vols[1]).unwrap();
    damage(&vols[1]);
    let vol = vols[1].clone();
    let (open, release) = hold_publish(&vol, crate::rarfix::RrStage::AfterClaim);

    let worker = super::rrhint::VolumeWorker::start(dir.clone(), vols.clone(), None).unwrap();
    let cancel = std::sync::Arc::new(crate::streamhub::SideCancel::new());
    let (tx, rx) = std::sync::mpsc::channel();
    {
        let (vol, cancel) = (vol.clone(), cancel.clone());
        std::thread::spawn(move || {
            let wait = worker.repair(&vol, Some(&cancel), std::time::Duration::from_secs(600));
            let _ = tx.send(matches!(
                wait,
                super::rrhint::VolumeWait::Done(Ok(RrRepair::Rebuilt))
            ));
        });
    }
    open.wait(); // the publish is claimed, the rename not yet run
    cancel.cancel();
    // Two poll intervals: a pass that ignored the claim would be gone.
    assert!(
        rx.recv_timeout(std::time::Duration::from_millis(800))
            .is_err(),
        "the pass walked away from a publish it had already lost"
    );
    release.wait();
    let rebuilt = rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the claimed publish never answered");
    clear_publish_hook(&vol);
    assert!(rebuilt, "the answer is the rename that landed");
    assert_eq!(
        std::fs::read(&vol).unwrap(),
        pristine,
        "the volume is rebuilt"
    );
    assert!(repair_temps(&dir).is_empty(), "{:?}", repair_temps(&dir));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Sweep 18 Nov 2026 B121: one unrepairable volume in ANY group ended
/// the RR pass for every group and vetoed the rung. A junk
/// `aaa-proof.rar` sorting first left the release's volumes unread; one
/// sorting after left them rewritten and then refused before the
/// extraction ran. Either way a fully repairable release failed "could
/// not save the set". Per-group now; the extraction's leftover judgement
/// decides what the broken sibling means.
#[test]
fn a_broken_sibling_group_does_not_veto_a_repairable_set() {
    for junk in ["aaa-proof.rar", "zzz-proof.rar"] {
        let dir = temp_dir(&format!("b121-{junk}"));
        let data = payload(100_000, 2246822519);
        let vols = write_rr_set(&dir, &data);
        damage(&vols[1]);
        // `Rar!` magic so it reads as a volume, then nothing parseable.
        let mut bytes = b"Rar!\x1a\x07\x01\x00".to_vec();
        bytes.extend(std::iter::repeat_n(0xa5u8, 4096));
        std::fs::write(dir.join(junk), &bytes).unwrap();
        assert_the_fixture_is_really_damaged(&dir);
        let mut all = vols.clone();
        all.push(dir.join(junk));
        let stats = rr_repair_volumes(&dir, &all, None, None, None);
        assert_eq!(
            stats.failed_groups, 1,
            "{junk}: the junk set is the test: {stats:?}"
        );
        assert!(
            stats.rewritten >= 1,
            "{junk}: the release was repaired: {stats:?}"
        );
        assert!(!stats.no_set_saved(), "{junk}: {stats:?}");
        // The rung end to end, on a freshly damaged copy.
        damage(&vols[1]);
        assert_eq!(
            try_rar_rr_repair_hinted_why(&dir, None, None, None),
            Ok(()),
            "{junk}"
        );
        assert_eq!(
            std::fs::read(dir.join("inner/data.bin")).unwrap(),
            data,
            "{junk}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    // Control: the same two-group directory with the release damaged
    // past its record still refuses.
    let dir = temp_dir("b121-control");
    let data = payload(100_000, 2246822519);
    let vols = write_rr_set(&dir, &data);
    damage_past_the_record(&vols[1]);
    let mut bytes = b"Rar!\x1a\x07\x01\x00".to_vec();
    bytes.extend(std::iter::repeat_n(0xa5u8, 4096));
    std::fs::write(dir.join("aaa-proof.rar"), &bytes).unwrap();
    assert!(try_rar_rr_repair_hinted_why(&dir, None, None, None).is_err());
    assert!(!dir.join("inner").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Sweep 18 Nov 2026 B118, the judgement half: the public `_why` form
/// mapped the ladder's `Ok` to `Ok(())`, and the ladder answers `Ok` as
/// soon as ANY group produced. A small sample whose damage the records
/// repaired, beside a main set with no record that stayed damaged, read
/// as repaired, and both engine callers settled the job Completed with
/// the release still packed.
#[test]
fn the_public_rr_form_refuses_a_main_set_left_packed_beside_a_repaired_sample() {
    let dir = temp_dir("b118-judge");
    let data = payload(100_000, 2246822519);
    let vols = rf::compressed_volume_set_with_recovery(
        &[Member::unix(b"inner/data.bin", &data)],
        64 * 1024,
        None,
    );
    let mut main = Vec::new();
    for (i, bytes) in vols.iter().enumerate() {
        let p = dir.join(format!("main.part{:02}.rar", i + 1));
        std::fs::write(&p, bytes).unwrap();
        main.push(p);
    }
    damage(&main[1]);
    let small = payload(4_000, 374761393);
    let sample = dir.join("sample.rar");
    std::fs::write(
        &sample,
        rf::compressed_archive_with_recovery(&[Member::unix(b"sample.bin", &small)], Some(20)),
    )
    .unwrap();
    damage(&sample);
    let got = try_rar_rr_repair_hinted_why(&dir, None, None, None);
    assert!(
        matches!(&got, Err(Some(w)) if w.contains("main")),
        "a still-packed main set must not read as repaired: {got:?}"
    );
    // The sample DID unpack - the refusal is about the main set.
    assert_eq!(std::fs::read(dir.join("sample.bin")).unwrap(), small);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Sweep 18 Nov 2026 B118, the early-return half: with a sample beside
/// the release, `first.is_ok()` ended the hinted rung before its second
/// pass over the volumes the hint had (wrongly) vouched for, so the
/// release stayed packed. The second pass runs now, and retries only
/// what the first attempt left packed.
#[test]
fn a_wrong_hint_is_still_corrected_when_a_sample_unpacked_first() {
    let dir = temp_dir("b118-hint");
    let data = payload(100_000, 2246822519);
    let vols = write_rr_set(&dir, &data);
    damage(&vols[2]);
    let small = payload(4_000, 374761393);
    let sample = dir.join("sample.rar");
    std::fs::write(
        &sample,
        rf::compressed_archive_with_recovery(&[Member::unix(b"sample.bin", &small)], Some(20)),
    )
    .unwrap();
    // The hint vouches for EVERY release volume, the damaged one too.
    let mut hint = DamageHint::default();
    for v in &vols {
        hint.insert(
            v.file_name().unwrap().to_str().unwrap(),
            size(v),
            Vec::new(),
        );
    }
    assert_eq!(
        try_rar_rr_repair_hinted_why(&dir, None, Some(&hint), None),
        Ok(())
    );
    assert_eq!(std::fs::read(dir.join("inner/data.bin")).unwrap(), data);
    assert_eq!(std::fs::read(dir.join("sample.bin")).unwrap(), small);
    let leftovers: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains("sample") && n != "sample.rar" && n != "sample.bin")
        .collect();
    assert!(
        leftovers.is_empty(),
        "the sample is unpacked once: {leftovers:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
