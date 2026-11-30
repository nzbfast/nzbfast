//! Codex sweep 13 Oct 2026 F4: a nested archive that shares the OUTER
//! set's name, in a directory the outer pass created.
//!
//! The descent guard exists so a volume REBUILT during extraction (.rev
//! reconstruction, RR repair) is not mistaken for a nested archive: it
//! lands in the after/before diff as a "new" file but belongs to the
//! outer set. It used to key that judgement on the bare release stem
//! (and, for magic-only sets, on one boolean for the whole tree), so a
//! poster's `release.rar -> sub/release.rar -> payload` read as a
//! rebuilt outer volume, nothing descended into `sub`, and the job
//! reported `Produced` with the payload still packed. A rebuilt volume
//! lands BESIDE its set, so the guard is keyed by (parent dir, stem) and
//! the magic-only census by directory.
//!
//! The end-to-end rows are the defect and its controls; the guard rows
//! pin the half no end-to-end fixture here can drive cheaply - a
//! genuinely rebuilt outer volume beside its set must still be refused
//! descent.
use super::*;
use crate::rarfixtures::{Member, stored_archive};

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "nzbfast-samestem-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Anywhere in the subtree: the ladder stages through `.nzbfast-nest`
/// and lifts back, and a level's output can land in a subfolder.
fn find_file(dir: &std::path::Path, name: &str) -> Option<PathBuf> {
    for e in std::fs::read_dir(dir).ok()?.flatten() {
        let p = e.path();
        if p.is_dir() {
            if let Some(hit) = find_file(&p, name) {
                return Some(hit);
            }
        } else if p.file_name().is_some_and(|n| n == name) {
            return Some(p);
        }
    }
    None
}

fn payload() -> Vec<u8> {
    (0..20_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect()
}

/// `outer_name` holding `inner_path`, which holds `payload.txt`.
fn two_layer(d: &std::path::Path, outer_name: &str, inner_path: &str, body: &[u8]) {
    let inner = stored_archive(&[Member::bare(b"payload.txt", body)]);
    let outer = stored_archive(&[Member::bare(inner_path.as_bytes(), &inner)]);
    std::fs::write(d.join(outer_name), outer).unwrap();
}

fn assert_unpacked(d: &std::path::Path, body: &[u8]) {
    let got = find_file(d, "payload.txt").expect("the inner archive must be descended into");
    assert_eq!(std::fs::read(&got).unwrap(), body, "byte-exact payload");
}

/// THE DEFECT: same stem, new subdirectory.
#[test]
fn a_same_named_inner_rar_in_a_new_subdir_is_unpacked() {
    let d = tmpdir("same");
    let body = payload();
    two_layer(&d, "release.rar", "sub/release.rar", &body);
    assert_eq!(extract_nested(&d, None, 0).unwrap(), NestOutcome::Produced);
    assert_unpacked(&d, &body);
    std::fs::remove_dir_all(&d).unwrap();
}

/// Control: a differently named inner archive was always descended into.
#[test]
fn a_differently_named_inner_rar_in_a_new_subdir_is_unpacked() {
    let d = tmpdir("diff");
    let body = payload();
    two_layer(&d, "release.rar", "sub/different.rar", &body);
    assert_eq!(extract_nested(&d, None, 0).unwrap(), NestOutcome::Produced);
    assert_unpacked(&d, &body);
    std::fs::remove_dir_all(&d).unwrap();
}

/// The magic-only twin of the defect: an obfuscated outer volume used
/// to make EVERY new extensionless RAR in the tree read as a rebuilt
/// member, including one in a subdirectory the pass itself created.
#[test]
fn an_obfuscated_inner_rar_in_a_new_subdir_is_unpacked() {
    let d = tmpdir("obf");
    let body = payload();
    two_layer(
        &d,
        "0a1b2c3d4e5f60718293a4b5c6d7e8f9",
        "sub/f9e8d7c6b5a4938271605f4e3d2c1b0a",
        &body,
    );
    assert_eq!(extract_nested(&d, None, 0).unwrap(), NestOutcome::Produced);
    assert_unpacked(&d, &body);
    std::fs::remove_dir_all(&d).unwrap();
}

fn rar_head(p: &std::path::Path) {
    let mut data = b"Rar!\x1a\x07\x01\x00".to_vec();
    data.resize(4096, 0);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, data).unwrap();
}

/// Control: a volume rebuilt BESIDE its named set is still the outer
/// set's, never a nested archive - and the same stem one directory down
/// is not.
#[test]
fn a_rebuilt_named_volume_beside_its_set_is_not_descended_into() {
    let d = tmpdir("guard-named");
    rar_head(&d.join("release.part1.rar"));
    rar_head(&d.join("release.part2.rar"));
    let before = snapshot_recursive(&d).unwrap();
    let guard = OuterSetGuard::new(&before);

    let rebuilt = d.join("release.part3.rar");
    rar_head(&rebuilt);
    assert!(guard.is_rebuilt_named(&rebuilt));
    assert!(guard.is_rebuilt_member(&rebuilt));

    let nested = d.join("sub").join("release.rar");
    rar_head(&nested);
    assert!(!guard.is_rebuilt_named(&nested));
    assert!(!guard.is_rebuilt_member(&nested));
    std::fs::remove_dir_all(&d).unwrap();
}

/// Control: a magic-only set marks only ITS OWN directory. A new
/// extensionless RAR beside it is a rebuilt member; one in another
/// directory - created by the pass, or holding a separate obfuscated
/// set of its own - is not.
#[test]
fn a_magic_only_set_marks_only_its_own_directory() {
    let d = tmpdir("guard-obf");
    rar_head(&d.join("0a1b2c3d4e5f6071"));
    rar_head(&d.join("other").join("8293a4b5c6d7e8f9"));
    let before = snapshot_recursive(&d).unwrap();
    let guard = OuterSetGuard::new(&before);

    let beside = d.join("1a2b3c4d5e6f7081");
    rar_head(&beside);
    assert!(guard.is_rebuilt_member(&beside));
    let beside_other = d.join("other").join("9a8b7c6d5e4f3021");
    rar_head(&beside_other);
    assert!(guard.is_rebuilt_member(&beside_other));

    let fresh = d.join("sub").join("f9e8d7c6b5a49382");
    rar_head(&fresh);
    assert!(!guard.is_rebuilt_member(&fresh));
    std::fs::remove_dir_all(&d).unwrap();

    // ...and a magic-only set that lives ONLY in a subdirectory does not
    // mark the top level.
    let d = tmpdir("guard-obf-sep");
    rar_head(&d.join("other").join("8293a4b5c6d7e8f9"));
    let before = snapshot_recursive(&d).unwrap();
    let guard = OuterSetGuard::new(&before);
    let top = d.join("1a2b3c4d5e6f7081");
    rar_head(&top);
    assert!(!guard.is_rebuilt_member(&top));
    std::fs::remove_dir_all(&d).unwrap();
}

/// Bug sweep 18 Nov 2026 F10: a numeric volume (`release.002`) rebuilt
/// beside its numeric set is the outer set's. `release_stem` keeps the
/// bare `.00N` tail, so keyed by it every numeric volume was a set of its
/// own and the rebuilt one read as a new archive. The controls: an
/// independent numeric set beside it, and the same numeric name one
/// directory down, are both still new archives.
#[test]
fn a_rebuilt_numeric_volume_beside_its_set_is_not_descended_into() {
    let d = tmpdir("guard-numeric");
    rar_head(&d.join("release.001"));
    rar_head(&d.join("release.003"));
    let before = snapshot_recursive(&d).unwrap();
    let guard = OuterSetGuard::new(&before);

    let rebuilt = d.join("release.002");
    rar_head(&rebuilt);
    assert!(guard.is_rebuilt_named(&rebuilt));
    assert!(guard.is_rebuilt_member(&rebuilt));

    let independent = d.join("other.001");
    rar_head(&independent);
    assert!(!guard.is_rebuilt_member(&independent));

    let nested = d.join("sub").join("release.002");
    rar_head(&nested);
    assert!(!guard.is_rebuilt_member(&nested));
    std::fs::remove_dir_all(&d).unwrap();
}

const REV_FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../vendor/rars/tests/fixtures/rar15_40/rar300"
);
const REV_PAYLOAD_SHA256: &str = "2836756926a3e372a031a5c60519503c72e897d959074f7a3b62f9ce1a1e9e3c";

/// The vendored RAR 3.x set with its data volumes named `<base>.001` ...
/// `.004`, `skip` (1-based) left out, the two `.rev` files beside it.
fn numeric_rev_set(d: &std::path::Path, base: &str, skip: &[usize]) {
    for n in 1..=4 {
        if skip.contains(&n) {
            continue;
        }
        let src = std::path::Path::new(REV_FIXTURES).join(format!("rev_newstyle.part{n}.rar"));
        std::fs::copy(src, d.join(format!("{base}.{n:03}"))).unwrap();
    }
    for n in 1..=2 {
        let name = format!("rev_newstyle.part{n}.rev");
        std::fs::copy(
            std::path::Path::new(REV_FIXTURES).join(&name),
            d.join(&name),
        )
        .unwrap();
    }
}

fn payload_sha256(d: &std::path::Path) -> Option<String> {
    use sha2::Digest;
    let got = find_file(d, "payload.bin")?;
    Some(
        sha2::Sha256::digest(std::fs::read(got).unwrap())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

/// F09 + F10 end to end, through the whole nested pass: the numeric set
/// that lost its middle volume is rebuilt from its `.rev` files, delivers
/// the payload byte-exact, and the level reports `Produced` - the rebuilt
/// `.002` is not then unpacked a second time as a nested archive of its
/// own (which failed a level that had already delivered).
#[test]
fn a_numeric_rev_set_missing_its_middle_volume_unpacks_and_reports_produced() {
    let d = tmpdir("numeric-rev");
    numeric_rev_set(&d, "rev_newstyle", &[2]);
    assert_eq!(extract_nested(&d, None, 0).unwrap(), NestOutcome::Produced);
    assert_eq!(payload_sha256(&d).as_deref(), Some(REV_PAYLOAD_SHA256));
    std::fs::remove_dir_all(&d).unwrap();

    // Negative control: two data volumes and one `.rev` gone is past what
    // the remaining row can rebuild - Failed, and no payload.
    let d = tmpdir("numeric-rev-irreparable");
    numeric_rev_set(&d, "rev_newstyle", &[2, 3]);
    std::fs::remove_file(d.join("rev_newstyle.part1.rev")).unwrap();
    assert_eq!(extract_nested(&d, None, 0).unwrap(), NestOutcome::Failed);
    assert_eq!(payload_sha256(&d), None);
    std::fs::remove_dir_all(&d).unwrap();
}

/// The same set under its conventional `.partN.rar` names.
fn named_rev_set(d: &std::path::Path, skip: &[usize]) {
    for n in 1..=4 {
        if skip.contains(&n) {
            continue;
        }
        let name = format!("rev_newstyle.part{n}.rar");
        std::fs::copy(
            std::path::Path::new(REV_FIXTURES).join(&name),
            d.join(&name),
        )
        .unwrap();
    }
    for n in 1..=2 {
        let name = format!("rev_newstyle.part{n}.rev");
        std::fs::copy(
            std::path::Path::new(REV_FIXTURES).join(&name),
            d.join(&name),
        )
        .unwrap();
    }
}

/// A separate, healthy single-volume RAR holding only `sample.nfo`.
fn companion(d: &std::path::Path) {
    let rar = stored_archive(&[Member::bare(b"sample.nfo", b"sidecar\n")]);
    std::fs::write(d.join("companion.rar"), rar).unwrap();
}

/// Every file in the tree whose name ends `sample.nfo`, so a second copy
/// published under a disambiguated name is counted too.
fn sample_copies(d: &std::path::Path) -> usize {
    fn walk(d: &std::path::Path, n: &mut usize) {
        for e in std::fs::read_dir(d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, n);
            } else if p.to_string_lossy().ends_with("sample.nfo") {
                *n += 1;
            }
        }
    }
    let mut n = 0;
    walk(d, &mut n);
    n
}

/// Bug sweep 18 Nov 2026 F08: an unrelated healthy RAR beside a main set
/// that lost a volume. The ladder answers `Ok` once the companion
/// unpacks, and the first rung used to return on it - Failed on the
/// leftover, but before the `.rev` reconstruction ever ran - so the NFO
/// was delivered and the repairable payload was not. Both must be
/// delivered now, the companion exactly once, under both namings.
#[test]
fn a_healthy_companion_rar_does_not_stop_the_main_set_s_rev_recovery() {
    for numeric in [false, true] {
        let d = tmpdir(if numeric { "f08-numeric" } else { "f08-named" });
        if numeric {
            numeric_rev_set(&d, "rev_newstyle", &[2]);
        } else {
            named_rev_set(&d, &[2]);
        }
        companion(&d);
        assert_eq!(
            extract_nested(&d, None, 0).unwrap(),
            NestOutcome::Produced,
            "numeric={numeric}"
        );
        assert_eq!(
            payload_sha256(&d).as_deref(),
            Some(REV_PAYLOAD_SHA256),
            "numeric={numeric}"
        );
        assert_eq!(sample_copies(&d), 1, "numeric={numeric}: the NFO once");
        std::fs::remove_dir_all(&d).unwrap();
    }
}

/// F08's negative control: the same companion beside a main set that is
/// past repair. The level fails, the NFO is still delivered, and there is
/// no payload.
#[test]
fn a_healthy_companion_rar_beside_an_irreparable_main_set_still_fails() {
    for numeric in [false, true] {
        let d = tmpdir(if numeric {
            "f08-irr-numeric"
        } else {
            "f08-irr-named"
        });
        if numeric {
            numeric_rev_set(&d, "rev_newstyle", &[2, 3]);
        } else {
            named_rev_set(&d, &[2, 3]);
        }
        std::fs::remove_file(d.join("rev_newstyle.part1.rev")).unwrap();
        companion(&d);
        assert_eq!(
            extract_nested(&d, None, 0).unwrap(),
            NestOutcome::Failed,
            "numeric={numeric}"
        );
        assert_eq!(payload_sha256(&d), None, "numeric={numeric}");
        assert_eq!(sample_copies(&d), 1, "numeric={numeric}");
        std::fs::remove_dir_all(&d).unwrap();
    }
}

/// Bug sweep 18 Nov 2026 B111: the recovery-record half of F08. A
/// healthy companion beside a main set with a few damaged bytes and a
/// recovery record, no `.rev` and no PAR2. The first rung returned
/// `Failed` once the companion unpacked, so the third rung's
/// self-repair never ran, while the SAME set alone extracted: the
/// verdict depended on an unrelated neighbour. Both are delivered now,
/// the companion exactly once.
#[test]
fn a_healthy_companion_rar_does_not_stop_the_main_set_s_rr_repair() {
    let data: Vec<u8> = (0..100_000u32)
        .flat_map(|i| i.wrapping_mul(2654435761).to_le_bytes())
        .collect();
    let write_main = |d: &std::path::Path| -> Vec<PathBuf> {
        let vols = crate::rarfixtures::compressed_volume_set_with_recovery(
            &[Member::unix(b"inner/data.bin", &data)],
            64 * 1024,
            Some(20),
        );
        assert!(vols.len() >= 4, "a multivolume set, got {}", vols.len());
        let mut paths = Vec::new();
        for (i, bytes) in vols.iter().enumerate() {
            let p = d.join(format!("main.part{:02}.rar", i + 1));
            std::fs::write(&p, bytes).unwrap();
            paths.push(p);
        }
        // 1% of one volume, inside its 20% record.
        let mut bytes = std::fs::read(&paths[1]).unwrap();
        let start = bytes.len() / 3;
        let end = start + (bytes.len() / 100).max(16);
        for b in &mut bytes[start..end] {
            *b ^= 0x5a;
        }
        std::fs::write(&paths[1], &bytes).unwrap();
        paths
    };
    // Control: alone, the damaged set repairs and extracts.
    let d = tmpdir("b111-alone");
    write_main(&d);
    assert_eq!(extract_nested(&d, None, 0).unwrap(), NestOutcome::Produced);
    assert_eq!(std::fs::read(d.join("inner/data.bin")).unwrap(), data);
    std::fs::remove_dir_all(&d).unwrap();
    // The defect: a companion beside it must not change that verdict.
    let d = tmpdir("b111-companion");
    write_main(&d);
    companion(&d);
    assert_eq!(extract_nested(&d, None, 0).unwrap(), NestOutcome::Produced);
    assert_eq!(std::fs::read(d.join("inner/data.bin")).unwrap(), data);
    assert_eq!(sample_copies(&d), 1, "the NFO once");
    std::fs::remove_dir_all(&d).unwrap();
}
