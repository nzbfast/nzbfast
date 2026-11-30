//! RAR5 file-copy and hard-link entries on the native disk pass (30 Nov
//! 2026 ruling on sweep A17): materialised from the member they name,
//! and a missing or escaping source FAILS the extraction.
//!
//! These call `try_rars_native` directly, never the `try_unrar` ladder:
//! the ladder's last rung is the unrar subprocess, which writes these
//! entries itself, so a ladder-level test would pass with the native fix
//! reverted on any box that has unrar installed.

use super::*;
use nzbkit::rar::fixtures::{self, Rar5Piece::File, Rar5Piece::Redirect};

fn temp_dir(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("nzbfast-rar-redirect-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn data(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(29).wrapping_add(seed))
        .collect()
}

/// Write `vol` as the set's only volume inside `<root>/out` and run the
/// native pass over it.
fn native(root: &std::path::Path, vol: &[u8]) -> (PathBuf, Result<Vec<PathBuf>>) {
    let out = root.join("out");
    std::fs::create_dir_all(&out).unwrap();
    let first = out.join("set.rar");
    std::fs::write(&first, vol).unwrap();
    let r = try_rars_native(&out, &first, None);
    (out, r)
}

/// A real archiver's `rar -m3 -oi`: `u.txt` is a file copy of the
/// compressed `t.txt`. Both land, byte-identical.
#[test]
fn a_real_file_copy_entry_is_written_as_a_copy() {
    let root = temp_dir("real-copy");
    let (out, r) = native(&root, &fixtures::RAR5_FILE_COPY_COMPRESSED);
    r.unwrap();
    let want = vec![b'x'; 30_000];
    assert_eq!(std::fs::read(out.join("t.txt")).unwrap(), want);
    assert_eq!(
        std::fs::read(out.join("u.txt")).unwrap(),
        want,
        "the file-copy entry must be materialised, not skipped"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// A copy into a subdirectory of a member in another: the tree is made
/// and the bytes match.
#[test]
fn a_stored_file_copy_lands_under_its_own_path() {
    let root = temp_dir("stored-copy");
    let a = data(50_000, 3);
    let vol = fixtures::rar5_volume_with_links(&[
        File("src/a.bin", &a),
        Redirect("dup/b.bin", 5, "src/a.bin", a.len() as u64),
    ]);
    let (out, r) = native(&root, &vol);
    r.unwrap();
    assert_eq!(std::fs::read(out.join("src").join("a.bin")).unwrap(), a);
    assert_eq!(std::fs::read(out.join("dup").join("b.bin")).unwrap(), a);
    let _ = std::fs::remove_dir_all(&root);
}

/// A hard-link entry becomes a hard link where the filesystem allows it
/// (every unix temp volume this suite runs on), and the bytes match
/// either way.
#[test]
fn a_hard_link_entry_is_written_as_a_hard_link() {
    let root = temp_dir("hard-link");
    let a = data(10_000, 9);
    let vol = fixtures::rar5_volume_with_links(&[
        File("a.bin", &a),
        Redirect("b.bin", 4, "a.bin", a.len() as u64),
    ]);
    let (out, r) = native(&root, &vol);
    r.unwrap();
    assert_eq!(std::fs::read(out.join("b.bin")).unwrap(), a);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let ma = std::fs::metadata(out.join("a.bin")).unwrap();
        let mb = std::fs::metadata(out.join("b.bin")).unwrap();
        assert_eq!(ma.ino(), mb.ino(), "a hard-link entry must share the inode");
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// A copy of a member that is not in the archive FAILS the extraction
/// and publishes nothing - never Ok with a file missing.
#[test]
fn a_file_copy_of_a_missing_member_fails_the_extraction() {
    let root = temp_dir("missing-src");
    let a = data(5_000, 1);
    let vol = fixtures::rar5_volume_with_links(&[
        File("a.bin", &a),
        Redirect("b.bin", 5, "nope.bin", a.len() as u64),
    ]);
    let (out, r) = native(&root, &vol);
    let e = r.expect_err("a copy of a member that was never extracted must fail");
    assert!(e.to_string().contains("nope.bin"), "{e}");
    assert!(!out.join("b.bin").exists());
    assert!(
        !out.join("a.bin").exists(),
        "a refused set publishes nothing"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// The source must come BEFORE the entry, as an archiver writes it: a
/// copy naming a member that follows it is refused like a missing one.
#[test]
fn a_file_copy_ahead_of_its_source_fails_the_extraction() {
    let root = temp_dir("order");
    let a = data(5_000, 2);
    let vol = fixtures::rar5_volume_with_links(&[
        Redirect("b.bin", 5, "a.bin", a.len() as u64),
        File("a.bin", &a),
    ]);
    let (out, r) = native(&root, &vol);
    assert!(r.is_err(), "{r:?}");
    assert!(!out.join("b.bin").exists());
    let _ = std::fs::remove_dir_all(&root);
}

/// TRAVERSAL: a target that climbs out of the output directory, at a
/// real file sitting just outside it, is refused - never copied in - and
/// so is an entry whose OWN name climbs out. The names go through the
/// same `sanitized_entry_path` every native entry write does.
#[test]
fn a_traversing_link_entry_is_refused() {
    let root = temp_dir("traversal");
    std::fs::write(root.join("secret.txt"), b"outside the job").unwrap();
    let a = data(1_000, 4);
    for (name, target) in [
        ("b.bin", "../secret.txt"),
        ("b.bin", "/etc/hosts"),
        ("../escaped.bin", "a.bin"),
        ("sub/../../escaped.bin", "a.bin"),
    ] {
        let vol =
            fixtures::rar5_volume_with_links(&[File("a.bin", &a), Redirect(name, 5, target, 15)]);
        let (out, r) = native(&root, &vol);
        let e = r.expect_err("a traversing link entry must fail the extraction");
        // `..` is refused as an escape; an absolute target is re-rooted
        // under the output directory by the sanitizer (its leading `/`
        // dropped), where it names nothing extracted - refused either way.
        let e = e.to_string();
        assert!(
            e.contains("escapes the output directory") || e.contains("not a file extracted"),
            "{name} -> {target}: {e}"
        );
        assert!(!out.join("b.bin").exists(), "{name} -> {target}");
        assert!(!root.join("escaped.bin").exists(), "{name} -> {target}");
        let _ = std::fs::remove_dir_all(&out);
    }
    assert_eq!(
        std::fs::read(root.join("secret.txt")).unwrap(),
        b"outside the job"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// Symlinks are NOT part of the ruling: the entry is still skipped and
/// the set still extracts.
#[test]
fn a_symlink_entry_keeps_its_old_handling() {
    let root = temp_dir("symlink");
    let a = data(1_000, 6);
    let vol = fixtures::rar5_volume_with_links(&[File("a.bin", &a), Redirect("l", 1, "a.bin", 0)]);
    let (out, r) = native(&root, &vol);
    r.unwrap();
    assert_eq!(std::fs::read(out.join("a.bin")).unwrap(), a);
    assert!(std::fs::symlink_metadata(out.join("l")).is_err());
    let _ = std::fs::remove_dir_all(&root);
}

/// A copy is charged to the bomb guard like any extracted byte: a few
/// headers asking for the same member many times must not write past
/// the budget the pass was given.
#[test]
fn file_copies_are_charged_to_the_bomb_guard() {
    let root = temp_dir("bomb");
    let stage = root.join("stage");
    std::fs::create_dir_all(&stage).unwrap();
    std::fs::write(stage.join("a.bin"), vec![7u8; 4_096]).unwrap();
    let links: Vec<redirect::LinkEntry> = (0..4)
        .map(|i| redirect::LinkEntry {
            name: format!("c{i}.bin"),
            target: "a.bin".into(),
            hard: false,
            target_is_dir: false,
        })
        .collect();
    let written = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(4_096));
    let e = redirect::materialise(
        &stage,
        &root,
        &links,
        &[],
        &BombBudget::fixed(10_000),
        &written,
    )
    .expect_err("four 4 KiB copies over a 10 KB budget must trip the guard");
    assert!(nzbkit::disk::bomb_verdict(&e.to_string()), "{e}");
    let _ = std::fs::remove_dir_all(&root);
}

/// The cost claim: a set with no such entry yields an empty list, so the
/// pass does nothing more than it did before.
#[test]
fn a_set_without_link_entries_has_none() {
    let a = data(1_000, 8);
    let vol = fixtures::rar5_volume_with_links(&[File("a.bin", &a)]);
    let archive = rars::ArchiveReader::read(&vol).unwrap();
    assert!(redirect::link_entries(&[archive]).is_empty());
}
