//! Finding M03 of the 18 Nov 2026 Mythos parfast sweep (lane F, F-F2),
//! through the built binary: an overwriting re-create of a member edited
//! past its first 16 KiB at the same length keeps the SAME set id, and the
//! previous run's volumes that the new layout does not replace used to stay
//! beside the new set and poison it ("Recovery will not be possible", exit
//! 6, on an intact file; a two-block repair with ten good recovery blocks
//! on disk failed, exit 5). Decision D2: the engine removes the volumes that
//! disagree with the new set and keeps every one that agrees; `-f` refuses
//! to extend an index that describes different content.
//!
//! Every test asserts the BYTES on disk and the exit code of the `v` or
//! `r` that follows, not only the create's own exit code - the defect was
//! a create that said Done.

use std::path::Path;
use std::process::{Command, Output};

use crate::scratch::scratch;

fn parfast(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_parfast"))
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run parfast")
}

/// Distinct pseudo-random bytes.
fn bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// The handoff's edit: `printf 'EDITED-BY-USER' | dd ... seek=200000`.
fn edit_at(dir: &Path, name: &str, at: usize) -> Vec<u8> {
    let mut d = std::fs::read(dir.join(name)).unwrap();
    d[at..at + 14].copy_from_slice(b"EDITED-BY-USER");
    std::fs::write(dir.join(name), &d).unwrap();
    d
}

/// Every `set*.par2` in `dir` with its bytes, sorted by name.
fn set_files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.starts_with("set.") && n.ends_with(".par2"))
        .map(|n| {
            let b = std::fs::read(dir.join(&n)).unwrap();
            (n, b)
        })
        .collect();
    v.sort();
    v
}

fn names(files: &[(String, Vec<u8>)]) -> Vec<String> {
    files.iter().map(|(n, _)| n.clone()).collect()
}

fn ok(out: &Output) {
    assert!(
        out.status.success(),
        "exit {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `v` over the set: exit 0 and the reference's all-clear line.
fn verifies_clean(dir: &Path) {
    let v = parfast(dir, &["v", "set.par2"]);
    let text = String::from_utf8_lossy(&v.stdout);
    assert_eq!(
        v.status.code(),
        Some(0),
        "verify of an intact member is not clean:\n{text}\n{}",
        String::from_utf8_lossy(&v.stderr)
    );
    assert!(text.contains("All files are correct"), "{text}");
}

/// THE HANDOFF'S DEFAULT-OPTIONS REPRO: `-r5`, edit at 200,000, `-r10`.
/// Before the fix the second create said Done and left `set.vol063+37.par2`
/// from the first beside the new set, and `v` exited 6 "Recovery will not
/// be possible" with the file intact.
#[test]
fn a_recreate_over_edited_content_at_another_count_verifies() {
    let dir = scratch("m03-default");
    std::fs::write(dir.join("data.bin"), bytes(1, 400_000)).unwrap();
    ok(&parfast(
        &dir,
        &["c", "-q", "-q", "-r5", "set.par2", "data.bin"],
    ));
    let first = names(&set_files(&dir));
    edit_at(&dir, "data.bin", 200_000);
    let out = parfast(&dir, &["c", "-r10", "set.par2", "data.bin"]);
    ok(&out);
    assert!(String::from_utf8_lossy(&out.stdout).contains("Done"));
    verifies_clean(&dir);
    // The first layout's last volume is not a name the second writes, and
    // it described the old content: it is the one that must be gone.
    let second = names(&set_files(&dir));
    assert!(
        first.contains(&"set.vol063+37.par2".to_string()),
        "the first layout changed, so this no longer reproduces the handoff: {first:?}"
    );
    assert!(
        !second.contains(&"set.vol063+37.par2".to_string()),
        "the stale volume is still there: {second:?}"
    );
}

/// THE REPAIR SIDE: `-s4096 -c40`, edit, `-s4096 -c10` (no name collides:
/// the widths differ), then two damaged blocks. Before the fix six old
/// volumes stayed and `r` failed at exit 5 with ten good recovery blocks on
/// disk; the reference failed the same way on the same bytes.
#[test]
fn a_recreate_over_edited_content_repairs_two_damaged_blocks() {
    let dir = scratch("m03-repair");
    std::fs::write(dir.join("data.bin"), bytes(2, 400_000)).unwrap();
    ok(&parfast(
        &dir,
        &["c", "-q", "-q", "-s4096", "-c40", "set.par2", "data.bin"],
    ));
    let good = edit_at(&dir, "data.bin", 200_000);
    ok(&parfast(
        &dir,
        &["c", "-q", "-q", "-s4096", "-c10", "set.par2", "data.bin"],
    ));
    let mut bad = good.clone();
    bad[3 * 4096 + 17] ^= 0xFF;
    bad[50 * 4096 + 99] ^= 0xFF;
    std::fs::write(dir.join("data.bin"), &bad).unwrap();
    let r = parfast(&dir, &["r", "set.par2"]);
    assert_eq!(
        r.status.code(),
        Some(0),
        "repair failed:\n{}\n{}",
        String::from_utf8_lossy(&r.stdout),
        String::from_utf8_lossy(&r.stderr)
    );
    assert!(String::from_utf8_lossy(&r.stdout).contains("Repair complete"));
    assert_eq!(
        std::fs::read(dir.join("data.bin")).unwrap(),
        good,
        "the repaired member is not the edited content"
    );
}

/// THE CONTROLS the rule must leave alone, each asserting every earlier
/// volume it did not replace is still there BYTE FOR BYTE:
///
/// * unchanged content at a different count - every old volume agrees;
/// * an edit at the same count - every name collides and is replaced;
/// * an edit INSIDE the first 16 KiB - a new set id, so the old volumes
///   are another set's and are never touched.
#[test]
fn agreeing_and_foreign_volumes_survive_a_recreate() {
    for (tag, edit, second) in [
        ("unchanged", None, "-c10"),
        ("same-count", Some(200_000), "-c40"),
        ("head-edit", Some(1_000), "-c10"),
    ] {
        let dir = scratch(&format!("m03-control-{tag}"));
        std::fs::write(dir.join("data.bin"), bytes(3, 400_000)).unwrap();
        ok(&parfast(
            &dir,
            &["c", "-q", "-q", "-s4096", "-c40", "set.par2", "data.bin"],
        ));
        let before = set_files(&dir);
        if let Some(at) = edit {
            edit_at(&dir, "data.bin", at);
        }
        ok(&parfast(
            &dir,
            &["c", "-q", "-q", "-s4096", second, "set.par2", "data.bin"],
        ));
        let after = set_files(&dir);
        let now = names(&after);
        // A name the second create wrote is its own; every other one must
        // be untouched.
        let wrote: Vec<String> = if second == "-c40" {
            now.clone()
        } else {
            now.iter()
                .filter(|n| !before.iter().any(|(b, _)| b == *n) || n.as_str() == "set.par2")
                .cloned()
                .collect()
        };
        for (n, b) in &before {
            if wrote.contains(n) {
                continue;
            }
            let kept = after.iter().find(|(a, _)| a == n);
            assert_eq!(
                kept.map(|(_, a)| a),
                Some(b),
                "{tag}: {n} was removed or changed by a re-create it agreed with"
            );
        }
        verifies_clean(&dir);
    }
}

/// `-f` EXTENDS: over unchanged content it keeps every volume of the base
/// set byte for byte and the extended set verifies; over EDITED content it
/// refuses, says why, and leaves the set it was asked to extend exactly as
/// it was.
#[test]
fn an_extension_keeps_its_base_and_refuses_edited_content() {
    let dir = scratch("m03-extend");
    std::fs::write(dir.join("data.bin"), bytes(4, 400_000)).unwrap();
    ok(&parfast(
        &dir,
        &["c", "-q", "-q", "-s4096", "-c8", "set.par2", "data.bin"],
    ));
    let base = set_files(&dir);
    ok(&parfast(
        &dir,
        &[
            "c", "-q", "-q", "-s4096", "-f8", "-c8", "set.par2", "data.bin",
        ],
    ));
    let extended = set_files(&dir);
    for (n, b) in base.iter().filter(|(n, _)| n != "set.par2") {
        assert_eq!(
            extended.iter().find(|(e, _)| e == n).map(|(_, e)| e),
            Some(b),
            "the extension changed or removed {n}"
        );
    }
    assert!(extended.len() > base.len(), "{:?}", names(&extended));
    verifies_clean(&dir);

    edit_at(&dir, "data.bin", 200_000);
    let out = parfast(
        &dir,
        &[
            "c", "-q", "-q", "-s4096", "-f16", "-c8", "set.par2", "data.bin",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(6),
        "an extension over edited content did not refuse:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("cannot be extended"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        set_files(&dir),
        extended,
        "the refused extension changed the set"
    );
}
