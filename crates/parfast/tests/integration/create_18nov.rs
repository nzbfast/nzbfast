//! The create-side findings of the 18 Nov 2026 parfast bug sweep
//! (findings 03, 04,
//! 05, 15, 16 and 17), driven through the real binary.
//!
//! Where a reference `par2` is on PATH the byte-target rows are also
//! checked against it; without one they still assert the numbers it was
//! measured to write.

use std::path::{Path, PathBuf};

use crate::scratch::scratch;
use std::process::{Command, Output};

fn parfast(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_parfast"))
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run parfast")
}

/// Deterministic, distinct bytes, so no two members collide.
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

fn two_kib_members(dir: &Path) {
    std::fs::write(dir.join("a.bin"), bytes(1, 1024)).unwrap();
    std::fs::write(dir.join("b.bin"), bytes(2, 1024)).unwrap();
}

fn par2_files(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.to_ascii_lowercase().ends_with(".par2"))
        .collect();
    v.sort();
    v
}

/// Sum of the `+MM` counts in the volume names, which is the number of
/// recovery blocks actually written under the reference's naming.
fn written_recovery_blocks(dir: &Path, base: &str) -> (usize, u64) {
    let prefix = format!("{base}.vol");
    let vols: Vec<String> = par2_files(dir)
        .into_iter()
        .filter(|n| n.starts_with(&prefix))
        .collect();
    let blocks = vols
        .iter()
        .map(|n| {
            let mid = &n[prefix.len()..n.len() - ".par2".len()];
            let (_, count) = mid.split_once('+').expect("vol name has +");
            count.parse::<u64>().expect("count")
        })
        .sum();
    (vols.len(), blocks)
}

fn header_number(out: &Output, label: &str) -> u64 {
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .find_map(|l| l.strip_prefix(&format!("{label}: ")))
        .unwrap_or_else(|| panic!("no `{label}` line in:\n{text}"))
        .trim()
        .parse()
        .expect("number")
}

fn reference() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("NZBFAST_PAR2_BIN") {
        return Some(PathBuf::from(p));
    }
    let ok = Command::new("par2")
        .arg("-V")
        .output()
        .is_ok_and(|o| o.status.success() || !o.stdout.is_empty());
    ok.then(|| PathBuf::from("par2"))
}

/// Finding 03: `arc.volunteer.par2` is not one of `arc.par2`'s volumes, so
/// it is protected like any other source, and deleting it afterwards is
/// a damaged set rather than a clean one.
#[test]
fn a_source_named_like_a_volume_but_not_one_is_protected() {
    let dir = scratch("volunteer");
    std::fs::write(dir.join("ordinary.bin"), bytes(3, 3000)).unwrap();
    std::fs::write(dir.join("arc.volunteer.par2"), bytes(4, 2000)).unwrap();
    let out = parfast(
        &dir,
        &[
            "c",
            "-s1024",
            "-c1",
            "arc.par2",
            "ordinary.bin",
            "arc.volunteer.par2",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    assert_eq!(header_number(&out, "Source file count"), 2, "{out:?}");
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("Skipping the recovery set's own file"),
        "{out:?}"
    );
    assert_eq!(
        parfast(&dir, &["v", "-q", "arc.par2"]).status.code(),
        Some(0)
    );
    std::fs::remove_file(dir.join("arc.volunteer.par2")).unwrap();
    let after = parfast(&dir, &["v", "-q", "arc.par2"]);
    assert_ne!(
        after.status.code(),
        Some(0),
        "a deleted member verified clean"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Finding 04: 2,000 and 2,001 two-byte members both get a 4-byte block,
/// as par2cmdline 1.3.0 and Turbo 1.5.0 give them, and both verify.
#[test]
fn the_default_block_size_holds_across_the_2000_member_boundary() {
    for n in [2000usize, 2001] {
        let dir = scratch(&format!("boundary-{n}"));
        let mut names = Vec::new();
        for i in 0..n {
            let name = format!("f{i:04}.bin");
            std::fs::write(dir.join(&name), [(i % 251) as u8, (i / 251) as u8]).unwrap();
            names.push(name);
        }
        let mut args = vec!["c", "-c1", "set.par2"];
        args.extend(names.iter().map(String::as_str));
        let out = parfast(&dir, &args);
        assert!(out.status.success(), "{n}: {out:?}");
        assert_eq!(header_number(&out, "Block size"), 4, "{n}");
        assert_eq!(header_number(&out, "Source block count"), n as u64, "{n}");
        assert_eq!(
            parfast(&dir, &["v", "-q", "set.par2"]).status.code(),
            Some(0)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Finding 15: impossible or malformed explicit geometry is refused at
/// exit 3 with the reference's line, before anything is written.
#[test]
fn invalid_explicit_geometry_is_refused_before_any_write() {
    for (args, line) in [
        (
            vec!["-b1", "-c2"],
            "Block count (1) cannot be smaller than the number of files(2).",
        ),
        (vec!["-b0"], "Invalid block count option: -b0"),
        (vec!["-s3"], "Block size must be a multiple of 4."),
        (vec!["-s0"], "Invalid block size option: -s0"),
        (
            vec!["-b2", "-s3"],
            "Cannot specify both block count and block size.",
        ),
        (vec!["-s3", "-b2"], "Block size must be a multiple of 4."),
        (
            vec!["-c2", "-c3"],
            "Cannot specify recovery block count twice.",
        ),
        (vec!["-r5", "-r6"], "Cannot specify redundancy twice."),
        (
            vec!["-c2", "-r5"],
            "Cannot specify both redundancy and recovery block count.",
        ),
        (
            vec!["-r5", "-c2"],
            "Cannot specify both recovery block count and redundancy.",
        ),
        (
            vec!["-n2", "-n3", "-c4"],
            "Cannot specify recovery file count twice.",
        ),
    ] {
        let dir = scratch("geometry");
        two_kib_members(&dir);
        let mut full = vec!["c"];
        full.extend(args.iter().copied());
        full.extend(["x.par2", "a.bin", "b.bin"]);
        let out = parfast(&dir, &full);
        assert_eq!(out.status.code(), Some(3), "{args:?}: {out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(line),
            "{args:?}: {out:?}"
        );
        assert!(
            par2_files(&dir).is_empty(),
            "{args:?} wrote {:?}",
            par2_files(&dir)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    // The controls: the smallest legal spelling of each still creates.
    for args in [vec!["-b2", "-c2"], vec!["-s4", "-c1"]] {
        let dir = scratch("geometry-ok");
        two_kib_members(&dir);
        let mut full = vec!["c"];
        full.extend(args.iter().copied());
        full.extend(["x.par2", "a.bin", "b.bin"]);
        assert!(parfast(&dir, &full).status.success(), "{args:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Finding 16: `-r` with a byte target writes the reference's count of
/// recovery blocks, measured off the volumes actually written.
#[test]
fn a_byte_target_writes_the_reference_recovery_count() {
    for (s, r, want) in [
        ("-s128", "-rk16", 72u64),
        ("-s4096", "-rk1", 0),
        ("-s128", "-rk1", 3),
    ] {
        let dir = scratch("bytes");
        two_kib_members(&dir);
        let out = parfast(&dir, &["c", s, r, "x.par2", "a.bin", "b.bin"]);
        assert!(out.status.success(), "{s} {r}: {out:?}");
        assert_eq!(header_number(&out, "Recovery block count"), want, "{s} {r}");
        assert_eq!(written_recovery_blocks(&dir, "x").1, want, "{s} {r}");
        if let Some(par2) = reference() {
            let rdir = scratch("bytes-ref");
            two_kib_members(&rdir);
            let rout = Command::new(&par2)
                .args(["c", s, r, "x.par2", "a.bin", "b.bin"])
                .current_dir(&rdir)
                .output()
                .expect("run par2");
            assert_eq!(
                header_number(&rout, "Recovery block count"),
                want,
                "par2 {s} {r}"
            );
            assert_eq!(written_recovery_blocks(&rdir, "x").1, want, "par2 {s} {r}");
            let _ = std::fs::remove_dir_all(&rdir);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Finding 17: the recovery file count the header announces is the
/// number of volumes written, under every volume ceiling.
#[test]
fn the_announced_recovery_file_count_is_the_written_count() {
    for args in [
        vec!["-s1024", "-c20", "-l"],
        vec!["-s128", "-c8", "--volume-blocks=1"],
        vec!["-s128", "-c20", "--volume-blocks=3"],
        vec!["-s128", "-c20"],
        vec!["-s128", "-c20", "-u"],
        vec!["-s128", "-c20", "-n3"],
    ] {
        let dir = scratch("announced");
        two_kib_members(&dir);
        let mut full = vec!["c"];
        full.extend(args.iter().copied());
        full.extend(["x.par2", "a.bin", "b.bin"]);
        let out = parfast(&dir, &full);
        assert!(out.status.success(), "{args:?}: {out:?}");
        let (files, blocks) = written_recovery_blocks(&dir, "x");
        assert_eq!(
            header_number(&out, "Recovery file count"),
            files as u64,
            "{args:?}"
        );
        assert_eq!(
            header_number(&out, "Recovery block count"),
            blocks,
            "{args:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Finding 05, as the Mythos sweep's M01 (decision D1) moved it: a
/// dot-file or a hidden directory component is now PROTECTED, because
/// verify finds it under its literal name (it used to look for
/// `_gitignore`, so create refused it). What is still refused before
/// anything is written is a name no platform rule lets verify find - a
/// format character - and an ordinary name beside it still creates.
#[test]
fn a_name_that_cannot_read_back_is_refused_before_any_write() {
    let dir = scratch("dotfile");
    std::fs::write(dir.join(".gitignore"), bytes(5, 900)).unwrap();
    std::fs::create_dir_all(dir.join(".settings")).unwrap();
    std::fs::write(dir.join(".settings").join("local.cfg"), bytes(6, 900)).unwrap();
    let out = parfast(
        &dir,
        &[
            "c",
            "-s128",
            "-c2",
            "dot.par2",
            ".gitignore",
            ".settings/local.cfg",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let v = parfast(&dir, &["v", "dot.par2"]);
    assert_eq!(v.status.code(), Some(0), "{v:?}");
    let text = String::from_utf8_lossy(&v.stdout);
    assert!(text.contains("Target: \".gitignore\" - found."), "{text}");
    assert!(
        text.contains("Target: \".settings/local.cfg\" - found."),
        "{text}"
    );
    for f in par2_files(&dir) {
        std::fs::remove_file(dir.join(f)).unwrap();
    }

    // A zero-width SPACE is a format character verify still maps (only
    // the two joiners are kept), so the name cannot read back.
    let odd = "zero\u{200b}width.bin";
    std::fs::write(dir.join(odd), bytes(7, 900)).unwrap();
    let out = parfast(&dir, &["c", "-s128", "-c2", "arc.par2", odd]);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("Cannot protect") && err.contains(odd), "{err}");
    assert!(
        par2_files(&dir).is_empty(),
        "{odd} wrote {:?}",
        par2_files(&dir)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Finding 05, the walked half, as M01 and M10 moved it: `-R` over a
/// folder holding dot-files PROTECTS them, while a walked name verify
/// cannot find is SKIPPED, said NOT protected and counted - on stderr,
/// which no `-q` level filters - and the set still verifies clean. That
/// name TYPED beside the walk is still the refusal above.
#[test]
fn a_walked_name_that_cannot_read_back_is_skipped_and_said() {
    let dir = scratch("dotfile-walk");
    let src = dir.join("src");
    std::fs::create_dir_all(src.join(".settings")).unwrap();
    std::fs::write(src.join(".DS_Store"), bytes(9, 900)).unwrap();
    std::fs::write(src.join(".settings").join("local.cfg"), bytes(10, 900)).unwrap();
    std::fs::write(src.join("a.bin"), bytes(11, 900)).unwrap();
    let odd = "src/zero\u{200b}width.bin";
    std::fs::write(dir.join(odd), bytes(12, 900)).unwrap();

    let out = parfast(&dir, &["c", "-R", "-s128", "-c2", "arc.par2", "src"]);
    assert!(out.status.success(), "{out:?}");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains(&format!("Skipping {odd}, NOT protected")),
        "{err}"
    );
    assert!(err.contains("1 file(s) skipped and NOT protected"), "{err}");
    let text = String::from_utf8_lossy(&out.stdout);
    // The hidden DIRECTORY is walked on unix only; windows drops it at
    // the walk, as the reference does (`dot_named`).
    let protected = if cfg!(windows) { 2 } else { 3 };
    assert!(
        text.contains(&format!("Source file count: {protected}")),
        "{text}"
    );
    assert_eq!(
        parfast(&dir, &["v", "-q", "arc.par2"]).status.code(),
        Some(0)
    );
    for f in par2_files(&dir) {
        std::fs::remove_file(dir.join(f)).unwrap();
    }

    let out = parfast(&dir, &["c", "-R", "-s128", "-c2", "arc.par2", "src", odd]);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(&format!("Cannot protect {odd}")),
        "{out:?}"
    );
    assert!(par2_files(&dir).is_empty(), "{:?}", par2_files(&dir));
    let _ = std::fs::remove_dir_all(&dir);
}
