//! The create and argument-parsing findings of the 19 Nov 2026 parfast
//! bug sweep (F22 to F26 and F43), driven through the real binary.

use std::path::Path;
use std::process::{Command, Output};

use crate::scratch::scratch;

fn parfast(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_parfast"))
        .args(args)
        .current_dir(dir)
        .env("NZBFAST_NO_ENRICH", "1")
        .output()
        .expect("run parfast")
}

fn text(o: &Output) -> String {
    format!(
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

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

fn par2_count(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".par2"))
        .count()
}

/// A valid set over `a.bin` in `dir`, with recovery volumes.
fn a_set(dir: &Path) {
    std::fs::write(dir.join("a.bin"), bytes(1, 20_000)).unwrap();
    let o = parfast(dir, &["c", "-q", "-s1024", "-c4", "set.par2", "a.bin"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
}

/// F22: a plain relative path through a directory symlink, with the set
/// in the working directory, is stored under the LINK's name, as
/// `./linkdir` always was.
#[cfg(unix)]
#[test]
fn f22_a_symlinked_dir_in_cwd_keeps_its_own_name() {
    let dir = scratch("f22-linkdir");
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("sub").join("nested.txt"), bytes(2, 3000)).unwrap();
    std::os::unix::fs::symlink("sub", dir.join("linkdir")).unwrap();
    let o = parfast(&dir, &["c", "-R", "-s1024", "-c1", "out.par2", "linkdir"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains("Opening: linkdir/nested.txt"), "{}", text(&o));
    assert!(!out.contains("Opening: sub/"), "{}", text(&o));

    // An external target is inside the basepath by its link name too.
    let other = scratch("f22-other");
    std::fs::write(other.join("a.bin"), bytes(3, 3000)).unwrap();
    std::os::unix::fs::symlink(&other, dir.join("ext")).unwrap();
    let o = parfast(&dir, &["c", "-R", "-s1024", "-c1", "ext.par2", "ext"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("Opening: ext/a.bin"),
        "{}",
        text(&o)
    );
}

/// F23: with `-a` naming the set, a data argument carrying a wildcard
/// is a data argument, not a refused set name.
#[test]
fn f23_dash_a_with_a_wildcard_data_arg_verifies() {
    let dir = scratch("f23-dash-a");
    a_set(&dir);
    for args in [
        &["v", "-q", "-a", "set.par2", "weird?.bin"][..],
        &["r", "-q", "-a", "set.par2", "weird?.bin"][..],
        &["v", "-q", "-a", "set.par2", "*.bin"][..],
    ] {
        let o = parfast(&dir, args);
        assert_eq!(o.status.code(), Some(0), "{args:?}: {}", text(&o));
    }
}

/// F23's second facet: the wildcard is where par2cmdline's set walk
/// stops, so its wildcard line is printed.
#[cfg(not(windows))]
#[test]
fn f23_a_wildcard_set_after_a_data_file_says_why() {
    let dir = scratch("f23-wild-set");
    a_set(&dir);
    let o = parfast(&dir, &["v", "-q", "a.bin", "*.par2"]);
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("par2 file must not have a wildcard in it."),
        "{}",
        text(&o)
    );
}

/// F24: an `@listfile` line is never the set, so `r -p @list.txt` is
/// refused as the reference refuses it and deletes nothing.
#[test]
fn f24_a_listfile_line_is_never_the_set() {
    let dir = scratch("f24-listfile");
    a_set(&dir);
    std::fs::write(dir.join("list.txt"), "set.par2\n").unwrap();
    let before = par2_count(&dir);
    for args in [
        &["r", "-q", "-p", "@list.txt"][..],
        &["v", "-q", "@list.txt"][..],
        &["v", "-q", "a.bin", "@list.txt"][..],
    ] {
        let o = parfast(&dir, args);
        assert_eq!(o.status.code(), Some(3), "{args:?}: {}", text(&o));
        assert!(
            String::from_utf8_lossy(&o.stderr).contains("You must specify a Recovery file."),
            "{args:?}: {}",
            text(&o)
        );
        assert_eq!(par2_count(&dir), before, "{args:?} deleted a .par2");
    }
    // A list line is still a data file once a set is named.
    let o = parfast(&dir, &["v", "-q", "set.par2", "@list.txt"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
}

/// F25: an empty base is refused before anything is printed or written.
#[test]
fn f25_an_empty_base_is_refused_up_front() {
    let dir = scratch("f25-empty-base");
    std::fs::write(dir.join("a.bin"), bytes(4, 4000)).unwrap();
    let o = parfast(&dir, &["c", "-s4000", ".par2", "a.bin"]);
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    assert!(o.stdout.is_empty(), "{}", text(&o));
    assert_eq!(par2_count(&dir), 0);
}

/// F26: `outdir/` names a directory, so the set is never written as
/// `./outdir.par2` beside it.
#[test]
fn f26_a_trailing_slash_is_a_directory_not_a_base() {
    let dir = scratch("f26-outdir");
    std::fs::create_dir_all(dir.join("outdir")).unwrap();
    std::fs::write(dir.join("a.bin"), bytes(5, 4000)).unwrap();
    let o = parfast(&dir, &["c", "-q", "-s4000", "outdir/", "a.bin"]);
    assert_ne!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(par2_count(&dir), 0, "{}", text(&o));
    assert_eq!(par2_count(&dir.join("outdir")), 0, "{}", text(&o));
}

/// F43: a block size past the engine's ceiling is refused at exit 3
/// with nothing on stdout.
#[test]
fn f43_an_oversized_block_is_refused_before_the_header() {
    let dir = scratch("f43-block");
    std::fs::write(dir.join("a.bin"), bytes(6, 1000)).unwrap();
    let o = parfast(&dir, &["c", "-s536870912", "-c0", "out.par2", "a.bin"]);
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    assert!(o.stdout.is_empty(), "{}", text(&o));
    assert_eq!(par2_count(&dir), 0);
}

/// F43's other half: more members than a set can hold.
#[test]
fn f43_too_many_members_are_refused_before_the_header() {
    let dir = scratch("f43-members");
    let mut list = String::new();
    for i in 0..32_769u32 {
        let n = format!("m{i}.bin");
        std::fs::write(dir.join(&n), i.to_le_bytes()).unwrap();
        list.push_str(&n);
        list.push('\n');
    }
    std::fs::write(dir.join("list.txt"), list).unwrap();
    let o = parfast(&dir, &["c", "-q", "-c0", "out.par2", "@list.txt"]);
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    assert!(o.stdout.is_empty(), "{}", text(&o));
}
