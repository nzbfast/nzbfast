//! The repair and verify findings of the 18 Nov 2026 parfast sweep
//! (findings 06 to 10), each pinned
//! through the built binary on a set made by parfast's own `c`, and each
//! asserting the restored BYTES as well as the exit code, because an
//! optimistic exit code is exactly what several of these were.
//!
//! * 06 - two members swapped under each other's names repair with no
//!   parity and no unrelated file beside them.
//! * 07 - `alpha` holding `alpha || beta` restores the missing `beta`.
//! * 08 - verify counts an intact member named on the command line
//!   under another name, and stays read-only doing it.
//! * 09 - a failed repair prints ONE verdict, the negative one.
//! * 10 - `r -O -p` that renames the set whole purges it.
//!
//! Self-contained: nothing here needs the reference binary.

use std::path::Path;
use std::process::Command;

use crate::scratch::scratch;

fn parfast(dir: &Path, args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_parfast"))
        .args(args)
        .current_dir(dir)
        .env("NZBFAST_NO_ENRICH", "1")
        .output()
        .expect("parfast runs");
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.code().unwrap_or(-1), text)
}

/// Bytes with no repeating block, so no member can supply its own lost
/// blocks from elsewhere in itself.
fn noise(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

fn par2_files(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .expect("read_dir")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.to_ascii_lowercase().ends_with(".par2"))
        .collect();
    v.sort();
    v
}

/// `alpha.bin` and `beta.bin`, 8 KiB each at 1 KiB blocks, then only the
/// index kept: every repair below has to come out of bytes on disk.
fn index_only_pair(dir: &Path) -> (Vec<u8>, Vec<u8>) {
    let a = noise(8192, 0x5eed_0001);
    let b = noise(8192, 0x5eed_0002);
    std::fs::write(dir.join("alpha.bin"), &a).unwrap();
    std::fs::write(dir.join("beta.bin"), &b).unwrap();
    let (code, text) = parfast(
        dir,
        &["c", "-s1024", "-c1", "set.par2", "alpha.bin", "beta.bin"],
    );
    assert_eq!(code, 0, "create failed:\n{text}");
    for f in par2_files(dir) {
        if f != "set.par2" {
            std::fs::remove_file(dir.join(f)).unwrap();
        }
    }
    (a, b)
}

/// The verdict lines, read the way SABnzbd reads the pipe: text mode,
/// so a meter frame's `\r` ends a line as surely as `\n` does.
fn verdicts(text: &str) -> Vec<&str> {
    text.split(['\n', '\r'])
        .filter(|l| l.starts_with("Repair is possible") || l.starts_with("Repair is not possible"))
        .collect()
}

#[test]
fn f06_swapped_members_repair_with_nothing_else_beside_them() {
    let s = scratch("sweep-18nov-f06");
    let (a, b) = index_only_pair(&s);
    std::fs::write(s.join("alpha.bin"), &b).unwrap();
    std::fs::write(s.join("beta.bin"), &a).unwrap();
    let (code, text) = parfast(&s, &["r", "set.par2"]);
    assert_eq!(code, 0, "{text}");
    assert_eq!(std::fs::read(s.join("alpha.bin")).unwrap(), a, "{text}");
    assert_eq!(std::fs::read(s.join("beta.bin")).unwrap(), b, "{text}");
    assert_eq!(verdicts(&text), ["Repair is possible."], "{text}");
}

#[test]
fn f07_a_members_appended_bytes_restore_its_missing_neighbour() {
    // Both listings: with and without an unrelated file, which before the
    // fix was the only thing that opened the CLI's gate (finding 06) and
    // even then the engine never read alpha's tail.
    for extra in [false, true] {
        let s = scratch(if extra {
            "sweep-18nov-f07x"
        } else {
            "sweep-18nov-f07"
        });
        let (a, b) = index_only_pair(&s);
        let mut joined = a.clone();
        joined.extend_from_slice(&b);
        std::fs::write(s.join("alpha.bin"), &joined).unwrap();
        std::fs::remove_file(s.join("beta.bin")).unwrap();
        if extra {
            std::fs::write(s.join("unrelated.txt"), b"unrelated text").unwrap();
        }
        let (code, text) = parfast(&s, &["r", "set.par2"]);
        assert_eq!(code, 0, "extra={extra}\n{text}");
        assert_eq!(std::fs::read(s.join("alpha.bin")).unwrap(), a, "{text}");
        assert_eq!(std::fs::read(s.join("beta.bin")).unwrap(), b, "{text}");
    }
}

#[test]
fn f08_verify_counts_a_whole_file_donor_named_on_the_command_line() {
    let s = scratch("sweep-18nov-f08");
    let away = s.join("away");
    std::fs::create_dir(&away).unwrap();
    let data = noise(8192, 0x5eed_0008);
    std::fs::write(s.join("a.bin"), &data).unwrap();
    let (code, text) = parfast(&s, &["c", "-s1024", "-c1", "set.par2", "a.bin"]);
    assert_eq!(code, 0, "{text}");
    for f in par2_files(&s) {
        if f != "set.par2" {
            std::fs::remove_file(s.join(f)).unwrap();
        }
    }
    std::fs::rename(s.join("a.bin"), away.join("renamed.bin")).unwrap();

    // Control: no donor anywhere is genuinely not possible.
    let (code, text) = parfast(&s, &["v", "set.par2"]);
    assert_eq!(code, 2, "{text}");

    // Named as a file, and as a directory: both "repair possible".
    for arg in ["away/renamed.bin", "away"] {
        let (code, text) = parfast(&s, &["v", "set.par2", arg]);
        assert_eq!(code, 1, "arg={arg}\n{text}");
        assert!(text.contains("is a match for \"a.bin\""), "{text}");
        assert_eq!(verdicts(&text), ["Repair is possible."], "{text}");
    }
    // Read-only: verify moved nothing.
    assert!(!s.join("a.bin").exists());
    assert_eq!(std::fs::read(away.join("renamed.bin")).unwrap(), data);

    // And repair agrees with it, byte for byte.
    let (code, text) = parfast(&s, &["r", "set.par2", "away/renamed.bin"]);
    assert_eq!(code, 0, "{text}");
    assert_eq!(std::fs::read(s.join("a.bin")).unwrap(), data);
}

#[test]
fn f09_a_failed_repair_prints_one_verdict() {
    let s = scratch("sweep-18nov-f09");
    let (a, _) = index_only_pair(&s);
    std::fs::remove_file(s.join("beta.bin")).unwrap();
    std::fs::write(s.join("README"), b"nothing of either member").unwrap();
    let (code, text) = parfast(&s, &["r", "set.par2"]);
    assert_eq!(code, 2, "{text}");
    assert_eq!(verdicts(&text), ["Repair is not possible."], "{text}");
    assert!(text.contains("You need 8 more recovery blocks"), "{text}");
    assert_eq!(std::fs::read(s.join("alpha.bin")).unwrap(), a);
    assert!(!s.join("beta.bin").exists());
}

#[test]
fn f10_rename_only_repair_honours_purge() {
    let s = scratch("sweep-18nov-f10");
    let data = noise(8192, 0x5eed_0010);
    std::fs::write(s.join("a.bin"), &data).unwrap();
    let (code, text) = parfast(&s, &["c", "-s1024", "-c4", "set.par2", "a.bin"]);
    assert_eq!(code, 0, "{text}");
    assert!(par2_files(&s).len() > 1, "a set with volumes");
    std::fs::rename(s.join("a.bin"), s.join("renamed.bin")).unwrap();

    // Control: -O alone renames and keeps the set.
    let (code, text) = parfast(&s, &["r", "-O", "set.par2", "renamed.bin"]);
    assert_eq!(code, 0, "{text}");
    assert!(!par2_files(&s).is_empty(), "{text}");
    std::fs::rename(s.join("a.bin"), s.join("renamed.bin")).unwrap();

    let (code, text) = parfast(&s, &["r", "-O", "-p", "set.par2", "renamed.bin"]);
    assert_eq!(code, 0, "{text}");
    assert_eq!(std::fs::read(s.join("a.bin")).unwrap(), data);
    assert_eq!(par2_files(&s), Vec::<String>::new(), "{text}");
}
