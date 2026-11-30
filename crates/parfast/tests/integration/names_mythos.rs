//! Root causes 1 and 2 of the 18 Nov 2026 Mythos parfast sweep, through
//! the real binary: one name rule for a member (M01, M06, M10) and a CLI
//! repair that only the set its user named may steer (M02).
//!
//! Every test asserts BYTES as well as exit codes, because each of these
//! defects was an optimistic exit code over the wrong file. Where the
//! reference `par2` is on PATH, M01's intact-tree test also runs a set
//! IT made, which is the shape the sweep reproduced; without one the set
//! is made by parfast, which since M01 stores and finds these names too.

use std::path::{Path, PathBuf};
use std::process::Command;

use nzbkit::md5fast::{Digest, Md5};

use crate::scratch::scratch;

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

fn parfast(dir: &Path, args: &[&str]) -> Run {
    let out = Command::new(env!("CARGO_BIN_EXE_parfast"))
        .args(args)
        .current_dir(dir)
        .env("NZBFAST_NO_ENRICH", "1")
        .output()
        .expect("parfast runs");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn ok(dir: &Path, args: &[&str]) {
    let r = parfast(dir, args);
    assert_eq!(r.code, 0, "{args:?}:\n{}{}", r.stdout, r.stderr);
}

fn reference() -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join("par2"))
        .find(|p| p.is_file())
}

/// Bytes with no repeating block, so damage stays damage.
fn noise(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

fn put(dir: &Path, name: &str, bytes: &[u8]) {
    let p = dir.join(name);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(p, bytes).unwrap();
}

fn read(dir: &Path, name: &str) -> Vec<u8> {
    std::fs::read(dir.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn damage(dir: &Path, name: &str, at: usize) {
    let mut b = read(dir, name);
    for x in &mut b[at..at + 8] {
        *x = !*x;
    }
    put(dir, name, &b);
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

/// The names the downloader's sanitizer rewrote and this platform holds
/// literally. Windows keeps its own trailing-dot and device-name rules,
/// so those two shapes are unix-only.
fn rewritten_but_holdable() -> Vec<&'static str> {
    let mut v = vec![".config", ".DS_Store"];
    if !cfg!(windows) {
        v.extend(["trailing.", "aux"]);
    }
    v
}

/// M01, scenario (c), the data loss: a set over `.env` beside an
/// UNRELATED user file `_env`. `r -p` used to report `.env` damaged,
/// "repair" it by writing `_env`, and purge `_env.1` - the user's file
/// gone, `.env` untouched. Now `.env` is repaired in place and `_env`
/// is byte-identical.
#[test]
fn m01_an_unrelated_underscore_file_survives_a_dot_file_repair() {
    let dir = scratch("names-m01-env");
    let env = noise(20_000, 1);
    put(&dir, "payload.bin", &noise(30_000, 2));
    put(&dir, ".env", &env);
    ok(
        &dir,
        &[
            "c",
            "-q",
            "-q",
            "-s4096",
            "-r30",
            "set.par2",
            "payload.bin",
            ".env",
        ],
    );
    let user = b"USER NOTES - not part of any set".to_vec();
    put(&dir, "_env", &user);
    damage(&dir, ".env", 100);

    let v = parfast(&dir, &["v", "-q", "set.par2"]);
    assert_eq!(v.code, 1, "{}", v.stdout);
    assert!(
        v.stdout.contains("Target: \".env\" - damaged"),
        "{}",
        v.stdout
    );
    let r = parfast(&dir, &["r", "-q", "-p", "set.par2"]);
    assert_eq!(r.code, 0, "{}{}", r.stdout, r.stderr);
    assert_eq!(read(&dir, ".env"), env, ".env repaired in place");
    assert_eq!(read(&dir, "_env"), user, "the unrelated _env is untouched");
    assert_eq!(names(&dir), [".env", "_env", "payload.bin"]);
}

/// M01, scenario (b), the false success: a genuinely damaged `.config`
/// (beside other rewritten names) was reported "found" and "Repair
/// complete." while the good bytes went to a new `_config`. `v` must be
/// 1, not the 2 it used to say because it never read the real file.
#[test]
fn m01_a_damaged_dot_file_is_repaired_in_place() {
    let dir = scratch("names-m01-config");
    let members = rewritten_but_holdable();
    // Two recovery blocks: enough for the one damaged block, far short of
    // the members a sanitized lookup calls missing, so `v` can only say
    // 1 if it reads the real `.config`.
    let mut args = vec!["c", "-q", "-q", "-s4096", "-c2", "set.par2", "a.bin"];
    put(&dir, "a.bin", &noise(12_000, 3));
    let mut good = Vec::new();
    for (i, m) in members.iter().enumerate() {
        let b = noise(9_000, 10 + i as u64);
        put(&dir, m, &b);
        good.push(b);
        args.push(m);
    }
    ok(&dir, &args);
    damage(&dir, ".config", 4_200);

    let v = parfast(&dir, &["v", "-q", "set.par2"]);
    assert_eq!(v.code, 1, "{}", v.stdout);
    assert!(
        v.stdout.contains("Target: \".config\" - damaged"),
        "{}",
        v.stdout
    );
    let r = parfast(&dir, &["r", "-q", "-p", "set.par2"]);
    assert_eq!(r.code, 0, "{}{}", r.stdout, r.stderr);
    for (m, b) in members.iter().zip(&good) {
        assert_eq!(&read(&dir, m), b, "{m}");
    }
    let mut want: Vec<String> = members.iter().map(|s| s.to_string()).collect();
    want.push("a.bin".into());
    want.sort();
    assert_eq!(names(&dir), want, "no `_config` or other stray copy");
}

/// M01, scenario (a), the false damage: an INTACT `-R` tree over
/// `.git/config`, `.DS_Store`, `trail.` and `aux` answered exit 2
/// "Repair is not possible" on both `v` and `r`. Made by the reference
/// where one is on PATH (the sweep's own shape), and by parfast always.
#[test]
fn m01_an_intact_tree_of_rewritten_names_verifies_clean() {
    let mut files = vec!["tree/.git/config", "tree/sub/.DS_Store", "tree/sub/ok.bin"];
    if !cfg!(windows) {
        files.extend(["tree/sub/trail.", "tree/aux"]);
    }
    // On windows `.git/config` is on disk and NOT protected, by both
    // makers: the reference's windows recursion guard drops a dot-named
    // DIRECTORY (`dot_named` in `create.rs`), so the walk never enters
    // `.git`. A dot-named FILE (`.DS_Store`) is still taken in. Off
    // windows every name is a member.
    let protected = files
        .iter()
        .filter(|f| !(cfg!(windows) && f.contains("/.git/")))
        .count();
    let mut makers: Vec<(&str, Vec<String>)> = vec![(
        "parfast",
        ["c", "-s4096", "-r20", "-R", "set.par2", "tree"]
            .map(String::from)
            .to_vec(),
    )];
    let par2 = reference();
    if par2.is_some() {
        makers.push((
            "par2",
            ["c", "-q", "-q", "-s4096", "-r20", "-R", "set.par2", "tree"]
                .map(String::from)
                .to_vec(),
        ));
    }
    for (who, args) in makers {
        let dir = scratch(&format!("names-m01-tree-{who}"));
        for (i, f) in files.iter().enumerate() {
            put(&dir, f, &noise(7_000, 40 + i as u64));
        }
        let status = if who == "parfast" {
            let r = parfast(&dir, &args.iter().map(String::as_str).collect::<Vec<_>>());
            assert!(
                r.stdout
                    .contains(&format!("Source file count: {protected}")),
                "every name is protected:\n{}",
                r.stdout
            );
            r.code
        } else {
            Command::new(par2.as_ref().unwrap())
                .args(&args)
                .current_dir(&dir)
                .output()
                .unwrap()
                .status
                .code()
                .unwrap_or(-1)
        };
        assert_eq!(status, 0, "{who} create");
        let v = parfast(&dir, &["v", "-q", "set.par2"]);
        assert_eq!(v.code, 0, "{who}: {}", v.stdout);
        let r = parfast(&dir, &["r", "-q", "set.par2"]);
        assert_eq!(r.code, 0, "{who}: {}", r.stdout);
        assert!(r.stdout.contains("All files are correct"), "{}", r.stdout);
    }
}

/// M02: another set in the folder declaring `data.bin` for OTHER content
/// (a stale `.par2` of a file that has since changed). `r` used to land
/// the good bytes in `data.bin.dup-<id>`, print "Repair complete." at exit
/// 0 over a still-damaged `data.bin`, and with `-p` delete the set. And
/// on an intact `data.bin` it said "You need 11 more recovery blocks".
#[test]
fn m02_a_neighbour_set_does_not_divert_the_repair() {
    let dir = scratch("names-m02");
    put(&dir, "data.bin", &noise(60_000, 50));
    ok(
        &dir,
        &["c", "-q", "-q", "-s4096", "-c4", "v1.par2", "data.bin"],
    );
    let good = noise(60_000, 51);
    put(&dir, "data.bin", &good);
    ok(
        &dir,
        &["c", "-q", "-q", "-s4096", "-r150", "v2.par2", "data.bin"],
    );
    let v1: Vec<String> = names(&dir)
        .into_iter()
        .filter(|n| n.starts_with("v1"))
        .collect();

    // Intact first: v and r agree that nothing is wrong.
    assert_eq!(parfast(&dir, &["v", "-q", "v2.par2"]).code, 0);
    let r = parfast(&dir, &["r", "-q", "v2.par2"]);
    assert_eq!(r.code, 0, "{}", r.stdout);
    assert!(r.stdout.contains("All files are correct"), "{}", r.stdout);

    damage(&dir, "data.bin", 100);
    assert_eq!(parfast(&dir, &["v", "-q", "v2.par2"]).code, 1);
    let r = parfast(&dir, &["r", "-q", "-p", "v2.par2"]);
    assert_eq!(r.code, 0, "{}{}", r.stdout, r.stderr);
    assert_eq!(read(&dir, "data.bin"), good, "repaired at its own name");
    let mut want = v1;
    want.push("data.bin".into());
    want.sort();
    assert_eq!(names(&dir), want, "no `.dup-` file; only v2 was purged");
}

const MAGIC: &[u8; 8] = b"PAR2\0PKT";
const TYPE_FILEDESC: &[u8; 16] = b"PAR 2.0\0FileDesc";
const TYPE_UNIFILEN: &[u8; 16] = b"PAR 2.0\0UniFileN";

/// Append, to every `.par2` in `dir`, a Unicode Filename packet naming
/// `member`'s file id as `uni`. A dumb packet walk on purpose, as
/// `sweep_vr.rs` explains: borrowing the engine's parser would let one
/// mistake agree with itself.
fn add_unifilen(dir: &Path, member: &str, uni: &str) {
    for n in names(dir).iter().filter(|n| n.ends_with(".par2")) {
        let path = dir.join(n);
        let mut bytes = std::fs::read(&path).unwrap();
        let mut i = 0;
        let mut found: Option<([u8; 16], [u8; 16])> = None;
        while i + 64 <= bytes.len() {
            if &bytes[i..i + 8] != MAGIC {
                i += 1;
                continue;
            }
            let len = u64::from_le_bytes(bytes[i + 8..i + 16].try_into().unwrap()) as usize;
            let pkt = &bytes[i..i + len];
            if &pkt[48..64] == TYPE_FILEDESC
                && String::from_utf8_lossy(&pkt[64 + 56..]).trim_end_matches('\0') == member
            {
                found = Some((
                    pkt[32..48].try_into().unwrap(),
                    pkt[64..80].try_into().unwrap(),
                ));
            }
            i += len;
        }
        let Some((set_id, fid)) = found else {
            continue;
        };
        let mut body = fid.to_vec();
        for u in uni.encode_utf16() {
            body.extend_from_slice(&u.to_le_bytes());
        }
        while !body.len().is_multiple_of(4) {
            body.push(0);
        }
        let mut p = MAGIC.to_vec();
        p.extend_from_slice(&(64 + body.len() as u64).to_le_bytes());
        p.extend_from_slice(&[0u8; 16]);
        p.extend_from_slice(&set_id);
        p.extend_from_slice(TYPE_UNIFILEN);
        p.extend_from_slice(&body);
        let seal = Md5::digest(&p[32..]);
        p[16..32].copy_from_slice(&seal);
        bytes.extend_from_slice(&p);
        std::fs::write(&path, bytes).unwrap();
    }
}

const UNI: &str = "Bj\u{f6}rk.bin";

/// A set over `a.bin` + `b.bin` whose packets carry a UniFileN spelling
/// of `a.bin` as [`UNI`]. Returns `a.bin`'s bytes.
fn unicode_set(tag: &str) -> (crate::scratch::Scratch, Vec<u8>) {
    let dir = scratch(tag);
    let a = noise(10_000, 60);
    put(&dir, "a.bin", &a);
    put(&dir, "b.bin", &noise(12_345, 61));
    ok(
        &dir,
        &[
            "c", "-q", "-q", "-s4096", "-c6", "set.par2", "a.bin", "b.bin",
        ],
    );
    add_unifilen(&dir, "a.bin", UNI);
    (dir, a)
}

/// M06 (sweep `E-F3`): verify reads a member under the UniFileN spelling
/// the parser settles on, and the repair rebuilt it under the FileDesc
/// name - `r` exited 5 on every shape. Three shapes, the same answer:
/// `v` says repair is possible and `r` delivers it, under the Unicode
/// name, and a second `v` is clean.
#[test]
fn m06_the_repair_uses_the_unicode_name_its_verify_used() {
    // S1: present under the Unicode name, damaged.
    let (dir, a) = unicode_set("names-m06-damaged");
    std::fs::rename(dir.join("a.bin"), dir.join(UNI)).unwrap();
    damage(&dir, UNI, 200);
    // S2: missing.
    let (dir2, a2) = unicode_set("names-m06-missing");
    std::fs::remove_file(dir2.join("a.bin")).unwrap();
    // S3: intact, but under the FileDesc name.
    let (dir3, a3) = unicode_set("names-m06-filedesc-name");
    for (d, bytes) in [(&dir, &a), (&dir2, &a2), (&dir3, &a3)] {
        let d: &Path = d;
        let v = parfast(d, &["v", "-q", "set.par2"]);
        assert_eq!(v.code, 1, "{d:?}: {}", v.stdout);
        let r = parfast(d, &["r", "-q", "set.par2"]);
        assert_eq!(r.code, 0, "{d:?}: {}{}", r.stdout, r.stderr);
        assert_eq!(&read(d, UNI), bytes, "{d:?}");
        let v = parfast(d, &["v", "-q", "set.par2"]);
        assert_eq!(v.code, 0, "{d:?} after repair: {}", v.stdout);
    }
}

/// M10 (sweep `A-F2`): a walked name verify cannot find is left out of
/// the set, and that is said on stderr, which `-q -q` does not silence -
/// on stdout at `Terse` it vanished, so a run that dropped files read
/// exactly like one that did not. Since M01 a dot-file is no longer such
/// a name (it is protected like any file); a format character still is.
#[cfg(unix)]
#[test]
fn m10_a_skipped_walked_name_is_said_on_stderr_at_q_q() {
    let dir = scratch("names-m10");
    let rlo = "src/rl\u{202e}o.bin";
    put(&dir, "src/ok.bin", &noise(3_000, 70));
    put(&dir, "src/.hid", &noise(3_000, 71));
    put(&dir, rlo, &noise(3_000, 72));
    let r = parfast(
        &dir,
        &["c", "-q", "-q", "-R", "-s512", "-c4", "out.par2", "src"],
    );
    assert_eq!(r.code, 0, "{}{}", r.stdout, r.stderr);
    assert_eq!(r.stdout, "", "-q -q prints nothing on stdout");
    assert!(
        r.stderr.contains(&format!("Skipping {rlo}, NOT protected")),
        "{}",
        r.stderr
    );
    assert!(
        r.stderr.contains("1 file(s) skipped and NOT protected"),
        "{}",
        r.stderr
    );
    assert!(!r.stderr.contains(".hid"), "a dot-file is protected now");
    let v = parfast(&dir, &["v", "out.par2"]);
    assert_eq!(v.code, 0, "{}", v.stdout);
    assert!(
        v.stdout.contains("Target: \"src/.hid\" - found."),
        "{}",
        v.stdout
    );

    // Typed, the same name is still the refusal, before anything is written.
    let r = parfast(&dir, &["c", "-q", "-q", "-s512", "-c4", "typed.par2", rlo]);
    assert_eq!(r.code, 3, "{}{}", r.stdout, r.stderr);
    assert!(r.stderr.contains("Cannot protect"), "{}", r.stderr);
    assert!(!dir.join("typed.par2").exists());
}
