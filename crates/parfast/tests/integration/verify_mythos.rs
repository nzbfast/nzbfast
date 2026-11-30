//! The verify and repair P3 findings of the 18 Nov 2026 Mythos parfast
//! sweep (lane B, and the verify rows of M41), through the real binary.
//! Each test asserts the bytes or the lines a caller reads, not only the
//! exit code.

use std::path::Path;
use std::process::Command;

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
    std::fs::write(dir.join(name), bytes).unwrap();
}

fn two_member_set(tag: &str) -> crate::scratch::Scratch {
    let dir = scratch(tag);
    put(&dir, "a.bin", &noise(9_000, 1));
    put(&dir, "b.bin", &noise(7_000, 2));
    ok(
        &dir,
        &[
            "c", "-q", "-q", "-s1024", "-r20", "set.par2", "a.bin", "b.bin",
        ],
    );
    put(&dir, "sweeplist.txt", b"hello\n");
    dir
}

/// M41's verify rows (A-F9, B-F9): which argument is the set, by the
/// reference's `SetParFilename`. Every row was measured against
/// par2cmdline 1.3.0 AND Turbo 1.5.0 on 18 Nov 2026, and the two agree
/// on all of them; the code and the one stderr line are theirs.
#[test]
fn m41_the_set_name_is_resolved_as_the_reference_resolves_it() {
    let dir = two_member_set("verify-mythos-m41");
    const REFUSED: &str = "failed to set the main par file";
    const NO_SET: &str = "You must specify a Recovery file.";
    let rows: &[(&[&str], i32, Option<&str>)] = &[
        // A bare name with no recovery extension takes `.par2`.
        (&["v", "-q", "set"], 0, None),
        (&["r", "-q", "set"], 0, None),
        (&["v", "-q", "set", "a.bin"], 0, None),
        // `-a` that names nothing is refused, good set beside it or not.
        (&["v", "-q", "-anosuch", "set.par2"], 3, Some(REFUSED)),
        (&["v", "-q", "-a", "nosuch", "set.par2"], 3, Some(REFUSED)),
        (&["v", "-q", "-anosuch.par2", "set.par2"], 3, Some(REFUSED)),
        (&["r", "-q", "-anosuch", "set.par2"], 3, Some(REFUSED)),
        (&["v", "-q", "-anosuch"], 3, Some(REFUSED)),
        // A recovery extension is taken as typed: no `.par` -> `.par2`.
        (&["v", "-q", "-aset.par", "set.par2"], 3, Some(REFUSED)),
        (&["v", "-q", "nosuch.par2"], 3, Some(REFUSED)),
        // An existing data file is passed over, to the next argument.
        (&["v", "-q", "-ab.bin", "set.par2"], 0, None),
        (&["v", "-q", "-asweeplist.txt", "set.par2"], 0, None),
        (&["v", "-q", "b.bin", "set.par2"], 0, None),
        (&["v", "-q", "-ab.bin", "a.bin", "set.par2"], 0, None),
        (&["v", "-q", "-ab.bin"], 3, Some(NO_SET)),
        (&["v", "-q", "b.bin"], 3, Some(NO_SET)),
        // ...but a name that exists nowhere, on the way, is refused.
        (
            &["v", "-q", "b.bin", "nosuch", "set.par2"],
            3,
            Some(REFUSED),
        ),
        (&["v", "-q", "-aset"], 0, None),
        // A DIRECTORY on the way is not a data file: refused.
        (&["v", "-q", "sub", "set.par2"], 3, Some(REFUSED)),
        (&["v", "-q", "-asub", "set.par2"], 3, Some(REFUSED)),
        (&["v", "-q", "set.par2", "sub"], 0, None),
        // A file named exactly `.par2` carries the extension.
        (&["v", "-q", ".par2"], 0, None),
    ];
    std::fs::create_dir(dir.join("sub")).unwrap();
    std::fs::copy(dir.join("set.par2"), dir.join(".par2")).unwrap();
    for (args, code, line) in rows {
        let r = parfast(&dir, args);
        assert_eq!(r.code, *code, "{args:?}:\n{}{}", r.stdout, r.stderr);
        if let Some(line) = line {
            assert_eq!(r.stderr.lines().next(), Some(*line), "{args:?}");
        } else {
            assert!(
                r.stdout.contains("All files are correct"),
                "{args:?}:\n{}",
                r.stdout
            );
        }
    }
}

/// Two generations of one set id in one folder: the member was edited
/// past its first 16 KiB at the same length (so the set id did not
/// move), re-created with three recovery blocks, and the first
/// generation's forty-block volumes were left beside it. Returns the
/// folder and the CURRENT member bytes.
fn two_generations(tag: &str) -> (crate::scratch::Scratch, Vec<u8>) {
    let dir = scratch(tag);
    let old = dir.join("old");
    std::fs::create_dir_all(&old).unwrap();
    let mut data = noise(400_000, 9);
    put(&old, "data.bin", &data);
    ok(
        &old,
        &["c", "-q", "-q", "-s4096", "-c40", "set.par2", "data.bin"],
    );
    data[200_000..200_014].copy_from_slice(b"EDITED-BY-USER");
    put(&dir, "data.bin", &data);
    ok(
        &dir,
        &["c", "-q", "-q", "-s4096", "-c3", "set.par2", "data.bin"],
    );
    for e in std::fs::read_dir(&old).unwrap().flatten() {
        let name = e.file_name();
        let n = name.to_string_lossy();
        if n.contains(".vol") && !dir.join(&name).exists() {
            std::fs::copy(e.path(), dir.join(&name)).unwrap();
        }
    }
    std::fs::remove_dir_all(&old).unwrap();
    (dir, data)
}

fn damage_blocks(dir: &Path, blocks: &[usize]) {
    let mut b = std::fs::read(dir.join("data.bin")).unwrap();
    for &k in blocks {
        for x in &mut b[k * 4096 + 100..k * 4096 + 108] {
            *x = !*x;
        }
    }
    put(dir, "data.bin", &b);
}

/// L3's leftover of M03's reader half: the CLI's own recovery count
/// counted the stale generation's forty blocks, so `v` said "You have 40
/// recovery blocks available" where the repair (rightly) uses three. Now
/// `v`, at every level, and `r` agree: two damaged blocks are possible
/// and repair to the current bytes, four are not possible on either.
#[test]
fn a_stale_generations_parity_is_not_counted_by_verify() {
    let (dir, data) = two_generations("verify-mythos-generations");
    damage_blocks(&dir, &[12, 37]);
    let v = parfast(&dir, &["v", "set.par2"]);
    assert_eq!(v.code, 1, "{}", v.stdout);
    assert!(
        v.stdout.contains("You have 3 recovery blocks available."),
        "{}",
        v.stdout
    );
    assert_eq!(parfast(&dir, &["v", "-q", "set.par2"]).code, 1);
    let r = parfast(&dir, &["r", "set.par2"]);
    assert_eq!(r.code, 0, "{}{}", r.stdout, r.stderr);
    assert!(
        r.stdout.contains("You have 3 recovery blocks available."),
        "{}",
        r.stdout
    );
    assert_eq!(std::fs::read(dir.join("data.bin")).unwrap(), data);

    let (dir, _) = two_generations("verify-mythos-generations-short");
    damage_blocks(&dir, &[5, 12, 37, 80]);
    let before = std::fs::read(dir.join("data.bin")).unwrap();
    for level in [&["v", "set.par2"][..], &["v", "-q", "set.par2"][..]] {
        let v = parfast(&dir, level);
        assert_eq!(v.code, 2, "{level:?}: {}", v.stdout);
    }
    let r = parfast(&dir, &["r", "-q", "set.par2"]);
    assert_eq!(r.code, 2, "{}{}", r.stdout, r.stderr);
    assert_eq!(std::fs::read(dir.join("data.bin")).unwrap(), before);
}

const MAGIC: &[u8; 8] = b"PAR2\0PKT";
const TYPE_FILEDESC: &[u8; 16] = b"PAR 2.0\0FileDesc";

/// Rename `member` to `to` in every FileDesc packet of every `.par2` in
/// `dir`, keeping its file id (so the Main packet still names it) and
/// resealing the packet MD5. A dumb walk on purpose, as `sweep_vr.rs`
/// explains.
fn rename_filedesc(dir: &Path, member: &str, to: &str) {
    use nzbkit::md5fast::{Digest, Md5};
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let path = e.path();
        if path.extension().is_none_or(|x| x != "par2") {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0usize;
        while i < bytes.len() {
            let framed = i + 64 <= bytes.len() && &bytes[i..i + 8] == MAGIC;
            let len = if framed {
                u64::from_le_bytes(bytes[i + 8..i + 16].try_into().unwrap()) as usize
            } else {
                0
            };
            if !framed || len < 64 || i + len > bytes.len() {
                out.push(bytes[i]);
                i += 1;
                continue;
            }
            let pkt = &bytes[i..i + len];
            i += len;
            if &pkt[48..64] != TYPE_FILEDESC || pkt.len() < 64 + 56 {
                out.extend_from_slice(pkt);
                continue;
            }
            let name = String::from_utf8_lossy(&pkt[64 + 56..])
                .trim_end_matches('\0')
                .to_string();
            if name != member {
                out.extend_from_slice(pkt);
                continue;
            }
            let mut p = pkt[..64 + 56].to_vec();
            p.extend_from_slice(to.as_bytes());
            while !p.len().is_multiple_of(4) {
                p.push(0);
            }
            let total = p.len() as u64;
            p[8..16].copy_from_slice(&total.to_le_bytes());
            let seal = Md5::digest(&p[32..]);
            p[16..32].copy_from_slice(&seal);
            out.extend_from_slice(&p);
        }
        std::fs::write(&path, out).unwrap();
    }
}

/// M29 (`B-F6`): a FileDesc name is printed as the reference prints it,
/// every byte below 0x20 as `%XX`, so a crafted name cannot forge a
/// verdict line or reach the terminal as an escape.
#[test]
fn m29_a_crafted_member_name_cannot_forge_a_line() {
    let dir = two_member_set("verify-mythos-m29");
    let forged =
        "x\" - found.\r\nAll files are correct, repair is not required.\r\nTarget: \"y\x1b[31m";
    rename_filedesc(&dir, "b.bin", forged);
    for args in [&["v", "set.par2"][..], &["r", "set.par2"][..]] {
        let r = parfast(&dir, args);
        let all = format!("{}{}", r.stdout, r.stderr);
        // (A lone `\r` is the `Scanning:` meter's own, and stays.)
        assert!(
            !all.contains("\r\n") && !all.contains('\x1b'),
            "{args:?}: {all:?}"
        );
        assert!(
            r.stdout.contains(
                "Target: \"x\" - found.%0D%0AAll files are correct, repair is not \
                 required.%0D%0ATarget: \"y%1B[31m\" - missing."
            ),
            "{args:?}: {}",
            r.stdout
        );
        assert!(
            !r.stdout
                .lines()
                .any(|l| l == "All files are correct, repair is not required."),
            "{args:?}: {}",
            r.stdout
        );
    }
}

/// M28 (`B-F5`) and M22's CLI half (`C-F6`, `B-F4`): a repair that ends
/// BEFORE its first write - here a cancel raised after the survey, so
/// the backups have been made and the fold is about to start - leaves no
/// `.n` copy behind. Each one is a full duplicate of a file that is still
/// whole, and no later run removed it: a 400 MB `big.bin.1` per Ctrl-C.
#[test]
fn a_repair_that_stops_before_writing_keeps_no_backup() {
    use nzbkit::par2repair::{PauseGate, RepairControl};
    struct CancelAtFold(std::sync::Arc<PauseGate>);
    impl parfast::repair::RepairWatch for CancelAtFold {
        fn before_fold(&self, _survey: &parfast::verify::Survey) -> bool {
            self.0.cancel();
            true
        }
        fn control(&self) -> RepairControl {
            RepairControl::new(None, Some(self.0.clone()))
        }
    }
    let _guard = crate::inproc::in_process();
    let dir = two_member_set("verify-mythos-m28");
    let mut b = std::fs::read(dir.join("a.bin")).unwrap();
    b[3_000..3_008].copy_from_slice(b"XXXXXXXX");
    put(&dir, "a.bin", &b);

    let opts = parfast::cli::Options {
        par2: Some(dir.join("set.par2")),
        ..Default::default()
    };
    let mut sink = parfast::out::Sink::buffered();
    let watch = CancelAtFold(PauseGate::new());
    let code = parfast::repair::run_watched(&opts, &mut sink, &watch);
    let (out, err) = sink.take();
    assert_eq!(code, 1, "a cancel is repair possible:\n{out}{err}");
    assert_eq!(
        std::fs::read(dir.join("a.bin")).unwrap(),
        b,
        "nothing written"
    );
    assert!(
        !dir.join("a.bin.1").exists(),
        "a run that wrote nothing kept a backup:\n{out}{err}"
    );
}

/// One parfast run's peak RSS in bytes, read off THAT child with
/// `wait4`, so neither another test's children nor an earlier run of
/// this one can raise it.
#[cfg(unix)]
fn peak_rss(dir: &Path, args: &[&str]) -> (i32, u64) {
    let child = Command::new(env!("CARGO_BIN_EXE_parfast"))
        .args(args)
        .current_dir(dir)
        .env("NZBFAST_NO_ENRICH", "1")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("parfast runs");
    let pid = child.id() as libc::pid_t;
    let mut status = 0;
    // SAFETY: an all-zero rusage is a valid value for the out-parameter.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: `pid` is our own unwaited child; both out-pointers are live.
    let got = unsafe { libc::wait4(pid, &mut status, 0, &mut usage) };
    assert_eq!(got, pid, "wait4");
    std::mem::forget(child);
    let code = if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else {
        -1
    };
    // macOS reports bytes, Linux and the BSDs kibibytes.
    let unit = if cfg!(target_os = "macos") { 1 } else { 1024 };
    (code, usage.ru_maxrss as u64 * unit)
}

/// M31 (`B-F8`): naming a recovery VOLUME no longer reads it whole to
/// learn its set id. Measured on the dev Mac with a 50 MB volume:
/// 72.8 MB peak against 22.3 MB for the same set named by its index.
#[cfg(unix)]
#[test]
fn m31_naming_a_volume_does_not_read_it_whole() {
    let dir = scratch("verify-mythos-m31");
    put(&dir, "big.bin", &noise(40 << 20, 31));
    ok(
        &dir,
        &[
            "c",
            "-q",
            "-q",
            "-s1048576",
            "-c32",
            "-n1",
            "big.par2",
            "big.bin",
        ],
    );
    let vol = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .find(|n| n.contains(".vol"))
        .expect("one volume");
    let vol_len = std::fs::metadata(dir.join(&vol)).unwrap().len();
    assert!(vol_len > 30 << 20, "{vol_len}");
    let (code, by_index) = peak_rss(&dir, &["v", "-q", "big.par2"]);
    assert_eq!(code, 0);
    let (code, by_volume) = peak_rss(&dir, &["v", "-q", &vol]);
    assert_eq!(code, 0);
    assert!(
        by_volume < by_index + vol_len / 2,
        "naming the {vol_len}-byte volume peaked at {by_volume} against {by_index} by the index"
    );
}

/// M32 (`B-F10`) and its review: a member the engine cannot open made `r`
/// fail before the survey with no table and exit 5, after `v` had said
/// "Repair is possible." `r` now gives each shape the answer par2cmdline
/// 1.3.0 and Turbo 1.5.0 both give:
///  * a DIRECTORY in the member's place is renamed aside to `c.bin.1` and
///    the member is rebuilt, "Repair complete.", exit 0, and the set then
///    verifies - so `v`'s exit 1 is a repair `r` does;
///  * a file with no read permission gets the table `v` prints, the
///    member and the reason, exit 6, nothing changed on disk.
#[cfg(unix)]
#[test]
fn m32_an_unopenable_member_gets_the_references_answer() {
    use std::os::unix::fs::PermissionsExt;
    for shape in ["dir", "perm"] {
        let dir = scratch(&format!("verify-mythos-m32-{shape}"));
        for (n, seed) in [("a.bin", 41u64), ("b.bin", 42), ("c.bin", 43)] {
            put(&dir, n, &noise(20_000, seed));
        }
        ok(
            &dir,
            &[
                "c", "-q", "-q", "-s1024", "-r40", "set.par2", "a.bin", "b.bin", "c.bin",
            ],
        );
        let c = dir.join("c.bin");
        if shape == "dir" {
            std::fs::remove_file(&c).unwrap();
            std::fs::create_dir(&c).unwrap();
            put(&c, "inside.txt", b"a user's file");
        } else {
            std::fs::set_permissions(&c, std::fs::Permissions::from_mode(0o000)).unwrap();
            if std::fs::File::open(&c).is_ok() {
                // Root reads through 0o000; nothing to test.
                std::fs::set_permissions(&c, std::fs::Permissions::from_mode(0o644)).unwrap();
                continue;
            }
        }
        let a = std::fs::read(dir.join("a.bin")).unwrap();
        let v = parfast(&dir, &["v", "set.par2"]);
        assert_eq!(v.code, 1, "{shape}: {}", v.stdout);
        let r = parfast(&dir, &["r", "set.par2"]);
        assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), a);
        if shape == "dir" {
            assert_eq!(r.code, 0, "{shape}: {}{}", r.stdout, r.stderr);
            assert!(r.stdout.contains("Repair complete."), "{}", r.stdout);
            assert_eq!(std::fs::read(&c).unwrap(), noise(20_000, 43));
            assert_eq!(
                std::fs::read(dir.join("c.bin.1").join("inside.txt")).unwrap(),
                b"a user's file",
                "the directory was moved aside whole"
            );
            assert_eq!(parfast(&dir, &["v", "-q", "set.par2"]).code, 0);
        } else {
            assert_eq!(r.code, 6, "{shape}: {}{}", r.stdout, r.stderr);
            assert!(
                r.stdout.contains("Target: \"c.bin\" - missing."),
                "{shape}: {}",
                r.stdout
            );
            assert!(
                r.stderr.contains("Could not repair \"c.bin\""),
                "{shape}: {}",
                r.stderr
            );
            assert!(!dir.join("a.bin.1").exists() && !dir.join("c.bin.1").exists());
            std::fs::set_permissions(&c, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
    }
}

const TYPE_MAIN: &[u8; 16] = b"PAR 2.0\0Main\0\0\0\0";
const TYPE_RECVSLIC: &[u8; 16] = b"PAR 2.0\0RecvSlic";

/// Rewrite every `.par2` in `dir` so `member` is a NON-recovery member:
/// its id moves to the Main packet's second list, the set id becomes the
/// new Main body's MD5 (as the spec defines it) on every packet, and the
/// recovery slices - computed over the old membership - are dropped.
fn make_nonrecovery(dir: &Path, member: &str) {
    use nzbkit::md5fast::{Digest, Md5};
    let packets = |bytes: &[u8]| -> Vec<Vec<u8>> {
        let mut v = Vec::new();
        let mut i = 0usize;
        while i + 64 <= bytes.len() {
            if &bytes[i..i + 8] != MAGIC {
                i += 1;
                continue;
            }
            let len = u64::from_le_bytes(bytes[i + 8..i + 16].try_into().unwrap()) as usize;
            v.push(bytes[i..i + len].to_vec());
            i += len;
        }
        v
    };
    let index = std::fs::read(dir.join("set.par2")).unwrap();
    let all = packets(&index);
    let fid: Vec<u8> = all
        .iter()
        .find(|p| {
            &p[48..64] == TYPE_FILEDESC
                && String::from_utf8_lossy(&p[64 + 56..]).trim_end_matches('\0') == member
        })
        .map(|p| p[64..80].to_vec())
        .expect("the member's FileDesc");
    let main = all.iter().find(|p| &p[48..64] == TYPE_MAIN).unwrap();
    let body = &main[64..];
    let n = u32::from_le_bytes(body[8..12].try_into().unwrap()) as usize;
    let mut rec: Vec<&[u8]> = (0..n).map(|k| &body[12 + 16 * k..28 + 16 * k]).collect();
    rec.retain(|id| *id != fid.as_slice());
    let mut new_body = body[..8].to_vec();
    new_body.extend_from_slice(&(rec.len() as u32).to_le_bytes());
    for id in &rec {
        new_body.extend_from_slice(id);
    }
    new_body.extend_from_slice(&fid);
    let set_id: [u8; 16] = Md5::digest(&new_body).into();
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let path = e.path();
        if path.extension().is_none_or(|x| x != "par2") {
            continue;
        }
        let mut out = Vec::new();
        for mut p in packets(&std::fs::read(&path).unwrap()) {
            if &p[48..64] == TYPE_RECVSLIC {
                continue;
            }
            if &p[48..64] == TYPE_MAIN {
                p.truncate(64);
                p.extend_from_slice(&new_body);
                let total = p.len() as u64;
                p[8..16].copy_from_slice(&total.to_le_bytes());
            }
            p[32..48].copy_from_slice(&set_id);
            let seal = Md5::digest(&p[32..]);
            p[16..32].copy_from_slice(&seal);
            out.extend_from_slice(&p);
        }
        std::fs::write(&path, out).unwrap();
    }
}

/// M30 (`B-F7`): a member the set carries no parity for was never
/// opened, so a set with it damaged read "All files are correct", exit
/// 0, and `-p` deleted the only MD5 anyone held for it. Now it is
/// checked, named, and the verdict is "not possible" (exit 2) on `v` and
/// `r`, with nothing purged. An intact one is still all correct.
#[test]
fn m30_a_damaged_nonrecovery_member_is_never_all_correct() {
    let dir = two_member_set("verify-mythos-m30");
    put(&dir, "c.bin", &noise(5_000, 30));
    for f in std::fs::read_dir(&dir).unwrap().flatten() {
        if f.path().extension().is_some_and(|x| x == "par2") {
            std::fs::remove_file(f.path()).unwrap();
        }
    }
    ok(
        &dir,
        &[
            "c", "-q", "-q", "-s1024", "-r20", "set.par2", "a.bin", "b.bin", "c.bin",
        ],
    );
    make_nonrecovery(&dir, "c.bin");
    let v = parfast(&dir, &["v", "set.par2"]);
    assert_eq!(v.code, 0, "intact: {}{}", v.stdout, v.stderr);
    assert!(v.stdout.contains("1 other files"), "{}", v.stdout);

    let mut c = std::fs::read(dir.join("c.bin")).unwrap();
    c[100..104].copy_from_slice(b"XXXX");
    put(&dir, "c.bin", &c);
    let pars = || -> usize {
        std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "par2"))
            .count()
    };
    let before = pars();
    for args in [&["v", "-p", "set.par2"][..], &["r", "-p", "set.par2"][..]] {
        let r = parfast(&dir, args);
        assert_eq!(r.code, 2, "{args:?}: {}{}", r.stdout, r.stderr);
        assert!(!r.stdout.contains("All files are correct"), "{}", r.stdout);
        assert!(
            r.stdout.contains("Target: \"c.bin\" - damaged."),
            "{}",
            r.stdout
        );
        assert_eq!(pars(), before, "{args:?} purged the set");
    }
    assert_eq!(std::fs::read(dir.join("c.bin")).unwrap(), c);
}

/// A set over `a.bin` + `b.bin` WITH its parity, whose Main packet also
/// lists `c.bin` as a non-recovery member (the FileDesc and IFSC taken
/// from an index made over all three), every packet resealed under the
/// new set id. The parity stays valid: it never covered `c.bin`. The
/// shape of the review's `mknonrec.py`.
fn nonrecovery_with_parity(dir: &Path) {
    use nzbkit::md5fast::{Digest, Md5};
    const TYPE_IFSC: &[u8; 16] = b"PAR 2.0\0IFSC\0\0\0\0";
    let packets = |bytes: &[u8]| -> Vec<Vec<u8>> {
        let mut v = Vec::new();
        let mut i = 0usize;
        while i + 64 <= bytes.len() {
            if &bytes[i..i + 8] != MAGIC {
                i += 1;
                continue;
            }
            let len = u64::from_le_bytes(bytes[i + 8..i + 16].try_into().unwrap()) as usize;
            v.push(bytes[i..i + len].to_vec());
            i += len;
        }
        v
    };
    ok(
        dir,
        &[
            "c", "-q", "-q", "-s1024", "-c6", "set.par2", "a.bin", "b.bin",
        ],
    );
    ok(
        dir,
        &[
            "c", "-q", "-q", "-s1024", "-c0", "all.par2", "a.bin", "b.bin", "c.bin",
        ],
    );
    let all = packets(&std::fs::read(dir.join("all.par2")).unwrap());
    std::fs::remove_file(dir.join("all.par2")).unwrap();
    let fd = all
        .iter()
        .find(|p| {
            &p[48..64] == TYPE_FILEDESC
                && String::from_utf8_lossy(&p[64 + 56..]).trim_end_matches('\0') == "c.bin"
        })
        .unwrap()
        .clone();
    let ifsc = all
        .iter()
        .find(|p| &p[48..64] == TYPE_IFSC && p[64..80] == fd[64..80])
        .unwrap()
        .clone();
    let index = packets(&std::fs::read(dir.join("set.par2")).unwrap());
    let main = index.iter().find(|p| &p[48..64] == TYPE_MAIN).unwrap();
    let mut body = main[64..].to_vec();
    body.extend_from_slice(&fd[64..80]);
    let set_id: [u8; 16] = Md5::digest(&body).into();
    let seal = |mut p: Vec<u8>| -> Vec<u8> {
        p[32..48].copy_from_slice(&set_id);
        let total = p.len() as u64;
        p[8..16].copy_from_slice(&total.to_le_bytes());
        let m = Md5::digest(&p[32..]);
        p[16..32].copy_from_slice(&m);
        p
    };
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let path = e.path();
        if path.extension().is_none_or(|x| x != "par2") {
            continue;
        }
        let mut out = Vec::new();
        for mut p in packets(&std::fs::read(&path).unwrap()) {
            if &p[48..64] == TYPE_MAIN {
                p.truncate(64);
                p.extend_from_slice(&body);
            }
            out.extend(seal(p));
        }
        if path.file_name().is_some_and(|n| n == "set.par2") {
            out.extend(seal(fd.clone()));
            out.extend(seal(ifsc.clone()));
        }
        std::fs::write(&path, out).unwrap();
    }
}

/// The review of M30: a damaged non-recovery member must stop the run on
/// EVERY arm. With a recovery member damaged too, `v` said "Repair is
/// possible." (exit 1) and `r -p` repaired that member, printed "Repair
/// complete.", purged every `.par2` and exited 0 with `c.bin` still
/// damaged and its only MD5 gone. Both references segfault on this set.
/// Now both commands refuse (exit 2) before a byte is written, and a
/// clean `c.bin` leaves the ordinary repair alone.
#[test]
fn m30_a_damaged_nonrecovery_member_stops_a_repair_of_the_rest() {
    let setup = |tag: &str| {
        let dir = scratch(tag);
        put(&dir, "a.bin", &noise(9_000, 81));
        put(&dir, "b.bin", &noise(7_000, 82));
        put(&dir, "c.bin", &noise(5_000, 83));
        nonrecovery_with_parity(&dir);
        let mut a = std::fs::read(dir.join("a.bin")).unwrap();
        a[2_000..2_008].copy_from_slice(b"XXXXXXXX");
        put(&dir, "a.bin", &a);
        (dir, a)
    };
    let pars = |d: &Path| {
        std::fs::read_dir(d)
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "par2"))
            .count()
    };
    // Control: c.bin intact, so the set repairs as any set does.
    let (dir, _) = setup("verify-mythos-m30-rest-clean");
    assert_eq!(parfast(&dir, &["v", "-q", "set.par2"]).code, 1);
    let r = parfast(&dir, &["r", "-q", "set.par2"]);
    assert_eq!(r.code, 0, "{}{}", r.stdout, r.stderr);
    assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), noise(9_000, 81));

    let (dir, a) = setup("verify-mythos-m30-rest");
    let mut c = std::fs::read(dir.join("c.bin")).unwrap();
    c[100..104].copy_from_slice(b"XXXX");
    put(&dir, "c.bin", &c);
    let before = pars(&dir);
    for args in [&["v", "-p", "set.par2"][..], &["r", "-p", "set.par2"][..]] {
        let out = parfast(&dir, args);
        assert_eq!(out.code, 2, "{args:?}: {}{}", out.stdout, out.stderr);
        assert!(
            out.stdout.contains("Target: \"c.bin\" - damaged.")
                && out.stdout.contains("Repair is not possible.")
                && !out.stdout.contains("Repair is possible.")
                && !out.stdout.contains("Repair complete."),
            "{args:?}: {}",
            out.stdout
        );
        assert_eq!(pars(&dir), before, "{args:?} purged the set");
    }
    assert_eq!(
        std::fs::read(dir.join("a.bin")).unwrap(),
        a,
        "nothing written"
    );
    assert_eq!(std::fs::read(dir.join("c.bin")).unwrap(), c);
    assert!(!dir.join("a.bin.1").exists());
}

/// M26 (`B-F2`, scenario 1): a `.par2` NAMED on the command line is
/// loaded as packets, as the reference loads it. A volume renamed to
/// `other.par2` is not one of `set.par2`'s `<stem>*` siblings, so
/// `parfast r set.par2 other.par2` counted 7 recovery blocks and refused
/// where the reference counts 14 and repairs.
#[test]
fn m26_a_named_volume_is_loaded_as_recovery_packets() {
    let dir = scratch("verify-mythos-m26");
    let c = noise(10_000, 26);
    put(&dir, "a.bin", &noise(8_000, 24));
    put(&dir, "b.bin", &noise(8_000, 25));
    put(&dir, "c.bin", &c);
    ok(
        &dir,
        &[
            "c", "-q", "-q", "-s1024", "-c14", "set.par2", "a.bin", "b.bin", "c.bin",
        ],
    );
    let vol = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .find(|n| n.contains("+07.") || n.contains("+7."))
        .expect("the seven-block volume");
    std::fs::rename(dir.join(&vol), dir.join("other.par2")).unwrap();
    std::fs::remove_file(dir.join("c.bin")).unwrap();
    // Control: the renamed volume not named is invisible, as before.
    assert_eq!(parfast(&dir, &["v", "-q", "set.par2"]).code, 2);
    let v = parfast(&dir, &["v", "set.par2", "other.par2"]);
    assert_eq!(v.code, 1, "{}", v.stdout);
    assert!(
        v.stdout.contains("You have 14 recovery blocks available."),
        "{}",
        v.stdout
    );
    let r = parfast(&dir, &["r", "-q", "set.par2", "other.par2"]);
    assert_eq!(r.code, 0, "{}{}", r.stdout, r.stderr);
    assert_eq!(std::fs::read(dir.join("c.bin")).unwrap(), c);
}

/// The review of M26: a named `.par2` is counted only in the SET'S OWN
/// directory, and `-p` removes only the set's own-named files. Every
/// expectation here was measured against par2cmdline 1.3.0 and Turbo
/// 1.5.0, which agree: one outside the directory is ignored (7 available,
/// exit 2, where parfast promised 14 and "possible"); `r -p` never
/// deletes it; and one INSIDE the directory is loaded but kept by `-p`
/// while the `set*` files go.
#[test]
fn m26_a_named_par2_is_counted_only_beside_the_set_and_never_purged() {
    let fixture = |tag: &str| {
        let root = scratch(tag);
        let s = root.join("s");
        std::fs::create_dir_all(&s).unwrap();
        std::fs::create_dir_all(root.join("o")).unwrap();
        for (n, len, seed) in [
            ("a.bin", 8_000, 1u64),
            ("b.bin", 8_000, 2),
            ("c.bin", 10_000, 3),
        ] {
            put(&s, n, &noise(len, seed));
        }
        ok(
            &s,
            &[
                "c", "-q", "-q", "-s1024", "-c14", "set.par2", "a.bin", "b.bin", "c.bin",
            ],
        );
        (root, s)
    };
    let pars = |d: &Path| -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(d)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".par2"))
            .collect();
        v.sort();
        v
    };
    // Outside, not enough without it: exit 2 on both, 7 available.
    let (root, s) = fixture("verify-mythos-m26-out");
    std::fs::rename(s.join("set.vol07+7.par2"), root.join("o/other.par2")).unwrap();
    std::fs::remove_file(s.join("c.bin")).unwrap();
    for cmd in ["v", "r"] {
        let out = parfast(&s, &[cmd, "set.par2", "../o/other.par2"]);
        assert_eq!(out.code, 2, "{cmd}: {}{}", out.stdout, out.stderr);
        assert!(
            out.stdout.contains("You have 7 recovery blocks available."),
            "{cmd}: {}",
            out.stdout
        );
    }
    // Outside, enough without it: the repair runs and `-p` keeps it.
    let (root, s) = fixture("verify-mythos-m26-out-p");
    std::fs::rename(s.join("set.vol07+7.par2"), root.join("o/other.par2")).unwrap();
    let a = std::fs::read(s.join("a.bin")).unwrap();
    let mut bad = a.clone();
    bad[100..108].copy_from_slice(b"XXXXXXXX");
    put(&s, "a.bin", &bad);
    let out = parfast(&s, &["r", "-p", "set.par2", "../o/other.par2"]);
    assert_eq!(out.code, 0, "{}{}", out.stdout, out.stderr);
    assert!(!out.stdout.contains("other.par2"), "{}", out.stdout);
    assert_eq!(std::fs::read(s.join("a.bin")).unwrap(), a);
    assert!(
        root.join("o/other.par2").is_file(),
        "-p deleted a file outside the set"
    );
    assert!(pars(&s).is_empty(), "{:?}", pars(&s));
    // Inside: loaded, repaired, and kept by `-p` while `set*` goes.
    let (_root, s) = fixture("verify-mythos-m26-in-p");
    std::fs::rename(s.join("set.vol03+4.par2"), s.join("other.par2")).unwrap();
    let a = std::fs::read(s.join("a.bin")).unwrap();
    std::fs::remove_file(s.join("a.bin")).unwrap();
    let out = parfast(&s, &["r", "-p", "set.par2", "other.par2"]);
    assert_eq!(out.code, 0, "{}{}", out.stdout, out.stderr);
    assert_eq!(std::fs::read(s.join("a.bin")).unwrap(), a);
    assert_eq!(pars(&s), ["other.par2"]);
}

/// The census lines between "Repair is required." and the end of the
/// verdict, in order.
fn census(stdout: &str) -> Vec<&str> {
    stdout
        .lines()
        .filter(|l| {
            l.starts_with("You have")
                || l.starts_with("Repair is")
                || l.ends_with("will be used to repair.")
                || l.starts_with("None of the recovery blocks")
        })
        .collect()
}

/// M33 (`B-F11`): the repair route's census counts what the extra files
/// supply, and both routes print the reference's lines (measured against
/// par2cmdline 1.3.0 and Turbo 1.5.0, which agree on every row here). A
/// member renamed and named back on the command line used to read "62
/// out of 136 ... 74 recovery blocks will be used" on `r`, and both
/// commands printed "You have 0 recovery blocks available." and "an
/// excess of 0" where the reference prints neither.
#[test]
fn m33_the_census_is_the_references_on_both_routes() {
    const REQ: &str = "Repair is required.";
    const OK: &str = "Repair is possible.";
    const ALL: &str = "You have 136 out of 136 data blocks available.";
    let renamed = |tag: &str, recovery: &str| {
        let dir = scratch(tag);
        put(&dir, "a.bin", &noise(136_000, 33));
        ok(
            &dir,
            &["c", "-q", "-q", "-s1000", recovery, "set.par2", "a.bin"],
        );
        std::fs::rename(dir.join("a.bin"), dir.join("a.bin.orig")).unwrap();
        dir
    };
    // Index only: no recovery line, no excess, no plan.
    for cmd in ["v", "r"] {
        let dir = renamed(&format!("verify-mythos-m33-idx-{cmd}"), "-c0");
        let out = parfast(&dir, &[cmd, "set.par2", "a.bin.orig"]);
        assert_eq!(
            census(&out.stdout),
            [REQ, ALL, OK],
            "{cmd}:\n{}",
            out.stdout
        );
        assert_eq!(out.code, if cmd == "v" { 1 } else { 0 });
    }
    // Five recovery blocks, none needed.
    for cmd in ["v", "r"] {
        let dir = renamed(&format!("verify-mythos-m33-rec-{cmd}"), "-c5");
        let out = parfast(&dir, &[cmd, "set.par2", "a.bin.orig"]);
        assert_eq!(
            census(&out.stdout),
            [
                REQ,
                ALL,
                "You have 5 recovery blocks available.",
                OK,
                "You have an excess of 5 recovery blocks.",
                "None of the recovery blocks will be used for the repair.",
            ],
            "{cmd}:\n{}",
            out.stdout
        );
        if cmd == "r" {
            assert_eq!(out.code, 0);
            assert_eq!(
                std::fs::read(dir.join("a.bin")).unwrap(),
                noise(136_000, 33)
            );
        }
    }
    // Exactly enough: no excess line.
    for cmd in ["v", "r"] {
        let dir = scratch(&format!("verify-mythos-m33-exact-{cmd}"));
        put(&dir, "a.bin", &noise(20_000, 34));
        ok(
            &dir,
            &["c", "-q", "-q", "-s1000", "-c3", "set.par2", "a.bin"],
        );
        let mut b = std::fs::read(dir.join("a.bin")).unwrap();
        for at in [10usize, 5_000, 9_000] {
            b[at..at + 8].copy_from_slice(b"XXXXXXXX");
        }
        put(&dir, "a.bin", &b);
        let out = parfast(&dir, &[cmd, "set.par2"]);
        assert_eq!(
            census(&out.stdout),
            [
                REQ,
                "You have 17 out of 20 data blocks available.",
                "You have 3 recovery blocks available.",
                OK,
                "3 recovery blocks will be used to repair.",
            ],
            "{cmd}:\n{}",
            out.stdout
        );
    }
}
