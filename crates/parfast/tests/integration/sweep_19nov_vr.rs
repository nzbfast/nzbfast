//! The verify/repair half of the 19 Nov 2026 sweeps (the Neon/Carbon
//! handoff's N-PAR ids and the parfast handoff's F ids), driven through
//! the built binary because every one of them is something a user or
//! SABnzbd sees on the command line.

use std::path::Path;
use std::process::Command;

use nzbkit::md5fast::{Digest, Md5};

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

/// Bytes with no repeating block, so damage stays damage.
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

fn create(dir: &Path, args: &[&str]) {
    let mut all = vec!["c"];
    all.extend_from_slice(args);
    let (code, text) = parfast(dir, &all);
    assert_eq!(code, 0, "create failed:\n{text}");
}

fn damage(path: &Path, at: usize, len: usize) {
    let mut bytes = std::fs::read(path).expect("read");
    for b in &mut bytes[at..at + len] {
        *b = !*b;
    }
    std::fs::write(path, bytes).expect("damage");
}

const MAGIC: &[u8; 8] = b"PAR2\0PKT";

/// Edit every packet of type `kind` in the `.par2` at `path`. `edit`
/// answers whether to reseal the packet MD5 afterwards: `false` leaves a
/// packet the parser will drop as corrupt.
fn edit_packets(path: &Path, kind: &[u8; 16], edit: impl Fn(&mut [u8]) -> bool) {
    let mut bytes = std::fs::read(path).expect("read par2");
    let mut i = 0usize;
    while i + 64 <= bytes.len() {
        if &bytes[i..i + 8] != MAGIC {
            i += 1;
            continue;
        }
        let len = u64::from_le_bytes(bytes[i + 8..i + 16].try_into().unwrap()) as usize;
        if len < 64 || i + len > bytes.len() {
            i += 1;
            continue;
        }
        let pkt = &mut bytes[i..i + len];
        if &pkt[48..64] == kind && edit(pkt) {
            let seal = Md5::digest(&pkt[32..]);
            pkt[16..32].copy_from_slice(&seal);
        }
        i += len;
    }
    std::fs::write(path, bytes).expect("write par2");
}

/// F18: one flipped byte in the Main packet's body. `locate` still reads
/// the set id off the header, so the parse is where the Main goes
/// missing, and that has to be par2cmdline's "Main packet not found."
/// (SABnzbd's cue to fetch another par2), not "You must specify a
/// Recovery file.".
#[test]
fn f18_a_corrupt_main_packet_is_main_packet_not_found() {
    let dir = scratch("sweep19-f18");
    std::fs::write(dir.join("a.bin"), noise(8_000, 3)).unwrap();
    create(&dir, &["-s4000", "-c0", "set.par2", "a.bin"]);
    edit_packets(&dir.join("set.par2"), b"PAR 2.0\0Main\0\0\0\0", |p| {
        p[64 + 8] ^= 0xff;
        false
    });
    for verb in ["v", "r"] {
        let (code, text) = parfast(&dir, &[verb, "set.par2"]);
        assert_eq!(code, 4, "{verb}:\n{text}");
        assert!(text.contains("Main packet not found."), "{verb}:\n{text}");
        assert!(
            !text.contains("You must specify a Recovery file."),
            "{verb}:\n{text}"
        );
    }
}

/// F41: a set named exactly `.par2`. Its volumes are `.vol*.par2`, the
/// empty stem's siblings, and a damaged member is then repairable; a
/// junk `.par2` is "Main packet not found." as any junk `.par2` is.
#[test]
fn f41_a_set_named_dot_par2_loads_its_volumes() {
    let dir = scratch("sweep19-f41");
    std::fs::write(dir.join("a.bin"), noise(16_000, 5)).unwrap();
    create(&dir, &["-s4000", "-c4", "x.par2", "a.bin"]);
    for e in std::fs::read_dir(&dir).unwrap().flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if let Some(rest) = n.strip_prefix('x') {
            std::fs::rename(e.path(), dir.join(rest)).unwrap();
        }
    }
    assert!(dir.join(".par2").is_file());
    damage(&dir.join("a.bin"), 100, 50);
    let (code, text) = parfast(&dir, &["v", ".par2"]);
    assert_eq!(code, 1, "the volumes make it repairable:\n{text}");

    let junk = scratch("sweep19-f41-junk");
    std::fs::write(junk.join(".par2"), vec![0u8; 4096]).unwrap();
    let (code, text) = parfast(&junk, &["v", ".par2"]);
    assert_eq!(code, 4, "{text}");
    assert!(text.contains("Main packet not found."), "{text}");
}

/// N-PAR-07: a caller refuses the fold on a damaged set the engine was
/// about to judge (a stray file holds the deferral open). The held tail
/// must not be completed without the engine's answer, so no "Repair is
/// possible." over a cancelled, hopeless set.
#[test]
fn n_par_07_a_refused_fold_never_says_repair_is_possible() {
    struct Refuse;
    impl parfast::repair::RepairWatch for Refuse {
        fn before_fold(&self, _survey: &parfast::verify::Survey) -> bool {
            false
        }
    }
    let _guard = crate::inproc::in_process();
    let dir = scratch("sweep19-npar07");
    std::fs::write(dir.join("a.bin"), noise(40_000, 7)).unwrap();
    create(&dir, &["-s4000", "-c0", "set.par2", "a.bin"]);
    std::fs::write(dir.join("readme.txt"), b"unrelated").unwrap();
    damage(&dir.join("a.bin"), 100, 50);
    let opts = parfast::cli::Options {
        par2: Some(dir.join("set.par2")),
        ..Default::default()
    };
    let mut sink = parfast::out::Sink::buffered();
    let code = parfast::repair::run_watched(&opts, &mut sink, &Refuse);
    let (out, err) = sink.take();
    assert_eq!(code, 1, "{out}{err}");
    assert!(!out.contains("Repair is possible."), "{out}{err}");
}

/// F20: an intact member whose block-0 IFSC CRC is wrong. The CLI's
/// survey calls it damaged, the engine's M4-69 arbitration proves the
/// whole-file MD5 and answers `NoDamage`, and that answer is the
/// verdict: not "Repair Failed." and exit 5 from a re-verify that stops
/// on the same bad entry.
#[test]
fn f20_the_engines_no_damage_is_not_contradicted() {
    let dir = scratch("sweep19-f20");
    std::fs::write(dir.join("a.bin"), noise(3 * 65_536, 11)).unwrap();
    create(&dir, &["-s65536", "-c0", "set.par2", "a.bin"]);
    edit_packets(&dir.join("set.par2"), b"PAR 2.0\0IFSC\0\0\0\0", |p| {
        p[64 + 32] ^= 0xff;
        true
    });
    let (code, text) = parfast(&dir, &["r", "--slow", "set.par2"]);
    assert!(!text.contains("Repair Failed."), "{text}");
    assert_eq!(code, 0, "{text}");
}

/// N-PAR-04 / F16 (a): a directory where the member should be, on a set
/// with no recovery data. Nothing can be repaired, so the directory is
/// left exactly where the user put it - on `r` and on `-O` - and the
/// verdict is "not possible".
#[test]
fn f16_a_directory_is_not_set_aside_for_a_repair_that_cannot_run() {
    for rename_only in [false, true] {
        let dir = scratch(&format!("sweep19-f16a-{rename_only}"));
        std::fs::write(dir.join("a.bin"), noise(8_000, 13)).unwrap();
        create(&dir, &["-s2000", "-c0", "set.par2", "a.bin"]);
        std::fs::remove_file(dir.join("a.bin")).unwrap();
        std::fs::create_dir(dir.join("a.bin")).unwrap();
        std::fs::write(dir.join("a.bin").join("keep.txt"), b"mine").unwrap();
        let args: &[&str] = if rename_only {
            &["r", "-O", "set.par2"]
        } else {
            &["r", "set.par2"]
        };
        let (code, text) = parfast(&dir, args);
        assert_ne!(code, 0, "{text}");
        assert!(
            dir.join("a.bin").join("keep.txt").is_file(),
            "-O {rename_only}:\n{text}"
        );
        assert!(!dir.join("a.bin.1").exists(), "-O {rename_only}:\n{text}");
    }
}

/// N-PAR-04 / F16 (b): the set protects both `a.bin` and `a.bin.1`, the
/// first is a directory and the second is missing. `a.bin.1` is a
/// member's slot, so the directory goes to `a.bin.2` and both members
/// are rebuilt.
#[test]
fn f16_a_directory_never_takes_a_members_slot() {
    let dir = scratch("sweep19-f16b");
    let a = noise(8_000, 17);
    let b = noise(8_000, 19);
    std::fs::write(dir.join("a.bin"), &a).unwrap();
    std::fs::write(dir.join("a.bin.1"), &b).unwrap();
    create(&dir, &["-s2000", "-c10", "set.par2", "a.bin", "a.bin.1"]);
    std::fs::remove_file(dir.join("a.bin")).unwrap();
    std::fs::remove_file(dir.join("a.bin.1")).unwrap();
    std::fs::create_dir(dir.join("a.bin")).unwrap();
    let (code, text) = parfast(&dir, &["r", "set.par2"]);
    assert_eq!(code, 0, "{text}");
    assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), a, "{text}");
    assert_eq!(std::fs::read(dir.join("a.bin.1")).unwrap(), b, "{text}");
    assert!(dir.join("a.bin.2").is_dir(), "{text}");
}

/// F42: a member under a directory this process may not search. It is
/// unreadable, not missing: the table and exit 6 on a repairable set,
/// and "not possible", exit 2, on one too short to repair anyway.
#[cfg(unix)]
#[test]
fn f42_a_member_behind_an_unsearchable_directory_is_unreadable() {
    use std::os::unix::fs::PermissionsExt;
    for (recovery, want) in [("-c10", 6), ("-c1", 2)] {
        let dir = scratch(&format!("sweep19-f42{recovery}"));
        std::fs::create_dir(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub").join("a.bin"), noise(8_000, 23)).unwrap();
        create(&dir, &["-s2000", recovery, "set.par2", "sub/a.bin"]);
        std::fs::set_permissions(dir.join("sub"), std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root searches anything, and then there is nothing to test.
        let blocked = std::fs::metadata(dir.join("sub").join("a.bin")).is_err();
        let (code, text) = parfast(&dir, &["r", "set.par2"]);
        std::fs::set_permissions(dir.join("sub"), std::fs::Permissions::from_mode(0o755)).unwrap();
        if !blocked {
            continue;
        }
        assert_eq!(code, want, "{recovery}:\n{text}");
        assert!(
            text.contains("Target: \"sub/a.bin\""),
            "{recovery}:\n{text}"
        );
    }
}

/// N-PAR-06: `-O` over a tree-shaped member whose directory is gone.
/// The parent is created, as the fold creates it, and the intact bytes
/// sitting at a hash name land at `sub/movie.bin`.
#[test]
fn n_par_06_rename_only_creates_a_nested_members_directory() {
    let dir = scratch("sweep19-npar06");
    let bytes = noise(8_000, 29);
    std::fs::create_dir(dir.join("sub")).unwrap();
    std::fs::write(dir.join("sub").join("movie.bin"), &bytes).unwrap();
    create(&dir, &["-s2000", "-c0", "set.par2", "sub/movie.bin"]);
    std::fs::remove_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("obfuscated.dat"), &bytes).unwrap();
    let (code, text) = parfast(&dir, &["r", "-O", "set.par2"]);
    assert_eq!(code, 0, "{text}");
    assert_eq!(
        std::fs::read(dir.join("sub").join("movie.bin")).unwrap(),
        bytes,
        "{text}"
    );
}

/// F17: `-O` takes a donor named on the command line, as `v` counts it.
#[test]
fn f17_rename_only_takes_a_donor_named_on_the_command_line() {
    let dir = scratch("sweep19-f17-donor");
    let bytes = noise(8_000, 31);
    std::fs::write(dir.join("a.bin"), &bytes).unwrap();
    create(&dir, &["-s2000", "-c0", "set.par2", "a.bin"]);
    std::fs::create_dir(dir.join("sub")).unwrap();
    std::fs::rename(dir.join("a.bin"), dir.join("sub").join("obf.bin")).unwrap();
    let (code, text) = parfast(&dir, &["r", "-O", "set.par2", "sub/obf.bin"]);
    assert_eq!(code, 0, "{text}");
    assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), bytes, "{text}");
}

/// F17: `-O` over a set nothing can fix - no recovery data, the member
/// gone, an unrelated file beside it - is "not possible", exit 2.
#[test]
fn f17_rename_only_on_a_hopeless_set_is_not_possible() {
    let dir = scratch("sweep19-f17-hopeless");
    std::fs::write(dir.join("a.bin"), noise(8_000, 37)).unwrap();
    create(&dir, &["-s2000", "-c0", "set.par2", "a.bin"]);
    std::fs::remove_file(dir.join("a.bin")).unwrap();
    std::fs::write(dir.join("readme.txt"), b"unrelated").unwrap();
    let (code, text) = parfast(&dir, &["r", "-O", "set.par2"]);
    assert_eq!(code, 2, "{text}");
    assert!(text.contains("Repair is not possible."), "{text}");
    assert!(!text.contains("Repair is possible."), "{text}");
}

/// F19 (a): a donor the user NAMES is a donor, even when its name has the
/// shape of this crate's own `<member>.1` backup.
#[test]
fn f19_a_named_dot_one_donor_is_asked() {
    let dir = scratch("sweep19-f19a");
    let bytes = noise(8_000, 41);
    std::fs::write(dir.join("a.bin"), &bytes).unwrap();
    create(&dir, &["-s2000", "-c0", "set.par2", "a.bin"]);
    std::fs::rename(dir.join("a.bin"), dir.join("a.bin.1")).unwrap();
    let (code, text) = parfast(&dir, &["r", "set.par2", "a.bin.1"]);
    assert_eq!(code, 0, "{text}");
    assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), bytes, "{text}");
}

/// F19 (b): the member moved into a subdirectory under a hash name. The
/// engine's donor walk is nested, so the gate asks it.
#[test]
fn f19_a_donor_in_a_subdirectory_is_asked() {
    let dir = scratch("sweep19-f19b");
    let bytes = noise(8_000, 43);
    std::fs::write(dir.join("a.bin"), &bytes).unwrap();
    create(&dir, &["-s2000", "-c0", "set.par2", "a.bin"]);
    std::fs::create_dir(dir.join("sub")).unwrap();
    std::fs::rename(dir.join("a.bin"), dir.join("sub").join("obfuscated.bin")).unwrap();
    let (code, text) = parfast(&dir, &["r", "set.par2"]);
    assert_eq!(code, 0, "{text}");
    assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), bytes, "{text}");
}
