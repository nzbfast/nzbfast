//! The repair front's behaviour when the ENGINE folds before it has
//! surveyed anything, and the one-unreadable-volume case that used to be
//! this module's way of making it fold.
//!
//! No external binary, so nothing to skip on: it drives
//! `parfast::run_with` in-process, which is what `src/main.rs` exists to
//! keep possible.
//!
//! Scratch lives under `CARGO_TARGET_TMPDIR` rather than `$TMPDIR`,
//! because cargo owns that directory and `cargo clean` takes it. That
//! used to be the whole story and it was not enough: the path was fixed
//! for all time and opened by removing it, so two concurrent runs of
//! this binary deleted each other's working directory mid-run. It comes
//! from `crate::scratch` now, which scopes it to the process and removes
//! it on the way out - the reasoning is in that module's header.
//!
//! UNIX ONLY, and the `#[cfg(unix)]` is on the `mod` line in `main.rs`
//! rather than on a test below: the unreadable-volume test makes a
//! recovery volume unreadable with a `PermissionsExt` 0o000, which
//! Windows has no equivalent for, and a cfg'd-out test inside a compiled
//! module leaves its helpers with no caller there - which `-D warnings`
//! refuses. The fold test itself no longer needs unix (its fixture is a
//! packet edit since the 18 Nov 2026 Mythos sweep, M21); it rides the
//! module's gate rather than splitting the module for one platform.

use std::path::Path;

use nzbkit::md5fast::{Digest, Md5};

use crate::inproc::in_process;
use crate::scratch::scratch;

fn arg(s: &str) -> String {
    s.to_string()
}

fn path_arg(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// Bytes that do not repeat, so a damaged block cannot be found intact
/// elsewhere in the member and every repair here really spends parity.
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

/// Every `.par2` file in `dir`.
fn par2_files(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut v: Vec<_> = std::fs::read_dir(dir)
        .expect("listing")
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .is_some_and(|x| x.eq_ignore_ascii_case("par2"))
        })
        .collect();
    v.sort();
    v
}

const MAGIC: &[u8; 8] = b"PAR2\0PKT";
const TYPE_FILEDESC: &[u8; 16] = b"PAR 2.0\0FileDesc";

/// Remove the FileDesc packet that names `member` from every `.par2` in
/// `dir`, leaving the Main packet still declaring its file id. A
/// deliberately dumb packet walk, for the reason `creator_packet.rs`
/// gives: borrowing the engine's parser would let one mistake agree with
/// itself. Nothing else is touched, so no other packet needs resealing.
fn drop_filedesc(dir: &Path, member: &str) {
    for path in par2_files(dir) {
        let bytes = std::fs::read(&path).expect("read par2");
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
            let names_member = &pkt[48..64] == TYPE_FILEDESC
                && String::from_utf8_lossy(&pkt[64 + 56..]).trim_end_matches('\0') == member;
            // The packet MD5 the parser checks covers set id + type +
            // body; a kept packet is copied as it stands, still valid.
            debug_assert_eq!(&pkt[16..32], &Md5::digest(&pkt[32..])[..]);
            if !names_member {
                out.extend_from_slice(pkt);
            }
        }
        std::fs::write(&path, out).expect("write par2");
    }
}

/// An engine fold BEFORE the survey exits with the dialect's own
/// repair-failed code and prints its reason, instead of aborting the
/// process.
///
/// `repair::run` used to reach `surveyed.expect(...)` on that path, and
/// the two sides of the run genuinely disagree about which sets load. So
/// the loader returns an `Ok` set whose recovery-set id matches, the
/// engine returns an `Err`, no survey was ever produced, and the
/// `expect` fired - exit 101, or an abort under `panic = "abort"`, out
/// of a crate whose entire interface is its par2cmdline-compatible exit
/// codes.
///
/// THE FIXTURE MOVED ON 18 NOV 2026 (Mythos sweep, M21), and still fails
/// for the reason this test was written for. It was a recovery volume
/// made unreadable with a 0o000: `verify::load` skipped it and the
/// engine's catalog failed on it with `?`. That catalog now reads an
/// unreadable volume as one that contributes nothing - it was a defect,
/// one unreadable volume aborting a repair the rest could do - so the
/// two sides AGREE about that file, and the test below holds that they
/// do. The fixture is now the everyday disagreement this comment always
/// named as the other one: a set whose Main packet names a file id with
/// no FileDesc packet. `par2repair` refuses that outright at its target
/// walk, before the survey, and `Par2Set::parse_inner_with` deliberately
/// drops the id and carries on.
#[test]
fn an_engine_fold_before_the_survey_is_an_exit_code_not_a_panic() {
    let parfast = in_process();
    let dir = scratch("engine-fold");
    let a = dir.join("a.bin");
    let b = dir.join("b.bin");
    std::fs::write(&a, noise(200 * 1024, 0xf01d)).expect("a");
    std::fs::write(&b, noise(200 * 1024, 0xf01e)).expect("b");

    let set = dir.join("set.par2");
    let (code, _, _) = parfast.run(&[
        arg("c"),
        arg("-r20"),
        path_arg(&set),
        path_arg(&a),
        path_arg(&b),
    ]);
    assert_eq!(code, 0, "fixture create failed");

    // Damage a member so a repair is genuinely attempted, and take `b`'s
    // description out of every file of the set.
    let mut bytes = std::fs::read(&a).expect("read back");
    bytes[1024..4096].fill(0x00);
    std::fs::write(&a, &bytes).expect("damage");
    drop_filedesc(&dir, "b.bin");

    let (code, _out, err) = parfast.run(&[arg("r"), path_arg(&set)]);
    // Since 18 Nov 2026 (Mythos sweep M34, `B-F12`) this one fold is
    // answered as the reference answers it, and as `parfast v` answers
    // the same set: its two lines and exit 6, where it was `Repair
    // Failed.` and the engine's text with a Rust byte array in it, exit
    // 5. It is still a fold before the survey and still no abort, which
    // is what this test is for.
    assert_eq!(
        code, 6,
        "an undescribed member is the reference's exit 6, not an abort; stderr: {err}"
    );
    assert!(
        err.contains("No details available for recoverable file number ")
            && err.contains("Recovery will not be possible."),
        "the reference's two lines: {err}"
    );
    assert!(
        !err.contains("FileDesc missing for file id ["),
        "no Rust debug output reaches the user: {err}"
    );
    assert_eq!(
        std::fs::read(&a).expect("a after"),
        bytes,
        "a fold before the survey writes nothing"
    );
}

/// M21 (18 Nov 2026 Mythos sweep, `C-F4`): ONE unreadable recovery volume
/// no longer aborts a repair the remaining volumes can do - nor a repair
/// of a set that needs nothing. `parfast v` always skipped such a volume
/// and said "Repair is possible", the reference repairs, and `r` failed
/// "Permission denied" with exit 5, on the damaged set AND on an intact
/// one. The volume made unreadable is the SMALLEST, so what is left is
/// plainly enough; the bytes and the exit code are both asserted.
#[test]
fn one_unreadable_volume_does_not_abort_a_repair_the_rest_can_do() {
    use std::os::unix::fs::PermissionsExt;

    let parfast = in_process();
    let dir = scratch("engine-fold-unreadable");
    let data = dir.join("payload.bin");
    let payload = noise(512 * 1024, 0x0e21);
    std::fs::write(&data, &payload).expect("payload");
    let set = dir.join("set.par2");
    let (code, _, _) = parfast.run(&[arg("c"), arg("-r20"), path_arg(&set), path_arg(&data)]);
    assert_eq!(code, 0, "fixture create failed");

    let vol = par2_files(&dir)
        .into_iter()
        .filter(|p| p.to_string_lossy().contains(".vol"))
        .min_by_key(|p| std::fs::metadata(p).map(|m| m.len()).unwrap_or(u64::MAX))
        .expect("the create produced a recovery volume");
    std::fs::set_permissions(&vol, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    // Running as root defeats a 0o000, and some CI legs do.
    if std::fs::read(&vol).is_ok() {
        eprintln!("skipping: this user can read a 0o000 file");
        return;
    }

    // Intact set first: nothing to repair, and nothing to fail on.
    let (code, out, err) = parfast.run(&[arg("r"), path_arg(&set)]);
    assert_eq!(
        code, 0,
        "intact set beside an unreadable volume\n{out}\n{err}"
    );
    assert!(
        out.contains("All files are correct, repair is not required."),
        "{out}\n{err}"
    );

    // Then a real repair, a few blocks owed.
    let mut damaged = payload.clone();
    damaged[1024..4096].fill(0x00);
    std::fs::write(&data, &damaged).expect("damage");
    let (code, out, err) = parfast.run(&[arg("r"), path_arg(&set)]);
    let _ = std::fs::set_permissions(&vol, std::fs::Permissions::from_mode(0o644));
    assert_eq!(code, 0, "the readable volumes repair the set\n{out}\n{err}");
    assert!(out.contains("Repair complete."), "{out}\n{err}");
    assert_eq!(
        std::fs::read(&data).expect("payload after"),
        payload,
        "repaired bytes"
    );
}
