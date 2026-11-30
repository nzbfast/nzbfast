//! M04 of the 18 Nov 2026 Mythos sweep (`C-F2`, `E-F2`, `D-F1`), under
//! decision D3: a member cut short inside a run of zeros. The default
//! verify credited the block the cut landed in (its remaining bytes,
//! zero-padded, hash to the declared block), so `v` said "Repair is
//! possible" and the repair's readers then failed "failed to fill whole
//! buffer" at exit 5, leaving another `.n` backup per attempt. The fast
//! verify now credits only a block whose declared bytes are all on disk,
//! the rule `--slow` always had, so `v`, `r` and `r --slow` agree.
//!
//! THE REFERENCE, par2cmdline 1.3.0, measured 18 Nov 2026 on these
//! fixtures (and on the same shapes made by the reference itself):
//!
//! * interior block cut short (`a_cut_inside_zeros_repairs_on_the_default_tier`,
//!   `one_recovery_block_short_is_not_possible_on_every_route`): par2
//!   prints `Found 2 of 3 data blocks` for `a.bin` and then `You have 5
//!   out of 7 data blocks available` - it does not count the cut block
//!   either. With one recovery block: `Repair is not possible. You need
//!   1 more recovery blocks`, exit 2, on both `v` and `r`.
//! * the no-solve shape (`the_copied_block_shape_is_not_possible_on_every_route`):
//!   `Found 1 of 4`, `7 out of 10`, `You need 2 more`, exit 2.
//! * a truncated FINAL short block (41,960 random + 2,000 zero bytes at
//!   `-s4096`, cut by 100, one other block damaged): par2 prints `Found
//!   11 of 11` and `22 out of 24 data blocks available`, so it leaves the
//!   cut final block out of the arithmetic too and needs the same number
//!   of recovery blocks parfast now does. There is NO extra-block
//!   divergence on that shape.
//!
//! The one remaining difference is the per-file `Found N of M` line,
//! where parfast prints the count it credits (1 of 3, 10 of 11) and par2
//! prints one more. Verdicts, recovery-block counts and bytes match.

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

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
    }
}

/// `a.bin` = 5,000 random then 5,000 zero bytes, `b.bin` = 12,345 random,
/// `-s4096 -c<count>`, then `a.bin` truncated to 5,000 bytes: its block 1
/// (4,096..8,192) keeps 904 bytes and loses 3,192 zeros, its block 2 is
/// gone. Returns `a.bin`'s original bytes.
fn interior_cut(dir: &Path, count: u32) -> Vec<u8> {
    let mut a = noise(5000, 0x4d04_0001);
    a.resize(10_000, 0);
    std::fs::write(dir.join("a.bin"), &a).unwrap();
    std::fs::write(dir.join("b.bin"), noise(12_345, 0x4d04_0002)).unwrap();
    let c = format!("-c{count}");
    let (code, text) = parfast(
        dir,
        &["c", "-q", "-q", "-s4096", &c, "set.par2", "a.bin", "b.bin"],
    );
    assert_eq!(code, 0, "create failed:\n{text}");
    std::fs::write(dir.join("a.bin"), &a[..5000]).unwrap();
    a
}

/// One route over a fresh copy of `base`: exit code, text, and the copy.
fn route(base: &Path, tag: &str, args: &[&str]) -> (i32, String, std::path::PathBuf) {
    let dir = base.with_extension(tag);
    let _ = std::fs::remove_dir_all(&dir);
    copy_tree(base, &dir);
    let (code, text) = parfast(&dir, args);
    (code, text, dir)
}

/// The handoff's first repro with enough parity: every route repairs,
/// and the bytes come back. Before the fix the default `r` exited 5
/// ("failed to fill whole buffer") and left `a.bin` cut.
#[test]
fn a_cut_inside_zeros_repairs_on_the_default_tier() {
    let root = scratch("partial-block-interior");
    let base = root.join("base");
    std::fs::create_dir_all(&base).unwrap();
    let a = interior_cut(&base, 4);

    let (code, text, _) = route(&base, "v", &["v", "set.par2"]);
    assert_eq!(code, 1, "v:\n{text}");
    assert!(
        text.contains("Target: \"a.bin\" - damaged. Found 1 of 3 data blocks."),
        "{text}"
    );
    assert!(
        text.contains("You have 5 out of 7 data blocks available."),
        "{text}"
    );
    assert!(text.contains("Repair is possible."), "{text}");

    for (tag, args) in [
        ("r", &["r", "set.par2"][..]),
        ("slow", &["r", "--slow", "set.par2"][..]),
    ] {
        let (code, text, dir) = route(&base, tag, args);
        assert_eq!(code, 0, "{tag}:\n{text}");
        assert!(text.contains("Repair complete."), "{tag}:\n{text}");
        assert_eq!(
            std::fs::read(dir.join("a.bin")).unwrap(),
            a,
            "{tag}: a.bin restored byte for byte"
        );
    }
}

/// The handoff's second repro: ONE recovery block, one short of what the
/// cut needs. `v` used to say "Repair is possible" (exit 1) where `r`
/// then exited 5; now `v`, `r` and `r --slow` all say not possible, exit
/// 2, the reference's answer, and the failed attempt writes nothing.
#[test]
fn one_recovery_block_short_is_not_possible_on_every_route() {
    let root = scratch("partial-block-short");
    let base = root.join("base");
    std::fs::create_dir_all(&base).unwrap();
    let a = interior_cut(&base, 1);
    let before = names(&base);

    for (tag, args) in [
        ("v", &["v", "set.par2"][..]),
        ("vslow", &["v", "--slow", "set.par2"][..]),
        ("r", &["r", "set.par2"][..]),
        ("rslow", &["r", "--slow", "set.par2"][..]),
    ] {
        let (code, text, dir) = route(&base, tag, args);
        assert_eq!(code, 2, "{tag}:\n{text}");
        assert!(
            text.contains("You have 5 out of 7 data blocks available."),
            "{tag}:\n{text}"
        );
        assert!(text.contains("Repair is not possible."), "{tag}:\n{text}");
        assert!(
            text.contains("You need 1 more recovery blocks"),
            "{tag}:\n{text}"
        );
        assert!(
            !text.contains("failed to fill whole buffer"),
            "{tag}:\n{text}"
        );
        assert_eq!(
            names(&dir),
            before,
            "{tag}: no backup or other file written"
        );
        assert_eq!(
            std::fs::read(dir.join("a.bin")).unwrap(),
            a[..5000],
            "{tag}: a.bin untouched"
        );
    }
}

/// The handoff's third repro, the site that needs no solve at all:
/// `f1.bin` is 350 zero bytes at block size 100, so all four of its
/// blocks share one checksum and a present one can be COPIED into the
/// others. Cut to 75 bytes, the old default credited block 0, planned a
/// copy, and failed in the copy's `read_exact_at` (exit 5, `f1.bin.1`
/// left behind).
#[test]
fn the_copied_block_shape_is_not_possible_on_every_route() {
    let root = scratch("partial-block-copy");
    let base = root.join("base");
    std::fs::create_dir_all(&base).unwrap();
    std::fs::write(base.join("f0.bin"), noise(599, 0x4d04_0003)).unwrap();
    std::fs::write(base.join("f1.bin"), [0u8; 350]).unwrap();
    let (code, text) = parfast(
        &base,
        &[
            "c", "-q", "-q", "-s100", "-c1", "set.par2", "f0.bin", "f1.bin",
        ],
    );
    assert_eq!(code, 0, "create failed:\n{text}");
    std::fs::write(base.join("f1.bin"), [0u8; 75]).unwrap();
    let before = names(&base);

    for (tag, args) in [
        ("v", &["v", "set.par2"][..]),
        ("r", &["r", "set.par2"][..]),
        ("rslow", &["r", "--slow", "set.par2"][..]),
    ] {
        let (code, text, dir) = route(&base, tag, args);
        assert_eq!(code, 2, "{tag}:\n{text}");
        assert!(
            text.contains("Target: \"f1.bin\" - damaged. Found 1 of 4 data blocks."),
            "{tag}:\n{text}"
        );
        assert!(
            text.contains("You have 7 out of 10 data blocks available."),
            "{tag}:\n{text}"
        );
        assert!(
            text.contains("You need 2 more recovery blocks"),
            "{tag}:\n{text}"
        );
        assert_eq!(
            names(&dir),
            before,
            "{tag}: no backup or other file written"
        );
        assert_eq!(
            std::fs::read(dir.join("f1.bin")).unwrap(),
            [0u8; 75],
            "{tag}: f1.bin untouched"
        );
    }
}

/// The truncated FINAL short block, `C-F2`'s fixture: `a.bin` = 41,960
/// random then 2,000 zero bytes at `-s4096` (a 3,000-byte final block)
/// cut by 100 bytes, and 8 bytes of `b.bin` damaged. par2cmdline 1.3.0
/// needs TWO recovery blocks here (`22 out of 24 data blocks
/// available`), and so does parfast now: one block is not enough on any
/// route, and two repair both members byte for byte. Before the fix the
/// default tier counted 23 and, with two blocks, exited 5.
#[test]
fn a_cut_final_short_block_needs_what_the_reference_needs() {
    let root = scratch("partial-block-final");
    for count in [1u32, 2] {
        let base = root.join(format!("base{count}"));
        std::fs::create_dir_all(&base).unwrap();
        let mut a = noise(41_960, 0x4d04_0011);
        a.resize(43_960, 0);
        let b = noise(50_000, 0x4d04_0021);
        std::fs::write(base.join("a.bin"), &a).unwrap();
        std::fs::write(base.join("b.bin"), &b).unwrap();
        let c = format!("-c{count}");
        let (code, text) = parfast(
            &base,
            &["c", "-q", "-q", "-s4096", &c, "set.par2", "a.bin", "b.bin"],
        );
        assert_eq!(code, 0, "create failed:\n{text}");
        std::fs::write(base.join("a.bin"), &a[..43_860]).unwrap();
        let mut hurt = b.clone();
        hurt[5000..5008].copy_from_slice(b"XXXXXXXX");
        std::fs::write(base.join("b.bin"), &hurt).unwrap();

        let (code, text, _) = route(&base, "v", &["v", "set.par2"]);
        assert!(
            text.contains("Target: \"a.bin\" - damaged. Found 10 of 11 data blocks."),
            "{text}"
        );
        assert!(
            text.contains("You have 22 out of 24 data blocks available."),
            "{text}"
        );
        for (tag, args) in [
            ("r", &["r", "set.par2"][..]),
            ("slow", &["r", "--slow", "set.par2"][..]),
        ] {
            let (rcode, rtext, dir) = route(&base, tag, args);
            if count == 1 {
                assert_eq!(code, 2, "v, one block:\n{text}");
                assert_eq!(rcode, 2, "{tag}, one block:\n{rtext}");
                assert!(
                    rtext.contains("You need 1 more recovery blocks"),
                    "{tag}:\n{rtext}"
                );
                assert_eq!(
                    std::fs::read(dir.join("a.bin")).unwrap(),
                    a[..43_860],
                    "{tag}: untouched"
                );
            } else {
                assert_eq!(code, 1, "v, two blocks:\n{text}");
                assert_eq!(rcode, 0, "{tag}, two blocks:\n{rtext}");
                assert_eq!(
                    std::fs::read(dir.join("a.bin")).unwrap(),
                    a,
                    "{tag}: a.bin restored"
                );
                assert_eq!(
                    std::fs::read(dir.join("b.bin")).unwrap(),
                    b,
                    "{tag}: b.bin restored"
                );
            }
        }
    }
}
