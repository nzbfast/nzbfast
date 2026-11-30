//! M04 (18 Nov 2026 Mythos sweep, `C-F2`, `E-F2`, `D-F1`; decision D3):
//! a block the member ends INSIDE of its declared extent is absent on
//! every verifier, however its bytes would pad.
//!
//! The shape is a member cut short inside a run of zeros. The missing
//! bytes are zeros, so the bytes that remain, zero-padded the way PAR2
//! pads a final short block, hash to the declared block - and every
//! fast verifier in `crate::par2::verify` credited the block on that
//! basis. The repair's readers then demand the declared length with
//! `read_exact_at` and fail "failed to fill whole buffer" (exit 5).
//! The chain pass (`--slow`) never credited it. This module holds the
//! two halves to one rule:
//!
//! * every `crate::par2` verifier - in-memory, streaming, seekable,
//!   both path tiers, serial and positioned lanes - answers the same
//!   bitmap, with the cut block FALSE (the in-memory reference is
//!   asserted by value, so agreement cannot be vacuous);
//! * the repair's verify pass answers the same presence on the fast
//!   tier as on the chain pass.
//!
//! Reference, par2cmdline 1.3.0, measured 18 Nov 2026 on both shapes
//! below (`crate::par2`'s `declared_block_len` has the runs): it leaves
//! the cut block out of "data blocks available" on BOTH the interior
//! and the final-short-block shape, so this rule asks for no more
//! recovery than the reference does. Its per-file "Found N of M" line
//! does count the cut block; that display line is the one place the two
//! now differ.

use super::*;
use crate::par2::{
    verify_file, verify_file_path_tiered, verify_file_seekable, verify_file_streaming,
};

/// `noise` random bytes then `zeros` zero bytes.
fn noise_then_zeros(noise: usize, zeros: usize, seed: u64) -> Vec<u8> {
    let mut v = payload(noise, seed);
    v.resize(noise + zeros, 0);
    v
}

/// Every `crate::par2` verifier over `disk` (the member as it is on disk)
/// against `meta` (the member as declared), required to agree; returns
/// the in-memory reference bitmap.
fn every_par2_verifier(
    dir: &std::path::Path,
    meta: &Par2File,
    bs: u64,
    disk: &[u8],
    case: &str,
) -> Vec<bool> {
    let want = verify_file(meta, bs, disk).blocks;
    let streamed = verify_file_streaming(meta, bs, disk).unwrap().blocks;
    assert_eq!(streamed, want, "{case}: streaming");
    let seekable = verify_file_seekable(meta, bs, std::io::Cursor::new(disk))
        .unwrap()
        .blocks;
    assert_eq!(seekable, want, "{case}: seekable");
    let p = dir.join(format!("{case}.bin"));
    std::fs::write(&p, disk).unwrap();
    // Thread hint 1 takes the serial streamer, 8 the positioned lanes
    // (the member is past VERIFY_PAR_MIN_BYTES); `true` is the IFSC-only
    // tier, which declines a short member to the same diagnostics.
    for threads in [1usize, 8] {
        for tier in [false, true] {
            let got = verify_file_path_tiered(&p, meta, bs, threads, tier)
                .unwrap()
                .blocks;
            assert_eq!(
                got, want,
                "{case}: path, threads {threads}, fast tier {tier}"
            );
        }
    }
    // And the repair's own verify pass, fast tier against chain pass.
    for threads in [1usize, 8] {
        let chain = verify_pass1_tiered(&p, meta, bs as usize, threads, false).unwrap();
        let fast = verify_pass1_tiered(&p, meta, bs as usize, threads, true).unwrap();
        let present = |o: &Pass1Out| o.present.clone().unwrap_or_default();
        assert_eq!(
            present(&fast),
            present(&chain),
            "{case}: pass1 presence, threads {threads}"
        );
        assert_eq!(
            fast.clean, chain.clean,
            "{case}: pass1 clean, threads {threads}"
        );
        if !chain.clean {
            assert_eq!(
                present(&chain),
                want,
                "{case}: pass1 against the par2 verifiers"
            );
        }
    }
    want
}

/// The interior shape: a full-size block the cut lands inside, its
/// missing bytes all zeros.
#[test]
fn a_block_cut_short_inside_zeros_is_absent_on_every_verifier() {
    let dir = tmpdir("partial-interior");
    let bs = 4096usize;
    // 70,000 noise bytes then 10,000 zeros: block 17 (69,632..73,728)
    // holds 368 noise bytes and then zeros, and the final block is a
    // 2,176-byte all-zero short block.
    let data = noise_then_zeros(70_000, 10_000, 41);
    let meta = meta_for("partial.bin", &data, bs);
    assert_eq!(meta.blocks.len(), 20);

    // Control: the whole member, every verifier, every block.
    let whole = every_par2_verifier(&dir, &meta, bs as u64, &data, "whole");
    assert!(whole.iter().all(|&b| b), "the uncut member is clean");

    // The trigger: cut at 72,000, inside block 17's zeros.
    let cut = every_par2_verifier(&dir, &meta, bs as u64, &data[..72_000], "interior-cut");
    assert!(
        cut[..17].iter().all(|&b| b),
        "blocks before the cut are present"
    );
    assert!(
        !cut[17],
        "block 17 holds 2,368 of its 4,096 declared bytes and must not be credited",
    );
    assert!(
        cut[18..].iter().all(|&b| !b),
        "blocks past the cut are absent"
    );

    // Control: a cut ON a block boundary leaves every block before it
    // whole, and those stay credited.
    let edge = every_par2_verifier(&dir, &meta, bs as u64, &data[..18 * bs], "boundary-cut");
    assert!(edge[..18].iter().all(|&b| b));
    assert!(edge[18..].iter().all(|&b| !b));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The final-short-block shape: the cut lands inside the member's last
/// block, which is short by declaration, and the missing bytes are
/// zeros. The PAR2 padding covers the bytes past the DECLARED length
/// only, so the 100 declared bytes the file no longer has are not
/// padding and the block is absent - the reference's availability count
/// agrees (see the module doc).
#[test]
fn a_truncated_final_short_block_is_absent_on_every_verifier() {
    let dir = tmpdir("partial-final");
    let bs = 4096usize;
    // 77,960 noise bytes then 2,000 zeros = 79,960 bytes: 19 full blocks
    // and a 2,136-byte final block (136 noise bytes, then zeros).
    let data = noise_then_zeros(77_960, 2_000, 43);
    let meta = meta_for("partial.bin", &data, bs);
    assert_eq!(meta.blocks.len(), 20);
    let cut = every_par2_verifier(
        &dir,
        &meta,
        bs as u64,
        &data[..data.len() - 100],
        "final-cut",
    );
    assert!(cut[..19].iter().all(|&b| b), "the full blocks are present");
    assert!(!cut[19], "the final block lost 100 declared bytes");

    // Control: the same final block whole, with junk-free trailing
    // ZEROS past the declared length, still verifies - that IS padding.
    let mut longer = data.clone();
    longer.extend_from_slice(&[0u8; 100]);
    let grown = verify_file(&meta, bs as u64, &longer).blocks;
    assert!(
        grown.iter().all(|&b| b),
        "padding past the declared length is still padding"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
