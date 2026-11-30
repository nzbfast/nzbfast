//! Lib-level unit tests for the DIRECTORY repair path (coverage §122.5).
//!
//! A child module of `par2repair` (the pool/unit_tests.rs pattern) so
//! par2repair.rs itself stays inside its size-gate entry while the
//! private internals remain reachable through `super::*`. The inline
//! `mod tests` exercises the math and the mapped driver; everything
//! here goes through the on-disk entry points - `repair_dir`,
//! `repair_present_sets`, `covered_names`, `sniffed_packet_files` -
//! with real serialized packet files, because those paths were only
//! ever reached from the nzbfast binaries and a --lib measurement
//! cannot see that.

use super::*;
use crate::gf16::MulTable;

/// Wrap a body in a valid packet (magic, length, body MD5) - the same
/// shape par2.rs's own tests build. Header is 64 bytes per spec.
fn pkt(set_id: [u8; 16], ptype: &[u8; 16], body: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(par2::MAGIC);
    p.extend_from_slice(&(64 + body.len() as u64).to_le_bytes());
    p.extend_from_slice(&[0u8; 16]); // md5 patched below
    p.extend_from_slice(&set_id);
    p.extend_from_slice(ptype);
    p.extend_from_slice(body);
    let md5: [u8; 16] = Md5::digest(&p[32..]).into();
    p[16..32].copy_from_slice(&md5);
    p
}

fn fid(i: usize) -> [u8; 16] {
    let mut f = [0u8; 16];
    f[0] = i as u8 + 1;
    f
}

/// Serialized index file: Main + per-file FileDesc + IFSC packets.
fn par2_index(set_id: [u8; 16], bs: usize, files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut main = Vec::new();
    main.extend_from_slice(&(bs as u64).to_le_bytes());
    main.extend_from_slice(&(files.len() as u32).to_le_bytes());
    for i in 0..files.len() {
        main.extend_from_slice(&fid(i));
    }
    let mut out = pkt(set_id, par2::TYPE_MAIN, &main);
    for (i, (name, data)) in files.iter().enumerate() {
        let mut desc = Vec::new();
        desc.extend_from_slice(&fid(i));
        desc.extend_from_slice(&<[u8; 16]>::from(Md5::digest(data)));
        // Short files: md5_16k IS the whole-file MD5, not zero-padded.
        let head = &data[..data.len().min(16384)];
        desc.extend_from_slice(&<[u8; 16]>::from(Md5::digest(head)));
        desc.extend_from_slice(&(data.len() as u64).to_le_bytes());
        let mut nb = name.as_bytes().to_vec();
        while nb.len() % 4 != 0 {
            nb.push(0);
        }
        desc.extend_from_slice(&nb);
        out.extend(pkt(set_id, par2::TYPE_FILEDESC, &desc));
        let mut body = fid(i).to_vec();
        for chunk in data.chunks(bs) {
            let mut padded = chunk.to_vec();
            padded.resize(bs, 0);
            body.extend_from_slice(&<[u8; 16]>::from(Md5::digest(&padded)));
            body.extend_from_slice(&crc32fast::hash(&padded).to_le_bytes());
        }
        out.extend(pkt(set_id, par2::TYPE_IFSC, &body));
    }
    out
}

/// The set's global input slices: files in Main order, zero-padded.
fn global_slices(files: &[(&str, &[u8])], bs: usize) -> Vec<Vec<u8>> {
    let mut slices = Vec::new();
    for (_, data) in files {
        for c in data.chunks(bs) {
            let mut v = c.to_vec();
            v.resize(bs, 0);
            slices.push(v);
        }
    }
    slices
}

/// One recovery slice's data for exponent `e` - the same generator the
/// inline math tests validate against the Reconstructor.
fn generate_recovery(slices: &[Vec<u8>], bs: usize, e: u32) -> Vec<u8> {
    let logs = input_base_logs(slices.len()).unwrap();
    let mut acc = vec![0u16; bs / 2];
    for (d, &k) in slices.iter().zip(&logs) {
        MulTable::new(gf16::pow2(k as u64 * e as u64)).xor_mul_into(&mut acc, d);
    }
    acc.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// Serialized recovery volume holding one RecvSlic packet per exponent.
fn par2_volume(set_id: [u8; 16], bs: usize, files: &[(&str, &[u8])], exps: &[u32]) -> Vec<u8> {
    let slices = global_slices(files, bs);
    let mut out = Vec::new();
    for &e in exps {
        let mut body = e.to_le_bytes().to_vec();
        body.extend_from_slice(&generate_recovery(&slices, bs, e));
        out.extend(pkt(set_id, par2::TYPE_RECVSLIC, &body));
    }
    out
}

fn payload(len: usize, seed: u64) -> Vec<u8> {
    let mut s = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s >> 24) as u8
        })
        .collect()
}

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "nzbfast-par2dir-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

const BS: usize = 64;
const SET: [u8; 16] = [9u8; 16];

/// Y2 and Y3 (wave-4 follow-ups): the padded-window fixtures, a child
/// module so they reach the helpers above while this file stays inside
/// its size-gate ceiling.
mod padded_windows;

/// Plan 4.2 item 1: in-fold progress and the cancel the fold honours -
/// a child module for the same two reasons as `padded_windows` below.
mod control_tests;

/// G1 (wave-4 follow-up): where the donor-vanish pin stops - a child
/// module for the same two reasons as `padded_windows` above.
mod donor_pin_bounds;

/// `Unrepairable`-carries-no-per-file-report reproduction (claim
/// `unrepairable-per-file-publish`) - a child module for the same two
/// reasons as `padded_windows` above.
mod unrepairable_partial;

/// The disambiguating `.dup-<fid>` tag on a name already AT the
/// component cap - a child module for the same two reasons.
mod dup_name_cap;

/// §293's donor directory - twelve tests through
/// `repair_dir_with_donors`, moved out whole on 31 Aug 2026 - a
/// child module for the same two reasons as `padded_windows` above.
mod donor_dir;

/// The donor copy's `.<leaf>.donating` staging name on a leaf already AT
/// the component cap - a child module for the same two reasons.
mod donate_name_cap;

/// TODO 331 item 1: the retention ADMISSION census's eight required
/// validation cases - a child module for the same two reasons as
/// `padded_windows` above.
mod retention_census;

/// P10, the `.par2`-named decoy: a set that declares no file names is
/// not a set the renamed fallback may attempt - a child module for the
/// same two reasons as `padded_windows` above.
mod nameless_set;

/// TODO 334: the surveying entry point's lazy catalog, provisional
/// verify pass, contested-name restart and the scan report it shows an
/// observer - a child module for the same two reasons as
/// `padded_windows` above.
mod scan_report;

/// The name policy per door (M01, M06, 18 Nov 2026): literal declared
/// names and the UniFileN spelling on the CLI's doors, the sanitized
/// rule on the daemon's - a child module for the same two reasons as
/// `padded_windows` above.
mod declared_names;

/// Donor PARITY - a donor directory's own recovery volumes harvested
/// as slices for this set (claim `donor-parity-catalog-harvest`) - a
/// child module for the same two reasons as `padded_windows` above.
/// Distinct subject from `donor_dir` beside it: that one is TODO 293,
/// which adopts a donor's PAYLOAD and excludes its par2.
mod donor_parity;

/// M04 (18 Nov 2026 Mythos sweep): a block the member ends inside of its
/// declared extent is absent on every verifier and on both repair tiers
/// - a child module for the same two reasons as `padded_windows` above.
mod partial_block;
/// The 18 Nov 2026 Mythos sweep's engine-repair robustness findings
/// (M05, M13, M20-M23, M36) - a child module for the same two reasons
/// as `padded_windows` above.
mod robustness_18nov;
/// The 19 Nov 2026 read-only sweeps' shared-engine findings (N-PAR-*,
/// F*) - a child module for the same two reasons as `padded_windows`.
mod sweep_19nov;
/// `SetOutcome::names` names only what the repair verified (18 Nov 2026
/// Mythos sweep B029) - a child module for the fixture helpers.
mod verified_names;

/// Review sweep 10 Aug M4: the packet-file ceiling is a bound on how much
/// attacker-chosen input one directory entry becomes in memory, and every
/// packet file below is read WHOLE. The extension is the poster's choice,
/// so a bound only extensionless volumes had to clear was no bound at
/// all - renaming the file to `*.par2` walked straight past it.
///
/// Driven through the private bounded form rather than a real gigabyte:
/// the predicate is what regressed, and the constant only picks where it
/// sits.
#[test]
fn the_packet_file_ceiling_binds_by_size_not_by_name() {
    let dir = tmpdir("packet-ceiling");
    let a = payload(200, 1);
    let files: &[(&str, &[u8])] = &[("a.bin", &a)];
    let index = par2_index(SET, BS, files);
    let vol = par2_volume(SET, BS, files, &[0]);
    // The same oversized volume twice: once named, once bare. Both are
    // past the ceiling, and neither may be collected.
    std::fs::write(dir.join("set.par2"), &index).unwrap();
    std::fs::write(dir.join("big.par2"), &vol).unwrap();
    std::fs::write(dir.join("bigbare"), &vol).unwrap();
    let cap = (index.len().min(vol.len()) - 1) as u64;
    assert!(cap >= 64, "the sniff floor still has to be clearable");
    let (collected, sniffed) = collect_packet_files_bounded(&dir, cap).expect("walk");
    assert!(
        collected.is_empty() && sniffed.is_empty(),
        "an oversized file was collected: {collected:?}"
    );
    // ...and under a ceiling they clear, both come back - so the test
    // above is the bound talking, not a name or a parse failure.
    let (collected, sniffed) = collect_packet_files_bounded(&dir, u64::MAX).expect("walk");
    assert_eq!(
        collected.len(),
        3,
        "all three are packet files: {collected:?}"
    );
    assert_eq!(sniffed.len(), 1, "only the bare one needs a sniff");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The SAME rule on the path that actually reads packet bytes today.
///
/// `collect_packet_files_bounded` above is still live (it is what
/// `sniffed_packet_files` walks), but the repair pass moved to
/// `PacketCatalog` on 20 Aug 2026, and the catalog carries its own copy of
/// the by-name/by-sniff ceiling in `relist`. `build_lazy_bounded` was
/// added as the test seam for it and no test ever used it, so the M4 rule
/// was pinned on one of the two sites while the other - the one whose
/// `scan_file` does the whole-file `std::fs::read` - was pinned nowhere
/// (23 Aug 2026, dispositioning the 3 Aug "named `.par2` whole-file
/// reads" item).
#[test]
fn the_catalogs_packet_file_ceiling_binds_by_size_not_by_name() {
    let dir = tmpdir("catalog-ceiling");
    let a = payload(200, 1);
    let files: &[(&str, &[u8])] = &[("a.bin", &a)];
    let index = par2_index(SET, BS, files);
    let vol = par2_volume(SET, BS, files, &[0]);
    std::fs::write(dir.join("set.par2"), &index).unwrap();
    std::fs::write(dir.join("big.par2"), &vol).unwrap();
    std::fs::write(dir.join("bigbare"), &vol).unwrap();
    let cap = (index.len().min(vol.len()) - 1) as u64;
    assert!(cap >= 64, "the sniff floor still has to be clearable");
    let cat = PacketCatalog::build_lazy_bounded(&dir, cap, PacketScope::Flat).expect("list");
    assert_eq!(
        cat.packet_paths().count(),
        0,
        "an oversized file was cataloged: {:?}",
        cat.packet_paths().collect::<Vec<_>>()
    );
    // The bound talking, not a name or a parse failure.
    let cat = PacketCatalog::build_lazy_bounded(&dir, u64::MAX, PacketScope::Flat).expect("list");
    assert_eq!(cat.packet_paths().count(), 3);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn clean_set_reads_no_damage_and_names_its_files() {
    let dir = tmpdir("clean");
    let a = payload(200, 1); // 4 slices, 8-byte tail
    let b = payload(97, 2); // 2 slices, 33-byte tail
    let files: &[(&str, &[u8])] = &[("a.bin", &a), ("b.bin", &b)];
    std::fs::write(dir.join("a.bin"), &a).unwrap();
    std::fs::write(dir.join("b.bin"), &b).unwrap();
    std::fs::write(dir.join("set.par2"), par2_index(SET, BS, files)).unwrap();
    std::fs::write(
        dir.join("set.vol0+2.par2"),
        par2_volume(SET, BS, files, &[0, 1]),
    )
    .unwrap();
    match repair_dir(&dir).expect("clean set verifies") {
        RepairStatus::NoDamage => {}
        other => panic!("expected NoDamage, got {other:?}"),
    }
    let mut names = covered_names(&dir).expect("names parse");
    names.sort();
    assert_eq!(names, ["a.bin", "b.bin"]);
    assert!(
        sniffed_packet_files(&dir).expect("sniff walks").is_empty(),
        "every packet file here is named *.par2"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The verify pass's retention sink sees exactly the blocks the CRC
/// proved, in file order, at their global logs: the damaged block is
/// dropped, the tail is kept at its declared length.
///
/// The census lock is held for the whole case: this asks `admit` for the
/// DEFAULT policy, and the census and control tests force it off under
/// that same process-wide lock, so a reader that skipped it took their
/// forced-off budget in a one-process `cargo test` run and panicked on
/// the `expect` below (27 Oct 2026 sweep T1).
#[test]
fn the_verify_pass_retains_the_blocks_it_proves() {
    let _policy = crate::par2repair::census::testing::record();
    let dir = tmpdir("retain-verify");
    let data = payload(200, 11); // 4 slices, 8-byte tail
    let meta = meta_for("a.bin", &data, BS);
    let mut damaged = data.clone();
    for x in &mut damaged[BS..2 * BS] {
        *x ^= 0x5a;
    }
    let path = dir.join("a.bin");
    std::fs::write(&path, &damaged).unwrap();
    let corpus = retain::admit(10, BS)
        .corpus
        .expect("the default budget holds a block");
    let out = {
        let mut sink = corpus.sink();
        verify_pass1_retaining(&path, &meta, BS, 1, 3, Some(&mut sink), false, false).unwrap()
    };
    assert_eq!(out.present.as_deref(), Some(&[true, false, true, true][..]));
    let (batches, held) = corpus.take();
    assert_eq!(
        held,
        [
            false, false, false, true, false, true, true, false, false, false
        ]
    );
    let logs = input_base_logs(10).unwrap();
    let slices: Vec<(u32, Vec<u8>)> = batches
        .iter()
        .flat_map(|b| {
            b.slices
                .iter()
                .map(move |&(k, off, len)| (k, b.arena[off..off + len].to_vec()))
        })
        .collect();
    assert_eq!(
        slices,
        vec![
            (logs[3], data[..BS].to_vec()),
            (logs[5], data[2 * BS..3 * BS].to_vec()),
            (logs[6], data[3 * BS..].to_vec()),
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `fast: true` must populate `RetainSink` with the exact same `(log, bytes)`
/// slices and `held` map as `fast: false`, on both the streaming branch (small
/// file / 1 thread) and the parallel branch (`disk_len >= VERIFY_PAR_MIN_BYTES`,
/// multiple threads), including a non-block-aligned tail slice.
#[test]
fn fast_pass1_retains_identical_slices_to_chain_pass() {
    let _policy = crate::par2repair::census::testing::record();
    let _retain = crate::par2repair::retain::force_policy(16 << 20, true);
    let dir = tmpdir("retain-fast-vs-chain");

    let collect_sorted = |corpus: retain::RetainedCorpus| {
        let (batches, held) = corpus.take();
        let mut slices: Vec<(u32, Vec<u8>)> = batches
            .iter()
            .flat_map(|b| {
                b.slices
                    .iter()
                    .map(move |&(k, off, len)| (k, b.arena[off..off + len].to_vec()))
            })
            .collect();
        slices.sort_by_key(|(k, _)| *k);
        (slices, held)
    };

    // Case 1: small file (streaming branch) with short tail and damaged slice 1.
    {
        let data = payload(200, 11); // 4 slices of 64B, 8-byte tail
        let meta = meta_for("small.bin", &data, BS);
        let mut damaged = data.clone();
        for x in &mut damaged[BS..2 * BS] {
            *x ^= 0x5a;
        }
        let path = dir.join("small.bin");
        std::fs::write(&path, &damaged).unwrap();

        let c_chain = retain::admit(10, BS).corpus.unwrap();
        let out_chain = {
            let mut s = c_chain.sink();
            verify_pass1_retaining(&path, &meta, BS, 1, 3, Some(&mut s), false, false).unwrap()
        };
        let c_fast = retain::admit(10, BS).corpus.unwrap();
        let out_fast = {
            let mut s = c_fast.sink();
            verify_pass1_retaining(&path, &meta, BS, 1, 3, Some(&mut s), true, true).unwrap()
        };
        assert_eq!(out_fast.present, out_chain.present);
        assert_eq!(collect_sorted(c_fast), collect_sorted(c_chain));
    }

    // Case 2: parallel branch (>= 64 KiB under cfg(test), threads = 4) with
    // short tail and damaged interior + tail-adjacent slices.
    {
        const PAR_BS: usize = 8192;
        let data = payload(12 * PAR_BS + 321, 77); // ~96 KiB, 13 slices
        let meta = meta_for("par.bin", &data, PAR_BS);
        let mut damaged = data.clone();
        for &slot in &[2usize, 7, 11] {
            for x in &mut damaged[slot * PAR_BS..(slot + 1) * PAR_BS] {
                *x ^= 0x33;
            }
        }
        let path = dir.join("par.bin");
        std::fs::write(&path, &damaged).unwrap();

        let c_chain = retain::admit(20, PAR_BS).corpus.unwrap();
        let out_chain = {
            let mut s = c_chain.sink();
            verify_pass1_retaining(&path, &meta, PAR_BS, 4, 5, Some(&mut s), false, false).unwrap()
        };
        let c_fast = retain::admit(20, PAR_BS).corpus.unwrap();
        let out_fast = {
            let mut s = c_fast.sink();
            verify_pass1_retaining(&path, &meta, PAR_BS, 4, 5, Some(&mut s), true, true).unwrap()
        };
        assert_eq!(out_fast.present, out_chain.present);
        let (fast_slices, fast_held) = collect_sorted(c_fast);
        let (chain_slices, chain_held) = collect_sorted(c_chain);
        assert_eq!(fast_held, chain_held);
        assert_eq!(fast_slices, chain_slices);
        assert_eq!(fast_slices.len(), 10, "13 slices minus 3 damaged");
    }

    // Case 3: large block size (> VERIFY_CHUNK = 1 MiB) exercises the
    // chunked streaming loop inside `verify_block_range`.
    {
        const BIG_BS: usize = (1 << 20) + (64 << 10); // 1088 KiB > 1 MiB
        let data = payload(2 * BIG_BS + 1234, 91); // 3 slices, 1234-byte tail
        let meta = meta_for("big.bin", &data, BIG_BS);
        let mut damaged = data.clone();
        for x in &mut damaged[BIG_BS..BIG_BS + 64] {
            *x ^= 0xff;
        }
        let path = dir.join("big.bin");
        std::fs::write(&path, &damaged).unwrap();

        let c_chain = retain::admit(6, BIG_BS).corpus.unwrap();
        let out_chain = {
            let mut s = c_chain.sink();
            verify_pass1_retaining(&path, &meta, BIG_BS, 2, 1, Some(&mut s), false, false).unwrap()
        };
        let c_fast = retain::admit(6, BIG_BS).corpus.unwrap();
        let out_fast = {
            let mut s = c_fast.sink();
            verify_pass1_retaining(&path, &meta, BIG_BS, 2, 1, Some(&mut s), true, true).unwrap()
        };
        assert_eq!(out_fast.present, out_chain.present);
        assert_eq!(collect_sorted(c_fast), collect_sorted(c_chain));
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Oversized files and `all && !head_ok` both decline from `fast_pass1` to the
/// chain pass without dropping or double-retaining any slice.
#[test]
fn fast_pass1_declines_without_duplicate_retention() {
    let _policy = crate::par2repair::census::testing::record();
    let _retain = crate::par2repair::retain::force_policy(4 << 20, true);
    let dir = tmpdir("retain-fast-declines");

    // 1. Oversized file: declines before reading blocks, chain pass retains once.
    {
        let data = payload(200, 19);
        let meta = meta_for("over.bin", &data, BS);
        let mut oversized = data.clone();
        oversized.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let path = dir.join("over.bin");
        std::fs::write(&path, &oversized).unwrap();

        let corpus = retain::admit(8, BS).corpus.unwrap();
        let out = {
            let mut s = corpus.sink();
            verify_pass1_retaining(&path, &meta, BS, 2, 0, Some(&mut s), true, true).unwrap()
        };
        assert!(out.clean && !out.intact);
        let (batches, held) = corpus.take();
        let count: usize = batches.iter().map(|b| b.slices.len()).sum();
        assert_eq!(count, 4, "each slice retained exactly once");
        assert_eq!(&held[..4], &[true, true, true, true]);
    }

    // 2. `all && !head_ok`: declines to chain pass with `sink = None` so the
    //    4 slices retained by `fast_pass1` are not duplicated.
    {
        let data = payload(200, 23);
        let mut meta = meta_for("badhead.bin", &data, BS);
        meta.md5_16k[0] ^= 0xff;
        let path = dir.join("badhead.bin");
        std::fs::write(&path, &data).unwrap();

        let corpus = retain::admit(8, BS).corpus.unwrap();
        let out = {
            let mut s = corpus.sink();
            verify_pass1_retaining(&path, &meta, BS, 2, 0, Some(&mut s), true, true).unwrap()
        };
        assert!(out.clean && out.intact);
        let (batches, held) = corpus.take();
        let count: usize = batches.iter().map(|b| b.slices.len()).sum();
        assert_eq!(
            count, 4,
            "no duplicate slices after all && !head_ok decline"
        );
        assert_eq!(&held[..4], &[true, true, true, true]);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// End-to-end with `fast_check` on: the fast tier retains the blocks it
/// proves ONLY when the caller says the set is damaged
/// ([`RepairControl::with_known_damage`]), and the fold then consumes them
/// instead of re-reading; a caller that says nothing (`repair_dir`, and so
/// `parfast r` over a set that may well be clean) retains nothing.
///
/// IN ITS OWN PROCESS. Both arms flip the process-wide fast-check tier
/// (`par2::set_fast_check`), and `cargo test -p nzbkit-base --lib` runs
/// every test in this crate in ONE process, so flipping it here would
/// change which verify tier any test running alongside it gets. This test
/// re-executes the test binary for [`fast_retain_e2e_child`] alone and
/// checks it passed; the child refuses to run unless this parent spawned
/// it, so an `--ignored` sweep cannot run it in a shared process either.
#[test]
fn repair_with_fast_check_retains_only_on_known_damage() {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "par2repair::unit_tests::fast_retain_e2e_child",
            "--exact",
            "--ignored",
            "--test-threads=1",
        ])
        .env(FAST_RETAIN_CHILD_ENV, "1")
        .output()
        .expect("spawn the isolated child");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "isolated child failed:\n--- stdout\n{stdout}\n--- stderr\n{stderr}"
    );
}

const FAST_RETAIN_CHILD_ENV: &str = "NZBKIT_FAST_RETAIN_E2E_CHILD";

#[test]
#[ignore = "child of repair_with_fast_check_retains_only_on_known_damage; runs in its own process"]
fn fast_retain_e2e_child() {
    assert!(
        std::env::var_os(FAST_RETAIN_CHILD_ENV).is_some(),
        "flips the process-wide fast-check tier: run it through \
         repair_with_fast_check_retains_only_on_known_damage, never in a shared process"
    );
    struct FastCheckGuard;
    impl Drop for FastCheckGuard {
        fn drop(&mut self) {
            crate::par2::clear_fast_check();
        }
    }

    let census = crate::par2repair::census::testing::record();
    let _retain = crate::par2repair::retain::force_policy(16 << 20, true);
    crate::par2::set_fast_check(true);
    let _fast_guard = FastCheckGuard;

    const E2E_BS: usize = 8192;
    let a = payload(10 * E2E_BS + 513, 31); // 11 slices
    let b = payload(9 * E2E_BS, 37); // 9 slices
    let files: &[(&str, &[u8])] = &[("a.bin", &a), ("b.bin", &b)];
    let stage = |name: &str| {
        let dir = tmpdir(name);
        let mut a_damaged = a.clone();
        for x in &mut a_damaged[2 * E2E_BS..3 * E2E_BS] {
            *x ^= 0x5a;
        }
        let mut b_damaged = b.clone();
        for x in &mut b_damaged[5 * E2E_BS..6 * E2E_BS] {
            *x ^= 0xa5;
        }
        std::fs::write(dir.join("a.bin"), &a_damaged).unwrap();
        std::fs::write(dir.join("b.bin"), &b_damaged).unwrap();
        std::fs::write(dir.join("set.par2"), par2_index(SET, E2E_BS, files)).unwrap();
        std::fs::write(
            dir.join("set.vol0+3.par2"),
            par2_volume(SET, E2E_BS, files, &[0, 1, 2]),
        )
        .unwrap();
        dir
    };
    let check = |dir: &Path, status: RepairStatus| -> (u64, u64) {
        match status {
            RepairStatus::Repaired(r) => assert_eq!(r.blocks_rebuilt, 2),
            other => panic!("expected Repaired, got {other:?}"),
        }
        assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), a);
        assert_eq!(std::fs::read(dir.join("b.bin")).unwrap(), b);
        let disp = census.of_kind("disposition");
        let last = disp.last().expect("disposition event emitted");
        (
            last["retained_blocks"].as_u64().unwrap_or(0),
            last["consumed_blocks"].as_u64().unwrap_or(0),
        )
    };

    // The caller knows: retain under the fast tier, and the fold eats it.
    let dir = stage("repair-fast-retain-known");
    let control = super::RepairControl::default().with_known_damage(true);
    let status = repair_dir_set_with_donors_controlled_as(
        &dir,
        &SET,
        &[],
        RetentionCaller::new(CallerSite::Test),
        control,
    )
    .expect("known-damage repair succeeds");
    let (retained, consumed) = check(&dir, status);
    assert_eq!(retained, 18, "20 total slices minus 2 damaged");
    assert_eq!(consumed, 18, "fold must consume all retained blocks");
    let _ = std::fs::remove_dir_all(&dir);

    // The caller says nothing: the fast tier keeps nothing, and the
    // repair is still byte-exact (the fold re-reads from disk).
    let dir = stage("repair-fast-retain-unknown");
    let status = repair_dir(&dir).expect("unlabelled repair succeeds");
    let (retained, consumed) = check(&dir, status);
    assert_eq!(
        retained, 0,
        "no known damage: the fast tier retains nothing"
    );
    assert_eq!(consumed, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn damage_and_a_missing_file_rebuild_from_recovery_slices() {
    let dir = tmpdir("rebuild");
    let a = payload(200, 3);
    let b = payload(97, 4);
    let files: &[(&str, &[u8])] = &[("a.bin", &a), ("b.bin", &b)];
    // a.bin: slice 1 corrupted in place. b.bin: gone entirely.
    let mut a_damaged = a.clone();
    for x in &mut a_damaged[64..128] {
        *x ^= 0x5a;
    }
    std::fs::write(dir.join("a.bin"), &a_damaged).unwrap();
    std::fs::write(dir.join("set.par2"), par2_index(SET, BS, files)).unwrap();
    // Four recovery slices for three missing blocks - and the volume is a
    // SECOND packet file, so the critical-complete break routes its scan
    // through the background thread overlapped with target verify.
    std::fs::write(
        dir.join("set.vol0+4.par2"),
        par2_volume(SET, BS, files, &[0, 1, 2, 3]),
    )
    .unwrap();
    let report = match repair_dir(&dir).expect("repairable set repairs") {
        RepairStatus::Repaired(r) => r,
        other => panic!("expected Repaired, got {other:?}"),
    };
    assert_eq!(
        report.blocks_rebuilt, 3,
        "one a.bin slice + two b.bin slices"
    );
    assert_eq!(report.blocks_adopted, 0);
    assert_eq!(report.files_created, ["b.bin"], "absent file recreated");
    let mut patched = report.files_patched.clone();
    patched.sort();
    assert_eq!(patched, ["a.bin", "b.bin"]);
    assert!(report.consumed_sources.is_empty());
    assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), a);
    assert_eq!(std::fs::read(dir.join("b.bin")).unwrap(), b);
    // A second pass over the repaired dir is the NoDamage path.
    match repair_dir(&dir).expect("repaired set re-verifies") {
        RepairStatus::NoDamage => {}
        other => panic!("expected NoDamage after repair, got {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn too_little_recovery_reports_the_shortfall() {
    let dir = tmpdir("short");
    let c = payload(200, 5);
    let files: &[(&str, &[u8])] = &[("c.bin", &c)];
    let mut damaged = c.clone();
    for x in &mut damaged[0..128] {
        *x ^= 0x77; // slices 0 and 1 both bad
    }
    std::fs::write(dir.join("c.bin"), &damaged).unwrap();
    std::fs::write(dir.join("set.par2"), par2_index(SET, BS, files)).unwrap();
    std::fs::write(
        dir.join("set.vol0+1.par2"),
        par2_volume(SET, BS, files, &[0]),
    )
    .unwrap();
    // Two missing, one slice on disk. The last-resort escalation slides
    // over the identified-but-damaged target itself, finds nothing (the
    // corrupt bytes are gone), and the verdict states the arithmetic.
    match repair_dir(&dir).expect("shortfall is a verdict, not an error") {
        RepairStatus::Unrepairable { needed, have, .. } => {
            assert_eq!((needed, have), (2, 1));
        }
        other => panic!("expected Unrepairable, got {other:?}"),
    }
    assert_eq!(
        std::fs::read(dir.join("c.bin")).unwrap(),
        damaged,
        "an unrepairable set must not touch the file"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sliding_scan_adopts_shifted_block_content_from_a_fragment() {
    let dir = tmpdir("slide");
    let c = payload(200, 6);
    let files: &[(&str, &[u8])] = &[("c.bin", &c)];
    let mut damaged = c.clone();
    for x in &mut damaged[64..128] {
        *x ^= 0x33; // slice 1 bad
    }
    std::fs::write(dir.join("c.bin"), &damaged).unwrap();
    // No recovery slices at all - but a junk-named fragment carries the
    // lost block's bytes at an UNALIGNED offset only the rolling-CRC
    // window can find.
    let mut frag = vec![0xEEu8; 10];
    frag.extend_from_slice(&c[64..128]);
    std::fs::write(dir.join("frag"), &frag).unwrap();
    std::fs::write(dir.join("set.par2"), par2_index(SET, BS, files)).unwrap();
    let report = match repair_dir(&dir).expect("adoption repairs without recovery") {
        RepairStatus::Repaired(r) => r,
        other => panic!("expected Repaired, got {other:?}"),
    };
    assert_eq!(report.blocks_rebuilt, 0);
    assert_eq!(report.blocks_adopted, 1);
    assert_eq!(report.adopted_from, ["frag"]);
    assert!(
        report.consumed_sources.is_empty(),
        "a fragment is not a byte-for-byte copy of any target - never swept"
    );
    assert_eq!(std::fs::read(dir.join("c.bin")).unwrap(), c);
    let _ = std::fs::remove_dir_all(&dir);
}

/// M4-01 (30 Aug 2026): one set naming the split PARTS *and* the JOIN.
/// The parts land intact under their own FileDescs, so they are
/// IDENTIFIED targets - which `adoption_candidates` excludes on purpose
/// and the escalation only re-admits when they are DAMAGED - and the
/// join is a wholly missing file whose every block is on disk next
/// door. This set carries no recovery slices at all, so a repair here
/// can only come from the in-set harvest, and the report has to show
/// it: zero blocks rebuilt.
#[test]
fn the_in_set_harvest_rebuilds_a_join_from_its_own_intact_parts() {
    let dir = tmpdir("insetjoin");
    let join = payload(BS * 6, 41);
    let files: &[(&str, &[u8])] = &[
        ("j.bin.001", &join[..BS * 3]),
        ("j.bin.002", &join[BS * 3..]),
        ("j.bin", &join),
    ];
    std::fs::write(dir.join("j.bin.001"), &join[..BS * 3]).unwrap();
    std::fs::write(dir.join("j.bin.002"), &join[BS * 3..]).unwrap();
    std::fs::write(dir.join("set.par2"), par2_index(SET, BS, files)).unwrap();
    let report = match repair_dir(&dir).expect("the harvest repairs without recovery") {
        RepairStatus::Repaired(r) => r,
        other => panic!("expected Repaired, got {other:?}"),
    };
    assert_eq!(
        report.blocks_rebuilt, 0,
        "no recovery data exists here, so a nonzero rebuild is impossible - \
         and at a redundancy where it IS possible, spending it on bytes \
         already on disk is the defect this row pins"
    );
    assert_eq!(report.blocks_adopted, 6, "every block of the join");
    assert_eq!(report.adopted_from, ["j.bin.001", "j.bin.002"]);
    assert_eq!(std::fs::read(dir.join("j.bin")).unwrap(), join);
    // The parts are declared names of this set: intact targets are never
    // adoption sweep candidates, whatever they donated.
    assert!(
        report.consumed_sources.is_empty(),
        "a declared, intact target must never be swept as a spent source"
    );
    assert_eq!(
        std::fs::read(dir.join("j.bin.001")).unwrap(),
        join[..BS * 3]
    );
    assert_eq!(
        std::fs::read(dir.join("j.bin.002")).unwrap(),
        join[BS * 3..]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The harvest's proof bar, from the other side, and the reason the
/// declared block checksums are not by themselves evidence about the
/// disk: verify prices a slice present from a WHOLE-FILE MD5 whenever
/// that matches, without ever checking a block. Here `d.bin` holds junk
/// its own FileDesc describes correctly, while its IFSC claims
/// `c.bin`'s block checksums - a shape a hostile or simply broken
/// creator can emit, and one par2cmdline itself would never produce.
/// The harvest must re-prove `d.bin`'s bytes and refuse them; this set
/// has no recovery slices, so refusing means an honest shortfall
/// verdict rather than a `c.bin` full of junk that fails the final
/// whole-file proof.
#[test]
fn the_in_set_harvest_reproves_the_source_bytes_before_adopting_them() {
    let dir = tmpdir("insetproof");
    let c = payload(BS * 2, 42);
    let junk = payload(BS * 2, 43);
    let mut index = par2_index(SET, BS, &[("c.bin", &c), ("d.bin", &junk)]);
    lend_ifsc_entries(&mut index, fid(0), fid(1));
    std::fs::write(dir.join("d.bin"), &junk).unwrap();
    std::fs::write(dir.join("set.par2"), index).unwrap();
    match repair_dir(&dir).expect("a refused source is a verdict, not an error") {
        RepairStatus::Unrepairable { needed, have, .. } => {
            assert_eq!((needed, have), (2, 0), "this set carries no recovery data");
        }
        other => panic!(
            "expected Unrepairable - a harvest that trusted the lying IFSC \
             would write junk and die at the final whole-file proof, got {other:?}"
        ),
    }
    assert!(
        !dir.join("c.bin").exists(),
        "a refused harvest must leave no half-written target behind"
    );
    assert_eq!(
        std::fs::read(dir.join("d.bin")).unwrap(),
        junk,
        "the source is untouched"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The bound on the harvest, and the reason it is not optional (W4-14,
/// 30 Aug 2026): a target that is not on disk AND is byte-identical to
/// one that is, is a DUPLICATE DESCRIPTOR asking to be materialized -
/// a copy decision `land_duplicate_filedescs` already makes under
/// `DUPLICATE_FANOUT_CAP`, because a kilobyte of packet naming
/// hundreds of aliases for one posted payload is otherwise hundreds of
/// full-file reads and writes bounded by nothing. Harvesting them here
/// would be a second, uncapped door onto the same amplification.
/// Measured: without the decline,
/// `e2e_norar::a_dedupe_fanout_past_the_cap_refuses_the_remainder`
/// materializes all 200.
#[test]
fn the_in_set_harvest_declines_to_materialize_a_duplicate_descriptor() {
    let dir = tmpdir("insetclone");
    let d = payload(BS * 3, 44);
    let files: &[(&str, &[u8])] = &[("a.bin", &d), ("b.bin", &d)];
    std::fs::write(dir.join("a.bin"), &d).unwrap();
    std::fs::write(dir.join("set.par2"), par2_index(SET, BS, files)).unwrap();
    match repair_dir(&dir).expect("a declined clone is a verdict, not an error") {
        RepairStatus::Unrepairable { needed, have, .. } => {
            assert_eq!((needed, have), (3, 0), "this set carries no recovery data");
        }
        other => panic!(
            "expected Unrepairable - materializing an alias is the capped \
             caller's decision, never the repair's, got {other:?}"
        ),
    }
    assert!(
        !dir.join("b.bin").exists(),
        "the repair materialized a byte-identical alias of a landed file"
    );
    assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), d);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Rewrite `to`'s IFSC entries with `from`'s, so one file's descriptor
/// claims another's block checksums, and reseal both packets' MD5s
/// (offset 16 covers setid+type+body - the spec header in par2.rs).
/// The stored file id is left alone: readers key Main/FileDesc/IFSC by
/// the STORED id and never recompute it.
fn lend_ifsc_entries(data: &mut [u8], from: [u8; 16], to: [u8; 16]) {
    let mut ifsc: Vec<(usize, usize)> = Vec::new();
    let mut off = 0usize;
    while off + 64 <= data.len() {
        let len = u64::from_le_bytes(data[off + 8..off + 16].try_into().unwrap()) as usize;
        assert!(
            len >= 64 && off + len <= data.len(),
            "malformed test packet"
        );
        if &data[off + 48..off + 64] == par2::TYPE_IFSC {
            ifsc.push((off, len));
        }
        off += len;
    }
    let body = |d: &[u8], (s, l): (usize, usize)| d[s + 64..s + l].to_vec();
    let find = |fid: [u8; 16]| {
        *ifsc
            .iter()
            .find(|&&(s, _)| data[s + 64..s + 80] == fid)
            .expect("no IFSC packet for that file id")
    };
    let (src, dst) = (find(from), find(to));
    let entries = body(data, src)[16..].to_vec();
    assert_eq!(
        entries.len(),
        body(data, dst).len() - 16,
        "block counts differ"
    );
    let (ds, _) = dst;
    data[ds + 80..ds + 80 + entries.len()].copy_from_slice(&entries);
    let sum: [u8; 16] = Md5::digest(&data[ds + 32..ds + dst.1]).into();
    data[ds + 16..ds + 32].copy_from_slice(&sum);
}

#[test]
fn a_sniffed_extensionless_volume_serves_its_slices() {
    let dir = tmpdir("sniff");
    let d = payload(200, 8);
    let files: &[(&str, &[u8])] = &[("d.bin", &d)];
    let mut damaged = d.clone();
    for x in &mut damaged[128..192] {
        *x ^= 0x0f; // slice 2 bad
    }
    std::fs::write(dir.join("d.bin"), &damaged).unwrap();
    std::fs::write(dir.join("set.par2"), par2_index(SET, BS, files)).unwrap();
    // The recovery volume ships under a junk name with no extension -
    // only the packet-magic sniff can find it.
    std::fs::write(dir.join("qq"), par2_volume(SET, BS, files, &[0])).unwrap();
    assert_eq!(
        sniffed_packet_files(&dir).expect("sniff walks"),
        [dir.join("qq")],
        "the extensionless volume is the one sniff-only packet file"
    );
    match repair_dir(&dir).expect("sniffed slices repair") {
        RepairStatus::Repaired(r) => assert_eq!(r.blocks_rebuilt, 1),
        other => panic!("expected Repaired, got {other:?}"),
    }
    assert_eq!(std::fs::read(dir.join("d.bin")).unwrap(), d);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn recovery_slice_locators_report_only_the_wanted_set() {
    let files_data = payload(200, 9);
    let files: &[(&str, &[u8])] = &[("e.bin", &files_data)];
    let vol = par2_volume(SET, BS, files, &[0, 5]);
    let locs = recovery_slice_locators(&vol, &SET);
    assert_eq!(locs.len(), 2);
    assert_eq!(locs[0].0, 0);
    assert_eq!(locs[1].0, 5);
    for &(_, off, len) in &locs {
        assert_eq!(len, BS, "slice data length is the block size");
        assert!(off + len <= vol.len());
    }
    // A foreign set id sees nothing.
    assert!(recovery_slice_locators(&vol, &[1u8; 16]).is_empty());
    // Slice data at the reported offset is the slice the generator made.
    let slices = global_slices(files, BS);
    let want = generate_recovery(&slices, BS, 0);
    assert_eq!(&vol[locs[0].1..locs[0].1 + locs[0].2], &want[..]);
}

#[test]
fn the_slice_census_answers_every_set_in_one_pass() {
    let files_data = payload(200, 9);
    let files: &[(&str, &[u8])] = &[("e.bin", &files_data)];
    let mut vol = par2_volume(SET, BS, files, &[0, 5]);
    // A SECOND set's volume in the same buffer - which is exactly the
    // shape a census walks past on a per-file-set post's job dir.
    let other = [3u8; 16];
    vol.extend_from_slice(&par2_volume(other, BS, files, &[7]));

    let census = recovery_slice_census(&vol);
    // Grouped by (set, slice length): both sets present, each with its
    // own count, off ONE pass. Calling the singular once per adopted set
    // is what this replaces - it reads the same bytes N times to answer
    // 0 for every set but the one that owns the volume.
    let mut got: Vec<([u8; 16], usize, usize)> = census.clone();
    got.sort_unstable();
    let mut want = vec![(SET, BS, 2), (other, BS, 1)];
    want.sort_unstable();
    assert_eq!(got, want);

    // And it agrees with the singular, set for set - the property that
    // lets a caller swap one for the other.
    for (id, _, n) in &census {
        assert_eq!(
            recovery_slice_locators(&vol, id)
                .into_iter()
                .filter(|(_, _, l)| *l == BS)
                .count(),
            *n
        );
    }
    // A set with nothing here is absent rather than zero-counted, which
    // is what lets a caller read "0 slices" off a miss.
    assert!(!census.iter().any(|(id, _, _)| *id == [1u8; 16]));
}

// --- §129: block-parallel hashing --------------------------------------
//
// Every payload below is non-repeating (the xorshift `payload`) - a
// periodic payload lets a sliding-window scanner "find" a block at the
// wrong offset and would mask an indexing bug in the pool.

/// The Par2File that parsing a real index would yield for `data`:
/// whole-file MD5 plus per-block IFSC MD5+CRC over zero-padded blocks.
fn meta_for(name: &str, data: &[u8], bs: usize) -> Par2File {
    let blocks = data
        .chunks(bs)
        .map(|c| {
            let mut padded = c.to_vec();
            padded.resize(bs, 0);
            BlockCheck {
                md5: Md5::digest(&padded).into(),
                crc32: crc32fast::hash(&padded),
            }
        })
        .collect();
    Par2File {
        file_id: fid(0),
        name: name.into(),
        length: data.len() as u64,
        md5: Md5::digest(data).into(),
        md5_16k: Md5::digest(&data[..data.len().min(16384)]).into(),
        blocks,
    }
}

/// The worker pool must reproduce the serial scanner's PRESENCE bitmap
/// exactly across damage shapes: pristine, mid-file damage, damaged
/// tail, trailing junk (still clean), truncation. Small file, so this
/// drives `hash_blocks_par` directly - the size gate is exercised
/// separately. Presence is all the pool decides; the clean verdict is
/// the FileDesc MD5's alone (H7).
#[test]
fn block_hash_pool_matches_serial_scanner_presence() {
    let dir = tmpdir("hashpool");
    let pristine = payload(BS * 37 + 9, 21);
    let meta = meta_for("h.bin", &pristine, BS);
    let mut damaged = pristine.clone();
    for x in &mut damaged[BS * 5..BS * 6] {
        *x ^= 0x5a;
    }
    for x in &mut damaged[BS * 37..] {
        *x ^= 0x11; // the 9-byte tail block too
    }
    let mut junk = pristine.clone();
    junk.extend_from_slice(&payload(31, 22));
    let truncated = &pristine[..BS * 12 + 7];
    let cases: [(&str, &[u8]); 4] = [
        ("pristine", &pristine),
        ("damaged", &damaged),
        ("junk", &junk),
        ("trunc", truncated),
    ];
    for (tag, bytes) in cases {
        let p = dir.join(tag);
        std::fs::write(&p, bytes).unwrap();
        // threads=1 never takes the pool path: serial ground truth.
        let serial = verify_pass1(&p, &meta, BS, 1).unwrap();
        let f = File::open(&p).unwrap();
        let disk_len = bytes.len() as u64;
        let limit = meta.length.min(disk_len);
        let crc_ok = hash_blocks_par(&p, &f, limit, meta.length, &meta.blocks, BS, 4).unwrap();
        match serial.present {
            None => {
                assert!(serial.clean, "{tag}: only a clean file drops the bitmap");
                assert!(crc_ok.iter().all(|&b| b), "{tag}: clean means every block");
            }
            Some(want) => assert_eq!(crc_ok, want, "{tag}: presence bitmap"),
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn block_hash_pool_counts_the_caller_in_its_worker_budget() {
    assert_eq!(hash_range_geometry(0, 8), (0, 0));
    assert_eq!(hash_range_geometry(8, 0), (0, 0));
    for blocks in 1..=257usize {
        for workers in 1..=128usize {
            let (per, ranges) = hash_range_geometry(blocks, workers);
            assert!(per > 0);
            assert_eq!(ranges, blocks.div_ceil(per));
            assert!(ranges <= workers.min(blocks));
            assert_eq!(
                ranges.saturating_sub(1),
                blocks.saturating_sub(per).div_ceil(per)
            );
        }
    }

    for machine in 1..=128usize {
        for outer in 1..=machine {
            let inner = machine / outer;
            let (_, ranges) = hash_range_geometry(4096, inner);
            let peak_nested_threads = outer + outer * (ranges - 1);
            assert!(peak_nested_threads <= machine);
        }
    }

    assert_eq!(bounded_hash_workers(usize::MAX, 0, 4096), 0);
    assert_eq!(bounded_hash_workers(usize::MAX, 1, 4096), 1);
    assert_eq!(bounded_hash_workers(0, 1, 4096), 1);
    let one_proved_at_end = 1 << 20;
    let workers = bounded_hash_workers(usize::MAX, 1, 4096);
    assert_eq!(hash_range_geometry(one_proved_at_end, workers).1, 1);
    assert_eq!(
        bounded_hash_workers(usize::MAX, usize::MAX, 1),
        HASH_POOL_BYTES
    );
    assert_eq!(
        bounded_hash_workers(usize::MAX, usize::MAX, HASH_CHUNK),
        HASH_POOL_BYTES / HASH_CHUNK
    );
}

#[test]
fn block_hash_pool_sizes_coalescing_only_for_proved_runs() {
    const SMALL: usize = 4096;
    let proved = BlockCheck {
        md5: [1u8; 16],
        crc32: 7,
    };
    assert_eq!(
        hash_positioned_buffer_len(&[proved; 200], SMALL),
        HASH_POSITIONED_WINDOW
    );

    let mut isolated = [BlockCheck::UNPROVEN; 31];
    for check in isolated.iter_mut().step_by(2) {
        *check = proved;
    }
    assert_eq!(hash_positioned_buffer_len(&isolated, SMALL), SMALL);

    let mut three = [BlockCheck::UNPROVEN; 9];
    three[3..6].fill(proved);
    assert_eq!(hash_positioned_buffer_len(&three, SMALL), 3 * SMALL);
    assert_eq!(
        hash_positioned_buffer_len(&[proved], HASH_POSITIONED_WINDOW),
        HASH_POSITIONED_WINDOW
    );
    assert_eq!(
        hash_positioned_buffer_len(&[proved], 2 * HASH_CHUNK),
        HASH_CHUNK
    );

    let hostile_gap = [proved, proved, BlockCheck::UNPROVEN, proved, proved];
    assert_eq!(hash_proven_run_len(&hostile_gap, hostile_gap.len()), 2);
    assert_eq!(hash_proven_run_len(&hostile_gap[2..], 3), 0);
    assert_eq!(hash_proven_run_len(&hostile_gap[3..], 1), 1);

    // Clamp while the quotient is still u64: narrowing this first would wrap
    // on 32-bit targets and could turn a valid run into zero progress.
    let over_u32_blocks = u64::from(u32::MAX) + 17;
    assert_eq!(
        hash_full_run_limit(8, over_u32_blocks * 4096, over_u32_blocks * 4096, 4096),
        8
    );
    assert_eq!(hash_full_run_limit(8, 3 * 4096, 9 * 4096, 4096), 3);
}

#[test]
fn block_hash_pool_coalescing_preserves_gaps_and_padded_tail() {
    const BLOCK: usize = 64 << 10;
    let dir = tmpdir("hash-coalesced-gaps");
    let path = dir.join("gapped.bin");
    let data = payload(BLOCK * 10 + 137, 118);
    std::fs::write(&path, &data).unwrap();
    let mut meta = meta_for("gapped.bin", &data, BLOCK);
    meta.blocks[2] = BlockCheck::UNPROVEN;
    meta.blocks[6] = BlockCheck::UNPROVEN;
    meta.blocks[8].crc32 ^= 1;

    let source = File::open(&path).unwrap();
    let got = hash_blocks_par(
        &path,
        &source,
        data.len() as u64,
        data.len() as u64,
        &meta.blocks,
        BLOCK,
        4,
    )
    .unwrap();
    let mut want = vec![true; 11];
    want[2] = false;
    want[6] = false;
    want[8] = false;
    assert_eq!(got, want);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn block_hash_pool_does_not_read_an_unproven_suffix() {
    const BLOCK: usize = 64 << 10;
    let dir = tmpdir("hash-unproven-suffix");
    let path = dir.join("short.bin");
    let data = payload(BLOCK, 88);
    std::fs::write(&path, &data).unwrap();
    let source = File::open(&path).unwrap();
    let checks = [
        BlockCheck {
            md5: Md5::digest(&data).into(),
            crc32: crc32fast::hash(&data),
        },
        BlockCheck::UNPROVEN,
        BlockCheck::UNPROVEN,
    ];

    // `limit` deliberately claims three readable blocks while the backing
    // file contains one. Reading either fixed-false suffix entry would make
    // this return UnexpectedEof.
    let got = hash_blocks_par(
        &path,
        &source,
        (3 * BLOCK) as u64,
        (3 * BLOCK) as u64,
        &checks,
        BLOCK,
        usize::MAX,
    )
    .unwrap();
    assert_eq!(got, [true, false, false]);
    let _ = std::fs::remove_dir_all(dir);
}

/// The reserved all-zero IFSC MD5 makes a cell unprovable even when its CRC32
/// happens to equal the bytes on disk. The serial pass may omit that CRC walk,
/// but it must still freeze the resume boundary there and restart cleanly for
/// a later proved cell.
#[test]
fn serial_pass_keeps_unproven_crc_cells_false_without_losing_later_blocks() {
    let dir = tmpdir("serial-unproven-crc");
    let bs = RESUME_MIN_BLOCK;
    let data = payload(bs * 4 + 17, 23);
    let mut meta = meta_for("u.bin", &data, bs);
    let matching_crc = meta.blocks[1].crc32;
    meta.blocks[1] = BlockCheck {
        md5: BlockCheck::UNPROVEN.md5,
        crc32: matching_crc,
    };
    let path = dir.join("u.bin");
    // Block 3 really damaged: since F51 an unprovable cell no longer
    // stops the MD5 on its own (an intact member would prove clean and
    // report no bitmap), so a later DENIED block is what stops it here.
    let mut on_disk = data.clone();
    on_disk[3 * bs + 9] ^= 0xff;
    std::fs::write(&path, &on_disk).unwrap();

    let out = verify_pass1(&path, &meta, bs, 1).unwrap();
    assert_eq!(
        out.present,
        Some(vec![true, false, true, false, true]),
        "the placeholder stays false and the next proved block starts fresh"
    );
    assert!(out.md5_unfinished, "the denied block stops the live MD5");
    assert_eq!(
        out.resume
            .as_ref()
            .expect("failure leaves a snapshot")
            .offset,
        bs as u64,
        "the post-patch proof resumes at the placeholder's boundary"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// Above HASH_PAR_MIN_BYTES a truncated target routes `verify_pass1`
/// through the pool; the verdict must agree with the serial pass on
/// pristine, damaged and truncated shapes alike.
#[test]
fn parallel_gate_agrees_with_serial_above_threshold() {
    let dir = tmpdir("hashgate");
    let bs = 4096usize;
    let len = (HASH_PAR_MIN_BYTES as usize) + bs * 3 + 137; // odd tail
    let pristine = payload(len, 31);
    let meta = meta_for("big.bin", &pristine, bs);
    let mut damaged = pristine.clone();
    for w in 0..3usize {
        let at = w * len / 3 + w * 17;
        for x in &mut damaged[at..at + 64] {
            *x ^= 0xa5;
        }
    }
    let truncated = &pristine[..len - bs - 5];
    let cases: [(&str, &[u8]); 3] = [
        ("pristine", &pristine),
        ("damaged", &damaged),
        ("trunc", truncated),
    ];
    for (tag, bytes) in cases {
        let p = dir.join(tag);
        std::fs::write(&p, bytes).unwrap();
        let serial = verify_pass1(&p, &meta, bs, 1).unwrap();
        let par = verify_pass1(&p, &meta, bs, 8).unwrap();
        assert_eq!(par.exists, serial.exists, "{tag}: exists");
        assert_eq!(par.intact, serial.intact, "{tag}: intact");
        assert_eq!(par.clean, serial.clean, "{tag}: clean");
        assert_eq!(par.present, serial.present, "{tag}: presence bitmap");
        assert_eq!(
            md5_matches(&p, &meta).unwrap(),
            serial.intact,
            "{tag}: md5_matches verdict"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// H7 (08-08 sweep, closed 10 Aug): a PAR2 whose FileDesc and IFSC
/// describe DIFFERENT bytes under one file id. Both packets are
/// well-formed and the entry count agrees with the declared length, so
/// every structural gate in par2.rs passes them; only hashing the data
/// can tell them apart. Bytes B are on disk, so the IFSC is satisfied
/// and the FileDesc whole-file MD5 is not.
///
/// The two verify paths must not disagree about that. Before the fix
/// the pool branch answered "every padded block MD5 matched" and called
/// the file clean, while the serial branch computed the FileDesc MD5
/// and called it damaged - one verdict per file size and per core
/// count, from identical metadata.
#[test]
fn ifsc_contradicting_the_filedesc_md5_is_rejected_by_both_paths() {
    let dir = tmpdir("h7split");
    let bs = 4096usize;
    let len = (HASH_PAR_MIN_BYTES as usize) + bs * 2 + 77;
    let a = payload(len, 61);
    let b = payload(len, 62); // same length: the count gate cannot see it
    let desc_a = meta_for("split.bin", &a, bs);
    let ifsc_b = meta_for("split.bin", &b, bs);
    let meta = Par2File {
        blocks: ifsc_b.blocks,
        ..desc_a
    };
    let p = dir.join("split.bin");
    std::fs::write(&p, &b).unwrap();

    let serial = verify_pass1(&p, &meta, bs, 1).unwrap();
    let par = verify_pass1(&p, &meta, bs, 8).unwrap();
    assert!(
        !serial.clean,
        "the bytes on disk do not carry the FileDesc MD5"
    );
    assert_eq!(par.clean, serial.clean, "clean verdict");
    assert_eq!(par.intact, serial.intact, "intact verdict");
    assert!(
        !md5_matches(&p, &meta).unwrap(),
        "a repair may not report success on bytes the FileDesc MD5 denies"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The fast-check tier (`verify_pass1_tiered(.., true)`) answers exactly
/// as the chain pass on every HONEST shape: clean, one damaged block,
/// truncated, and missing. Both tiers over one fixture in one process,
/// which is why the tier is a parameter and not the global.
#[test]
fn the_fast_tier_agrees_with_the_chain_on_honest_files() {
    let dir = tmpdir("fasttier");
    let bs = 4096usize;
    let len = (HASH_PAR_MIN_BYTES as usize) + bs * 3 + 91;
    let data = payload(len, 71);
    let meta = meta_for("honest.bin", &data, bs);
    let p = dir.join("honest.bin");
    let both = |p: &std::path::Path, what: &str| {
        for threads in [1usize, 8] {
            let slow = verify_pass1_tiered(p, &meta, bs, threads, false).unwrap();
            let fast = verify_pass1_tiered(p, &meta, bs, threads, true).unwrap();
            assert_eq!(
                fast.exists, slow.exists,
                "{what}: exists (threads={threads})"
            );
            assert_eq!(fast.clean, slow.clean, "{what}: clean (threads={threads})");
            assert_eq!(
                fast.intact, slow.intact,
                "{what}: intact (threads={threads})"
            );
            let present = |o: &Pass1Out| o.present.clone().unwrap_or_default();
            assert_eq!(
                present(&fast),
                present(&slow),
                "{what}: presence (threads={threads})"
            );
            assert!(fast.resume.is_none(), "{what}: the fast tier ran no chain");
        }
    };
    std::fs::write(&p, &data).unwrap();
    both(&p, "clean");
    assert!(verify_pass1_tiered(&p, &meta, bs, 8, true).unwrap().clean);
    assert!(
        blocks_match_fast(&p, &meta, bs).unwrap(),
        "self-prove of a clean file"
    );
    let mut damaged = data.clone();
    damaged[bs * 2 + 5] ^= 0x40;
    std::fs::write(&p, &damaged).unwrap();
    both(&p, "one damaged block");
    assert!(
        !blocks_match_fast(&p, &meta, bs).unwrap(),
        "self-prove sees the damage"
    );
    std::fs::write(&p, &data[..len - bs - 3]).unwrap();
    both(&p, "truncated");
    std::fs::remove_file(&p).unwrap();
    both(&p, "missing");
    let _ = std::fs::remove_dir_all(&dir);
}

/// An honest member with junk APPENDED - every declared byte intact,
/// the disk copy longer than the FileDesc says - is clean-but-oversized
/// on the chain tier (`clean`, not `intact`: the repair's `needs_resize`
/// truncates it with a bare `set_len`, no recovery block spent). The
/// fast tier answered "damaged" on the same bytes until the Gemini
/// 14 Oct 2026 sweep (M2): its block pass reads the final partial slice
/// through its declared boundary, so the junk landed in the tail block,
/// and below 16 KiB the head digest took the junk too. The fast tier
/// now declines an oversized member to the chain pass, which clamps at
/// the declared length; both sizes are pinned because the two failures
/// were in different checks.
#[test]
fn the_fast_tier_agrees_with_the_chain_on_an_oversized_member() {
    let dir = tmpdir("fastover");
    let bs = 4096usize;
    for (tag, len) in [
        (
            "past the parallel floor",
            (HASH_PAR_MIN_BYTES as usize) + bs * 3 + 91,
        ),
        ("under the 16 KiB head", 1000),
    ] {
        let data = payload(len, 73);
        let meta = meta_for("over.bin", &data, bs);
        let p = dir.join("over.bin");
        let mut long = data.clone();
        long.extend_from_slice(&[0xa5u8; 100]);
        std::fs::write(&p, &long).unwrap();
        for threads in [1usize, 8] {
            let slow = verify_pass1_tiered(&p, &meta, bs, threads, false).unwrap();
            let fast = verify_pass1_tiered(&p, &meta, bs, threads, true).unwrap();
            assert!(
                slow.clean && !slow.intact,
                "{tag}: control - the chain calls it clean but oversized (threads={threads})"
            );
            assert_eq!(fast.clean, slow.clean, "{tag}: clean (threads={threads})");
            assert_eq!(
                fast.intact, slow.intact,
                "{tag}: intact (threads={threads})"
            );
            assert_eq!(
                fast.present, slow.present,
                "{tag}: presence (threads={threads})"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The ONE shape the tiers disagree on, pinned honestly rather than
/// hidden: H7's crafted set (FileDesc of A, IFSC of B, same name, length
/// and head) passes the fast tier and fails the chain. This is the
/// documented cost of `--fast-check`, why it first shipped opt-in, and
/// what a stock run accepts now that both surfaces arm it by default.
#[test]
fn the_fast_tier_diverges_only_on_h7() {
    let dir = tmpdir("h7fast");
    let bs = 4096usize;
    let len = (HASH_PAR_MIN_BYTES as usize) + bs * 2 + 77;
    let a = payload(len, 61);
    let mut b = a.clone();
    // Same first 16 KiB (the head check must pass), different bytes after.
    for x in b[16384..].iter_mut() {
        *x ^= 0x5a;
    }
    let desc_a = meta_for("split.bin", &a, bs);
    let ifsc_b = meta_for("split.bin", &b, bs);
    let meta = Par2File {
        blocks: ifsc_b.blocks,
        ..desc_a
    };
    let p = dir.join("split.bin");
    std::fs::write(&p, &b).unwrap();
    let chain = verify_pass1_tiered(&p, &meta, bs, 8, false).unwrap();
    let fast = verify_pass1_tiered(&p, &meta, bs, 8, true).unwrap();
    assert!(
        !chain.clean,
        "the chain tier rejects bytes the FileDesc MD5 denies"
    );
    assert!(
        fast.clean,
        "the fast tier accepts them - the documented H7 divergence"
    );
    assert!(blocks_match_fast(&p, &meta, bs).unwrap());
    assert!(!md5_matches(&p, &meta).unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}

/// H7's MIRROR, which had no coverage until `7f195ff27` (2 Sep 2026)
/// made it reachable: the same two-claims-in-one-set shape, but with
/// the bytes on disk satisfying the FileDesc whole-file MD5 and the
/// IFSC list describing the OTHER payload.
///
/// `verify_pass1`'s early stop drops the whole-file digest at the first
/// block the IFSC denies, so `clean`/`intact` come back false for a
/// file that hashes byte-exact. That is deliberate and it is why
/// `md5_unfinished` exists: under it those two are IFSC verdicts, "not
/// proven" rather than "disproven", and `repair_dir_set_inner`'s
/// arbitration finishes the digest before a shortfall can turn on it.
/// The contract this pins is the shape of that tri-state - the flag
/// only ever WITHHOLDS a positive, it always leaves a snapshot the
/// proof can be finished from, and finishing it recovers the truth.
/// Found by `par2_verify_diff` (fuzz-smoke run 33678333481) reading the
/// withheld verdict as a decided one; the target now exempts it.
#[test]
fn filedesc_md5_over_bytes_the_ifsc_denies_is_unproven_not_damaged() {
    let dir = tmpdir("h7mirror");
    // The early stop only arms at or above RESUME_MIN_BLOCK - below it
    // no snapshot is taken and the digest runs to the end, so a smaller
    // block size would pass this test without exercising anything.
    let bs = RESUME_MIN_BLOCK;
    let len = bs * 2 + 77;
    let a = payload(len, 71);
    let b = payload(len, 72); // same length: the count gate cannot see it
    let desc_b = meta_for("mirror.bin", &b, bs);
    let ifsc_a = meta_for("mirror.bin", &a, bs);
    let meta = Par2File {
        blocks: ifsc_a.blocks,
        ..desc_b
    };
    let p = dir.join("mirror.bin");
    std::fs::write(&p, &b).unwrap();

    let serial = verify_pass1(&p, &meta, bs, 1).unwrap();
    assert!(
        serial.md5_unfinished,
        "the first denied block must stop the digest"
    );
    assert!(
        !serial.clean && !serial.intact,
        "an unfinished digest may only withhold a positive verdict"
    );
    assert_eq!(
        serial.present,
        Some(vec![false; len.div_ceil(bs)]),
        "the IFSC denies every block of the other payload"
    );
    // The bytes ARE the file the FileDesc describes, and both routes
    // back to that fact - the full reread the arbitration takes and the
    // resumed proof the patch takes - must say so.
    assert!(
        md5_matches(&p, &meta).unwrap(),
        "the bytes on disk carry the FileDesc MD5"
    );
    let resume = serial
        .resume
        .as_ref()
        .expect("an unfinished digest always leaves a snapshot");
    assert!(
        md5_matches_resumed(&p, &meta, resume).unwrap(),
        "resuming from the snapshot must reach the same digest"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The IFSC placeholder rule, at the level `verify_pass1` decides it -
/// the gap a 30.7M-execution `par2_verify_diff` campaign found on
/// 2 Sep 2026 (`46bd58e51`). An all-zero MD5 is `BlockCheck::UNPROVEN`,
/// the cell a SHORT IFSC packet is padded out with, and it vouches for
/// no bytes at all; the CRC32 beside it is not the guard, because every
/// u32 is somebody's CRC32. `crc_matches` is what refuses it and every
/// CRC-only site in the tree goes through that rather than the field -
/// `a_crafted_zero_crc_does_not_verify_an_unproven_slice` pins the rule
/// on the type, and `fit_ifsc` pins where the placeholders come from.
///
/// What had no coverage was the pass-1 SCAN enforcing it, over either
/// of the two places it decides a slice: the whole-block path and the
/// ZERO-PADDED TAIL, which is the one the fuzzer landed on. The entry
/// below is the shape a hostile wire IFSC can spell and libFuzzer
/// reached by solving the comparison with its CMP instrumentation - an
/// all-zero MD5 beside the slice's EXACT CRC32, so a comparison against
/// the field alone answers present and only the MD5 guard refuses.
#[test]
fn a_zero_md5_ifsc_entry_never_reads_as_present_even_with_the_right_crc() {
    let dir = tmpdir("unprovenslice");
    let bs = 4096usize;
    // Three slices, the last one partial - so this covers the padded
    // tail as well as a whole block.
    let data = payload(bs * 2 + 1895, 91);
    let p = dir.join("unproven.bin");
    std::fs::write(&p, &data).unwrap();

    let honest = meta_for("unproven.bin", &data, bs);
    assert!(
        verify_pass1(&p, &honest, bs, 1).unwrap().clean,
        "the file is byte-exact for its FileDesc"
    );

    // The bitmap is dropped for a file the FileDesc MD5 proves clean, so
    // deny that claim to keep it - the IFSC list stays honest.
    let mut ifsc_only = honest.clone();
    ifsc_only.md5 = [0xab; 16];
    assert_eq!(
        verify_pass1(&p, &ifsc_only, bs, 1).unwrap().present,
        Some(vec![true; 3]),
        "control arm: the honest IFSC proves every slice, tail included"
    );

    // Now zero the MD5 on a whole block and on the tail, keeping each
    // CRC32 field exactly right.
    let mut crafted = ifsc_only.clone();
    for i in [1usize, 2] {
        crafted.blocks[i].md5 = [0u8; 16];
        assert_eq!(
            crafted.blocks[i].crc32, ifsc_only.blocks[i].crc32,
            "the crafted entry keeps the slice's real CRC32 - that is the point"
        );
    }
    assert_eq!(
        verify_pass1(&p, &crafted, bs, 1).unwrap().present,
        Some(vec![true, false, false]),
        "an all-zero MD5 vouches for nothing, whatever its CRC32 says"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Why recomputing the spec's file id at parse time does NOT close H7,
/// recorded so it stops being re-proposed. The id is
/// `MD5(hash16k ‖ length ‖ name)` - it binds the descriptor's IDENTITY
/// triple and says nothing about the whole-file MD5 beside it, nor
/// about which IFSC list travels under that id. A poster who picks the
/// triple first can compute the matching id and still ship a FileDesc
/// MD5 for A with an IFSC for B, exactly the fixture above. Recomputing
/// is worth doing for garbled descriptors; it is not the H7 fix, which
/// has to be a verdict rule (see `md5_matches`).
#[test]
fn spec_file_id_does_not_bind_the_ifsc_to_the_filedesc() {
    let bs = 4096usize;
    let a = payload(bs * 3 + 11, 71);
    let b = payload(a.len(), 72);
    let name = "split.bin";
    let md5_16k: [u8; 16] = Md5::digest(&a[..a.len().min(16384)]).into();

    // The PAR2 2.0 file id, computed exactly as the spec defines it.
    let mut idsrc = md5_16k.to_vec();
    idsrc.extend_from_slice(&(a.len() as u64).to_le_bytes());
    idsrc.extend_from_slice(name.as_bytes());
    let file_id: [u8; 16] = Md5::digest(&idsrc).into();

    let mut main = Vec::new();
    main.extend_from_slice(&(bs as u64).to_le_bytes());
    main.extend_from_slice(&1u32.to_le_bytes());
    main.extend_from_slice(&file_id);

    let mut desc = Vec::new();
    desc.extend_from_slice(&file_id);
    desc.extend_from_slice(&<[u8; 16]>::from(Md5::digest(&a))); // A's whole-file MD5
    desc.extend_from_slice(&md5_16k);
    desc.extend_from_slice(&(a.len() as u64).to_le_bytes());
    let mut nb = name.as_bytes().to_vec();
    while !nb.len().is_multiple_of(4) {
        nb.push(0);
    }
    desc.extend_from_slice(&nb);

    let mut ifsc = file_id.to_vec(); // B's blocks, under A's id
    for chunk in b.chunks(bs) {
        let mut padded = chunk.to_vec();
        padded.resize(bs, 0);
        ifsc.extend_from_slice(&<[u8; 16]>::from(Md5::digest(&padded)));
        ifsc.extend_from_slice(&crc32fast::hash(&padded).to_le_bytes());
    }

    let mut buf = pkt(SET, par2::TYPE_MAIN, &main);
    buf.extend(pkt(SET, par2::TYPE_FILEDESC, &desc));
    buf.extend(pkt(SET, par2::TYPE_IFSC, &ifsc));

    let set = par2::Par2Set::parse(&[&buf]).expect("well-formed packets");
    let f = &set.files[0];
    assert_eq!(f.file_id, file_id, "the id is the spec's own value");
    assert_eq!(f.md5, <[u8; 16]>::from(Md5::digest(&a)));
    assert_eq!(
        f.blocks[0].md5,
        <[u8; 16]>::from(Md5::digest(&{
            let mut p = b[..bs].to_vec();
            p.resize(bs, 0);
            p
        })),
        "a spec-correct file id still carries the other file's blocks"
    );
}

/// End to end above the gate: a big damaged file goes through the
/// pool-hashed verify, the rebuild, and the pool-hashed post-patch
/// proof, and the bytes land identical to the pristine payload.
#[test]
fn big_damaged_file_repairs_identically_through_the_pool() {
    let dir = tmpdir("bigrepair");
    let bs = 4096usize;
    let len = (HASH_PAR_MIN_BYTES as usize) + 5 * bs + 999;
    let big = payload(len, 41);
    let files: &[(&str, &[u8])] = &[("big.bin", &big)];
    let mut damaged = big.clone();
    for w in 0..3usize {
        let at = (w * 7 + 2) * bs + w; // three distinct blocks
        for x in &mut damaged[at..at + 96] {
            *x ^= 0x3c;
        }
    }
    std::fs::write(dir.join("big.bin"), &damaged).unwrap();
    std::fs::write(dir.join("set.par2"), par2_index(SET, bs, files)).unwrap();
    std::fs::write(
        dir.join("set.vol0+4.par2"),
        par2_volume(SET, bs, files, &[0, 1, 2, 3]),
    )
    .unwrap();
    match repair_dir(&dir).expect("big set repairs") {
        RepairStatus::Repaired(r) => assert_eq!(r.blocks_rebuilt, 3),
        other => panic!("expected Repaired, got {other:?}"),
    }
    assert_eq!(std::fs::read(dir.join("big.bin")).unwrap(), big);
    match repair_dir(&dir).expect("repaired set re-verifies") {
        RepairStatus::NoDamage => {}
        other => panic!("expected NoDamage after repair, got {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// THE DISK DRIVER'S SLAB DIFFERENTIAL, over all three staging tiers.
///
/// The sibling test covers the mapped driver, which writes each slab
/// straight out. This driver cannot: its patch phase consumes the whole
/// rebuilt output, so a slabbed solve has to park that output somewhere
/// first, and `RebuiltStore` has three answers - the solve's own buffers
/// (`Whole`), an assembled copy in memory (`Assembled`), and a scratch
/// file beside the members (`Spill`). All three must land the same
/// bytes, and the spill arm additionally must not leave its scratch file
/// behind.
///
/// Multi-file with a short tail and a missing tail block, for the same
/// reasons the mapped differential is.
#[test]
fn a_slabbed_disk_repair_lands_the_same_bytes_through_every_staging() {
    use super::reconstruct::{ForcedInPlace, ForcedSlabWidth, ForcedSpill};
    let bs = 4096usize;
    let a = payload(3 * bs + 1001, 71);
    let b = payload(2 * bs, 72);
    let files: &[(&str, &[u8])] = &[("a.bin", &a), ("b.bin", &b)];

    // (forced slab width, force the spill arm, `NZBFAST_REPAIR_OUTPUT=
    // inplace`) - `None` is production. The in-place arms take the OWNED
    // constructor, which consumes each recovery payload as it widens it.
    let arms: [(Option<usize>, bool, bool); 9] = [
        (None, false, false),
        (Some(bs), false, false),
        (Some(bs / 2), false, false),
        (Some(bs / 2), true, false),
        (Some(1366), true, false),
        (Some(586), false, false),
        (None, false, true),
        (Some(bs / 2), false, true),
        (Some(1366), true, true),
    ];
    // A predecessor SIGKILLed mid-spill (parfast-stale-repair-slab-sweep-15sep).
    let dead = spill_sweep::dead_pid();
    let own_name = format!(".nzbfast-repair-slab.{}.tmp", std::process::id());
    for (wi, (forced, spill, in_place)) in arms.into_iter().enumerate() {
        let dir = tmpdir(&format!("slabrepair{wi}"));
        // Planted on the spill arms only, the arms that sweep: the
        // no-strays check below is then also the proof the sweep removed it,
        // and the byte checks that a repair which found one still lands
        // exact bytes.
        //
        // Beside it, a file with the spill's OWN first name
        // (parfast-spill-name-collision-15sep). On odd arms it is held
        // locked through another handle for the whole repair - a concurrent
        // spill in this process - so the sweep must keep it and the spill
        // must take the next name; on even arms it is unlocked - a dead
        // predecessor that had our pid, a container restart's shape - so
        // the sweep must remove it.
        let mut own_holder = None;
        if spill {
            std::fs::write(
                dir.join(format!(".nzbfast-repair-slab.{dead}.tmp")),
                vec![0xa5u8; 4 * bs],
            )
            .unwrap();
            std::fs::write(dir.join(&own_name), vec![0x3cu8; bs]).unwrap();
            if wi % 2 == 1 {
                let h = std::fs::File::open(dir.join(&own_name)).unwrap();
                h.try_lock().unwrap();
                own_holder = Some(h);
            }
        }
        // Damage one block of each file, including a.bin's SHORT TAIL.
        let mut da = a.clone();
        let mut db = b.clone();
        for blk in [1usize, 3] {
            let at = blk * bs;
            let end = (at + 64).min(da.len());
            for x in &mut da[at..end] {
                *x ^= 0x5a;
            }
        }
        for x in &mut db[bs..bs + 64] {
            *x ^= 0x5a;
        }
        std::fs::write(dir.join("a.bin"), &da).unwrap();
        std::fs::write(dir.join("b.bin"), &db).unwrap();
        std::fs::write(dir.join("set.par2"), par2_index(SET, bs, files)).unwrap();
        std::fs::write(
            dir.join("set.vol0+4.par2"),
            par2_volume(SET, bs, files, &[0, 1, 2, 3]),
        )
        .unwrap();

        let _w = forced.map(ForcedSlabWidth::set);
        let _s = spill.then(ForcedSpill::on);
        let _p = in_place.then(ForcedInPlace::on);
        let got = repair_dir(&dir);
        drop(_p);
        drop(_s);
        drop(_w);

        match got.unwrap_or_else(|e| {
            panic!("arm {wi} ({forced:?}, spill={spill}, in_place={in_place}) failed: {e:?}")
        }) {
            RepairStatus::Repaired(r) => assert_eq!(
                r.blocks_rebuilt, 3,
                "arm {wi} ({forced:?}, spill={spill}) rebuilt the wrong count"
            ),
            other => {
                panic!("arm {wi} ({forced:?}, spill={spill}): expected Repaired, got {other:?}")
            }
        }
        assert_eq!(
            std::fs::read(dir.join("a.bin")).unwrap(),
            a,
            "arm {wi} ({forced:?}, spill={spill}) landed different bytes in a.bin"
        );
        assert_eq!(
            std::fs::read(dir.join("b.bin")).unwrap(),
            b,
            "arm {wi} ({forced:?}, spill={spill}) landed different bytes in b.bin"
        );
        // The scratch file is the spill arm's own, and a repair that
        // leaves one behind has put a stray dotfile beside the user's
        // media on every deep repair.
        let strays: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains("nzbfast-repair-slab"))
            .collect();
        // The held file is not the repair's scratch: it must be the only
        // survivor, untouched.
        let expected: Vec<String> = own_holder.iter().map(|_| own_name.clone()).collect();
        assert_eq!(
            strays, expected,
            "arm {wi} left scratch behind, or swept a locked file"
        );
        if let Some(h) = own_holder {
            drop(h);
            assert_eq!(
                std::fs::read(dir.join(&own_name)).unwrap(),
                vec![0x3cu8; bs],
                "arm {wi} wrote over the locked file"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// AN UNSTRUCTURED SET UNDER `NZBFAST_REPAIR_OUTPUT=inplace` IS PRICED
/// AT ITS OWN ARM, not at the joint Forney arm's one buffer (TODO 348 C).
///
/// Until this was fixed the plan priced one buffer before the recovery
/// exponents were selected. A set whose recovery packets were themselves
/// lost falls through to Gauss-Jordan, which holds two buffers and the
/// `~4*m^2` matrix, and `check_repair_dim_dense` re-asserted that against
/// the one-buffer slab: at m = 704 (NEON's Forney gate), 3,072-byte
/// blocks and a 4 MiB budget the in-place plan was one slab of 3,072
/// bytes, needing 6.3 MB, and the repair came back `SolveBudget` - while
/// the whole pricing cut two slabs of 1,536, which fit (4,145,152 bytes)
/// and repaired. The plan now takes the selection's structure as an input.
///
/// The refusal is reachable only where m = 704 takes Forney and the joint
/// arm (aarch64 by default); on an x86 runner this set is dense at either
/// pricing and the test is a plain repair assertion. The arithmetic it
/// rests on is held host-independently first.
///
/// Mostly-zero payload on purpose: the recovery generator below skips the
/// zero blocks, which is what keeps a 704-slice fixture cheap at
/// opt-level 0. Every one of the 704 blocks is still solved for.
#[test]
fn an_in_place_repair_of_an_unstructured_set_is_not_refused_for_memory() {
    use super::reconstruct::{
        ForcedInPlace, ForcedSolveBudget, check_repair_dim_dense_within, plan_slabs_with,
    };
    let (m, present, bs) = (704usize, 8usize, 3072usize);
    let budget = 4usize << 20;

    // The arithmetic, with the arms named: one buffer on Forney's pricing
    // is a slab the dense check refuses, and the dense arm's own pricing is
    // a slab it admits.
    let one = plan_slabs_with(m, bs, budget as u64, 1, false);
    assert_eq!((one.slabs, one.width), (1, bs));
    assert!(check_repair_dim_dense_within(m, one.width, budget as u64).is_err());
    let own = plan_slabs_with(m, bs, budget as u64, 2, true);
    assert_eq!((own.slabs, own.width), (2, bs / 2));
    assert!(check_repair_dim_dense_within(m, own.width, budget as u64).is_ok());

    // One file of `m + present` blocks. The first `m` are damaged; 24 of
    // them and every present block carry data, the rest are zero.
    let n = m + present;
    let mut data = vec![0u8; n * bs];
    for blk in (0..m).step_by(m / 24).chain(m..n) {
        data[blk * bs..(blk + 1) * bs].copy_from_slice(&payload(bs, 900 + blk as u64));
    }
    // Recovery exponents 0..=705 less 3: no consecutive run of 704 and no
    // progression, so the selection is unstructured - Gauss-Jordan.
    let exps: Vec<u32> = (0..=m as u32 + 1).filter(|&e| e != 3).collect();
    let logs = input_base_logs(n).unwrap();
    let mut vol = Vec::new();
    for &e in &exps {
        let mut acc = vec![0u16; bs / 2];
        for (blk, &k) in logs.iter().enumerate() {
            let s = &data[blk * bs..(blk + 1) * bs];
            if s.iter().any(|&b| b != 0) {
                MulTable::new(gf16::pow2(k as u64 * e as u64)).xor_mul_into(&mut acc, s);
            }
        }
        let mut body = e.to_le_bytes().to_vec();
        body.extend(acc.iter().flat_map(|w| w.to_le_bytes()));
        vol.extend(pkt(SET, par2::TYPE_RECVSLIC, &body));
    }
    let files: &[(&str, &[u8])] = &[("a.bin", &data)];

    for in_place in [false, true] {
        let dir = tmpdir(&format!("unstructured-inplace-{in_place}"));
        let mut damaged = data.clone();
        for blk in 0..m {
            for x in &mut damaged[blk * bs..blk * bs + 64] {
                *x ^= 0x5a;
            }
        }
        std::fs::write(dir.join("a.bin"), &damaged).unwrap();
        std::fs::write(dir.join("set.par2"), par2_index(SET, bs, files)).unwrap();
        std::fs::write(dir.join("set.vol0+706.par2"), &vol).unwrap();

        let _b = ForcedSolveBudget::set(budget);
        let _p = in_place.then(ForcedInPlace::on);
        let got = repair_dir(&dir);
        drop(_p);
        drop(_b);

        match got {
            Ok(RepairStatus::Repaired(r)) => assert_eq!(r.blocks_rebuilt, m, "in_place={in_place}"),
            other => panic!("in_place={in_place}: expected Repaired, got {other:?}"),
        }
        assert!(
            std::fs::read(dir.join("a.bin")).unwrap() == data,
            "in_place={in_place} landed different bytes"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The stale spill sweep: a SIGKILLed spilled repair leaves
/// `.nzbfast-repair-slab.<pid>.tmp` behind, and the next spill in that
/// directory removes it - but only it, and never a live one.
mod spill_sweep {
    use super::super::rebuilt::{
        RebuiltStore, SPILL_TRIES, Swept, pid_alive, spill_name, sweep_stale_spills,
    };
    use super::tmpdir;
    use std::path::Path;
    use std::process::{Child, Command, Stdio};

    /// A process that stays alive until its stdin closes: a shell reading
    /// commands from a pipe, which every unix and every Windows has.
    fn live_child() -> Child {
        let shell = if cfg!(windows) { "cmd" } else { "sh" };
        Command::new(shell)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn a shell")
    }

    /// End `child` and reap it, so its pid is dead by construction rather
    /// than by the probe under test.
    fn finish(mut child: Child) {
        drop(child.stdin.take());
        child.wait().expect("reap the shell");
    }

    /// `N` distinct pids known dead: children spawned side by side (so no
    /// two share a pid) and then reaped. Retried on the vanishing chance a
    /// pid was reused in the gap, which the probe rightly reads as alive.
    pub(super) fn dead_pids<const N: usize>() -> [u32; N] {
        for _ in 0..16 {
            let children: Vec<Child> = (0..N).map(|_| live_child()).collect();
            let pids: [u32; N] = std::array::from_fn(|i| children[i].id());
            children.into_iter().for_each(finish);
            if pids.iter().all(|&p| !pid_alive(p)) {
                return pids;
            }
        }
        panic!("a reaped child's pid kept reading as alive");
    }

    pub(super) fn dead_pid() -> u32 {
        dead_pids::<1>()[0]
    }

    fn slab(dir: &Path, pid: impl std::fmt::Display, len: usize) -> std::path::PathBuf {
        let p = dir.join(format!(".nzbfast-repair-slab.{pid}.tmp"));
        std::fs::write(&p, vec![7u8; len]).unwrap();
        p
    }

    #[test]
    fn pid_probe_reads_own_live_and_reaped_pids() {
        assert!(pid_alive(std::process::id()), "our own pid read as dead");
        let child = live_child();
        let pid = child.id();
        assert!(pid_alive(pid), "a running child {pid} read as dead");
        finish(child);
        // Reuse inside this gap is not a real risk; `dead_pid` retries.
        assert!(!pid_alive(dead_pid()));
        // Not processes, and must never read as dead.
        assert!(pid_alive(0));
        #[cfg(unix)]
        assert!(pid_alive(u32::MAX), "a pid past pid_t read as dead");
    }

    #[test]
    fn sweep_removes_dead_keeps_own_live_and_locked() {
        let dir = tmpdir("spillsweep-owners");
        let own = std::process::id();
        let live = live_child();
        let [dead, dead2] = dead_pids();
        let stale = slab(&dir, dead, 4096);
        let running = slab(&dir, live.id(), 200);
        // A dead pid whose lock is held: an owner in another pid namespace
        // or on another host, which only the lock can see.
        let locked = slab(&dir, dead2, 300);
        let holder = std::fs::File::open(&locked).unwrap();
        holder.try_lock().unwrap();
        // Our own pid, unlocked: a dead predecessor that had our pid (a
        // container restart), which the sweep removes since
        // parfast-spill-name-collision-15sep.
        let mine_stale = slab(&dir, own, 100);
        // Our own pid, locked through another handle in this process: a
        // concurrent spill here, which the lock alone must keep.
        let mine_live = slab(&dir, format!("{own}-1"), 50);
        let mine_holder = std::fs::File::open(&mine_live).unwrap();
        mine_holder.try_lock().unwrap();

        let got = sweep_stale_spills(&dir, own);
        assert_eq!(
            got,
            Swept {
                files: 2,
                bytes: 4196,
                failed: 0
            }
        );
        assert!(!stale.exists(), "the dead pid's file survived");
        assert!(!mine_stale.exists(), "our own pid's unlocked file survived");
        assert!(mine_live.exists(), "our own pid's locked file was removed");
        assert!(running.exists(), "a live process's file was removed");
        assert!(locked.exists(), "a locked file was removed");

        // The same three files go once their owners do.
        //
        // Swept until they are gone, within a bound, rather than once: in a
        // one-process `cargo test` the sibling tests here spawn shells on
        // other threads, and a child spawned while `holder` was open shares
        // its locked file description until its exec closes the copy, so a
        // single sweep straight after the drop can still see `WouldBlock`
        // (measured 15 Sep 2026: 1 of 4 whole-crate runs kept both released
        // files, 0 of 60 runs of this test alone). That transient holder
        // only ever makes the sweep KEEP a file. The end state and the
        // totals are still exact.
        finish(live);
        drop(holder);
        drop(mine_holder);
        let mut total = Swept::default();
        for _ in 0..200 {
            let got = sweep_stale_spills(&dir, own);
            total.files += got.files;
            total.bytes += got.bytes;
            total.failed += got.failed;
            if !running.exists() && !locked.exists() && !mine_live.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(
            total,
            Swept {
                files: 3,
                bytes: 550,
                failed: 0
            }
        );
        assert!(!running.exists() && !locked.exists() && !mine_live.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Case 2 of parfast-spill-name-collision-15sep: a spill whose first
    /// names are held by live spills in this process takes the next free
    /// name, round-trips its payload, removes only its own file on drop,
    /// and fails only once every name is taken.
    #[test]
    fn spill_takes_the_next_name_when_its_own_is_held() {
        let dir = tmpdir("spillsweep-collide");
        let own = std::process::id();
        let bs = 64u64;
        let held: Vec<(std::path::PathBuf, std::fs::File)> = (0..2)
            .map(|a| {
                let p = dir.join(spill_name(own, a));
                std::fs::write(&p, b"held").unwrap();
                let h = std::fs::File::open(&p).unwrap();
                h.try_lock().unwrap();
                (p, h)
            })
            .collect();

        let mut store = RebuiltStore::spill(&dir, 2, bs).expect("spill beside held names");
        let RebuiltStore::Spill { path, .. } = &store else {
            panic!("spill returned another staging");
        };
        let path = path.clone();
        assert_eq!(path, dir.join(spill_name(own, 2)));
        let payload: Vec<Vec<u8>> = (0..2u8)
            .map(|i| (0..bs).map(|j| i.wrapping_mul(31) ^ j as u8).collect())
            .collect();
        let blocks: Vec<_> = payload
            .iter()
            .map(|b| super::super::reconstruct::RebuiltBlock::Bytes(b.clone()))
            .collect();
        store.put_slab(&blocks, 0, bs as usize).unwrap();
        let out = dir.join("out.bin");
        let dst = std::fs::File::create_new(&out).unwrap();
        for mi in 0..2 {
            store
                .write_block_to(mi, bs as usize, &dst, mi as u64 * bs)
                .unwrap();
        }
        drop(dst);
        assert_eq!(std::fs::read(&out).unwrap(), payload.concat());
        drop(store);
        assert!(!path.exists(), "the spill left its own file behind");

        // Every name held: the collision reaches the caller, and nothing is
        // left behind by the attempt.
        let all: Vec<(std::path::PathBuf, std::fs::File)> = (2..SPILL_TRIES)
            .map(|a| {
                let p = dir.join(spill_name(own, a));
                std::fs::write(&p, b"held").unwrap();
                let h = std::fs::File::open(&p).unwrap();
                h.try_lock().unwrap();
                (p, h)
            })
            .collect();
        match RebuiltStore::spill(&dir, 2, bs) {
            Err(super::super::RepairError::Io(e)) => {
                assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists)
            }
            Err(e) => panic!("expected AlreadyExists, got {e:?}"),
            Ok(_) => panic!("a spill found a name past {SPILL_TRIES} tries"),
        }
        assert!(!dir.join(spill_name(own, SPILL_TRIES)).exists());
        // Read back only once every holder is gone: a Windows lock is
        // mandatory, so a read through another handle fails while one is
        // held (parfast-spill-test-windows-lock-15sep).
        drop(held);
        drop(all);
        for a in 0..SPILL_TRIES {
            let p = dir.join(spill_name(own, a));
            assert_eq!(
                std::fs::read(&p).unwrap(),
                b"held",
                "{} was touched",
                p.display()
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sweep_leaves_every_other_shape_alone() {
        let dir = tmpdir("spillsweep-shapes");
        let [dead, dead_dir, dead_link, dead_retry] = dead_pids();
        // The positive controls, so a sweep that did nothing cannot pass:
        // the first name and a retry's name.
        let stale = slab(&dir, dead, 10);
        let stale_retry = slab(&dir, format!("{dead_retry}-3"), 5);
        let kept: Vec<std::path::PathBuf> = [
            format!(".nzbfast-repair-slab.+{dead}.tmp"),
            format!(".nzbfast-repair-slab.{dead}x.tmp"),
            ".nzbfast-repair-slab..tmp".to_string(),
            format!("nzbfast-repair-slab.{dead}.tmp"),
            format!(".nzbfast-repair-slab.{dead}.tmp.bak"),
            format!("x.nzbfast-repair-slab.{dead}.tmp"),
            ".nzbfast-repair-slab.0.tmp".to_string(),
            ".nzbfast-repair-slab.99999999999999999999.tmp".to_string(),
            // Near-misses of the retry shape `<pid>-<attempt>`.
            format!(".nzbfast-repair-slab.{dead}-.tmp"),
            ".nzbfast-repair-slab.-1.tmp".to_string(),
            format!(".nzbfast-repair-slab.+{dead}-1.tmp"),
            format!(".nzbfast-repair-slab.{dead}-+1.tmp"),
            format!(".nzbfast-repair-slab.{dead}--1.tmp"),
            format!(".nzbfast-repair-slab.{dead}-1-2.tmp"),
            format!(".nzbfast-repair-slab.{dead}-0.tmp"),
            format!(".nzbfast-repair-slab.{dead}-01.tmp"),
            format!(".nzbfast-repair-slab.{dead}-1x.tmp"),
            format!(".nzbfast-repair-slab.{dead}-99999999999999999999.tmp"),
            format!(".nzbfast-repair-slab.{dead}_1.tmp"),
            format!(".nzbfast-repair-slab.{dead}.1.tmp"),
            format!(".nzbfast-repair-slab.{dead}-1.tmp.bak"),
        ]
        .iter()
        .map(|n| {
            let p = dir.join(n);
            std::fs::write(&p, b"keep").unwrap();
            p
        })
        .collect();
        // A directory with the exact name, and a matching file one level
        // down: no recursion.
        let named_dir = dir.join(format!(".nzbfast-repair-slab.{dead_dir}.tmp"));
        std::fs::create_dir(&named_dir).unwrap();
        let sub = dir.join("sub");
        std::fs::create_dir(&sub).unwrap();
        let nested = slab(&sub, dead, 10);
        // A symlink with the exact name, pointing at a file the sweep must
        // not reach through it. Windows needs a privilege for symlinks, so
        // the arm is skipped there when the box does not grant it.
        let target = dir.join("target.bin");
        std::fs::write(&target, b"payload").unwrap();
        let link = dir.join(format!(".nzbfast-repair-slab.{dead_link}.tmp"));
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&target, &link).is_ok();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&target, &link).is_ok();
        #[cfg(not(any(unix, windows)))]
        let linked = false;

        // A retry's name for a LIVE process is kept like its first name.
        let live = live_child();
        let live_retry = slab(&dir, format!("{}-2", live.id()), 7);

        let got = sweep_stale_spills(&dir, std::process::id());
        assert_eq!((got.files, got.bytes, got.failed), (2, 15, 0));
        assert!(!stale.exists(), "the positive control survived");
        assert!(
            !stale_retry.exists(),
            "the retry-name positive control survived"
        );
        assert!(
            live_retry.exists(),
            "a live process's retry name was removed"
        );
        finish(live);
        for p in &kept {
            assert!(p.exists(), "{} was removed", p.display());
        }
        assert!(named_dir.is_dir() && nested.exists());
        assert_eq!(std::fs::read(&target).unwrap(), b"payload");
        if linked {
            assert!(link.symlink_metadata().is_ok(), "the symlink was removed");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// THE SLAB DIFFERENTIAL: a repair cut into slabs must land the same
/// bytes as one that was not.
///
/// This is the acceptance gate for `reconstruct::plan_slabs`. Slabbing
/// rests on a mathematical claim - that PAR2 reconstruction is
/// elementwise along the byte axis inside a block, so a repair of the
/// byte range `[c0, c1)` of every block is just a repair at
/// `block_size = c1 - c0` - and the failure mode if that claim is wrong
/// anywhere is not an error, it is SILENTLY WRONG BYTES in a rebuilt
/// file. So the arms are compared against the pristine payload rather
/// than against each other's error codes.
///
/// The fixture is chosen to put every offset case under the cut:
///
///  - a file whose length is NOT a multiple of the block size, so the
///    last block is short and some slabs fall wholly past its end;
///  - a missing block that IS that short tail, so the write path has to
///    clip a slab to it;
///  - three files, so the global slice index and the per-file offset
///    arithmetic are both exercised;
///  - slab counts that divide the block evenly (2) and that do not
///    (3, 7), so the final short slab is covered.
#[test]
fn a_slabbed_repair_lands_the_same_bytes_as_a_whole_one() {
    use super::reconstruct::ForcedSlabWidth;
    let bs = 4096usize;
    // 3 whole blocks + a 1,001-byte tail; 2 whole blocks; 1 block + 7 B.
    let a = payload(3 * bs + 1001, 11);
    let b = payload(2 * bs, 12);
    let c = payload(bs + 7, 13);
    let gfiles: &[(&str, &[u8])] = &[("a.bin", &a), ("b.bin", &b), ("c.bin", &c)];
    let metas = [
        meta_for("a.bin", &a, bs),
        meta_for("b.bin", &b, bs),
        meta_for("c.bin", &c, bs),
    ];
    let slices = global_slices(gfiles, bs);
    let recovery: Vec<(u32, Vec<u8>)> = (0..4u32)
        .map(|e| (e, generate_recovery(&slices, bs, e)))
        .collect();

    // One block missing from each file, including a.bin's SHORT TAIL
    // (block 3) and c.bin's 7-byte one (block 1).
    let holes: [(usize, usize); 4] = [(0, 1), (0, 3), (1, 0), (2, 1)];

    struct BufIo(Vec<std::sync::Mutex<Vec<u8>>>);
    impl VolumeIo for BufIo {
        fn read(&self, f: usize, off: u64, buf: &mut [u8]) -> std::io::Result<()> {
            let d = self.0[f].lock().unwrap();
            let off = off as usize;
            buf.copy_from_slice(&d[off..off + buf.len()]);
            Ok(())
        }
        fn write(&self, f: usize, off: u64, data: &[u8]) -> std::io::Result<()> {
            let mut d = self.0[f].lock().unwrap();
            let off = off as usize;
            d[off..off + data.len()].copy_from_slice(data);
            Ok(())
        }
    }

    // `None` is the production plan (one slab on any real budget, and
    // the arm that must be untouched); the rest force the cut.
    for forced in [None, Some(bs), Some(bs / 2), Some(1366), Some(586), Some(2)] {
        let pristine = [a.clone(), b.clone(), c.clone()];
        let mut damaged = pristine.clone();
        let mut present: Vec<Vec<bool>> = metas
            .iter()
            .map(|m| vec![true; m.length.div_ceil(bs as u64) as usize])
            .collect();
        for &(fi, blk) in &holes {
            present[fi][blk] = false;
            let end = ((blk + 1) * bs).min(damaged[fi].len());
            for x in &mut damaged[fi][blk * bs..end] {
                *x = 0;
            }
        }
        let io = BufIo(damaged.into_iter().map(std::sync::Mutex::new).collect());
        let files: Vec<_> = metas.iter().cloned().zip(present).collect();

        let _guard = forced.map(ForcedSlabWidth::set);
        let got = repair_mapped(&files, bs, &recovery, &io, true);
        drop(_guard);

        let n = got.unwrap_or_else(|e| panic!("slab width {forced:?} must repair: {e:?}"));
        assert_eq!(
            n,
            holes.len(),
            "slab width {forced:?} rebuilt the wrong count"
        );
        for (fi, want) in pristine.iter().enumerate() {
            let got = io.0[fi].lock().unwrap();
            assert_eq!(
                &*got, want,
                "slab width {forced:?} landed different bytes in file {fi} - slabbing is \
                 only sound because the solve is elementwise along the block's byte axis, \
                 and this is the assertion that holds it"
            );
        }
    }
}

/// The mapped driver's self-prove on a big rebuilt file (full IFSC,
/// above the pool gate): the repair must succeed, the bytes must land
/// identical, and a write that corrupts a byte OUTSIDE the rebuilt
/// blocks must still fail the prove - the FileDesc MD5 covers every
/// byte, not just the patched ones.
#[test]
fn mapped_self_prove_covers_bytes_outside_the_rebuilt_blocks() {
    let bs = 4096usize;
    let len = (HASH_PAR_MIN_BYTES as usize) + 3 * bs + 501;
    let big = payload(len, 51);
    let meta = meta_for("big.bin", &big, bs);
    let n = meta.length.div_ceil(bs as u64) as usize;
    let gfiles: &[(&str, &[u8])] = &[("big.bin", &big)];
    let slices = global_slices(gfiles, bs);
    let recovery: Vec<(u32, Vec<u8>)> = (0..3u32)
        .map(|e| (e, generate_recovery(&slices, bs, e)))
        .collect();
    struct BufIo(
        std::sync::Mutex<Vec<u8>>,
        Option<usize>,
        std::sync::atomic::AtomicBool,
    );
    impl VolumeIo for BufIo {
        fn read(&self, _f: usize, off: u64, buf: &mut [u8]) -> std::io::Result<()> {
            let d = self.0.lock().unwrap();
            let off = off as usize;
            buf.copy_from_slice(&d[off..off + buf.len()]);
            Ok(())
        }
        fn write(&self, _f: usize, off: u64, data: &[u8]) -> std::io::Result<()> {
            let mut d = self.0.lock().unwrap();
            let off = off as usize;
            d[off..off + data.len()].copy_from_slice(data);
            if let Some(rot) = self.1
                && !self.2.swap(true, std::sync::atomic::Ordering::Relaxed)
            {
                d[rot] ^= 0xff; // one silent corruption far from the patch
            }
            Ok(())
        }
    }
    for (rot, want_ok) in [(None, true), (Some(7 * bs + 11), false)] {
        let mut present = vec![true; n];
        let mut damaged = big.clone();
        for blk in [1usize, 3] {
            present[blk] = false;
            for x in &mut damaged[blk * bs..(blk + 1) * bs] {
                *x = 0;
            }
        }
        let io = BufIo(
            std::sync::Mutex::new(damaged),
            rot,
            std::sync::atomic::AtomicBool::new(false),
        );
        let files = vec![(meta.clone(), present)];
        let res = repair_mapped(&files, bs, &recovery, &io, true);
        if want_ok {
            assert_eq!(res.expect("mapped repair proves itself"), 2);
            assert_eq!(io.0.into_inner().unwrap(), big, "bytes identical");
        } else {
            assert!(
                matches!(res, Err(RepairError::VerifyFailed(_))),
                "corruption outside the rebuilt blocks must fail the prove, got {res:?}"
            );
        }
    }
}

/// The resumed self-prove (TODO 133.1) against the full one, across
/// every damage position that moves the snapshot boundary: block 0
/// (resume covers the whole file - degenerate, nothing saved), a
/// middle block, the last full block, the padded tail, a mid-block
/// truncation, a truncation exactly on a block boundary, and no damage
/// at all with trailing junk (the `needs_resize` shape, where the
/// resume boundary is EOF and the proof costs no reread). For each:
/// the snapshot lands on the first unproven block's start, and after
/// an in-place "patch" that restores the pristine bytes the resumed
/// verdict equals the full `md5_matches` one. A wrong patch must fail
/// both.
#[test]
fn resumed_self_prove_matches_full_across_damage_positions() {
    let dir = tmpdir("resume-positions");
    let bs = RESUME_MIN_BLOCK; // smallest snapshotting block size
    let len = bs * 6 + bs / 3; // 7 blocks, padded tail
    let pristine = payload(len, 97);
    let meta = meta_for("big.bin", &pristine, bs);
    let p = dir.join("big.bin");

    // (tag, damage) -> expected resume boundary (first unproven block).
    let cases: Vec<(&str, Box<dyn Fn(&mut Vec<u8>)>, u64)> = vec![
        ("block0", Box::new(move |d: &mut Vec<u8>| d[5] ^= 0x5a), 0),
        (
            "middle",
            Box::new(move |d: &mut Vec<u8>| d[3 * bs + 100] ^= 0x5a),
            3 * bs as u64,
        ),
        (
            "last-full",
            Box::new(move |d: &mut Vec<u8>| d[5 * bs + 1] ^= 0x5a),
            5 * bs as u64,
        ),
        (
            "tail",
            Box::new(move |d: &mut Vec<u8>| {
                let n = d.len();
                d[n - 1] ^= 0x5a;
            }),
            6 * bs as u64,
        ),
        (
            "trunc-mid-block",
            Box::new(move |d: &mut Vec<u8>| d.truncate(4 * bs + 7)),
            4 * bs as u64,
        ),
        (
            "trunc-on-boundary",
            Box::new(move |d: &mut Vec<u8>| d.truncate(4 * bs)),
            4 * bs as u64,
        ),
        (
            "trailing-junk",
            Box::new(move |d: &mut Vec<u8>| d.extend_from_slice(&[7u8; 123])),
            len as u64,
        ),
    ];
    for (tag, damage, want_off) in cases {
        let mut damaged = pristine.clone();
        damage(&mut damaged);
        std::fs::write(&p, &damaged).unwrap();
        let out = verify_pass1(&p, &meta, bs, 1).unwrap();
        let res = out
            .resume
            .as_ref()
            .unwrap_or_else(|| panic!("{tag}: serial verify must carry a resume snapshot"));
        assert_eq!(res.offset, want_off, "{tag}: resume boundary");
        // The in-place patch: what write_blocks does - size the file,
        // then rewrite everything from the boundary on with the
        // pristine bytes (a real patch only writes the unproven
        // blocks; rewriting the whole suffix is a superset with the
        // same prefix-untouched property).
        let mut fixed = damaged.clone();
        fixed.resize(len, 0);
        fixed[want_off as usize..].copy_from_slice(&pristine[want_off as usize..]);
        std::fs::write(&p, &fixed).unwrap();
        assert!(
            md5_matches_resumed(&p, &meta, res).unwrap(),
            "{tag}: resumed prove on a correct patch"
        );
        assert!(md5_matches(&p, &meta).unwrap(), "{tag}: full prove agrees");
        // And a WRONG patch fails the resumed prove exactly like the
        // full one - flip one byte at the boundary. Only meaningful
        // when a patch can write at all: with the boundary at EOF
        // (trailing-junk) there is no patched byte to get wrong, and
        // bytes BEFORE the boundary are the verified prefix the
        // resumed prove deliberately does not reread.
        if (want_off as usize) < len {
            let bad_at = want_off as usize;
            let mut wrong = fixed.clone();
            wrong[bad_at] ^= 0xff;
            std::fs::write(&p, &wrong).unwrap();
            assert!(
                !md5_matches_resumed(&p, &meta, res).unwrap(),
                "{tag}: resumed prove must reject a wrong patch"
            );
            assert!(
                !md5_matches(&p, &meta).unwrap(),
                "{tag}: full prove agrees on wrong"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The gates around the snapshot: a block size under RESUME_MIN_BLOCK
/// must not snapshot (the per-block clone would dominate tiny blocks),
/// the pool branch never snapshots (it has no MD5 state to save), and
/// a set with no IFSC packets cannot place a boundary at all.
#[test]
fn resume_snapshot_gates() {
    let dir = tmpdir("resume-gates");
    let pristine = payload(HASH_PAR_MIN_BYTES as usize + 4096 * 3 + 17, 98);
    let p = dir.join("t.bin");

    // Small blocks: no snapshot, damaged or not.
    let meta_small = meta_for("t.bin", &pristine, 4096);
    let mut damaged = pristine.clone();
    damaged[9000] ^= 1;
    std::fs::write(&p, &damaged).unwrap();
    let out = verify_pass1(&p, &meta_small, 4096, 1).unwrap();
    assert!(!out.clean);
    assert!(out.resume.is_none(), "4 KiB blocks must not snapshot");

    // Pool branch (short file, threads > 1): no snapshot.
    let meta_big = meta_for("t.bin", &pristine, RESUME_MIN_BLOCK);
    std::fs::write(&p, &pristine[..pristine.len() - 4096]).unwrap();
    let out = verify_pass1(&p, &meta_big, RESUME_MIN_BLOCK, 8).unwrap();
    assert!(out.present.is_some());
    assert!(out.resume.is_none(), "the pool branch has no MD5 to resume");

    // No IFSC list: nothing to place a boundary with.
    let mut meta_no_ifsc = meta_big.clone();
    meta_no_ifsc.blocks = Vec::new();
    std::fs::write(&p, &damaged).unwrap();
    let out = verify_pass1(&p, &meta_no_ifsc, RESUME_MIN_BLOCK, 1).unwrap();
    assert!(out.resume.is_none(), "no IFSC means no resume boundary");
    let _ = std::fs::remove_dir_all(&dir);
}

/// End to end through `repair_dir`: a damaged big-block member repairs
/// from real recovery slices and self-proves through the resumed path
/// (in place), and the repaired bytes are byte-identical to pristine.
/// The temp-file arm (a wholly missing member) still proves through
/// the full reread and lands correct bytes too.
#[test]
fn repair_dir_resumed_prove_lands_identical_bytes() {
    let dir = tmpdir("resume-e2e");
    let bs = RESUME_MIN_BLOCK;
    let set_id = [9u8; 16];
    let a = payload(bs * 4 + 1000, 61); // in-place arm
    let b = payload(bs * 2 + 17, 62); // missing-member arm (temp path)
    let files: Vec<(&str, &[u8])> = vec![("a.bin", &a), ("b.bin", &b)];
    std::fs::write(dir.join("set.par2"), par2_index(set_id, bs, &files)).unwrap();
    std::fs::write(
        dir.join("set.vol0.par2"),
        par2_volume(set_id, bs, &files, &[0, 1, 2, 3]),
    )
    .unwrap();
    let mut damaged = a.clone();
    for x in &mut damaged[2 * bs + 5..2 * bs + 40] {
        *x ^= 0xa5;
    }
    std::fs::write(dir.join("a.bin"), &damaged).unwrap();
    // b.bin absent entirely.
    let st = repair_dir(&dir).expect("repair runs");
    match st {
        RepairStatus::Repaired(r) => {
            assert_eq!(r.blocks_rebuilt, 4, "one damaged + three missing blocks");
            assert!(r.files_created.contains(&"b.bin".to_string()));
        }
        other => panic!("expected Repaired, got {other:?}"),
    }
    assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), a, "a.bin bytes");
    assert_eq!(std::fs::read(dir.join("b.bin")).unwrap(), b, "b.bin bytes");
    let _ = std::fs::remove_dir_all(&dir);
}

/// B2: the settle-tail sequence (multi-set repair, then covered_names,
/// then the sniffed sweep) against ONE catalog reads the packet corpus
/// exactly once, and every answer matches what the rescanning free
/// functions say about the same directory.
#[test]
fn one_catalog_scan_serves_repairs_names_and_sniff() {
    let dir = tmpdir("catalog-once");
    let mut corpus_bytes = 0u64;
    let mut write = |name: &str, bytes: &[u8]| {
        std::fs::write(dir.join(name), bytes).unwrap();
        corpus_bytes += bytes.len() as u64;
    };
    // Three sets, one damaged data file each; the third set's volume is
    // an extensionless sniffed file.
    let mut payloads = Vec::new();
    for s in 0..3u8 {
        payloads.push(payload(200, 10 + s as u64));
    }
    for (s, data) in payloads.iter().enumerate() {
        let set = [40 + s as u8; 16];
        let name = format!("f{s}.bin");
        let files: &[(&str, &[u8])] = &[(&name, data)];
        let mut damaged = data.clone();
        damaged[70] ^= 0x5a;
        std::fs::write(dir.join(&name), &damaged).unwrap();
        write(&format!("set{s}.par2"), &par2_index(set, BS, files));
        let vol = par2_volume(set, BS, files, &[0, 1]);
        if s == 2 {
            write("0badc0ffee", &vol);
        } else {
            write(&format!("set{s}.vol0+2.par2"), &vol);
        }
    }
    let mut cat = PacketCatalog::build(&dir).expect("catalog builds");
    let results = cat.repair_present_sets().expect("sets walk");
    assert_eq!(results.len(), 3, "every set's file is on disk");
    for r in &results {
        match &r.status {
            Ok(RepairStatus::Repaired(rep)) => assert_eq!(rep.blocks_rebuilt, 1),
            other => panic!("expected Repaired, got {other:?}"),
        }
    }
    for (s, data) in payloads.iter().enumerate() {
        assert_eq!(&std::fs::read(dir.join(format!("f{s}.bin"))).unwrap(), data);
    }
    let mut names = cat.covered_names().expect("names replay");
    names.sort();
    assert_eq!(names, ["f0.bin", "f1.bin", "f2.bin"]);
    assert_eq!(
        cat.sniffed_packet_files().expect("sniff replay"),
        [dir.join("0badc0ffee")]
    );
    // The free functions agree with the catalog's replayed answers.
    let mut free_names = covered_names(&dir).unwrap();
    free_names.sort();
    assert_eq!(free_names, names);
    assert_eq!(
        sniffed_packet_files(&dir).unwrap(),
        [dir.join("0badc0ffee")]
    );
    // One corpus scan total: three repairs, a name query and a sniff
    // sweep did not reread a single unchanged packet file.
    assert_eq!(
        cat.bytes_scanned(),
        corpus_bytes,
        "the catalog read each packet file exactly once"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Rewrite `bytes` inside `path` while restoring its mtime, so size,
/// identity and mtime all read unchanged - the below-stat-granularity
/// mutation the pread re-proof exists for.
fn mutate_silently(path: &Path, off: u64, xor: u8) {
    use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
    let mtime = std::fs::metadata(path).unwrap().modified().unwrap();
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let mut b = [0u8; 1];
    f.seek(SeekFrom::Start(off)).unwrap();
    f.read_exact(&mut b).unwrap();
    b[0] ^= xor;
    f.seek(SeekFrom::Start(off)).unwrap();
    f.write_all(&b).unwrap();
    f.set_modified(mtime).unwrap();
}

/// W4-10, disk-repair half. Two individually valid FileDesc packets
/// under one set id and one file id, contradicting each other about the
/// name, length and digest. `SetReplay` took the first one it reached,
/// and the order it reaches them in is the order the packet FILES sort
/// on disk - so the same malformed set repaired one way off one machine
/// and another way off the next, and could disagree with what live
/// verification made of the identical bytes.
///
/// The bar is the DIFFERENTIAL, not the verdict: what must never happen
/// is that the two orders answer differently. That they now both answer
/// `Malformed` is the second assertion, and it is the SAME route a
/// wholly missing FileDesc already took - a file id we cannot name is a
/// file we cannot lay onto the slice index space.
#[test]
fn contradictory_filedescs_do_not_repair_differently_by_packet_order() {
    let a = payload(200, 21);
    let files: &[(&str, &[u8])] = &[("a.bin", &a)];
    let mut damaged = a.clone();
    damaged[10] ^= 0x77;

    // A second, disagreeing descriptor for the SAME file id: different
    // name, different length, different digests.
    let rival = {
        let mut d = Vec::new();
        d.extend_from_slice(&fid(0));
        d.extend_from_slice(&[0xBB; 16]); // md5
        d.extend_from_slice(&[0xB1; 16]); // md5_16k
        d.extend_from_slice(&(a.len() as u64 + 4096).to_le_bytes());
        d.extend_from_slice(b"rival.bin");
        while !d.len().is_multiple_of(4) {
            d.push(0);
        }
        pkt(SET, par2::TYPE_FILEDESC, &d)
    };

    // The two orders differ ONLY in where the rival descriptor sits.
    let index = par2_index(SET, BS, files);
    let mut rival_last = index.clone();
    rival_last.extend_from_slice(&rival);
    let mut rival_first = rival.clone();
    rival_first.extend_from_slice(&index);

    let verdict = |tag: &str, par2_bytes: &[u8]| -> String {
        let dir = tmpdir(tag);
        std::fs::write(dir.join("a.bin"), &damaged).unwrap();
        std::fs::write(dir.join("set.par2"), par2_bytes).unwrap();
        std::fs::write(
            dir.join("set.vol0+2.par2"),
            par2_volume(SET, BS, files, &[0, 1]),
        )
        .unwrap();
        let mut cat = PacketCatalog::build(&dir).expect("catalog builds");
        let results = cat.repair_present_sets().expect("sets walk");
        let out = format!(
            "{:?}",
            results.iter().map(|r| &r.status).collect::<Vec<_>>()
        );
        let _ = std::fs::remove_dir_all(&dir);
        out
    };

    let last = verdict("w410-rival-last", &rival_last);
    let first = verdict("w410-rival-first", &rival_first);
    assert_eq!(
        last, first,
        "which descriptor sits first in the packet file decided what the \
         set was taken to say: `{last}` against `{first}`"
    );
    assert!(
        last.contains("Malformed"),
        "a file id with two contradictory descriptors must not be \
         repaired against either reading, got `{last}`"
    );
}

/// B2 mutation safety: a recovery packet whose bytes changed under an
/// unchanged size+mtime+identity stamp is caught by the packet-MD5
/// re-proof at pread, dropped, and the repair completes from the next
/// exponent up.
#[test]
fn reused_catalog_reproves_a_silently_mutated_recovery_slice() {
    let dir = tmpdir("catalog-reprove");
    let a = payload(200, 21);
    let files: &[(&str, &[u8])] = &[("a.bin", &a)];
    let mut damaged = a.clone();
    damaged[10] ^= 0x77;
    std::fs::write(dir.join("a.bin"), &damaged).unwrap();
    std::fs::write(dir.join("set.par2"), par2_index(SET, BS, files)).unwrap();
    let vol = dir.join("set.vol0+2.par2");
    std::fs::write(&vol, par2_volume(SET, BS, files, &[0, 1])).unwrap();
    let mut cat = PacketCatalog::build(&dir).expect("catalog builds");
    // Corrupt one byte of exponent 0's slice payload (64-byte header +
    // 4-byte exponent + 3), stamp restored.
    mutate_silently(&vol, 64 + 4 + 3, 0xff);
    let results = cat.repair_present_sets().expect("sets walk");
    assert_eq!(results.len(), 1);
    match &results[0].status {
        Ok(RepairStatus::Repaired(rep)) => {
            assert_eq!(rep.blocks_rebuilt, 1, "exponent 1 carried the repair")
        }
        other => panic!("expected Repaired via the surviving exponent, got {other:?}"),
    }
    assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), a);

    // Same shape with EVERY slice mutated: the drops leave the selection
    // short and the verdict is the Unrepairable arithmetic a fresh scan
    // of the mutated file would also have reached.
    let dir2 = tmpdir("catalog-reprove-all");
    std::fs::write(dir2.join("a.bin"), &damaged).unwrap();
    std::fs::write(dir2.join("set.par2"), par2_index(SET, BS, files)).unwrap();
    let vol2 = dir2.join("set.vol0+2.par2");
    std::fs::write(&vol2, par2_volume(SET, BS, files, &[0, 1])).unwrap();
    let mut cat2 = PacketCatalog::build(&dir2).expect("catalog builds");
    let slice_stride = (64 + 4 + BS) as u64;
    mutate_silently(&vol2, 64 + 4 + 3, 0xff);
    mutate_silently(&vol2, slice_stride + 64 + 4 + 3, 0xff);
    let results = cat2.repair_present_sets().expect("sets walk");
    match &results[0].status {
        Ok(RepairStatus::Unrepairable {
            needed: 1,
            have: 0,
            adopted: 0,
            ..
        }) => {}
        other => panic!("expected Unrepairable {{1, 0}}, got {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&dir2);
}

/// B2 refresh: files that appear, change (with a visible stamp), or
/// vanish after build are picked up by the identity/size/mtime recheck -
/// the catalog's answers track the directory, not the snapshot.
#[test]
fn refresh_tracks_new_changed_and_removed_packet_files() {
    let dir = tmpdir("catalog-refresh");
    let a = payload(200, 31);
    let files_a: &[(&str, &[u8])] = &[("a.bin", &a)];
    std::fs::write(dir.join("a.bin"), &a).unwrap();
    std::fs::write(dir.join("seta.par2"), par2_index(SET, BS, files_a)).unwrap();
    let mut cat = PacketCatalog::build(&dir).expect("catalog builds");
    assert_eq!(cat.covered_names().unwrap(), ["a.bin"]);
    // A second set lands after build.
    let b = payload(97, 32);
    let files_b: &[(&str, &[u8])] = &[("b.bin", &b)];
    let mut b_damaged = b.clone();
    b_damaged[5] ^= 0x11;
    std::fs::write(dir.join("b.bin"), &b_damaged).unwrap();
    std::fs::write(dir.join("setb.par2"), par2_index([7u8; 16], BS, files_b)).unwrap();
    std::fs::write(
        dir.join("setb.vol0+1.par2"),
        par2_volume([7u8; 16], BS, files_b, &[0]),
    )
    .unwrap();
    let mut names = cat.covered_names().unwrap();
    names.sort();
    assert_eq!(names, ["a.bin", "b.bin"], "refresh adopted the new set");
    let results = cat.repair_present_sets().expect("sets walk");
    assert_eq!(results.len(), 2);
    assert!(
        matches!(&results[1].status, Ok(RepairStatus::Repaired(_))),
        "the set that landed after build repairs from the refreshed catalog"
    );
    assert_eq!(std::fs::read(dir.join("b.bin")).unwrap(), b);
    // And its packet files leaving takes its names with them.
    std::fs::remove_file(dir.join("setb.par2")).unwrap();
    std::fs::remove_file(dir.join("setb.vol0+1.par2")).unwrap();
    assert_eq!(cat.covered_names().unwrap(), ["a.bin"]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// TODO §282 item 15, the half that is NOT a defect: a partially
/// fetched recovery volume DOES contribute the slices it holds.
///
/// The live shape (a real daemon against one provider, 24 Aug 2026
/// 00:36Z) is a volume whose
/// articles mostly never arrived, so the file on disk is full-length
/// with holes in it. Two damage shapes come out of that, and the packet
/// scan has to survive both without losing what is still good:
///
/// - a hole that swallows a whole packet, HEADER INCLUDED, so nothing
///   at that offset looks like a packet at all;
/// - a hole that starts inside the payload, leaving a structurally
///   valid header over bytes that no longer hash to it.
///
/// Both were measured on the incident's leftover volumes: five partial
/// volumes carrying 0.9% to 5.5% of their bytes held 6 torn RecvSlic
/// packets between them and not one valid slice, while the surviving
/// critical packets scattered through the same files scanned fine. The
/// intact slices here are the ones AFTER both holes, which is the part
/// worth pinning - the serial scan's `start + 1` resume is what finds
/// them, and a scanner that gave up on the first bad MD5 would throw
/// away recovery data that was already paid for.
#[test]
fn a_holey_recovery_volume_still_yields_its_intact_slices() {
    let dir = tmpdir("holey-volume");
    let a = payload(BS * 8, 61);
    let files: &[(&str, &[u8])] = &[("a.bin", &a)];
    let mut damaged = a.clone();
    damaged[BS * 2] ^= 0x5a;
    damaged[BS * 5] ^= 0x5a;
    std::fs::write(dir.join("a.bin"), &damaged).unwrap();
    std::fs::write(dir.join("set.par2"), par2_index(SET, BS, files)).unwrap();

    let mut vol = par2_volume(SET, BS, files, &[0, 1, 2, 3]);
    let stride = 64 + 4 + BS;
    assert_eq!(vol.len(), stride * 4, "four slices, one packet each");
    // Exponent 1: the whole packet is a hole.
    vol[stride..stride * 2].fill(0);
    // Exponent 2: header survives, payload does not.
    vol[stride * 2 + 64 + 4..stride * 3].fill(0);
    std::fs::write(dir.join("set.vol0+4.par2"), &vol).unwrap();

    match repair_dir(&dir).expect("the surviving exponents carry the repair") {
        RepairStatus::Repaired(rep) => assert_eq!(
            rep.blocks_rebuilt, 2,
            "exponents 0 and 3 survived the holes and rebuilt both blocks"
        ),
        other => panic!("expected Repaired from the intact slices, got {other:?}"),
    }
    assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), a);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The other half of TODO §282 item 15: when the surviving slices do
/// not cover the damage, say WHICH condition that is.
///
/// The live line read `recovery set malformed: 0 recovery slice(s) for
/// 163 missing block(s)` over a set that was not malformed at all - a
/// 1024 MB recovery fetch had come back 68.9 MB with 1206 article
/// failures, and at a 5.25 MB block size no slice landed whole. Reading
/// that as a malformed set is what sends the next reader after the PAR2
/// parser instead of after the provider. `have` is the count of slices
/// that are both present AND MD5-valid, so this asserts the number the
/// incident made worth asserting: a volume that is PARTLY there reports
/// what it holds, never zero.
#[test]
fn a_torn_recovery_volume_reports_how_many_slices_are_usable() {
    struct BufIo(std::sync::Mutex<Vec<u8>>);
    impl VolumeIo for BufIo {
        fn read(&self, _f: usize, off: u64, buf: &mut [u8]) -> std::io::Result<()> {
            let d = self.0.lock().unwrap();
            let off = off as usize;
            buf.copy_from_slice(&d[off..off + buf.len()]);
            Ok(())
        }
        fn write(&self, _f: usize, off: u64, data: &[u8]) -> std::io::Result<()> {
            let mut d = self.0.lock().unwrap();
            let off = off as usize;
            d[off..off + data.len()].copy_from_slice(data);
            Ok(())
        }
    }

    let a = payload(BS * 8, 62);
    let files: &[(&str, &[u8])] = &[("a.bin", &a)];
    let meta = meta_for("a.bin", &a, BS);
    let stride = 64 + 4 + BS;

    // (how many of the two slices are torn) -> the count reported.
    for (torn, want_have) in [(1usize, 1usize), (2, 0)] {
        let dir = tmpdir(&format!("torn-volume-{torn}"));
        let mut damaged = a.clone();
        let mut present = vec![true; 8];
        for blk in [2usize, 5] {
            present[blk] = false;
            damaged[blk * BS] ^= 0x5a;
        }
        std::fs::write(dir.join("set.par2"), par2_index(SET, BS, files)).unwrap();
        let mut vol = par2_volume(SET, BS, files, &[0, 1]);
        // Tear from the BACK, so the `torn == 1` case leaves exponent 0
        // usable and the selection is short rather than absent.
        for s in (2 - torn)..2 {
            vol[s * stride + 64 + 4..(s + 1) * stride].fill(0);
        }
        std::fs::write(dir.join("set.vol0+2.par2"), &vol).unwrap();

        let mut cat = PacketCatalog::build(&dir).expect("catalog builds");
        let io = BufIo(std::sync::Mutex::new(damaged));
        let err = repair_mapped_catalog(&[(meta.clone(), present)], BS, &mut cat, &SET, &io, false)
            .expect_err("two missing blocks cannot be covered");
        assert!(
            matches!(err, RepairError::RecoveryShort { have, need: 2 } if have == want_have),
            "expected RecoveryShort {{ have: {want_have}, need: 2 }}, got {err:?}"
        );
        let said = err.to_string();
        assert!(
            said.contains("recovery data short") && said.contains("usable"),
            "the verdict must name the shortfall: {said}"
        );
        assert!(
            !said.contains("malformed"),
            "a short recovery set is not a malformed one: {said}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // The in-memory sibling of the same arithmetic (`repair_mapped`,
    // the corpus form the catalog path replaced) reports it identically.
    let slices = global_slices(files, BS);
    let recovery = vec![(0u32, generate_recovery(&slices, BS, 0))];
    let mut present = vec![true; 8];
    let mut damaged = a.clone();
    for blk in [2usize, 5] {
        present[blk] = false;
        damaged[blk * BS] ^= 0x5a;
    }
    let io = BufIo(std::sync::Mutex::new(damaged));
    match repair_mapped(&[(meta, present)], BS, &recovery, &io, false) {
        Err(RepairError::RecoveryShort { have: 1, need: 2 }) => {}
        other => panic!("expected RecoveryShort {{ have: 1, need: 2 }}, got {other:?}"),
    }
}

/// TODO §283 item 14: the disk route is the one the mapped planner FALLS
/// THROUGH TO when it declines at `MAX_REPAIR_DIM`, and item 14's reading
/// of the code was that nothing capped the dimension once you were on it -
/// only `MAX_INPUT_SLICES` and the recovery-shortfall arithmetic. This is
/// that claim driven rather than read: a set declaring one block more than
/// the cap, with enough recovery slices on disk to clear the shortfall
/// check, is refused by name.
///
/// The volume's slice bodies are ZERO rather than real recovery data, and
/// that is the point of the fixture: the refusal has to land before any of
/// it is read, so generating 8193 real slices over 8193 inputs (~67M field
/// multiplies) would only prove the test was slow. The packets are
/// otherwise well formed - real header, real body MD5 - so the catalog
/// counts them and the shortfall check passes on them.
///
/// 16-byte blocks, not the smallest legal 2: extra-file adoption verifies
/// a candidate window against the block's own MD5, and at a 4-byte block a
/// chance match anywhere in the directory would adopt a slice, drop
/// `missing` to exactly the cap and turn this into a test of nothing.
///
/// Verified to BITE rather than observed green: with `check_repair_dim`
/// short-circuited to `Ok`, the disk route runs the whole 8193-dimension
/// solve and comes back `VerifyFailed("over.bin")` after 8.4 s in a debug
/// build - which is also the shape of the answer item 14 was worried
/// about, at the one dimension small enough to watch.
#[test]
fn the_disk_route_refuses_a_set_past_the_par2_slice_limit() {
    const DIM_BS: usize = 16;
    // The dimension guard is per-arm since 6 Sep 2026 - a fused kernel
    // sends anything this large to Forney, which is bounded by MEMORY
    // rather than by a matrix cap - so a well-formed index can no longer
    // reach a dimension refusal on this route at all: the FILE's own
    // slice count is checked first and is the tighter bound. That is the
    // guard this route actually has, and the point of the test is
    // unchanged - the refusal lands EARLY, before `load_selected_recovery`
    // pins one block_size buffer per missing block, which at this m is
    // what the old flat cap existed to avoid.
    let over = MAX_INPUT_SLICES + 1;
    let dir = tmpdir("dimcap");
    // Never written to disk, so every one of its slices is missing.
    let big = payload(over * DIM_BS, 11);
    let files: &[(&str, &[u8])] = &[("over.bin", &big)];
    std::fs::write(dir.join("set.par2"), par2_index(SET, DIM_BS, files)).unwrap();
    let mut vol = Vec::new();
    for e in 0..over as u32 {
        let mut body = e.to_le_bytes().to_vec();
        body.extend_from_slice(&[0u8; DIM_BS]);
        vol.extend(pkt(SET, par2::TYPE_RECVSLIC, &body));
    }
    std::fs::write(dir.join("set.vol0+dim.par2"), &vol).unwrap();
    match repair_dir(&dir) {
        Err(RepairError::Malformed(m)) => {
            assert!(
                m.contains(&format!("{over} slices")) && m.contains("PAR2 limit"),
                "the slice limit must be the stated reason: {m}"
            );
        }
        other => panic!("expected the slice-limit refusal, got {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// v1.2.4 sweep R5: the digest that earns a donation its rename is
/// taken off the COPY, not off the read that chose it.
///
/// The window R5 names is a mutation between the two - a donor is a
/// directory this job does not own, so a retention sweep, a user
/// delete-and-replace or the predecessor's own repair patch can land
/// between the screen and `std::fs::copy`. That race is not reproducible
/// from a test without a hook inside the loop, so what is pinned here is
/// the GUARD it turns on, driven directly: bytes that are not the
/// member's must not be renamed into place, whatever chose them.
///
/// It bites. Delete the digest comparison in `copy_verified` and the
/// wrong-bytes half of this returns `true`.
#[test]
fn a_donated_copy_is_verified_by_its_own_bytes_and_not_by_the_screen() {
    let dir = tmpdir("copy-verified");
    let data = payload(300_000, 51);
    let src = dir.join("src.bin");
    std::fs::write(&src, &data).unwrap();
    let right = <[u8; 16]>::from(Md5::digest(&data));
    let wrong = <[u8; 16]>::from(Md5::digest(payload(300_000, 52)));

    let good = dir.join("good.tmp");
    assert!(
        donate::copy_verified(&src, &good, right).expect("a readable donor copies"),
        "the member's own digest must pass"
    );
    assert_eq!(
        std::fs::read(&good).unwrap(),
        data,
        "and the copy is byte-exact"
    );

    let bad = dir.join("bad.tmp");
    assert!(
        !donate::copy_verified(&src, &bad, wrong).expect("a readable donor copies"),
        "bytes that are not the member's must be REFUSED, however the \
         screen judged the file a moment earlier"
    );

    // A vanished source is an error, never a silent success: the caller
    // drops the member and the fetch plan keeps its articles.
    assert!(
        donate::copy_verified(&dir.join("no-such-file"), &dir.join("x.tmp"), right).is_err(),
        "an unreadable donor must not answer `true`"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// v1.2.4 sweep R6: donors with nothing to give must not end the pass
/// before it can see a PREVIOUS pass's own donation.
///
/// A donated file has no journal placements - its articles were never
/// fetched - so nothing on the crash-resume path can recognise it. The
/// already-here arm is the only thing that can, and the old
/// `cands.is_empty()` early return took it out exactly when it was
/// needed: a successor resuming after its predecessor was swept
/// re-downloaded a file whole and byte-exact in its own `out_dir`.
///
/// It bites. Put the early return back and `still_reported` is empty.
#[test]
fn a_swept_donor_still_finds_the_members_a_previous_pass_placed() {
    let donor = tmpdir("swept-src");
    let dir = tmpdir("swept-dst");
    let data = payload(260, 61);
    let files: &[(&str, &[u8])] = &[("f1.bin", &data)];
    let index = par2_index(SET, BS, files);
    let set = par2::Par2Set::parse(&[&index]).expect("fixture parses");

    // The predecessor's directory is still there and holds nothing: the
    // retention sweep got to it between the two runs.
    assert_eq!(donor_candidates(std::slice::from_ref(&donor), &dir), 0);
    // ...and the earlier pass's placement is sitting in out_dir.
    std::fs::write(dir.join("f1.bin"), &data).unwrap();

    let still_reported = donate_whole_files(&set, std::slice::from_ref(&donor), &dir);
    assert_eq!(
        still_reported.len(),
        1,
        "the member already placed must still be reported so the plan \
         strikes its articles: {still_reported:?}"
    );
    assert_eq!(still_reported[0].from, dir.join("f1.bin"));
    assert_eq!(std::fs::read(dir.join("f1.bin")).unwrap(), data);

    // The cheap question the caller asks first, on the same directory.
    assert_eq!(
        placed_names(&dir),
        ["f1.bin"],
        "and out_dir's own walk is what tells the caller to look at all"
    );
    assert!(
        placed_names(&donor).is_empty(),
        "a swept directory offers no name"
    );
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&donor);
}

/// v1.2.4 sweep R7: two FileDesc packets naming one file identify no
/// member, so neither may be placed and neither may be reported.
///
/// Both would land on one path. The first in set order wins the name,
/// the second finds a destination that is not itself and is left alone -
/// so the successor's file carries whichever came first and its
/// articles are struck out either way, which is a coin flip on bytes
/// there is no way back from. `probe_recovery_set` refuses the same
/// shape one rung narrower (it only judges the length); this judges
/// every fact the donation turns on.
///
/// It bites. Delete the `ambiguous.contains` skip and the donor's
/// `dup.bin` is placed and reported, on evidence that names two files.
#[test]
fn two_members_under_one_name_donate_nothing_on_either_arm() {
    let donor = tmpdir("ambig-src");
    let dir = tmpdir("ambig-dst");
    let first = payload(260, 71);
    let second = payload(260, 72);
    let clear = payload(200, 73);
    // `par2_index` gives each entry its own file id, so the same NAME
    // twice is two members that disagree about everything else - the
    // malformed set this guard is for.
    let files: &[(&str, &[u8])] = &[
        ("dup.bin", &first),
        ("dup.bin", &second),
        ("clear.bin", &clear),
    ];
    let index = par2_index(SET, BS, files);
    let set = par2::Par2Set::parse(&[&index]).expect("fixture parses");
    std::fs::write(donor.join("dup.bin"), &first).unwrap();
    std::fs::write(donor.join("clear.bin"), &clear).unwrap();

    let placed = donate_whole_files(&set, std::slice::from_ref(&donor), &dir);
    assert_eq!(
        placed.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(),
        ["clear.bin"],
        "only the unambiguous member may be donated: {placed:?}"
    );
    assert!(
        !dir.join("dup.bin").exists(),
        "an ambiguous name must place NOTHING"
    );

    // The already-here arm answers the same way: a member sitting in
    // out_dir under an ambiguous name is not reported either, because
    // reporting it strikes the articles out just as surely as placing
    // it would.
    std::fs::write(dir.join("dup.bin"), &first).unwrap();
    let again = donate_whole_files(&set, std::slice::from_ref(&donor), &dir);
    assert_eq!(
        again.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(),
        ["clear.bin"],
        "and an ambiguous name already in place is still not reported: {again:?}"
    );

    // A set that names one file twice with the SAME facts is not
    // ambiguous - there is one answer to give, and refusing it would
    // refuse a duplicated packet, which real sets carry.
    let twice: &[(&str, &[u8])] = &[("clear.bin", &clear), ("clear.bin", &clear)];
    let dir2 = tmpdir("ambig-dst2");
    let idx2 = par2_index(SET, BS, twice);
    let set2 = par2::Par2Set::parse(&[&idx2]).expect("fixture parses");
    let dupe_ok = donate_whole_files(&set2, std::slice::from_ref(&donor), &dir2);
    assert_eq!(
        dupe_ok.len(),
        2,
        "two identical descriptions of one file are one answer, not a \
         disagreement: {dupe_ok:?}"
    );
    assert_eq!(std::fs::read(dir2.join("clear.bin")).unwrap(), clear);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&dir2);
    let _ = std::fs::remove_dir_all(&donor);
}

/// PLAN M31's bench-gate geometry to scale, and the two facts a bench
/// round on 28 Aug 2026 could not tell apart.
///
/// A failed predecessor and its successor were seeded from ONE posting
/// with complementary stride-2 ARTICLE masks, disjoint by construction
/// and verified overlap 0. The successor still failed, and no
/// `block(s) adopted from` line appeared anywhere in the daemon log,
/// which reads as "the donor bridged nothing". Both halves of that
/// reading were wrong, and this pins each.
///
/// FIRST: article-disjoint is not block-disjoint. That set's PAR2
/// block was exactly two articles wide, so every block spanning an
/// eligible article pair is damaged in BOTH postings - the two logs
/// report the identical `13/14 blocks bad` on every volume. The only
/// block a donor can offer is the one at the edge of the damaged
/// range, and here that is one per file. Adoption is behaving
/// correctly; the SEEDING cannot produce the pair the gate wants.
///
/// SECOND: the count was invisible, not zero. The set is still short
/// afterwards, so the verdict is `Unrepairable`, and
/// `RepairReport::blocks_adopted` is only reachable through
/// `Repaired`. The donation is legible now because that verdict
/// carries `adopted` - which is what this asserts, and what makes the
/// difference between the two readings measurable from a log.
#[test]
fn a_donor_damaged_at_the_complementary_article_phase_donates_almost_nothing() {
    let (art, nart, tail, nfiles) = (64usize, 27usize, 32usize, 4usize);
    let bs = 2 * art; // the field's 1_536_000 over 768_000 articles
    let len = (nart - 1) * art + tail;
    let (dir, donor, truth, names) = field_shape(art, nart, len, nfiles, |a| a % 2 == 1);
    std::fs::write(
        dir.join("set.par2"),
        par2_index([3u8; 16], bs, &named(&names, &truth)),
    )
    .unwrap();

    // Baseline: what the successor is missing with no donor at all.
    let base = match repair_dir(&dir).expect("baseline runs") {
        RepairStatus::Unrepairable { needed, have, .. } => {
            assert_eq!(have, 0, "no recovery on disk, as in the field");
            needed
        }
        other => panic!("baseline must be unrepairable, got {other:?}"),
    };
    assert_eq!(base, 13 * nfiles, "13 of this file's 14 blocks, per file");

    match repair_dir_with_donors(&dir, std::slice::from_ref(&donor)).expect("donor repair runs") {
        RepairStatus::Unrepairable {
            needed,
            have,
            adopted,
            ..
        } => {
            println!(
                "field geometry: {base} missing, {adopted} adopted, {needed} still needed, \
                 {have} recovery held"
            );
            assert_eq!(adopted, nfiles, "one edge block per file and no more");
            assert_eq!(needed, base - adopted, "adoption is already subtracted");
            assert!(
                adopted > 0,
                "the donation is REPORTED on the shortfall verdict - the whole point"
            );
        }
        other => panic!("still short after adoption, so unrepairable: got {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&donor);
}

/// The control, and the shape a future round has to seed to test §293
/// at all: the same two postings damaged in BLOCK-aligned pairs rather
/// than at alternating article positions. Nothing about the adoption
/// code changes - only the mask - and every missing block is now
/// intact in the donor, so the set that could not be repaired above
/// repairs completely with no recovery data whatsoever.
#[test]
fn a_donor_damaged_at_the_complementary_block_phase_donates_everything() {
    let (art, nart, tail, nfiles) = (64usize, 27usize, 32usize, 4usize);
    let bs = 2 * art;
    let len = (nart - 1) * art + tail;
    // Poison whole BLOCKS: both articles of every other block-aligned
    // pair, so the complement leaves those blocks whole in the donor.
    let (dir, donor, truth, names) = field_shape(art, nart, len, nfiles, |a| (a / 2) % 2 == 1);
    std::fs::write(
        dir.join("set.par2"),
        par2_index([4u8; 16], bs, &named(&names, &truth)),
    )
    .unwrap();
    let report = match repair_dir_with_donors(&dir, std::slice::from_ref(&donor))
        .expect("donor repair runs")
    {
        RepairStatus::Repaired(r) => r,
        other => panic!("a block-disjoint donor completes the set: got {other:?}"),
    };
    println!(
        "block-aligned mask: {} adopted, {} rebuilt",
        report.blocks_adopted, report.blocks_rebuilt
    );
    assert!(
        report.blocks_adopted > 0,
        "every missing block came off disk"
    );
    assert_eq!(
        report.blocks_rebuilt, 0,
        "no recovery data exists to rebuild from"
    );
    for (f, name) in names.iter().enumerate() {
        assert_eq!(
            std::fs::read(dir.join(name)).unwrap(),
            truth[f],
            "{name} landed byte-exact"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&donor);
}

/// Build the two-posting shape both legs above share: `poisoned(a)`
/// picks the predecessor's articles, its complement the successor's,
/// and article 0 is never picked (the seeding tool skips each file's
/// first segment so headers stay resolvable). The donor's files carry
/// the `.nzbfast-partial` suffix a failed job's quarantine leaves.
fn field_shape(
    art: usize,
    nart: usize,
    len: usize,
    nfiles: usize,
    poisoned: impl Fn(usize) -> bool,
) -> (PathBuf, PathBuf, Vec<Vec<u8>>, Vec<String>) {
    let truth: Vec<Vec<u8>> = (0..nfiles).map(|f| payload(len, 200 + f as u64)).collect();
    let names: Vec<String> = (0..nfiles).map(|f| format!("v{f:02}.rar")).collect();
    let hole = |data: &[u8], want: bool| -> Vec<u8> {
        let mut v = data.to_vec();
        for a in 1..nart {
            if poisoned(a) == want {
                let (s, e) = (a * art, ((a + 1) * art).min(len));
                v[s..e].fill(0);
            }
        }
        v
    };
    let donor = tmpdir("m31-field-donor");
    let dir = tmpdir("m31-field-dst");
    for f in 0..nfiles {
        std::fs::write(
            donor.join(format!("{}.nzbfast-partial", names[f])),
            hole(&truth[f], true),
        )
        .unwrap();
        std::fs::write(dir.join(&names[f]), hole(&truth[f], false)).unwrap();
    }
    (dir, donor, truth, names)
}

/// `(name, bytes)` pairs for [`par2_index`] out of the two vectors
/// [`field_shape`] returns.
fn named<'a>(names: &'a [String], truth: &'a [Vec<u8>]) -> Vec<(&'a str, &'a [u8])> {
    names
        .iter()
        .zip(truth)
        .map(|(n, d)| (n.as_str(), d.as_slice()))
        .collect()
}

/// M4-65 (30 Aug 2026): the content sniff is the ONLY way to find an
/// obfuscated post's recovery volumes - they carry a hash name and no
/// `.par2` extension - and it used to demand the magic at byte 0
/// exactly. Any prefix at all defeated it: a 3-byte UTF-8 BOM from a
/// producer that touched the file as text was enough. The volume was
/// never a packet file, the inner set never activated, and the payload
/// stayed hashed with its parity sitting unread beside it.
///
/// Both disk sniff sites, because they are hand-copied siblings of each
/// other - the directory walk `sniffed_packet_files` uses, and the
/// repair catalog's incremental `relist`, which is the one whose
/// `scan_file` does the whole-file read. They share
/// `par2::head_is_packet_file` now; this is what says so.
///
/// The CONTROL is the far side of the window: a prefix longer than
/// [`par2::SNIFF_WINDOW`] is still not sniffed, because the sniff
/// decides whether to read a file WHOLE and how far it looks is how much
/// attacker-chosen input one directory entry becomes.
#[test]
fn a_short_prefix_in_front_of_the_magic_does_not_hide_a_volume() {
    let dir = tmpdir("sniff-prefix");
    let a = payload(200, 3);
    let files: &[(&str, &[u8])] = &[("a.bin", &a)];
    let vol = par2_volume(SET, BS, files, &[0]);

    let with_prefix = |n: usize| -> Vec<u8> {
        let mut v = vec![0xEFu8; n];
        v.extend_from_slice(&vol);
        v
    };
    // A real UTF-8 BOM, and the exact window edge either side of it.
    std::fs::write(dir.join("bom"), {
        let mut v = vec![0xEF, 0xBB, 0xBF];
        v.extend_from_slice(&vol);
        v
    })
    .unwrap();
    std::fs::write(dir.join("edge"), with_prefix(par2::SNIFF_WINDOW)).unwrap();
    std::fs::write(dir.join("past"), with_prefix(par2::SNIFF_WINDOW + 1)).unwrap();

    let (collected, sniffed) = collect_packet_files_bounded(&dir, u64::MAX).expect("walk");
    let names: Vec<String> = collected
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert!(
        names.contains(&"bom".to_string()) && names.contains(&"edge".to_string()),
        "a volume behind a short prefix is still a volume: {names:?}"
    );
    assert!(
        !names.contains(&"past".to_string()),
        "past the window the sniff must not commit to a whole-file read: {names:?}"
    );
    assert_eq!(sniffed.len(), 2, "both are sniffed, neither is named");

    // The catalog carries its own copy of the walk - the one whose
    // scan_file does the whole-file read - so it is pinned separately.
    let cat =
        PacketCatalog::build_lazy_bounded(&dir, u64::MAX, PacketScope::Flat).expect("catalog");
    let seen: Vec<String> = cat
        .packet_paths()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert!(
        seen.contains(&"bom".to_string()) && seen.contains(&"edge".to_string()),
        "the catalog sniff must not have drifted from the walk: {seen:?}"
    );
    assert!(!seen.contains(&"past".to_string()), "{seen:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Wave-4 row M4-53's shape test and the interior-hole follow-on: a
/// child module so they reach the helpers above while this file stays
/// inside its size-gate ceiling.
mod volshape_tests;

/// M4-38, the catalog reader. A descriptor that BINDS its file id
/// outranks one that merely carries a copy, and `par2.rs`'s own
/// `a_forged_file_id_never_beats_the_descriptor_that_binds_it` drives
/// that rule in the parser (`Claim::offer_desc`). This drives the OTHER
/// reader: the directory catalog's `claim_desc_or_contradict`, which
/// feeds descriptors packet by packet in scan order and used to keep
/// whichever it saw first - and which, once W4-10 landed, would empty
/// the claim and lose the honest member instead.
///
/// The forgery is planted in `aa-evil.par2`, ahead of the index in a
/// sorted listing, so the pre-fix answer really is the wrong one rather
/// than the right one by luck.
#[test]
fn a_forged_file_id_does_not_take_another_files_main_slot() {
    let dir = tmpdir("catalog-forged-fid");
    let set = [0x51u8; 16];
    let data = payload(200, 77);
    let name = "real.bin";
    std::fs::write(dir.join(name), &data).unwrap();

    // The honest descriptor, with the spec's id: MD5 of its own 16k
    // hash, length and name.
    let head = &data[..data.len().min(16384)];
    let mut idsrc: Vec<u8> = <[u8; 16]>::from(Md5::digest(head)).to_vec();
    idsrc.extend_from_slice(&(data.len() as u64).to_le_bytes());
    idsrc.extend_from_slice(name.as_bytes());
    let fid: [u8; 16] = Md5::digest(&idsrc).into();

    let desc = |n: &str, bytes: &[u8]| {
        let mut b = fid.to_vec();
        b.extend_from_slice(&<[u8; 16]>::from(Md5::digest(bytes)));
        b.extend_from_slice(&<[u8; 16]>::from(Md5::digest(
            &bytes[..bytes.len().min(16384)],
        )));
        b.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        let mut nb = n.as_bytes().to_vec();
        nb.resize(nb.len().next_multiple_of(4), 0);
        b.extend_from_slice(&nb);
        b
    };

    let mut main = (BS as u64).to_le_bytes().to_vec();
    main.extend_from_slice(&1u32.to_le_bytes());
    main.extend_from_slice(&fid);
    let mut index = pkt(set, par2::TYPE_MAIN, &main);
    index.extend(pkt(set, par2::TYPE_FILEDESC, &desc(name, &data)));
    std::fs::write(dir.join("set.par2"), &index).unwrap();

    let evil = vec![0xABu8; 64];
    std::fs::write(
        dir.join("aa-evil.par2"),
        pkt(set, par2::TYPE_FILEDESC, &desc("evil.bin", &evil)),
    )
    .unwrap();

    // `covered_names` is deliberately NOT the probe: it walks every
    // FileDesc packet in the directory, so both names are things this
    // corpus spoke for and both come back. The Main slot is what the
    // forgery was after, and `repair_present_sets` is what resolves it.
    let out = repair_present_sets(&dir).expect("sets walk");
    assert_eq!(out.len(), 1, "one set");
    assert!(
        matches!(out[0].status, Ok(RepairStatus::NoDamage)),
        "the set should have verified `real.bin` on disk, got {:?}",
        out[0].status
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------
// Wave-4 matrix read, FOURTH extreme pass: rows M4-56 and M4-62. Both
// were PREDICTIONS and both were measured on the 30 Aug 2026 baseline
// before an assertion was written; both came back RED and land with
// their fixes. See `slice_fits_block` and `adopt::proven_spent`.
// ---------------------------------------------------------------------

/// [`par2_volume`] whose RecvSlic bodies carry `pad` EXTRA bytes past
/// the block, or `-pad` fewer. The packet MD5 is resealed either way,
/// so every packet here is intact - the length is the only thing wrong
/// with it, which is the whole point of the row.
fn par2_volume_sized(
    set_id: [u8; 16],
    bs: usize,
    files: &[(&str, &[u8])],
    exps: &[u32],
    delta: isize,
) -> Vec<u8> {
    let slices = global_slices(files, bs);
    let mut out = Vec::new();
    for &e in exps {
        let mut body = e.to_le_bytes().to_vec();
        body.extend_from_slice(&generate_recovery(&slices, bs, e));
        let want = (body.len() as isize + delta) as usize;
        body.resize(want, 0);
        out.extend(pkt(set_id, par2::TYPE_RECVSLIC, &body));
    }
    out
}

/// One file, one corrupt slice, four recovery slices - the
/// [`damage_and_a_missing_file_rebuild_from_recovery_slices`] shape
/// reduced to a single missing block so the arithmetic in an
/// Unrepairable verdict is readable.
fn one_bad_block_dir(tag: &str, a: &[u8]) -> PathBuf {
    let dir = tmpdir(tag);
    let mut damaged = a.to_vec();
    for x in &mut damaged[64..128] {
        *x ^= 0x5a;
    }
    std::fs::write(dir.join("a.bin"), &damaged).unwrap();
    std::fs::write(dir.join("set.par2"), par2_index(SET, BS, &[("a.bin", a)])).unwrap();
    dir
}

/// M4-56 - a RecvSlic whose payload is not exactly `block_size` was
/// dropped by both selection sites, silently. The row predicted
/// "Unrepairable at r that should have covered"; MEASURED RED on the
/// 30 Aug 2026 baseline, and the measurement is the shape below: four
/// intact recovery packets for ONE missing block reported
/// `Unrepairable { needed: 1, have: 0 }`.
///
/// The fix accepts an over-long packet and cuts it to the block on
/// load. Its three arms are the rule: the padded volume repairs, it
/// repairs to the SAME bytes the unpadded control does (so the cut is
/// taken from the right end), and the padding is the only difference
/// between them.
#[test]
fn a_recovery_slice_longer_than_the_block_still_serves_it() {
    let a = payload(200, 3);
    let files: &[(&str, &[u8])] = &[("a.bin", &a)];
    let padded = one_bad_block_dir("m456pad", &a);
    std::fs::write(
        padded.join("set.vol0+4.par2"),
        par2_volume_sized(SET, BS, files, &[0, 1, 2, 3], 4),
    )
    .unwrap();
    let report = match repair_dir(&padded).expect("a padded volume is not an error") {
        RepairStatus::Repaired(r) => r,
        other => panic!(
            "four intact recovery packets for one missing block, refused for \
             carrying four bytes of padding: {other:?}"
        ),
    };
    assert_eq!(report.blocks_rebuilt, 1);
    assert_eq!(report.blocks_adopted, 0, "this is recovery, not adoption");
    assert_eq!(
        std::fs::read(padded.join("a.bin")).unwrap(),
        a,
        "the slice was cut from the wrong end of the packet"
    );
    // The control: the identical fixture with conforming volumes. It
    // must reach the same verdict, or the row's fixture is measuring
    // something other than the length predicate.
    let plain = one_bad_block_dir("m456ctl", &a);
    std::fs::write(
        plain.join("set.vol0+4.par2"),
        par2_volume(SET, BS, files, &[0, 1, 2, 3]),
    )
    .unwrap();
    match repair_dir(&plain).expect("the control repairs") {
        RepairStatus::Repaired(r) => assert_eq!(r.blocks_rebuilt, 1),
        other => panic!("the unpadded control did not repair: {other:?}"),
    }
    assert_eq!(std::fs::read(plain.join("a.bin")).unwrap(), a);
    let _ = std::fs::remove_dir_all(&padded);
    let _ = std::fs::remove_dir_all(&plain);
}

/// The other half of M4-56's rule, and the half that must NOT be
/// "fixed" the same way. A packet SHORTER than the block cannot be
/// zero-extended into one: that feeds bytes nobody has into the solve,
/// which is M4-40's defect on the input side and destructive there. So
/// it is refused - and the verdict is the honest arithmetic rather than
/// a rebuild that has to be rolled back by the final MD5 check.
///
/// The file must come out untouched, which is what separates "refused"
/// from "used and then reverted".
#[test]
fn a_recovery_slice_shorter_than_the_block_is_refused_not_zero_extended() {
    let a = payload(200, 3);
    let files: &[(&str, &[u8])] = &[("a.bin", &a)];
    let dir = one_bad_block_dir("m456short", &a);
    let mut damaged = a.clone();
    for x in &mut damaged[64..128] {
        *x ^= 0x5a;
    }
    std::fs::write(
        dir.join("set.vol0+4.par2"),
        par2_volume_sized(SET, BS, files, &[0, 1, 2, 3], -4),
    )
    .unwrap();
    match repair_dir(&dir).expect("a short volume is a verdict, not an error") {
        RepairStatus::Unrepairable { needed, have, .. } => {
            assert_eq!(
                (needed, have),
                (1, 0),
                "a short packet must count as no parity at all"
            );
        }
        other => panic!("a recovery packet too short to carry a block was used anyway: {other:?}"),
    }
    assert_eq!(
        std::fs::read(dir.join("a.bin")).unwrap(),
        damaged,
        "a refused set must not touch the file"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// M4-62 - a real file whose entire contents are a target's PADDED
/// last-block window. The row predicted the block "claimed from junk;
/// spend/delete; or a green verify of zeros".
///
/// MEASURED on the 30 Aug 2026 baseline and the prediction splits in
/// two. The ADOPTION is correct and stays: every byte of that window
/// really is on disk in the candidate, `a.bin` comes back byte-exact at
/// its full length, and refusing it would be a strictly worse engine.
/// The SPEND was red - `consumed_sources: ["junkZq62.bin"]` for a
/// 64-byte file of which 8 bytes were ever wanted, the other 56 being
/// the target's zero padding, which is not in the target at all. That
/// is M4-40's harm on the proof side, and `sweep_spent_sources` unlinks
/// what it is handed.
///
/// Both halves are asserted here, because "never adopt a padded window"
/// would pass the row and lose a legitimate donor.
#[test]
fn a_padded_last_block_donor_serves_its_bytes_and_is_not_spent() {
    let dir = tmpdir("m462");
    // 200 bytes at BS=64: slices 0..2 full, slice 3 is 8 real bytes
    // followed by 56 of pad.
    let a = payload(200, 61);
    let files: &[(&str, &[u8])] = &[("a.bin", &a)];
    // TRUNCATED, so the last block is genuinely absent from disk. A
    // damaged one would not do: a hole reads as zeros and an all-zero
    // block verifies PRESENT off the target's own file, so no candidate
    // is ever consulted (M4-40 records the same trap).
    std::fs::write(dir.join("a.bin"), &a[..192]).unwrap();
    std::fs::write(dir.join("set.par2"), par2_index(SET, BS, files)).unwrap();
    let mut decoy = a[192..].to_vec();
    decoy.resize(BS, 0);
    std::fs::write(dir.join("junkZq62.bin"), &decoy).unwrap();
    let report = match repair_dir(&dir).expect("adoption repairs without recovery") {
        RepairStatus::Repaired(r) => r,
        other => panic!("expected Repaired, got {other:?}"),
    };
    assert_eq!(report.blocks_adopted, 1);
    assert_eq!(report.adopted_from, ["junkZq62.bin"]);
    assert_eq!(
        std::fs::read(dir.join("a.bin")).unwrap(),
        a,
        "the target must come back whole, at its full length"
    );
    assert!(
        report.consumed_sources.is_empty(),
        "a donor whose window ran into the target's PADDING was reported \
         spent - {} of its {BS} bytes are absent from the target and \
         sweep_spent_sources unlinks what it is handed: {:?}",
        BS - 8,
        report.consumed_sources
    );
    assert!(dir.join("junkZq62.bin").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// The ordinary obfuscated Usenet post: every member complete, every
/// name a hash. par2cmdline RENAMES such a file; this engine rebuilt the
/// member from that same file's adopted blocks and left the donor on
/// disk (claim `sab-whole-match-rename-not-rewrite`, 17 Sep 2026).
///
/// Measured against `~/parshoot3/bin/par2cmdline130` on a three-member
/// 300,000-byte fixture with one whole match and one damaged member: the
/// reference printed "Wrote 300000 bytes to disk" and left one name,
/// this engine printed 600000 and left BOTH. The repair was correct
/// either way - this is about the ACTION - and the three costs are the
/// write I/O, a peak disk of 2x the payload where the reference needs
/// 1x, and the leftover, which SABnzbd does not delete because
/// `is a match for` maps to a rename in its bookkeeping.
///
/// `b.bin` is here so the fixture has a member that genuinely must be
/// WRITTEN beside the one that must not: its bytes are split across two
/// donors, so no single candidate is it whole and the old path is the
/// only one available. Without it the test would pass on an engine that
/// had simply stopped repairing.
#[test]
fn a_whole_file_match_is_renamed_and_not_rewritten() {
    let dir = tmpdir("wholerename");
    let a = payload(BS * 3, 71);
    let b = payload(BS * 3, 72);
    let files: &[(&str, &[u8])] = &[("a.bin", &a), ("b.bin", &b)];
    std::fs::write(dir.join("set.par2"), par2_index(SET, BS, files)).unwrap();
    // Neither member is on disk under its own name - the obfuscated
    // post's whole shape.
    std::fs::write(dir.join("9f8a7b6c5d4e3f2a1b0c"), &a).unwrap();
    std::fs::write(dir.join("deadbeefcafe1234"), &b[..BS * 2]).unwrap();
    std::fs::write(dir.join("cafef00dbaadf00d"), &b[BS * 2..]).unwrap();
    let report = match repair_dir(&dir).expect("adoption repairs without recovery") {
        RepairStatus::Repaired(r) => r,
        other => panic!("expected Repaired, got {other:?}"),
    };
    assert_eq!(
        report.files_renamed,
        ["a.bin"],
        "the whole-file match is the only one a rename can land, and the \
         caller's 'Wrote N bytes' line is this list subtracted from the \
         damaged set: {report:?}"
    );
    assert!(
        !dir.join("9f8a7b6c5d4e3f2a1b0c").exists(),
        "the donor was MOVED onto the target's name, so a second copy of \
         the payload must not be left in the job folder"
    );
    assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), a);
    assert_eq!(
        std::fs::read(dir.join("b.bin")).unwrap(),
        b,
        "the member no single candidate carries whole must still be \
         rebuilt and written"
    );
    assert!(
        !report
            .consumed_sources
            .iter()
            .any(|p| p.ends_with("9f8a7b6c5d4e3f2a1b0c")),
        "a renamed donor is not a consumed source - its path no longer \
         exists, and a caller that deleted it would be unlinking a file \
         this repair already moved: {:?}",
        report.consumed_sources
    );
    assert!(dir.join("deadbeefcafe1234").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// THE SHAPE THE TWO ROWS ABOVE DO NOT REACH: a whole-file match
/// landing while the FOLD has run, so the engine is holding an open
/// read handle on the donor it is about to move.
///
/// Adopted blocks are fed into the syndrome as present data, not merely
/// written, so `adopt::CandReader` opens every donor this repair
/// adopted from - including a whole-file match's, whose target is
/// written by nobody. That feed is gated on `blocks_rebuilt > 0`, and
/// the two rows above satisfy every missing block by adoption with NO
/// recovery data at all, so the fold is skipped there and the donor is
/// never opened. This fixture gives `b.bin` real damage and real
/// recovery slices, so the fold runs, `CandReader` caches the handle on
/// `9f8a...`, and the rename below happens with that handle live.
///
/// It passed on macOS before `CandReader::close_all` existed, because
/// POSIX renames an open file without complaint - which is exactly why
/// this row was missing and why the gap was invisible here. Windows
/// permits it only through Rust's FILE_SHARE_DELETE default, and a
/// scanner handle taken without that share mode fails the rename with
/// os error 5 or 32, intermittently. Found by reading rather than by a
/// red, 17 Sep 2026, claim `sab-whole-match-rename-not-rewrite`.
#[test]
fn a_whole_file_match_is_renamed_while_the_fold_holds_its_donor_open() {
    let dir = tmpdir("wholerenamefold");
    let a = payload(BS * 3, 81);
    let b = payload(BS * 3, 82);
    let files: &[(&str, &[u8])] = &[("a.bin", &a), ("b.bin", &b)];
    std::fs::write(dir.join("set.par2"), par2_index(SET, BS, files)).unwrap();
    // a.bin: absent under its own name, whole under a hash name.
    std::fs::write(dir.join("9f8a7b6c5d4e3f2a1b0c"), &a).unwrap();
    // b.bin: on disk and damaged in its first two blocks, with two
    // recovery slices to rebuild them. This is what puts
    // `blocks_rebuilt` above zero and makes the fold run.
    let mut damaged = b.clone();
    for x in &mut damaged[..BS * 2] {
        *x ^= 0x5a;
    }
    std::fs::write(dir.join("b.bin"), &damaged).unwrap();
    std::fs::write(
        dir.join("set.vol0+2.par2"),
        par2_volume(SET, BS, files, &[0, 1]),
    )
    .unwrap();

    let report = match repair_dir(&dir).expect("the set repairs") {
        RepairStatus::Repaired(r) => r,
        other => panic!("expected Repaired, got {other:?}"),
    };
    assert!(
        report.blocks_rebuilt > 0,
        "the fixture must actually REBUILD something, or the fold never \
         runs and this row silently becomes a copy of the one above: \
         {report:?}"
    );
    assert_eq!(report.files_renamed, ["a.bin"]);
    assert!(
        !dir.join("9f8a7b6c5d4e3f2a1b0c").exists(),
        "the donor must be moved even though the fold read it"
    );
    assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), a);
    assert_eq!(std::fs::read(dir.join("b.bin")).unwrap(), b);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The rename's `!t.exists` guard, which is the one that decides whether
/// this is a safe optimisation or a data-loss bug.
///
/// Something already occupies the target's name - here a same-length
/// file whose every block is wrong, which is exactly the shape that
/// reaches the adoption scan as an UNIDENTIFIED target. Rebuilding
/// through the temp+rename path keeps that file until the new one is
/// proven and only then replaces it atomically; a rename of the donor
/// over it would destroy it first and prove nothing. The write is worth
/// paying for, so the old path stands and the donor survives.
#[test]
fn a_whole_file_match_does_not_rename_over_an_occupied_target() {
    let dir = tmpdir("wholerenameoccupied");
    let a = payload(BS * 3, 71);
    let files: &[(&str, &[u8])] = &[("a.bin", &a)];
    std::fs::write(dir.join("set.par2"), par2_index(SET, BS, files)).unwrap();
    std::fs::write(dir.join("a.bin"), payload(BS * 3, 99)).unwrap();
    std::fs::write(dir.join("9f8a7b6c5d4e3f2a1b0c"), &a).unwrap();
    let report = match repair_dir(&dir).expect("adoption repairs without recovery") {
        RepairStatus::Repaired(r) => r,
        other => panic!("expected Repaired, got {other:?}"),
    };
    assert!(
        report.files_renamed.is_empty(),
        "a target with a file already at its name is rebuilt, never \
         renamed over: {report:?}"
    );
    assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), a);
    assert!(
        dir.join("9f8a7b6c5d4e3f2a1b0c").exists(),
        "the donor is not moved on this arm, so it is still the caller's \
         to sweep through `consumed_sources`"
    );
    assert_eq!(report.consumed_sources.len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

/// M4-62's control, and the reason the bound is a `min` rather than a
/// ban on spending a block-sized donor. A candidate that is exactly one
/// FULL interior block of the target has every one of its bytes in the
/// target, so merged coverage really is a proof about all of them and
/// the fully-donated arm must still fire. A bound that turned that off
/// would pass the row above and quietly restore the pre-F9 clutter this
/// arm exists to sweep.
#[test]
fn a_full_block_donor_is_still_proven_spent() {
    let dir = tmpdir("m462ctl");
    // A length that is a WHOLE number of blocks, so no slice of this
    // target is padded and every byte of the candidate below is one the
    // target genuinely carries. Writing the control any other way tests
    // the bound rather than the arm - the first cut of it gave the
    // candidate a padded tail of its own and correctly went unspent.
    let a = payload(BS * 4, 61);
    let files: &[(&str, &[u8])] = &[("a.bin", &a)];
    std::fs::write(dir.join("a.bin"), &a[..BS * 2]).unwrap();
    std::fs::write(dir.join("set.par2"), par2_index(SET, BS, files)).unwrap();
    // The split-post shape the fully-donated arm exists for: the back
    // half of the payload under a name no set speaks for.
    std::fs::write(dir.join("junkZq62full.bin"), &a[BS * 2..]).unwrap();
    let report = match repair_dir(&dir).expect("adoption repairs without recovery") {
        RepairStatus::Repaired(r) => r,
        other => panic!("expected Repaired, got {other:?}"),
    };
    assert_eq!(report.blocks_adopted, 2);
    assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), a);
    assert_eq!(
        report.consumed_sources.len(),
        1,
        "a candidate every byte of which the target now carries must \
         still be reported spent: {:?}",
        report.consumed_sources
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Wave-4 row M4-83 (31 Aug 2026): the content sniff's SIZE band in
/// [`collect_packet_files_bounded`], both ends of it.
///
/// The row predicted a FAIL - "a 48-byte hash-named index (hostile
/// truncated Main, or a tiny Creator-only file some tools emit) is
/// invisible" - and it is invisible, measured below. What the row did
/// not have is why that costs nothing: 64 IS [`par2::HEADER_LEN`], the
/// size of a packet header on its own, so a file one byte short of the
/// floor cannot carry a whole packet under any reading and collecting
/// it would add a file with nothing in it. Both halves are asserted
/// together on purpose - the floor and the parse - because the floor is
/// only defensible while the parse agrees with it, and a lane that
/// moves either number should have to look at the other.
///
/// So this is a PASS PIN and not a fix, and the row's own asymmetry
/// ("named `x.par2` of the same bytes still loads") stays exactly as it
/// is: a `.par2` under the floor loads and parses to nothing, which is
/// the same nothing, reached by a shorter route.
///
/// The other end is the row's second half, kept in a unit as it asked:
/// the ceiling is exercised through the `_bounded` entry with a small
/// `max_bytes` rather than by writing a gigabyte. Both arms of the
/// band are checked - extension AND sniff - because they are two
/// separate `if` limbs and a ceiling that lapsed on one of them would
/// still read as bounded from the other.
#[test]
fn the_sniff_size_band_is_the_packet_header_at_one_end_and_the_ceiling_at_the_other() {
    let dir = tmpdir("sniffband");
    // One byte short of a packet header, opening with the magic.
    let mut short = par2::MAGIC.to_vec();
    short.extend_from_slice(&[0u8; 55]);
    assert_eq!(short.len(), 63);
    std::fs::write(dir.join("Bq3fJm77ZsK"), &short).unwrap();
    let (files, sniffed) = collect_packet_files_bounded(&dir, MAX_PACKET_FILE_BYTES).unwrap();
    assert!(files.is_empty() && sniffed.is_empty(), "under the floor");
    // And nothing was lost by declining it: those bytes are not a
    // packet, whatever collected them.
    assert!(
        par2::Par2Set::set_id_of(&short).is_none(),
        "63 bytes cannot frame a packet, so the floor gives up nothing"
    );

    // A whole header with a self-consistent length IS collected.
    let mut exact = par2::MAGIC.to_vec();
    exact.extend_from_slice(&64u64.to_le_bytes());
    exact.extend_from_slice(&[0u8; 48]);
    assert_eq!(exact.len(), 64);
    std::fs::write(dir.join("Gx7tPz4Qe"), &exact).unwrap();
    let (files, sniffed) = collect_packet_files_bounded(&dir, MAX_PACKET_FILE_BYTES).unwrap();
    assert_eq!(files.len(), 1, "the floor is inclusive");
    assert_eq!(sniffed.len(), 1, "and it was found by content");

    // The ceiling, both limbs. 64 bytes is now over `max_bytes`.
    std::fs::write(dir.join("Nn5vQw2r.par2"), &exact).unwrap();
    let (files, sniffed) = collect_packet_files_bounded(&dir, 63).unwrap();
    assert!(
        files.is_empty() && sniffed.is_empty(),
        "past the ceiling nothing is taken, by extension or by content, got {files:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(test)]
mod slice_len_tests;

#[cfg(test)]
mod volshape_prefix_tests;

// The racing pin for the donation commit, in a child of this module
// rather than inline: unit_tests.rs sits 36 lines under the flat
// size-gate ceiling, and the child reaches the fixtures above through
// `use super::*` with no re-export.
#[path = "donate_claim_tests.rs"]
mod donate_claim_tests;

/// Wave-4 row X6-02: the adoption scan under a tree-named set - a child
/// module for the same two reasons as `padded_windows` above.
#[cfg(test)]
mod tree_adopt;

/// `SurveyObserver::adoption_exclusions`, which had no test anywhere
/// until a Sep 2026 repair-timing round went looking for a double read
/// in the adoption scan and found the gate already sound.
#[cfg(test)]
mod adopt_exclusions;

/// Parfast sweep A23 / A24: staging temps on the error exits that used
/// to leak them - a child module for `padded_windows`' two reasons.
#[cfg(test)]
mod temp_cleanup;

/// Parfast sweep: a recovery exponent and its alias modulo 65,535 are
/// one row - `par2::recovery_row`. A child module for the same reasons.
#[cfg(test)]
mod exponent_rows;

/// Parfast sweep: a second name for a target's own file object (an NFD
/// spelling, a hard link) is never its adoption donor. Same reasons.
#[cfg(test)]
mod target_alias;

/// The 9 Nov 2026 Fable sweep's PAR2 engine residue, one test per
/// confirmed lead. A child module for the same reasons.
#[cfg(test)]
mod sweep_residue_10nov;

/// Mapping a packet file parses it EXACTLY as reading it does.
///
/// `Catalog::scan_file` reads a volume whole up to `SLURP_MAX_BYTES` and
/// maps anything larger, because the old behaviour - refusing the file
/// outright past a 1 GiB ceiling - discarded the largest volume of any
/// set with ~2 GiB of parity and then failed the repair for want of it.
/// The parser is untouched by that change; only where the bytes live
/// moves. This is the test that says so, and it is the half that would
/// break silently: a mapping that parsed differently would corrupt the
/// catalog rather than fail loudly.
#[test]
fn a_mapped_packet_file_parses_identically_to_a_read_one() {
    let dir = tmpdir("mapscan");
    let big = payload(4096, 77);
    let files: &[(&str, &[u8])] = &[("m.bin", &big)];
    let mut bytes = par2_index(SET, 512, files);
    // A few recovery packets, so the locator arithmetic (body_offset)
    // is exercised and not just the critical packets.
    for e in 0..6u32 {
        let mut body = e.to_le_bytes().to_vec();
        body.extend_from_slice(&payload(512, e as u64));
        bytes.extend(pkt(SET, par2::TYPE_RECVSLIC, &body));
    }
    let path = dir.join("mapped.par2");
    std::fs::write(&path, &bytes).unwrap();

    let collect = |input: &[u8]| {
        let mut out: Vec<([u8; 16], [u8; 16], usize, usize)> = Vec::new();
        par2::scan_packets(input, |p| {
            out.push((p.md5, p.ptype, p.body_offset, p.body.len()));
        });
        out
    };
    let read = collect(&std::fs::read(&path).unwrap());
    let len = std::fs::metadata(&path).unwrap().len();
    let map = crate::par2gen::MappedMember::open(&path, len)
        .expect("mapping a file we just wrote")
        .expect("non-empty");
    let mapped = collect(map.bytes());

    assert!(!read.is_empty(), "the fixture must contain packets at all");
    assert_eq!(
        mapped, read,
        "a mapped scan must see exactly what a read scan sees"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The packet-file ceiling must stay clear of a REAL volume's size.
///
/// It was 1 GiB, on the reasoning that "a real recovery volume is orders
/// of magnitude under this". PAR2 volumes double, so the largest holds
/// ~45% of the parity: our own creator wrote a 1,073,750,244-byte volume
/// - 8,420 over - which was skipped, taking 36% of the parity with it,
/// and the repair then reported Unrepairable on a set turbo completes.
/// A ceiling that a 2.5 GB payload at 110% redundancy can reach is not a
/// sanity bound.
#[test]
fn the_packet_file_ceiling_clears_a_real_recovery_volume() {
    const ONE_GIB: u64 = 1 << 30;
    assert!(
        super::MAX_PACKET_FILE_BYTES > 4 * ONE_GIB,
        "a set with ~2 GiB of parity has a volume over 1 GiB; the ceiling \
         must not be reachable by ordinary redundancy (is {})",
        super::MAX_PACKET_FILE_BYTES
    );
}

/// `-T`'s arithmetic, without touching the process-wide global that
/// carries it (see `verify::file_lanes` for why this is a pure
/// function): unset derives the machine, a published width pins the
/// file axis, and both are clamped to the work so a wide `-T` over a
/// short set does not buy idle workers.
///
/// The clamp is what keeps `-T` from re-scaling `-t`: `verify_all_targets`
/// spends the `cpu_workers` budget as `cores * inner`, so pinning
/// `cores` here widens each lane instead of changing the total.
#[test]
fn file_lanes_pins_the_file_axis_and_clamps_to_the_work() {
    use super::verify::file_lanes;
    // Unset is the pre-`-T` derivation, unchanged: the machine, clamped
    // to the member count.
    assert_eq!(file_lanes(None, 32, 24), 24);
    assert_eq!(file_lanes(None, 8, 24), 8);
    // A published width wins over the machine in BOTH directions - `-T1`
    // on a 32-core box is the gentle run the switch promises, and a
    // `-T24` under a narrow `-t` is still 24 files in flight.
    assert_eq!(file_lanes(Some(1), 32, 24), 1);
    assert_eq!(file_lanes(Some(24), 4, 24), 24);
    // Clamped to the work, not to the machine: 24 lanes over 3 targets
    // is 3.
    assert_eq!(file_lanes(Some(24), 32, 3), 3);
    // Never zero. An empty set never reaches here (`verify_all_targets`
    // returns early), but a zero here would be a pool that spawns
    // nothing and a queue nobody drains.
    assert_eq!(file_lanes(Some(4), 32, 0), 1);
    assert_eq!(file_lanes(None, 32, 0), 1);
}

/// THE CONTROLLED DOOR ON THE `repair_present_sets` FAMILY, and the one
/// property that makes it different from the other family's door: the
/// control is asked for ONCE PER SET.
///
/// This family repairs every present set in a directory, and the loop
/// is the engine's - so a caller cannot bracket each set itself the way
/// `get::latesets` brackets its own with a `RepairProgress::enter()`
/// guard. The supplier IS that bracket, and it is only worth anything
/// if it fires at each set's start rather than once for the directory.
/// Pinned here with two damaged sets and a counter.
#[test]
fn the_present_sets_door_asks_for_a_control_once_per_set() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    let dir = tmpdir("present-sets-controlled");
    let mut names = Vec::new();
    for s in 0..2u8 {
        let data = payload(200, 60 + s as u64);
        let name = format!("c{s}.bin");
        let files: &[(&str, &[u8])] = &[(&name, &data)];
        let mut damaged = data.clone();
        damaged[70] ^= 0x5a;
        std::fs::write(dir.join(&name), &damaged).unwrap();
        std::fs::write(
            dir.join(format!("c{s}.par2")),
            par2_index([60 + s; 16], BS, files),
        )
        .unwrap();
        std::fs::write(
            dir.join(format!("c{s}.vol0+2.par2")),
            par2_volume([60 + s; 16], BS, files, &[0, 1]),
        )
        .unwrap();
        names.push((name, data));
    }

    let asked = AtomicUsize::new(0);
    let seen: Arc<Mutex<Vec<RepairPhase>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = {
        let seen = seen.clone();
        Arc::new(move |phase: RepairPhase, _d: u64, _t: u64| {
            let mut s = seen.lock().unwrap_or_else(|p| p.into_inner());
            if s.last() != Some(&phase) {
                s.push(phase);
            }
        })
    };
    let supply = || {
        asked.fetch_add(1, Ordering::Relaxed);
        RepairControl::new(Some(sink.clone()), Some(PauseGate::new()))
    };

    let results = repair_present_sets_controlled_as(&dir, RetentionCaller::default(), &supply)
        .expect("sets walk");
    assert_eq!(results.len(), 2, "both sets qualify by name");
    for r in &results {
        assert!(
            matches!(r.status, Ok(RepairStatus::Repaired(_))),
            "set repaired: {:?}",
            r.status
        );
    }
    assert_eq!(
        asked.load(Ordering::Relaxed),
        2,
        "the supplier must fire once per set - one control for the whole directory is what \
         leaves a monotone bar reading 100% through every set after the first"
    );
    let phases = seen.lock().unwrap_or_else(|p| p.into_inner()).clone();
    assert!(
        phases.contains(&RepairPhase::Verify) && phases.contains(&RepairPhase::Write),
        "a repair that patched bytes reports at least its verify and its write: {phases:?}"
    );
    for (name, data) in &names {
        assert_eq!(
            &std::fs::read(dir.join(name)).unwrap(),
            data,
            "{name} healed"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A CANCELLED WALK STOPS ON THE SET IT WAS CANCELLED IN, rather than
/// answering `Cancelled` about every set after it.
///
/// The gate is sticky, so without the break each remaining set would
/// come straight back cancelled and the caller would log a run of
/// verdicts that reads like N unreadable sets over a directory where
/// the user simply pressed Cancel. The untouched payloads are asserted
/// too: a cancelled pass must leave the sets it never reached alone.
#[test]
fn a_cancelled_present_sets_walk_stops_on_the_set_it_was_cancelled_in() {
    let dir = tmpdir("present-sets-cancelled");
    let mut damaged_bytes = Vec::new();
    for s in 0..3u8 {
        let data = payload(200, 70 + s as u64);
        let name = format!("x{s}.bin");
        let files: &[(&str, &[u8])] = &[(&name, &data)];
        let mut damaged = data.clone();
        damaged[70] ^= 0x5a;
        std::fs::write(dir.join(&name), &damaged).unwrap();
        std::fs::write(
            dir.join(format!("x{s}.par2")),
            par2_index([70 + s; 16], BS, files),
        )
        .unwrap();
        std::fs::write(
            dir.join(format!("x{s}.vol0+2.par2")),
            par2_volume([70 + s; 16], BS, files, &[0, 1]),
        )
        .unwrap();
        damaged_bytes.push((name, damaged));
    }

    use std::sync::Arc;

    let gate = PauseGate::new();
    gate.cancel();
    let control = RepairControl::new(
        Some(Arc::new(|_: RepairPhase, _: u64, _: u64| {})),
        Some(gate),
    );
    let supply = || control.clone();
    let results = repair_present_sets_controlled_as(&dir, RetentionCaller::default(), &supply)
        .expect("the WALK still succeeds - the cancel is a per-set verdict");
    assert_eq!(
        results.len(),
        1,
        "the walk stops on the cancelled set: {:?}",
        results.iter().map(|r| &r.status).collect::<Vec<_>>()
    );
    assert!(
        matches!(results[0].status, Err(RepairError::Cancelled)),
        "the one outcome is the cancel: {:?}",
        results[0].status
    );
    for (name, damaged) in &damaged_bytes {
        assert_eq!(
            &std::fs::read(dir.join(name)).unwrap(),
            damaged,
            "{name} is untouched - a cancelled walk repairs nothing it never reached, and \
             the set it was cancelled in was stopped in its verify pass"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The per-slab spill flush's rule: the env forces it either way, and
/// otherwise a cgroup limit decides - read only when the env is silent.
#[test]
fn spill_flush_wanted_rule() {
    use super::rebuilt::spill_flush_wanted;
    let unread = || -> Option<u64> { panic!("the cgroup is not read when the env forces") };
    assert!(spill_flush_wanted(Some("1"), unread));
    assert!(!spill_flush_wanted(Some("0"), unread));
    assert!(spill_flush_wanted(None, || Some(512 << 20)));
    assert!(!spill_flush_wanted(None, || None));
    // Anything but `1` / `0` is not an override.
    assert!(spill_flush_wanted(Some("yes"), || Some(512 << 20)));
    assert!(!spill_flush_wanted(Some(""), || None));
}

/// Benchmark end-to-end `repair_dir` on a 128 MiB damaged PAR2 set (~4.7%
/// damage, `fast_check` ON) to measure verify-pass block retention impact.
///
/// Run with:
/// `cargo test --release -p nzbkit-base --lib --features test-support bench_fast_pass1_retain_repair -- --ignored --nocapture`
#[test]
#[ignore = "performance benchmark; run explicitly with --release -- --ignored --nocapture"]
fn bench_fast_pass1_retain_repair() {
    let _serial = crate::par2::FAST_CHECK_TEST_SERIAL
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    use std::io::{Seek, SeekFrom, Write};
    use std::time::Instant;

    struct FastCheckGuard;
    impl Drop for FastCheckGuard {
        fn drop(&mut self) {
            crate::par2::clear_fast_check();
        }
    }

    #[cfg(unix)]
    fn cpu_time_us() -> (u64, u64) {
        let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
        // SAFETY: `usage` is a valid out-pointer for `RUSAGE_SELF`.
        let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) };
        assert_eq!(rc, 0);
        // SAFETY: initialized by `getrusage` on success.
        let u = unsafe { usage.assume_init() };
        let user = u.ru_utime.tv_sec as u64 * 1_000_000 + u.ru_utime.tv_usec as u64;
        let sys = u.ru_stime.tv_sec as u64 * 1_000_000 + u.ru_stime.tv_usec as u64;
        (user, sys)
    }
    #[cfg(not(unix))]
    fn cpu_time_us() -> (u64, u64) {
        (0, 0)
    }

    let census = crate::par2repair::census::testing::record();
    crate::par2::set_fast_check(true);
    let _fast_guard = FastCheckGuard;

    const N_FILES: usize = 8;
    const FILE_BYTES: usize = 16 << 20; // 16 MiB * 8 = 128 MiB
    const BLOCK_SIZE: usize = 256 << 10; // 256 KiB -> 64 blocks/file, 512 total
    const DAMAGED_SLOTS: [usize; 3] = [1, 20, 40]; // 24 damaged blocks (~4.7%)
    const RECOVERY_BLOCKS: usize = 26;
    const WARMUP: usize = 1;
    const REPS: usize = 7;

    let dir = tmpdir("bench-fast-pass1-retain");
    let mut members = Vec::with_capacity(N_FILES);
    for fi in 0..N_FILES {
        let name = format!("vol{fi:02}.bin");
        let path = dir.join(&name);
        let data = payload(FILE_BYTES, 100 + fi as u64);
        std::fs::write(&path, &data).unwrap();
        members.push(crate::par2gen::Member { name, path });
    }
    crate::par2gen::create_into_exact(
        &dir,
        &members,
        "benchset",
        Some(BLOCK_SIZE as u64),
        RECOVERY_BLOCKS,
        crate::par2gen::CreatePlan::ENGINE,
    )
    .expect("par2gen creates benchmark set");

    let set_id = {
        let index = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .find(|p| p.extension().is_some_and(|x| x == "par2"))
            .expect("par2gen wrote an index");
        par2::Par2Set::parse(&[&std::fs::read(index).unwrap()])
            .expect("benchmark set parses")
            .recovery_set_id
    };
    let corrupt_buf = vec![0xA5u8; BLOCK_SIZE];
    let damage_all = || {
        for m in &members {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .open(&m.path)
                .unwrap();
            for &slot in &DAMAGED_SLOTS {
                f.seek(SeekFrom::Start((slot * BLOCK_SIZE) as u64)).unwrap();
                f.write_all(&corrupt_buf).unwrap();
            }
        }
    };

    let run_arm = |label: &str, budget: usize| {
        let _retain = crate::par2repair::retain::force_policy(budget, true);
        let mut wall_ms = Vec::with_capacity(REPS);
        let mut user_ms = Vec::with_capacity(REPS);
        let mut sys_ms = Vec::with_capacity(REPS);
        let mut last_retained_blocks = 0u64;
        let mut last_consumed_blocks = 0u64;
        let mut last_consumed_bytes = 0u64;

        for iter in 0..(WARMUP + REPS) {
            damage_all();
            let (u0, s0) = cpu_time_us();
            let t0 = Instant::now();
            // The ON arm is the known-damage caller (the daemon's native
            // disk repair after its live verifier counted holes); the OFF
            // arm is the same call with a zero budget.
            let control = super::RepairControl::default().with_known_damage(true);
            let status = repair_dir_set_with_donors_controlled_as(
                &dir,
                &set_id,
                &[],
                RetentionCaller::new(CallerSite::Test),
                control,
            )
            .expect("repair succeeds");
            let elapsed = t0.elapsed();
            let (u1, s1) = cpu_time_us();
            match status {
                RepairStatus::Repaired(r) => {
                    assert_eq!(r.blocks_rebuilt, N_FILES * DAMAGED_SLOTS.len());
                }
                other => panic!("expected Repaired, got {other:?}"),
            }
            let disp = census.of_kind("disposition");
            if let Some(ev) = disp.last() {
                last_retained_blocks = ev["retained_blocks"].as_u64().unwrap_or(0);
                last_consumed_blocks = ev["consumed_blocks"].as_u64().unwrap_or(0);
                last_consumed_bytes = ev["consumed_bytes"].as_u64().unwrap_or(0);
            }
            if iter >= WARMUP {
                wall_ms.push(elapsed.as_secs_f64() * 1e3);
                user_ms.push((u1.saturating_sub(u0)) as f64 / 1e3);
                sys_ms.push((s1.saturating_sub(s0)) as f64 / 1e3);
            }
        }

        let stats = |mut v: Vec<f64>| -> (f64, f64, f64) {
            v.sort_by(|a, b| a.total_cmp(b));
            (v[0], v[v.len() / 2], v[v.len() - 1])
        };
        let (w_min, w_med, w_max) = stats(wall_ms);
        let (u_min, u_med, u_max) = stats(user_ms);
        let (s_min, s_med, s_max) = stats(sys_ms);
        let present_blocks =
            (N_FILES * (FILE_BYTES / BLOCK_SIZE)) - (N_FILES * DAMAGED_SLOTS.len());
        println!(
            "bench_fast_pass1_retain_repair [{label}] (128 MiB, 8x16 MiB, 256 KiB bs, 24/512 damaged, fast_check=ON, reps={REPS}):\n\
             \tretained_blocks : {last_retained_blocks} / {present_blocks} present\n\
             \tconsumed_blocks : {last_consumed_blocks} ({:.1} MiB disk re-reads avoided)\n\
             \twall_ms         : min={w_min:.2}  median={w_med:.2}  max={w_max:.2}\n\
             \tuser_cpu_ms     : min={u_min:.2}  median={u_med:.2}  max={u_max:.2}\n\
             \tsys_cpu_ms      : min={s_min:.2}  median={s_med:.2}  max={s_max:.2}",
            last_consumed_bytes as f64 / (1024.0 * 1024.0),
        );
    };

    run_arm("retain=OFF (baseline / re-read)", 0);
    run_arm("retain=ON  (fast_pass1 retain)", 512 << 20);
    let _ = std::fs::remove_dir_all(&dir);
}
