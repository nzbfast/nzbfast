//! The named-set reader of the 18 Nov 2026 Mythos sweep, through the
//! built binary: `Par2Set::parse_for`, which takes only the wanted set's
//! packets and settles the critical ones from the named index first.
//!
//! * M27 (`E-F4`) - a foreign Main packet inside a loaded `.par2`, or two
//!   indexes concatenated into one file, made `v` and `r` exit 4 ("You
//!   must specify a Recovery file.") where par2cmdline 1.3.0 answers 1
//!   and repairs. The reference's answers are recorded per test.
//! * M03's reader half (`F-N2`, decision D2) - a directory holding two
//!   generations of one set id: `v` exited 6 ("No details available for
//!   recoverable file number 1") over an intact file, where par2cmdline,
//!   which takes the FileDesc of the index it loads first, answers "All
//!   files are correct".
//! * M24 (`E-F6`, `C-F8`) - a checksum-valid Main under the right set id
//!   whose body does not hash to it vetoed the real one: exit 4 on `v`
//!   and `r` from a sibling volume, exit 5 "no valid PAR2 Main packet"
//!   on `r` from a file sorting first. par2cmdline repairs both.
//! * M25 (`E-F7`) - two contradicting IFSC packets for one file: `v`
//!   annihilated them and said "not possible" while `r`, which stops
//!   reading `.par2` files once the criticals are decided, took the
//!   index's and repaired.
//!
//! Every fixture is made by parfast's own `c`, and every forged packet
//! carries a VALID packet MD5 (a damaged packet is simply skipped, which
//! is the control each forgery is measured against).

use std::path::{Path, PathBuf};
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

const MAIN: &[u8; 16] = b"PAR 2.0\0Main\0\0\0\0";
const IFSC: &[u8; 16] = b"PAR 2.0\0IFSC\0\0\0\0";
const CREATOR: &[u8; 16] = b"PAR 2.0\0Creator\0";

/// `(start, end, type)` of every packet in a well-formed `.par2`.
fn packets(bytes: &[u8]) -> Vec<(usize, usize, [u8; 16])> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 64 <= bytes.len() {
        assert_eq!(
            &bytes[at..at + 8],
            b"PAR2\0PKT",
            "a parfast-written file is framed"
        );
        let len = u64::from_le_bytes(bytes[at + 8..at + 16].try_into().unwrap()) as usize;
        out.push((at, at + len, bytes[at + 48..at + 64].try_into().unwrap()));
        at += len;
    }
    out
}

/// The first packet of `ptype` in `path`, whole.
fn packet_of(path: &Path, ptype: &[u8; 16]) -> Vec<u8> {
    let bytes = std::fs::read(path).unwrap();
    let (s, e, _) = packets(&bytes)
        .into_iter()
        .find(|(_, _, t)| t == ptype)
        .expect("the packet type is present");
    bytes[s..e].to_vec()
}

/// A packet with a VALID packet MD5 (which covers set id, type and body).
fn seal(set_id: &[u8], ptype: &[u8; 16], body: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(64 + body.len());
    p.extend_from_slice(b"PAR2\0PKT");
    p.extend_from_slice(&((64 + body.len()) as u64).to_le_bytes());
    p.extend_from_slice(&[0u8; 16]);
    p.extend_from_slice(set_id);
    p.extend_from_slice(ptype);
    p.extend_from_slice(body);
    let md5: [u8; 16] = Md5::digest(&p[32..]).into();
    p[16..32].copy_from_slice(&md5);
    p
}

fn append(path: &Path, bytes: &[u8]) {
    let mut all = std::fs::read(path).unwrap();
    all.extend_from_slice(bytes);
    std::fs::write(path, all).unwrap();
}

/// The recovery volumes beside `set.par2`, sorted.
fn volumes(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let n = p.file_name().unwrap().to_string_lossy();
            n.starts_with("set.vol") && n.ends_with(".par2")
        })
        .collect();
    v.sort();
    v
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
    let _ = std::fs::remove_dir_all(to);
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        if e.path().is_file() {
            std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
        }
    }
}

/// `a.bin` (20,000 bytes) and `b.bin` (16,000 bytes, four blocks) at
/// `-s4096 -c<count>` as `set.par2` in `dir`; returns their bytes.
fn two_member_set(dir: &Path, count: u32, seed: u64) -> (Vec<u8>, Vec<u8>) {
    std::fs::create_dir_all(dir).unwrap();
    let a = noise(20_000, seed);
    let b = noise(16_000, seed + 0x100);
    std::fs::write(dir.join("a.bin"), &a).unwrap();
    std::fs::write(dir.join("b.bin"), &b).unwrap();
    let c = format!("-c{count}");
    let (code, text) = parfast(
        dir,
        &["c", "-q", "-q", "-s4096", &c, "set.par2", "a.bin", "b.bin"],
    );
    assert_eq!(code, 0, "create failed:\n{text}");
    (a, b)
}

/// M27, the verifier's first shape: set B's valid Main appended to one of
/// set A's volumes, `a.bin` deleted. par2cmdline 1.3.0 (measured by the
/// sweep's verifier): `v` exit 1, `r` "Repair complete." exit 0. The
/// control - B's CREATOR packet appended instead, same foreign set id -
/// already behaved, because only a Main makes a second candidate.
#[test]
fn a_foreign_main_inside_a_volume_does_not_refuse_the_set() {
    let root = scratch("named-set-foreign-main");
    let base = root.join("base");
    let (a, _) = two_member_set(&base, 6, 0x2701);
    let other = root.join("other");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("c.bin"), noise(9000, 0x2702)).unwrap();
    let (code, text) = parfast(
        &other,
        &["c", "-q", "-q", "-s4096", "-c1", "other.par2", "c.bin"],
    );
    assert_eq!(code, 0, "{text}");
    let vol = volumes(&base).pop().expect("a volume");

    for (tag, foreign) in [("main", MAIN), ("creator", CREATOR)] {
        let tree = root.join(tag);
        copy_tree(&base, &tree);
        append(
            &tree.join(vol.file_name().unwrap()),
            &packet_of(&other.join("other.par2"), foreign),
        );
        std::fs::remove_file(tree.join("a.bin")).unwrap();

        let (code, text) = parfast(&tree, &["v", "set.par2"]);
        assert_eq!(code, 1, "{tag}: v\n{text}");
        assert!(text.contains("Repair is possible."), "{tag}: v\n{text}");
        let (code, text) = parfast(&tree, &["r", "set.par2"]);
        assert_eq!(code, 0, "{tag}: r\n{text}");
        assert!(text.contains("Repair complete."), "{tag}: r\n{text}");
        assert_eq!(
            std::fs::read(tree.join("a.bin")).unwrap(),
            a,
            "{tag}: a.bin rebuilt"
        );
    }
}

/// M27, the concatenation shape: `cat set.par2 other.par2 > combo.par2`.
/// par2cmdline 1.3.0: `v combo.par2` "All files are correct", exit 0
/// (verifier's run). parfast takes the set the named file mostly
/// describes (`Par2Set::set_id_of`: A, whose index is the larger) and
/// verifies it.
#[test]
fn two_indexes_in_one_file_verify_the_one_it_names() {
    let root = scratch("named-set-concat");
    let dir = root.join("set");
    two_member_set(&dir, 1, 0x2711);
    std::fs::write(dir.join("c.bin"), noise(9000, 0x2712)).unwrap();
    let (code, text) = parfast(
        &dir,
        &["c", "-q", "-q", "-s4096", "-c1", "other.par2", "c.bin"],
    );
    assert_eq!(code, 0, "{text}");
    let mut combo = std::fs::read(dir.join("set.par2")).unwrap();
    combo.extend_from_slice(&std::fs::read(dir.join("other.par2")).unwrap());
    std::fs::write(dir.join("combo.par2"), combo).unwrap();

    let (code, text) = parfast(&dir, &["v", "combo.par2"]);
    assert_eq!(code, 0, "v combo.par2\n{text}");
    assert!(text.contains("Target: \"a.bin\" - found."), "{text}");
    assert!(text.contains("Target: \"b.bin\" - found."), "{text}");
    assert!(text.contains("All files are correct"), "{text}");
}

/// M03's reader half: the handoff's reproduction. An overwriting
/// re-create over content edited past its first 16 KiB keeps the set id
/// and leaves the old generation's non-colliding volumes, whose FileDesc
/// and IFSC disagree with the new index. par2cmdline 1.3.0 on this
/// directory (the sweep's run): `v set.par2` "All files are correct",
/// exit 0. parfast exited 6.
#[test]
fn a_mixed_generation_directory_reads_the_named_index() {
    let root = scratch("named-set-generations");
    let dir = root.join("set");
    std::fs::create_dir_all(&dir).unwrap();
    let mut data = noise(400_000, 0x0303);
    std::fs::write(dir.join("data.bin"), &data).unwrap();
    let (code, text) = parfast(&dir, &["c", "-q", "-q", "-r5", "set.par2", "data.bin"]);
    assert_eq!(code, 0, "{text}");
    let old_generation = names(&dir);
    data[200_000..200_014].copy_from_slice(b"EDITED-BY-USER");
    std::fs::write(dir.join("data.bin"), &data).unwrap();
    let (code, text) = parfast(&dir, &["c", "-q", "-q", "-r10", "set.par2", "data.bin"]);
    assert_eq!(code, 0, "{text}");
    let now = names(&dir);
    assert!(
        old_generation
            .iter()
            .any(|n| n.contains(".vol") && !now.is_empty()),
        "the fixture needs old volumes left beside the new set: {old_generation:?} -> {now:?}"
    );

    for (tag, args) in [("v", &["v", "set.par2"][..]), ("r", &["r", "set.par2"][..])] {
        let tree = root.join(tag);
        copy_tree(&dir, &tree);
        let before = names(&tree);
        let (code, text) = parfast(&tree, args);
        assert_eq!(code, 0, "{tag}:\n{text}");
        assert!(text.contains("All files are correct"), "{tag}:\n{text}");
        assert!(!text.contains("No details available"), "{tag}:\n{text}");
        assert_eq!(names(&tree), before, "{tag}: nothing written");
        assert_eq!(
            std::fs::read(tree.join("data.bin")).unwrap(),
            data,
            "{tag}: data.bin untouched"
        );
    }
}

/// M24: a forged Main - the right set id, the block size doubled, a
/// valid packet MD5, a body that does not hash to the set id - beside an
/// honest set with one damaged byte. Placed as a sibling volume (`v` and
/// `r` both exited 4) and as a file sorting FIRST (`r` exited 5, "no valid
/// PAR2 Main packet"). par2cmdline 1.3.0 repairs both (the sweep's runs).
/// The control, the same packet with its packet MD5 broken, is skipped
/// by every reader and always repaired.
#[test]
fn a_forged_main_under_the_right_set_id_does_not_veto_the_set() {
    let root = scratch("named-set-forged-main");
    let base = root.join("base");
    let (a, _) = two_member_set(&base, 2, 0x2401);
    let honest = packet_of(&base.join("set.par2"), MAIN);
    let set_id = honest[32..48].to_vec();
    assert_eq!(
        <[u8; 16]>::from(Md5::digest(&honest[64..])).as_slice(),
        set_id.as_slice(),
        "parfast's own create binds the set id to the Main body"
    );
    let mut body = honest[64..].to_vec();
    let bs = u64::from_le_bytes(body[0..8].try_into().unwrap());
    body[0..8].copy_from_slice(&(bs * 2).to_le_bytes());
    let forged = seal(&set_id, MAIN, &body);
    let mut broken = forged.clone();
    broken[20] ^= 0xff;

    for (tag, name, pkt) in [
        ("sibling", "set.vol9+0.par2", &forged),
        ("first", "aaa.par2", &forged),
        ("control", "set.vol9+0.par2", &broken),
    ] {
        let tree = root.join(tag);
        copy_tree(&base, &tree);
        std::fs::write(tree.join(name), pkt).unwrap();
        let mut hurt = a.clone();
        hurt[5000] ^= 0x5a;
        std::fs::write(tree.join("a.bin"), &hurt).unwrap();

        let (code, text) = parfast(&tree, &["v", "set.par2"]);
        assert_eq!(code, 1, "{tag}: v\n{text}");
        let (code, text) = parfast(&tree, &["r", "set.par2"]);
        assert_eq!(code, 0, "{tag}: r\n{text}");
        assert!(text.contains("Repair complete."), "{tag}: r\n{text}");
        assert_eq!(
            std::fs::read(tree.join("a.bin")).unwrap(),
            a,
            "{tag}: a.bin repaired"
        );
    }
}

/// M25: a second, checksum-valid IFSC for `b.bin` (one entry's MD5
/// changed) appended to the LAST volume, `b.bin` damaged in block 0. The
/// named index's IFSC decides on both routes now, as it always did on
/// `r`. par2cmdline 1.3.0 (the sweep's run): `v` exit 1 "Repair is
/// possible", `r` exit 0. Before: `v` exit 2 "You need 2 more", `r` exit 0.
#[test]
fn a_contradicting_ifsc_in_a_later_volume_reads_one_way_on_v_and_r() {
    let root = scratch("named-set-ifsc");
    let base = root.join("base");
    let (_, b) = two_member_set(&base, 2, 0x2501);
    // b.bin's IFSC: the index carries one per member; pick the one whose
    // entry count is four (b.bin) rather than five (a.bin).
    let index = std::fs::read(base.join("set.par2")).unwrap();
    let (s, e, _) = packets(&index)
        .into_iter()
        .find(|(s, e, t)| t == IFSC && (e - s - 64 - 16) / 20 == 4)
        .expect("b.bin's IFSC");
    let honest = &index[s..e];
    let mut body = honest[64..].to_vec();
    body[16 + 3 * 20] ^= 0x01; // entry 3's MD5
    let forged = seal(&honest[32..48], IFSC, &body);
    let vol = volumes(&base).pop().expect("a volume");
    append(&vol, &forged);
    let mut hurt = b.clone();
    hurt[100] ^= 0x5a;
    std::fs::write(base.join("b.bin"), &hurt).unwrap();

    let tree = root.join("v");
    copy_tree(&base, &tree);
    let (code, text) = parfast(&tree, &["v", "set.par2"]);
    assert_eq!(code, 1, "v\n{text}");
    assert!(
        text.contains("Target: \"b.bin\" - damaged. Found 3 of 4 data blocks."),
        "{text}"
    );
    assert!(text.contains("Repair is possible."), "{text}");
    let tree = root.join("r");
    copy_tree(&base, &tree);
    let (code, text) = parfast(&tree, &["r", "set.par2"]);
    assert_eq!(code, 0, "r\n{text}");
    assert_eq!(
        std::fs::read(tree.join("b.bin")).unwrap(),
        b,
        "b.bin repaired"
    );
}

/// M25's `E-N1`: the index's own IFSC for `b.bin` REPLACED by a forged one
/// (one entry changed, valid packet MD5), the honest copies left in the
/// volumes, every member intact. Both routes now read the index's IFSC,
/// so both call block 3 damaged - the M4-69 shape, which the default tier
/// has always answered that way (`r --slow`'s whole-file chain says "All
/// files are correct"). What changed is that `v`'s "Repair is possible"
/// is now kept: the repair rebuilds the disputed block to the bytes it
/// already had, and the fast self-prove settles the disagreeing block by
/// the whole-file MD5 instead of failing the write (`blocks_match_fast`).
/// Before: `v` exit 0 (the two IFSCs annihilated), `r` exit 5 "repaired
/// file failed MD5 verification" with an intact `b.bin`. par2cmdline
/// 1.3.0 adopts the index copy too and exits 5 on `r` (the sweep's run).
#[test]
fn a_forged_index_ifsc_over_an_intact_member_repairs_to_the_same_bytes() {
    let root = scratch("named-set-forged-index-ifsc");
    let base = root.join("base");
    let (a, b) = two_member_set(&base, 7, 0x2511);
    let index = std::fs::read(base.join("set.par2")).unwrap();
    let mut out = Vec::new();
    for (s, e, t) in packets(&index) {
        if &t == IFSC && (e - s - 64 - 16) / 20 == 4 {
            let mut body = index[s + 64..e].to_vec();
            body[16 + 3 * 20] ^= 0x01;
            out.extend(seal(&index[s + 32..s + 48], IFSC, &body));
        } else {
            out.extend_from_slice(&index[s..e]);
        }
    }
    std::fs::write(base.join("set.par2"), out).unwrap();

    let tree = root.join("v");
    copy_tree(&base, &tree);
    let (code, text) = parfast(&tree, &["v", "set.par2"]);
    assert_eq!(code, 1, "v\n{text}");
    assert!(text.contains("Repair is possible."), "{text}");
    let tree = root.join("r");
    copy_tree(&base, &tree);
    let (code, text) = parfast(&tree, &["r", "set.par2"]);
    assert_eq!(code, 0, "r\n{text}");
    assert!(text.contains("Repair complete."), "{text}");
    assert_eq!(
        std::fs::read(tree.join("b.bin")).unwrap(),
        b,
        "b.bin byte for byte"
    );
    assert_eq!(
        std::fs::read(tree.join("a.bin")).unwrap(),
        a,
        "a.bin untouched"
    );
}

/// The 18 Nov 2026 review's P1 on M03/M25: two complete generations of
/// ONE set id under different base names (`a.par2` over the old `d1.bin`,
/// `b.par2` over the user's edit past its first 16 KiB, so the name,
/// length and head - and therefore the set id - are unchanged), then 8
/// bytes of `d2.bin` damaged. `v b.par2` read b's descriptors; `r b.par2`
/// read a's, because the engine settled the criticals from the first
/// `.par2` in sorted order, so it called the user's `d1.bin` damaged and
/// "repaired" it back to the OLD bytes, exit 0 - with `-p` the `.1` backup
/// was purged too. par2cmdline 1.3.0 repairs `d2.bin` only and leaves
/// `d1.bin` alone (the reviewer's run). The negative control this was run
/// against is the unseeded replay (`for_door` ignoring the named file),
/// which reverts `d1.bin` again.
#[test]
fn two_generations_under_different_names_repair_the_named_one() {
    let root = scratch("named-set-two-names");
    let base = root.join("base");
    std::fs::create_dir_all(&base).unwrap();
    let mut d1 = noise(200_000, 0x0b01);
    let d2 = noise(200_000, 0x0b03);
    std::fs::write(base.join("d1.bin"), &d1).unwrap();
    std::fs::write(base.join("d2.bin"), &d2).unwrap();
    let c = ["c", "-q", "-q", "-s4096", "-r20"];
    let (code, text) = parfast(&base, &[&c[..], &["a.par2", "d1.bin", "d2.bin"]].concat());
    assert_eq!(code, 0, "{text}");
    let old_d1 = d1.clone();
    d1[100_000..100_019].copy_from_slice(b"USER-EDIT-AFTER-16K");
    std::fs::write(base.join("d1.bin"), &d1).unwrap();
    let (code, text) = parfast(&base, &[&c[..], &["b.par2", "d1.bin", "d2.bin"]].concat());
    assert_eq!(code, 0, "{text}");
    let id = |name: &str| std::fs::read(base.join(name)).unwrap()[32..48].to_vec();
    assert_eq!(id("a.par2"), id("b.par2"), "the fixture needs ONE set id");
    let mut hurt = d2.clone();
    hurt[50_000..50_008].copy_from_slice(b"XXXXXXXX");
    std::fs::write(base.join("d2.bin"), &hurt).unwrap();
    let a_files: Vec<String> = names(&base)
        .into_iter()
        .filter(|n| n.starts_with("a."))
        .collect();
    assert!(a_files.len() > 1, "a's index and volumes: {a_files:?}");

    let tree = root.join("v");
    copy_tree(&base, &tree);
    let (code, text) = parfast(&tree, &["v", "b.par2"]);
    assert_eq!(code, 1, "v\n{text}");
    assert!(text.contains("Target: \"d1.bin\" - found."), "{text}");

    for (tag, args) in [
        ("r", &["r", "b.par2"][..]),
        ("purge", &["r", "-p", "b.par2"][..]),
    ] {
        let tree = root.join(tag);
        copy_tree(&base, &tree);
        let (code, text) = parfast(&tree, args);
        assert_eq!(code, 0, "{tag}\n{text}");
        assert!(
            text.contains("Target: \"d1.bin\" - found."),
            "{tag}\n{text}"
        );
        assert!(text.contains("Repair complete."), "{tag}\n{text}");
        let now = std::fs::read(tree.join("d1.bin")).unwrap();
        assert!(
            now != old_d1,
            "{tag}: d1.bin was reverted to the OLD generation"
        );
        assert_eq!(now, d1, "{tag}: d1.bin keeps the user's edit");
        assert!(
            !tree.join("d1.bin.1").exists(),
            "{tag}: d1.bin was never touched"
        );
        assert_eq!(
            std::fs::read(tree.join("d2.bin")).unwrap(),
            d2,
            "{tag}: d2.bin repaired"
        );
        let left = names(&tree);
        for a in &a_files {
            assert!(
                left.contains(a),
                "{tag}: {a} (the OTHER set) is kept: {left:?}"
            );
        }
        if tag == "purge" {
            assert!(
                !left.iter().any(|n| n.starts_with("b.")),
                "purge removes b's own files: {left:?}"
            );
            assert!(!tree.join("d2.bin.1").exists(), "purge removes the backup");
        }
    }
}
