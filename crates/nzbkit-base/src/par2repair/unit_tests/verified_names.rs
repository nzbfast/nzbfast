//! `SetOutcome::names` is what a set VERIFIED (18 Nov 2026 Mythos sweep
//! B029): only the FileDescs whose id the Main packet lists as RECOVERY
//! files, because those are the only targets the repair builds. A
//! verify-only member (the Main's non-recovery half) and an orphan
//! descriptor (no Main lists it) are never hashed, and a downstream
//! reader that took "Ok" as "every one of `names` is on disk intact"
//! (`nzbfast-engine`'s set-less settle) counted a damaged one as
//! covered.
//!
//! A CHILD of `unit_tests` for the fixture helpers.

use super::*;

/// The index for `files`, with a Main packet that lists the first
/// `recovery` ids as recovery files and `extra` more ids after them as
/// the non-recovery half. Every FileDesc and IFSC `par2_index` writes is
/// kept, so an id in neither half is an ORPHAN descriptor.
fn index_with_main(files: &[(&str, &[u8])], recovery: usize, extra: usize) -> Vec<u8> {
    let full = par2_index(SET, BS, files);
    // `par2_index` writes its Main first; drop it and write ours.
    let main_len = u64::from_le_bytes(full[8..16].try_into().unwrap()) as usize;
    let mut main = Vec::new();
    main.extend_from_slice(&(BS as u64).to_le_bytes());
    main.extend_from_slice(&(recovery as u32).to_le_bytes());
    for i in 0..recovery + extra {
        main.extend_from_slice(&fid(i));
    }
    let mut out = pkt(SET, par2::TYPE_MAIN, &main);
    out.extend_from_slice(&full[main_len..]);
    out
}

/// One set over `a.bin` (intact) and `b.bin` (ZERO-FILLED - the shape a
/// download leaves when b's articles 430), with the given Main.
fn outcomes_for(tag: &str, recovery: usize, extra: usize) -> Vec<SetOutcome> {
    let dir = tmpdir(tag);
    let a = payload(300, 11);
    let b = payload(260, 12);
    let files: &[(&str, &[u8])] = &[("a.bin", &a), ("b.bin", &b)];
    std::fs::write(dir.join("a.bin"), &a).unwrap();
    std::fs::write(dir.join("b.bin"), vec![0u8; b.len()]).unwrap();
    std::fs::write(
        dir.join("set.par2"),
        index_with_main(files, recovery, extra),
    )
    .unwrap();
    let out = repair_present_or_renamed_sets(&dir).expect("the set walk runs");
    let _ = std::fs::remove_dir_all(&dir);
    out
}

fn only_set(out: &[SetOutcome]) -> &SetOutcome {
    assert_eq!(out.len(), 1, "one set in the directory: {out:?}");
    &out[0]
}

#[test]
fn a_verify_only_member_is_not_named_by_the_sets_verdict() {
    // Main: recovery = [a], non-recovery = [b].
    let out = outcomes_for("b029-verify-only", 1, 1);
    let o = only_set(&out);
    assert!(
        matches!(o.status, Ok(RepairStatus::NoDamage)),
        "a is intact and b is no target, got {:?}",
        o.status
    );
    assert_eq!(
        o.names,
        ["a.bin"],
        "b.bin was never hashed, so the verdict must not speak for it"
    );
}

#[test]
fn an_orphan_descriptor_is_not_named_by_the_sets_verdict() {
    // Main: recovery = [a] and nothing else; b's FileDesc is an orphan.
    let out = outcomes_for("b029-orphan", 1, 0);
    let o = only_set(&out);
    assert!(
        matches!(o.status, Ok(RepairStatus::NoDamage)),
        "{:?}",
        o.status
    );
    assert_eq!(o.names, ["a.bin"]);
}

/// THE CONTROL: with b in the RECOVERY list the same zero-filled b is a
/// target, so the set does not come back clean - and both names are
/// still the set's to speak for. The filter drops what the Main does not
/// list, never a recovery member.
#[test]
fn recovery_members_are_all_still_named() {
    let out = outcomes_for("b029-control", 2, 0);
    let o = only_set(&out);
    assert!(
        !matches!(o.status, Ok(RepairStatus::NoDamage)),
        "b is a damaged target now, got {:?}",
        o.status
    );
    let mut names = o.names.clone();
    names.sort();
    assert_eq!(names, ["a.bin", "b.bin"]);
}

/// One FileDesc body: `fid`, the whole-file and 16 KiB MD5s of `data`,
/// its length and `name`, padded to four bytes.
fn filedesc_body(fid: [u8; 16], name: &str, data: &[u8]) -> Vec<u8> {
    let mut desc = fid.to_vec();
    desc.extend_from_slice(&<[u8; 16]>::from(Md5::digest(data)));
    desc.extend_from_slice(&<[u8; 16]>::from(Md5::digest(
        &data[..data.len().min(16384)],
    )));
    desc.extend_from_slice(&(data.len() as u64).to_le_bytes());
    let mut nb = name.as_bytes().to_vec();
    while !nb.len().is_multiple_of(4) {
        nb.push(0);
    }
    desc.extend_from_slice(&nb);
    desc
}

/// The finder's third sub-case: an UNBOUND descriptor for a recovery id
/// that a BINDING descriptor out-ranks. The repair takes the binder
/// (`claim_desc_or_contradict`) and never hashes the other name, so the
/// verdict must not name it either - a forged `b.bin` beside an intact
/// `a.bin` was credited as verified.
#[test]
fn an_out_ranked_unbound_descriptor_is_not_named_by_the_sets_verdict() {
    let dir = tmpdir("b029-out-ranked");
    let a = payload(300, 21);
    std::fs::write(dir.join("a.bin"), &a).unwrap();
    std::fs::write(dir.join("b.bin"), vec![0u8; 300]).unwrap();
    // The id a.bin's descriptor BINDS: MD5(md5_16k, length, name).
    let mut h = Md5::new();
    h.update(Md5::digest(&a));
    h.update((a.len() as u64).to_le_bytes());
    h.update(b"a.bin");
    let x: [u8; 16] = h.finalize().into();
    let mut main = (BS as u64).to_le_bytes().to_vec();
    main.extend_from_slice(&1u32.to_le_bytes());
    main.extend_from_slice(&x);
    let mut index = pkt(SET, par2::TYPE_MAIN, &main);
    index.extend(pkt(
        SET,
        par2::TYPE_FILEDESC,
        &filedesc_body(x, "a.bin", &a),
    ));
    // The forgery: same id, another name, so it does not bind.
    index.extend(pkt(
        SET,
        par2::TYPE_FILEDESC,
        &filedesc_body(x, "b.bin", &a),
    ));
    let mut ifsc = x.to_vec();
    for chunk in a.chunks(BS) {
        let mut padded = chunk.to_vec();
        padded.resize(BS, 0);
        ifsc.extend_from_slice(&<[u8; 16]>::from(Md5::digest(&padded)));
        ifsc.extend_from_slice(&crc32fast::hash(&padded).to_le_bytes());
    }
    index.extend(pkt(SET, par2::TYPE_IFSC, &ifsc));
    std::fs::write(dir.join("set.par2"), index).unwrap();
    let out = repair_present_or_renamed_sets(&dir).expect("the set walk runs");
    let _ = std::fs::remove_dir_all(&dir);
    let o = only_set(&out);
    assert!(
        matches!(o.status, Ok(RepairStatus::NoDamage)),
        "{:?}",
        o.status
    );
    assert_eq!(
        o.names,
        ["a.bin"],
        "the out-ranked b.bin was never a target"
    );
}
