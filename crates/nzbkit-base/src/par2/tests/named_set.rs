//! The 18 Nov 2026 Mythos sweep's parser items: M07 (what a walk
//! retains), M27 (`Par2Set::parse_for` ignores another set's Main), M24
//! (a binding Main out-ranks a forgery) and M03's reader half with M25
//! (the named input's critical packets decide, and a conflicting
//! volume's parity is not this set's).

use super::*;

const BS: u64 = 64;

/// A FileDesc body whose file id BINDS (`filedesc_id`): the id is the
/// MD5 of the 16k hash, the length and the name, as every producer
/// writes it. `whole` is the whole-file MD5, which the id does not hash
/// - so two generations of one file at one length and head share an id.
fn binding_desc(name: &str, length: u64, h16: u8, whole: u8) -> ([u8; 16], Vec<u8>) {
    let mut h = Md5::new();
    h.update([h16; 16]);
    h.update(length.to_le_bytes());
    h.update(name.as_bytes());
    let fid: [u8; 16] = h.finalize().into();
    let mut b = fid.to_vec();
    b.extend_from_slice(&[whole; 16]);
    b.extend_from_slice(&[h16; 16]);
    b.extend_from_slice(&length.to_le_bytes());
    b.extend_from_slice(name.as_bytes());
    while !b.len().is_multiple_of(4) {
        b.push(0);
    }
    (fid, b)
}

/// An IFSC body for `fid` with `n` entries filled with `fill`.
fn ifsc_body(fid: [u8; 16], n: usize, fill: u8) -> Vec<u8> {
    let mut b = fid.to_vec();
    for _ in 0..n {
        b.extend_from_slice(&[fill; 16]);
        b.extend_from_slice(&u32::from(fill).to_le_bytes());
    }
    b
}

/// A one-member set whose Main BINDS its set id: `(set id, index bytes,
/// file id)`. `whole` picks the generation (the whole-file MD5).
fn bound_index(whole: u8) -> ([u8; 16], Vec<u8>, [u8; 16]) {
    let (fid, desc) = binding_desc("member.bin", 2 * BS, 0x16, whole);
    let main = main_ids(BS, &[fid]);
    let set_id: [u8; 16] = Md5::digest(&main).into();
    let mut index = pkt(set_id, TYPE_MAIN, &main);
    index.extend(pkt(set_id, TYPE_FILEDESC, &desc));
    index.extend(pkt(set_id, TYPE_IFSC, &ifsc_body(fid, 2, whole)));
    (set_id, index, fid)
}

/// M07: a packet no claim reads retains NOTHING, and under `parse_for` no
/// packet of another set does; what is retained is one record per packet
/// a claim could read, never a per-set-id structure. The negative control
/// this was run against is making `claims_anything` answer true for every
/// type (the Creator flood then retains all 20,000 packets).
#[test]
fn a_walk_retains_records_only_for_packets_a_claim_reads() {
    let (set_id, index, _) = bound_index(0xA1);
    let honest = Par2Set::parse(&[&index]).unwrap();
    let honest_kept = WALK_KEPT.with(|k| k.get());
    assert_eq!(honest_kept, 3, "Main, FileDesc and IFSC");

    // 20,000 Creator packets under 20,000 distinct set ids: before,
    // a whole `SetClaims` per id (about 1.7 KB of RSS each, measured).
    let mut flood = index.clone();
    for i in 0u32..20_000 {
        let mut id = [0u8; 16];
        id[..4].copy_from_slice(&i.to_le_bytes());
        id[15] = 0xC5;
        flood.extend(pkt(id, b"PAR 2.0\0Creator\0", b"parfast\0"));
    }
    let set = Par2Set::parse(&[&flood]).unwrap();
    assert_eq!(set.recovery_set_id, honest.recovery_set_id);
    assert_eq!(
        WALK_KEPT.with(|k| k.get()),
        honest_kept,
        "the Creator flood retains nothing"
    );

    // 20,000 RecvSlic packets under distinct foreign ids: the order-free
    // parse cannot know they are foreign until the end, so it keeps one
    // fixed-size record each - bounded by the input, which is the claim.
    let mut slices = index.clone();
    for i in 0u32..20_000 {
        let mut id = [0u8; 16];
        id[..4].copy_from_slice(&i.to_le_bytes());
        id[15] = 0x5C;
        slices.extend(pkt(id, TYPE_RECVSLIC, &slice_body(0, 1)));
    }
    Par2Set::parse(&[&slices]).unwrap();
    let kept = WALK_KEPT.with(|k| k.get());
    assert_eq!(kept, honest_kept + 20_000);
    let record = std::mem::size_of::<(usize, packet::RawPacket<'_>)>();
    assert!(
        kept * record <= slices.len() * 2,
        "{kept} records of {record} bytes against a {} byte input",
        slices.len()
    );
    // And the named-set parse keeps none of them.
    let named = Par2Set::parse_for(&[&slices], set_id).unwrap();
    assert_eq!(named.recovery_blocks_seen, 0);
    assert_eq!(
        WALK_KEPT.with(|k| k.get()),
        honest_kept,
        "parse_for keeps only its own set"
    );
}

/// M27: another set's Main in the same buffer is a post to GROUP for the
/// order-free parse (deliberate, and pinned by
/// `a_stray_foreign_packet_does_not_hide_the_set_it_precedes`), and no
/// evidence at all for a caller that named its set.
#[test]
fn a_foreign_main_does_not_refuse_the_named_set() {
    let (a_id, a_index, _) = bound_index(0xA1);
    let (b_id, b_index, _) = {
        let (fid, desc) = binding_desc("other.bin", BS, 0x61, 0xB1);
        let main = main_ids(BS, &[fid]);
        let id: [u8; 16] = Md5::digest(&main).into();
        let mut index = pkt(id, TYPE_MAIN, &main);
        index.extend(pkt(id, TYPE_FILEDESC, &desc));
        (id, index, fid)
    };
    let mut combo = a_index.clone();
    combo.extend_from_slice(&b_index);
    assert_eq!(
        Par2Set::parse(&[&combo]).err(),
        Some(Par2Error::MixedRecoverySets)
    );
    assert_eq!(
        Par2Set::parse_for(&[&combo], a_id).unwrap().recovery_set_id,
        a_id
    );
    assert_eq!(
        Par2Set::parse_for(&[&combo], b_id).unwrap().recovery_set_id,
        b_id
    );
    let (named, census) = Par2Set::parse_censused_for(&[&combo], a_id);
    assert_eq!(named.unwrap().files.len(), 1);
    assert_eq!(census[0].len(), 5, "the census still lists every packet");
    let missing = [0xEE; 16];
    assert_eq!(
        Par2Set::parse_for(&[&combo], missing).err(),
        Some(Par2Error::NoMainPacket)
    );
}

/// M24: a checksum-valid Main under the right set id whose body does NOT
/// hash to it is out-ranked, in every order and on both parse rules;
/// two Mains that BOTH fail to bind still contradict, as before.
#[test]
fn a_binding_main_outranks_a_forgery_in_every_order() {
    let (set_id, index, _) = bound_index(0xA1);
    let mut body = main_ids(BS, &[[0u8; 16]]);
    body[0..8].copy_from_slice(&(2 * BS).to_le_bytes());
    let forged = pkt(set_id, TYPE_MAIN, &body);
    for (label, inputs) in [
        ("forgery last", vec![index.as_slice(), forged.as_slice()]),
        ("forgery first", vec![forged.as_slice(), index.as_slice()]),
    ] {
        let set = Par2Set::parse(&inputs).unwrap_or_else(|e| panic!("{label}: {e:?}"));
        assert_eq!(set.block_size, BS, "{label}");
        assert_eq!(set.files.len(), 1, "{label}: the forgery's ids say nothing");
        let named = Par2Set::parse_for(&inputs, set_id).unwrap();
        assert_eq!(named.block_size, BS, "{label}: parse_for");
    }
    // Control: neither binds, so the W4-10 fold refuses as it always did.
    let other = [0x42u8; 16];
    let one = pkt(other, TYPE_MAIN, &main_ids(BS, &[]));
    let two = pkt(other, TYPE_MAIN, &main_ids(2 * BS, &[]));
    assert_eq!(
        Par2Set::parse(&[&one, &two]).err(),
        Some(Par2Error::ContradictoryPackets)
    );
}

/// M03's reader half and M25: the named index (input 0) decides the
/// critical packets; a later volume of ANOTHER generation of the same
/// set id (same file id, different whole-file MD5 and IFSC) neither
/// annihilates them nor lends its parity. A volume that agrees keeps its
/// parity. The order-free parse on the same inputs is the control: it
/// annihilates the two descriptors and loses the member, as before.
#[test]
fn the_named_input_decides_and_a_conflicting_volume_loses_its_parity() {
    let (set_id, new_index, fid) = bound_index(0xA1);
    let (old_id, old_index, old_fid) = bound_index(0x01);
    assert_eq!(
        (old_id, old_fid),
        (set_id, fid),
        "one set id across generations"
    );

    let mut old_volume = old_index.clone();
    old_volume.extend(pkt(set_id, TYPE_RECVSLIC, &slice_body(0, 7)));
    // A SECOND volume of the old generation, repeating its criticals byte
    // for byte: deduped, they would mark only the first old volume and
    // count this one's slice (the 18 Nov 2026 review's `r` repro).
    let mut old_volume_2 = old_index.clone();
    old_volume_2.extend(pkt(set_id, TYPE_RECVSLIC, &slice_body(3, 6)));
    let mut good_volume = new_index.clone();
    good_volume.extend(pkt(set_id, TYPE_RECVSLIC, &slice_body(1, 8)));
    let inputs = [
        new_index.as_slice(),
        old_volume.as_slice(),
        old_volume_2.as_slice(),
        good_volume.as_slice(),
    ];

    let set = Par2Set::parse_for(&inputs, set_id).unwrap();
    assert_eq!(set.files.len(), 1, "the member is described");
    assert!(set.undescribed.is_empty());
    assert_eq!(set.files[0].md5, [0xA1; 16], "from the named index");
    assert_eq!(set.files[0].blocks[0].md5, [0xA1; 16], "its IFSC too");
    assert_eq!(
        set.recovery_blocks_seen, 1,
        "the old generation's slice is not counted"
    );

    let control = Par2Set::parse(&inputs).unwrap();
    assert!(
        control.files.is_empty(),
        "the order-free rule annihilates them"
    );
    assert_eq!(control.undescribed.len(), 1);

    // M25's shape on the same rule: a second IFSC (one entry changed) in
    // a later volume. The named index's IFSC stands - the same answer `r`
    // reaches - and the volume KEEPS its parity: an IFSC alone does not
    // mark another generation (`contradicts`).
    let mut forged_volume = pkt(set_id, TYPE_IFSC, &ifsc_body(fid, 2, 0x77));
    forged_volume.extend(pkt(set_id, TYPE_RECVSLIC, &slice_body(2, 9)));
    let set = Par2Set::parse_for(&[&new_index, &good_volume, &forged_volume], set_id).unwrap();
    assert_eq!(set.files[0].blocks[1].md5, [0xA1; 16]);
    assert_eq!(set.recovery_blocks_seen, 2);
    let control = Par2Set::parse(&[&new_index, &good_volume, &forged_volume]).unwrap();
    assert!(
        control.files[0].blocks.is_empty(),
        "order-free: the IFSCs annihilate"
    );
}

/// A two-member set where one member is 0 BYTES (no slices, so no IFSC
/// packet, per spec and as `par2gen` writes it): `(set id, index, ids)`.
fn index_with_empty(whole: u8) -> ([u8; 16], Vec<u8>, [[u8; 16]; 2]) {
    let (empty, empty_desc) = binding_desc("empty.bin", 0, 0xE0, 0xE0);
    let (fid, desc) = binding_desc("member.bin", 2 * BS, 0x16, whole);
    let mut ids = [empty, fid];
    ids.sort_unstable();
    let main = main_ids(BS, &ids);
    let set_id: [u8; 16] = Md5::digest(&main).into();
    let mut index = pkt(set_id, TYPE_MAIN, &main);
    index.extend(pkt(set_id, TYPE_FILEDESC, &empty_desc));
    index.extend(pkt(set_id, TYPE_FILEDESC, &desc));
    index.extend(pkt(set_id, TYPE_IFSC, &ifsc_body(fid, 2, whole)));
    (set_id, index, ids)
}

/// F07. A set with a 0-byte recovery member is DECIDED by its index: the
/// empty member's missing IFSC is what the spec says it has, not a packet
/// still to come. Waiting for it never decided, so a stale generation's
/// volume after the named index annihilated the descriptors (the member
/// went undescribed). The control is the order-free parse, which has no
/// named input and annihilates as before.
#[test]
fn an_empty_member_does_not_keep_the_named_criticals_open() {
    let (set_id, new_index, _) = index_with_empty(0xA1);
    let (old_id, old_index, _) = index_with_empty(0x01);
    assert_eq!(old_id, set_id, "one set id across generations");
    let mut old_volume = old_index;
    old_volume.extend(pkt(set_id, TYPE_RECVSLIC, &slice_body(0, 7)));
    let inputs = [new_index.as_slice(), old_volume.as_slice()];
    let set = Par2Set::parse_for(&inputs, set_id).unwrap();
    assert!(set.undescribed.is_empty(), "both members described");
    assert_eq!(set.files.len(), 2);
    assert_eq!(
        set.recovery_blocks_seen, 0,
        "the stale slice is not counted"
    );
    let control = Par2Set::parse(&inputs).unwrap();
    assert!(!control.undescribed.is_empty(), "order-free annihilates");
}

/// F55. A volume whose Main lists the SAME ids in another ORDER is
/// another Main - the order numbers the input slices - so its parity is
/// not this set's, which is the repair half's rule too. Compared sorted,
/// `disagreeing_criticals` let `v` count that parity and `r` reject it.
#[test]
fn a_permuted_main_disagrees() {
    let (a, desc_a) = binding_desc("a.bin", 2 * BS, 0x0A, 0x0A);
    let (b, desc_b) = binding_desc("b.bin", 2 * BS, 0x0B, 0x0B);
    let mut ids = [a, b];
    ids.sort_unstable();
    let main = main_ids(BS, &ids);
    let set_id: [u8; 16] = Md5::digest(&main).into();
    let mut index = pkt(set_id, TYPE_MAIN, &main);
    index.extend(pkt(set_id, TYPE_FILEDESC, &desc_a));
    index.extend(pkt(set_id, TYPE_FILEDESC, &desc_b));
    index.extend(pkt(set_id, TYPE_IFSC, &ifsc_body(a, 2, 1)));
    index.extend(pkt(set_id, TYPE_IFSC, &ifsc_body(b, 2, 2)));
    let set = Par2Set::parse_for(&[&index], set_id).unwrap();
    let permuted = pkt(set_id, TYPE_MAIN, &main_ids(BS, &[ids[1], ids[0]]));
    let bad = set.disagreeing_criticals(&[&permuted]);
    assert_eq!(bad.len(), 1, "the permuted Main disagrees");
    // Control: the set's own Main does not.
    assert!(set.disagreeing_criticals(&[&index]).is_empty());
}

/// F08. One flipped bit in the index's Main set-id field must not make
/// the grouping hint name a set that does not exist: a Main whose packet
/// MD5 fails is no longer the deciding vote, so the honest packets around
/// it (and the volumes) still name the real set. Control: the honest
/// index names its own set.
#[test]
fn a_corrupt_main_does_not_decide_the_set_id() {
    let (set_id, index, _) = bound_index(0xA1);
    assert_eq!(Par2Set::set_id_of(&index), Some(set_id), "control");
    let mut bad = index.clone();
    bad[32] ^= 0x01; // the first packet is the Main: its set-id field
    assert_eq!(
        Par2Set::set_id_of(&bad),
        Some(set_id),
        "the corrupt Main lost"
    );
}
