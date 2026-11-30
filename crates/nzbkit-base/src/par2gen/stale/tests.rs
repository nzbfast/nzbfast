//! The previous generation of a set, through real creates: finding M03
//! (stale volumes after an overwriting re-create, and `-f` over changed
//! content) and finding M18 (a KILLED re-create) of the 18 Nov 2026 Mythos
//! parfast sweep. Each set is judged by our own reader
//! ([`crate::par2::Par2Set::parse`] over every visible `<base>*.par2`, which
//! is the sibling scan a verify does), never by a re-derivation here.

use super::super::*;
use super::{Generation, StaleVolume, is_same_base_volume};
use crate::par2::Par2Set;
use std::sync::Arc;

/// A scratch directory of this test's own; the crate has no tempfile.
struct Tmp(PathBuf);
impl Tmp {
    fn new(tag: &str) -> Tmp {
        let p = std::env::temp_dir().join(format!(
            "nzbfast-par2gen-stale-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Tmp(p)
    }
    fn member(&self, name: &str, data: &[u8]) -> Member {
        let path = self.0.join(name);
        std::fs::write(&path, data).unwrap();
        Member {
            name: name.to_string(),
            path,
        }
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

/// Distinct pseudo-random bytes (an all-patterned payload would give many
/// equal blocks, which hides nothing here but reads oddly in a dump).
fn bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// Same length, different content from byte 200,000 on - past the 16 KiB
/// head, so the file id, and with it the set id, stay the same.
fn edited(data: &[u8]) -> Vec<u8> {
    let mut d = data.to_vec();
    d[200_000..200_014].copy_from_slice(b"EDITED-BY-USER");
    d
}

/// Every visible file whose name starts `<base>.` and ends `.par2`, sorted.
fn set_files(dir: &Path, base: &str) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.starts_with(&format!("{base}.")) && n.ends_with(".par2"))
        .collect();
    v.sort();
    v
}

fn listing(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    v.sort();
    v
}

/// What a verify of `dir/<base>.par2` and its siblings concludes about
/// `name` holding `data`: `Some(recovery blocks seen)` when the set
/// describes the member and every block and both hashes check, `None` when
/// the set does not describe it or it does not verify.
fn verifies(dir: &Path, base: &str, name: &str, data: &[u8]) -> Option<usize> {
    let blobs: Vec<Vec<u8>> = set_files(dir, base)
        .iter()
        .map(|n| std::fs::read(dir.join(n)).unwrap())
        .collect();
    let refs: Vec<&[u8]> = blobs.iter().map(Vec::as_slice).collect();
    let set = Par2Set::parse(&refs).ok()?;
    let f = set.files.iter().find(|f| f.name == name)?;
    let v = crate::par2::verify_file(f, set.block_size, data);
    (v.md5_ok && v.md5_16k_ok && v.blocks.iter().all(|&b| b)).then_some(set.recovery_blocks_seen)
}

fn create(
    dir: &Path,
    m: &Member,
    recovery: usize,
    plan: CreatePlan,
    control: &CreateControl,
) -> Result<Vec<String>, Par2GenError> {
    create_into_exact_controlled(
        dir,
        std::slice::from_ref(m),
        "set",
        Some(4096),
        recovery,
        plan,
        None,
        control,
    )
}

#[test]
fn the_volume_grammar_is_both_spellings_and_nothing_else() {
    for n in [
        "set.vol00+01.par2",
        "set.vol000+001.par2",
        "set.vol0-0.par2",
        "set.vol12-15.par2",
    ] {
        assert!(is_same_base_volume(n, "set"), "{n}");
    }
    for n in [
        "set.par2",
        "set.volunteer.par2",
        "set.vol+01.par2",
        "set.vol01+.par2",
        "set.vol01x02.par2",
        "set.vol01+02.PAR2",
        "SET.vol01+02.par2",
        "sets.vol01+02.par2",
        "other.vol01+02.par2",
        ".set.vol01+02.par2.12-3.tmp",
    ] {
        assert!(!is_same_base_volume(n, "set"), "{n}");
    }
}

/// THE DEFECT, engine-level: `-s4096 -c40`, a same-length edit past the
/// head, then `-c10` into the same directory. The two layouts' names do not
/// collide at all (`vol00+01` against `vol00+1`-style widths), so before the
/// fix every old volume stayed under the unchanged set id and the set no
/// longer described its member. After it, every old volume is gone and
/// reported, and the set verifies.
#[test]
fn an_overwriting_recreate_removes_the_volumes_that_disagree_with_it() {
    let t = Tmp::new("edit");
    let data = bytes(1, 400_000);
    let m = t.member("data.bin", &data);
    let old = create(&t.0, &m, 40, CreatePlan::ENGINE, &CreateControl::default()).unwrap();
    let new_data = edited(&data);
    std::fs::write(&m.path, &new_data).unwrap();
    let control = CreateControl::default();
    let new = create(&t.0, &m, 10, CreatePlan::ENGINE, &control).unwrap();

    let stale: Vec<String> = old.iter().filter(|n| !new.contains(n)).cloned().collect();
    assert!(
        stale.iter().any(|n| n.contains(".vol")),
        "the two layouts collide completely, so this proves nothing: {old:?} / {new:?}"
    );
    assert_eq!(
        verifies(&t.0, "set", "data.bin", &new_data),
        Some(10),
        "the re-created set does not verify its member"
    );
    let reported = control.stale_volumes();
    assert_eq!(
        reported,
        stale
            .iter()
            .filter(|n| n.contains(".vol"))
            .map(|n| StaleVolume {
                name: n.clone(),
                error: None,
            })
            .collect::<Vec<_>>(),
        "one report per removed volume, each removed"
    );
    let mut want = new.clone();
    want.sort();
    assert_eq!(set_files(&t.0, "set"), want, "only the new set is left");
}

/// The same with the default-options shape from the handoff (`-r5` then
/// `-r10` at the engine's default block size), where some names DO collide
/// and only the rest are stale.
#[test]
fn a_recreate_at_a_different_count_over_edited_content_verifies() {
    let t = Tmp::new("edit-default");
    let data = bytes(2, 400_000);
    let m = t.member("data.bin", &data);
    let make = |n: usize, c: &CreateControl| {
        create_into_exact_controlled(
            &t.0,
            std::slice::from_ref(&m),
            "set",
            None,
            n,
            CreatePlan::ENGINE,
            None,
            c,
        )
    };
    let old = make(5, &CreateControl::default()).unwrap();
    let new_data = edited(&data);
    std::fs::write(&m.path, &new_data).unwrap();
    let control = CreateControl::default();
    let new = make(10, &control).unwrap();
    assert!(old.iter().any(|n| !new.contains(n)), "{old:?} / {new:?}");
    assert!(
        verifies(&t.0, "set", "data.bin", &new_data).is_some(),
        "the re-created set does not verify its member: {:?}",
        listing(&t.0)
    );
    assert!(!control.stale_volumes().is_empty());
}

/// The controls the rule must leave alone. (1) Unchanged content at a
/// different count: every old volume still AGREES with the new set, so
/// every one is kept - they are valid recovery data of the set as it is.
/// (2) An edit INSIDE the first 16 KiB: a new set id, so the old volumes
/// are another set's and are never touched.
#[test]
fn agreeing_volumes_and_another_sets_volumes_are_kept() {
    // (1)
    let t = Tmp::new("agree");
    let data = bytes(3, 400_000);
    let m = t.member("data.bin", &data);
    let old = create(&t.0, &m, 40, CreatePlan::ENGINE, &CreateControl::default()).unwrap();
    let before: Vec<(String, Vec<u8>)> = old
        .iter()
        .filter(|n| n.contains(".vol"))
        .map(|n| (n.clone(), std::fs::read(t.0.join(n)).unwrap()))
        .collect();
    let control = CreateControl::default();
    let new = create(&t.0, &m, 10, CreatePlan::ENGINE, &control).unwrap();
    assert!(
        control.stale_volumes().is_empty(),
        "{:?}",
        control.stale_volumes()
    );
    for (n, b) in &before {
        if !new.contains(n) {
            assert_eq!(&std::fs::read(t.0.join(n)).unwrap(), b, "{n} was touched");
        }
    }
    let seen = verifies(&t.0, "set", "data.bin", &data);
    assert!(seen.is_some_and(|n| n >= 40), "{seen:?}");

    // (2)
    let t = Tmp::new("head-edit");
    let data = bytes(4, 400_000);
    let m = t.member("data.bin", &data);
    let old = create(&t.0, &m, 40, CreatePlan::ENGINE, &CreateControl::default()).unwrap();
    let mut new_data = data.clone();
    new_data[1000] ^= 0xFF;
    std::fs::write(&m.path, &new_data).unwrap();
    let control = CreateControl::default();
    let new = create(&t.0, &m, 10, CreatePlan::ENGINE, &control).unwrap();
    assert!(control.stale_volumes().is_empty());
    for n in old.iter().filter(|n| !new.contains(n)) {
        assert!(
            t.0.join(n).exists(),
            "{n}: another set id's volume was removed"
        );
    }
}

/// `-f` keeps every existing volume on purpose, so over UNCHANGED content
/// it removes nothing and the extended set verifies with both halves; over
/// EDITED content it refuses, before the commit, and leaves the set it was
/// asked to extend byte-identical.
#[test]
fn an_extension_keeps_its_base_and_refuses_changed_content() {
    let t = Tmp::new("extend");
    let data = bytes(5, 400_000);
    let m = t.member("data.bin", &data);
    let base = create(&t.0, &m, 8, CreatePlan::ENGINE, &CreateControl::default()).unwrap();
    let ext = CreatePlan::ENGINE.with_first_exponent(8);
    let control = CreateControl::default();
    let more = create(&t.0, &m, 8, ext, &control).unwrap();
    assert!(control.stale_volumes().is_empty());
    for n in &base {
        assert!(t.0.join(n).exists(), "{n}: the extension lost its base");
    }
    assert!(more.iter().any(|n| !base.contains(n)));
    assert_eq!(verifies(&t.0, "set", "data.bin", &data), Some(16));

    // Over edited content (same set id): refused, nothing moved.
    let snapshot: Vec<(String, Vec<u8>)> = set_files(&t.0, "set")
        .into_iter()
        .map(|n| {
            let b = std::fs::read(t.0.join(&n)).unwrap();
            (n, b)
        })
        .collect();
    std::fs::write(&m.path, edited(&data)).unwrap();
    let err = create(
        &t.0,
        &m,
        8,
        CreatePlan::ENGINE.with_first_exponent(16),
        &CreateControl::default(),
    )
    .expect_err("an extension over changed content must refuse");
    assert!(
        err.to_string().contains("cannot be extended"),
        "refused, but not by the extension check: {err}"
    );
    let after: Vec<(String, Vec<u8>)> = set_files(&t.0, "set")
        .into_iter()
        .map(|n| {
            let b = std::fs::read(t.0.join(&n)).unwrap();
            (n, b)
        })
        .collect();
    assert_eq!(after, snapshot, "the refused extension changed the set");
    assert!(
        listing(&t.0).iter().all(|n| !n.ends_with(".tmp")),
        "{:?}",
        listing(&t.0)
    );

    // Over content of a different LENGTH (another set id): refused early.
    std::fs::write(&m.path, bytes(5, 300_000)).unwrap();
    let err = create(
        &t.0,
        &m,
        8,
        CreatePlan::ENGINE.with_first_exponent(16),
        &CreateControl::default(),
    )
    .expect_err("an extension of another set id must refuse");
    assert!(err.to_string().contains("cannot be extended"), "{err}");
}

/// A judge that cannot frame a file, or finds another set's packets in it,
/// never condemns it - "cannot tell" is "leave it".
#[test]
fn only_a_framed_same_id_conflicting_volume_is_stale() {
    let t = Tmp::new("judge");
    let data = bytes(6, 100_000);
    let m = t.member("d.bin", &data);
    let names = create(&t.0, &m, 4, CreatePlan::ENGINE, &CreateControl::default()).unwrap();
    let vol = t.0.join(names.iter().find(|n| n.contains(".vol")).unwrap());
    let blob = std::fs::read(&vol).unwrap();
    let set = Par2Set::parse(&[blob.as_slice()]).unwrap();
    let id = set.recovery_set_id;
    // Against an id-only generation nothing conflicts.
    assert!(!Generation::id_only(id).is_stale(&vol));
    // Against a generation describing nothing, every descriptor conflicts.
    assert!(Generation::of(id, &[]).is_stale(&vol));
    // ...but not under another id, and not once it holds a foreign packet.
    assert!(!Generation::of([7; 16], &[]).is_stale(&vol));
    let mut mixed = blob.clone();
    let foreign = t.member("f.bin", &bytes(9, 50_000));
    let other = Tmp::new("judge-other");
    let o = create(
        &other.0,
        &foreign,
        1,
        CreatePlan::ENGINE,
        &CreateControl::default(),
    )
    .unwrap();
    mixed.extend_from_slice(&std::fs::read(other.0.join(&o[0])).unwrap());
    std::fs::write(&vol, &mixed).unwrap();
    assert!(
        !Generation::of(id, &[]).is_stale(&vol),
        "a mixed file was condemned"
    );
    // An unframeable file (garbage in front) is kept.
    let mut junk = b"JUNK".to_vec();
    junk.extend_from_slice(&blob);
    std::fs::write(&vol, &junk).unwrap();
    assert!(!Generation::of(id, &[]).is_stale(&vol));
}

/// FINDING M18. A KILLED re-create: nothing removes its files, so what is
/// on disk at the moment of the kill is what the next reader finds. The
/// moment is simulated exactly rather than raced: the progress sink, which
/// a volume writer calls right after a volume is written, copies the whole
/// directory aside on the first `Write` step - that copy IS the directory a
/// SIGKILL at that instant leaves. The previous set must still verify there.
///
/// Before the fix the copy held the new layout's fresh volumes under their
/// final names, carrying the PLACEHOLDER critical block sealed with valid
/// packet MD5s and the real set id, and the old set no longer described its
/// member (the verifier measured `parfast v` exit 6).
#[test]
fn a_recreate_killed_after_its_first_volume_leaves_the_previous_set_verifying() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let t = Tmp::new("killed");
    let snap = Tmp::new("killed-snapshot");
    let data = bytes(8, 400_000);
    let m = t.member("data.bin", &data);
    create(&t.0, &m, 5, CreatePlan::ENGINE, &CreateControl::default()).unwrap();
    assert!(verifies(&t.0, "set", "data.bin", &data).is_some());

    let taken = Arc::new(AtomicBool::new(false));
    let sink = {
        let (taken, from, to) = (taken.clone(), t.0.clone(), snap.0.clone());
        move |phase: CreatePhase, done: u64, _total: u64| {
            if phase != CreatePhase::Write || done == 0 || taken.swap(true, Ordering::SeqCst) {
                return;
            }
            for e in std::fs::read_dir(&from).unwrap().flatten() {
                // A file another writer has half-written is copied as it
                // stands, as a kill would leave it.
                let _ = std::fs::copy(e.path(), to.join(e.file_name()));
            }
        }
    };
    let control = CreateControl::new(Some(Arc::new(sink)), None);
    create(&t.0, &m, 25, CreatePlan::ENGINE, &control).unwrap();
    assert!(
        taken.load(Ordering::SeqCst),
        "no Write step reached the sink, so nothing was snapshotted and this proves nothing"
    );
    assert!(
        listing(&snap.0).iter().any(|n| n.ends_with(".tmp")),
        "the snapshot holds none of the run's files, so it was taken too early: {:?}",
        listing(&snap.0)
    );
    assert!(
        verifies(&snap.0, "set", "data.bin", &data).is_some(),
        "a kill after the first new volume left the previous set not verifying: {:?}",
        listing(&snap.0)
    );
    // And the finished re-create verifies on its own terms.
    assert!(verifies(&t.0, "set", "data.bin", &data).is_some());
}

/// The placeholder's packets are dropped by every reader: inverting the
/// MD5 field leaves NOTHING a packet scan accepts, and the lengths a
/// backfill relies on are untouched.
#[test]
fn an_unsealed_placeholder_holds_no_packet_a_reader_accepts() {
    let t = Tmp::new("unseal");
    let m = t.member("d.bin", &bytes(10, 50_000));
    let names = create(&t.0, &m, 0, CreatePlan::ENGINE, &CreateControl::default()).unwrap();
    let mut critical = std::fs::read(t.0.join(&names[0])).unwrap();
    let mut seen = 0;
    crate::par2::scan_packets(&critical, |_| seen += 1);
    assert!(
        seen >= 3,
        "the fixture is not a critical block: {seen} packets"
    );
    let len = critical.len();
    packets::unseal_placeholder(&mut critical);
    assert_eq!(critical.len(), len);
    let mut after = Vec::new();
    crate::par2::scan_packets(&critical, |p| after.push(p.ptype));
    assert_eq!(
        after,
        vec![*TYPE_CREATOR],
        "a placeholder packet other than the Creator still verifies"
    );
    // Its framing is intact, which is what `critical_index` walks.
    let _ = critical_index(&critical);
}
