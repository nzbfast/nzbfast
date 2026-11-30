//! The mapped transform arm's progress (finding M44 of the 18 Nov 2026
//! Mythos parfast sweep, A-F12): its fold phase must move while it runs.

use super::super::*;
use std::sync::{Arc, Mutex};

/// Distinct, non-periodic bytes (a periodic payload defeats a repairer's
/// sliding scan; irrelevant here, but the fixture is the house shape).
fn payload(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

/// A create at the transform's own admission floor, at a block size wide
/// enough for several stripes (4 KiB is 2,048 words against the 512-word
/// stripe), over two members so the fused arm stands down, in one batch so
/// the stripe-first arm does too: the mapped arm is what is left. Its fold
/// phase must report progress BETWEEN its begin and its finish; before the
/// fix it reported nothing there, and a create's meter sat at 0% for the
/// whole transform.
#[test]
fn the_mapped_transform_arm_reports_its_fold_as_it_goes() {
    if matches!(std::env::var("NZBFAST_NTT").as_deref(), Ok("0") | Ok("off"))
        || std::env::var("NZBFAST_PAR2GEN_MAP").as_deref() == Ok("0")
    {
        return;
    }
    let bs = 4096usize;
    let (slices, rows) = ntt_range::floor_shape_for_tests(bs);
    let dir = std::env::temp_dir().join(format!(
        "nzbfast-par2gen-ntt-progress-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let members: Vec<Member> = [
        ("payload.bin", payload((slices - 1) * bs, 7)),
        ("tail.bin", payload(bs / 2, 11)),
    ]
    .into_iter()
    .map(|(name, bytes)| {
        let path = dir.join(name);
        std::fs::write(&path, &bytes).unwrap();
        Member {
            name: name.to_string(),
            path,
        }
    })
    .collect();

    let heard: Arc<Mutex<Vec<(u64, u64)>>> = Arc::default();
    let sink = {
        let heard = heard.clone();
        move |phase: CreatePhase, done: u64, total: u64| {
            if phase == CreatePhase::Fold {
                heard.lock().unwrap().push((done, total));
            }
        }
    };
    let control = CreateControl::new(Some(Arc::new(sink)), None);
    let before = ntt_range::cold_builds_for_tests();
    create_into_exact_controlled(
        &dir,
        &members,
        "set",
        Some(bs as u64),
        rows,
        CreatePlan::ENGINE,
        None,
        &control,
    )
    .unwrap();
    assert!(
        ntt_range::cold_builds_for_tests() > before,
        "the create built no transform plan at {slices} x {rows}, so it never reached the \
         mapped arm and this proves nothing"
    );
    let heard = heard.lock().unwrap().clone();
    assert!(
        heard.iter().any(|&(done, total)| done > 0 && done < total),
        "the fold phase never moved between its begin and its finish: {heard:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Every `.par2` file `create_into_exact_controlled` wrote into `dir`,
/// by name, with its bytes.
fn par2_files(dir: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".par2"))
        .map(|e| {
            (
                e.file_name().to_string_lossy().into_owned(),
                std::fs::read(e.path()).unwrap(),
            )
        })
        .collect();
    v.sort();
    v
}

/// The same mapped-arm create as above, into its own directory, with the
/// test-only transform fault (`FAULT_ROWS_PAST_ZERO`) set or not.
fn mapped_create(tag: &str, fault: bool) -> (Vec<(String, Vec<u8>)>, usize) {
    let bs = 4096usize;
    let (slices, rows) = ntt_range::floor_shape_for_tests(bs);
    // A one-row batch at exponent 0 IS the all-ones row, which no probe
    // can do better on; the test means something only past it.
    assert!(
        rows > 1,
        "the floor shape is one row, so this proves nothing"
    );
    let dir = std::env::temp_dir().join(format!(
        "nzbfast-par2gen-ntt-probe-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let members: Vec<Member> = [
        ("payload.bin", payload((slices - 1) * bs, 7)),
        ("tail.bin", payload(bs / 2, 11)),
    ]
    .into_iter()
    .map(|(name, bytes)| {
        let path = dir.join(name);
        std::fs::write(&path, &bytes).unwrap();
        Member {
            name: name.to_string(),
            path,
        }
    })
    .collect();
    super::FAULT_ROWS_PAST_ZERO.with(|f| f.set((fault, 0)));
    let control = CreateControl::new(None, None);
    create_into_exact_controlled(
        &dir,
        &members,
        "set",
        Some(bs as u64),
        rows,
        CreatePlan::ENGINE,
        None,
        &control,
    )
    .unwrap();
    let fired = super::FAULT_ROWS_PAST_ZERO.with(|f| {
        let (_, n) = f.get();
        f.set((false, 0));
        n
    });
    let out = par2_files(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    (out, fired)
}

/// THE SELF-CHECK MUST BE ABLE TO FAIL (18 Nov 2026 Mythos sweep B037).
/// A default create starts at exponent 0, and row 0 is the all-ones row:
/// a transform whose every OTHER row is wrong - the shape a broken
/// twiddle, Rader kernel or GF table leaves - still gets row 0 right.
/// Probing row 0 logged "probe ok" over exactly that and shipped the
/// wrong rows. With the fault injected, the create must notice, recompute
/// by the fold and write the same bytes a clean create writes.
///
/// Negative control: with `probe_index` answering 0 the fault reaches
/// the volumes and the two sets differ.
#[test]
fn a_transform_wrong_past_row_zero_is_caught_and_refolded() {
    if matches!(std::env::var("NZBFAST_NTT").as_deref(), Ok("0") | Ok("off"))
        || std::env::var("NZBFAST_PAR2GEN_MAP").as_deref() == Ok("0")
    {
        return;
    }
    let (clean, fired_clean) = mapped_create("clean", false);
    assert_eq!(fired_clean, 0);
    let (faulted, fired) = mapped_create("fault", true);
    assert!(
        fired > 0,
        "the fault seam never ran, so the create did not reach a transform arm on this \
         thread and this proves nothing"
    );
    assert_eq!(clean.len(), faulted.len());
    assert!(clean.len() > 1, "an index and at least one volume");
    for ((na, a), (nb, b)) in clean.iter().zip(&faulted) {
        assert_eq!(na, nb);
        assert!(a == b, "{na}: a transform wrong past row 0 was shipped");
    }
}

/// F48. The probed row is never one whose exponent is 0 mod 257 while
/// another row exists: there the 257-point dimension reads only its DC
/// leaf and the leaf kernels go unchecked. The step back is one row, and
/// a one-row batch keeps its only row.
#[test]
fn the_probe_row_avoids_the_dc_leaf() {
    assert_eq!(
        super::probe_index(0, 258),
        256,
        "257 is a DC row: step back"
    );
    assert_eq!(super::probe_index(0, 257), 256, "256 is not");
    assert_eq!(super::probe_index(1, 257), 255, "1 + 256 = 257: step back");
    assert_eq!(
        super::probe_index(257, 1),
        0,
        "a single row has no alternative"
    );
    assert_eq!(super::probe_index(0, 1), 0);
    for first in 0..600 {
        for count in 2..600 {
            let at = super::probe_index(first, count);
            assert!(at < count && !(first + at).is_multiple_of(257));
        }
    }
}
