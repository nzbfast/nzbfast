//! Tests of `drop_spared_metadata` that the parent's (tail.rs) test
//! module does not carry. Kept beside the function so a lane that owns
//! disposition.rs can pin its own behaviour.

use super::*;
use std::sync::atomic::{AtomicU8, AtomicUsize};

fn tdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "nzbfast-get-disposition-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn slot(hint: &str, total: usize, missing: usize, errors: usize) -> Arc<FileSlot> {
    Arc::new(FileSlot {
        hint: hint.to_string(),
        hint_is_posted_name: true,
        yenc_votes: Default::default(),
        name_choice: AtomicU8::new(crate::unpack::NAME_UNDECIDED),
        is_par2_main: false,
        sample_skipped: false,
        par2_name_demoted: Default::default(),
        par2_sniffed: Default::default(),
        total_segments: total,
        posted_bytes: 0,
        remaining: AtomicUsize::new(0),
        missing: AtomicUsize::new(missing),
        errors: AtomicUsize::new(errors),
        deferred: AtomicUsize::new(0),
        abandoned: AtomicUsize::new(0),
        capture: std::sync::Mutex::new(None),
    })
}

/// 20 Nov 2026 sweep engine-4: the census now spares out-of-set
/// furniture whose gap is a CRC-failed article (`errors` > 0, nothing
/// missing). Its holed file sits under the yEnc name, which only the
/// slot's `slot_path` reaches, so the "short" test that selects the
/// spared slot must count `errors` too, or the job completes with the
/// holed file left looking real.
/// NEGATIVE CONTROL, run: without `errors` in `is_spared_slot` the holed
/// `info-grp.txt` survives.
#[test]
fn an_errors_only_spared_slot_has_its_holed_file_removed() {
    let d = tdir("errors-only");
    let ex = Arc::new(nzbkit::extract::Extractor::new(&d, 1, true));
    ex.anchor();
    ex.write(0, "info-grp.txt", 30_000, 0, &[b't'; 10_000])
        .unwrap();
    ex.write(0, "info-grp.txt", 30_000, 20_000, &[b't'; 10_000])
        .unwrap();
    let written = ex.slot_path(0).expect("the slot owns its file");
    assert!(written.exists());
    let s = slot("info.txt", 3, 0, 1);
    let kept = drop_spared_metadata(&d, &["info.txt".to_string()], &[s], &ex, &[]);
    assert!(kept.is_empty(), "{kept:?}");
    assert!(
        !written.exists(),
        "the holed file of a CRC-spared slot must be removed"
    );
    let _ = std::fs::remove_dir_all(&d);
}
