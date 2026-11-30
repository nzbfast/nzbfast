//! Finding M19 of the 18 Nov 2026 Mythos parfast sweep (F-F4): the
//! INDEX-ONLY create took no change stamps at all, so an ordinary write to
//! a member during the scan gave exit 0 and a set whose whole-file MD5 and
//! block checksums were taken over different contents - a false "damaged,
//! repair not possible" on an intact file. The recovery route's twin is
//! `a_same_length_write_during_a_non_fused_create_is_refused` in
//! `par2gen_tests.rs`.

use super::super::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[test]
fn a_write_during_an_index_only_create_is_refused() {
    use std::io::{Seek, SeekFrom, Write};
    let dir = std::env::temp_dir().join(format!(
        "nzbfast-par2gen-index-only-change-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("m.bin");
    std::fs::write(&path, vec![0x5Au8; 4 << 20]).unwrap();
    // An mtime well in the past, so the write below moves it even on a
    // filesystem with whole-second timestamps.
    std::fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600))
        .unwrap();
    let member = Member {
        name: "m.bin".into(),
        path: path.clone(),
    };
    let wrote = Arc::new(AtomicBool::new(false));
    let sink = {
        let (wrote, path) = (wrote.clone(), path.clone());
        move |phase: CreatePhase, done: u64, _total: u64| {
            if phase != CreatePhase::Verify || done == 0 || wrote.swap(true, Ordering::SeqCst) {
                return;
            }
            // Same length, past the 16 KiB head: the file id cannot see it.
            let mut w = std::fs::File::options().write(true).open(&path).unwrap();
            w.seek(SeekFrom::Start(2 << 20)).unwrap();
            w.write_all(&[0xA5u8; 1 << 20]).unwrap();
        }
    };
    let control = CreateControl::new(Some(Arc::new(sink)), None);
    let got = create_into_exact_controlled(
        &dir,
        std::slice::from_ref(&member),
        "set",
        Some(65_536),
        0,
        CreatePlan::ENGINE,
        None,
        &control,
    );
    assert!(
        wrote.load(Ordering::SeqCst),
        "the write was never injected, so this proves nothing"
    );
    let err = got.expect_err("an index-only create over a member written mid-scan must refuse");
    assert!(
        err.to_string()
            .contains("changed while the PAR2 set was being built"),
        "refused, but not by the change check: {err}"
    );
    let left: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    assert_eq!(
        left,
        vec!["m.bin".to_string()],
        "the refused create left files"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
