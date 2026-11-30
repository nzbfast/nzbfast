//! The pane's preview lists the volume files the run then writes, whatever
//! budget the job before it left published (Mythos sweep 18 Nov 2026, M42
//! desktop half, G-F6).
//!
//! The engine splits a volume whose accumulators would not fit the memory
//! budget, so the files a create writes depend on the budget it runs
//! under. `runner::apply_knobs` publishes each job's budget process-wide
//! and nothing restores it, and the preview used to read that published
//! figure: after a job under a large limit, a preview of a 512 MB job
//! listed ONE volume of 300 blocks where the run wrote two (256 + 44).
//! `pf_plan_preview` now prices the layout under the budget the job will
//! get (`planner::job_budget_total`, from the session's settings).
//!
//! # Its own file, for `knobs.rs`'s reason
//!
//! It publishes a process-global budget on purpose, and reads the layout
//! that budget decides, so it needs a process to itself: cargo gives every
//! file under `tests/` one. ONE TEST IN THIS FILE.
//!
//! # The shape, and what it costs
//!
//! The accumulator budget is half the process budget, floored at 256 MiB
//! (`par2gen::accum_budget_from`), so a layout only depends on the budget
//! once one volume's recovery data passes 256 MiB. 300 recovery blocks of
//! 1 MiB over a single 1 MiB member is the smallest such set: one source
//! block to fold, 300 MiB written, and removed at the end.

use std::ffi::{CStr, CString, c_char};
use std::path::Path;

use parfast_ffi::{
    pf_job_snapshot, pf_job_submit, pf_plan_preview, pf_session_free, pf_session_new,
    pf_string_free,
};

fn take(p: *mut c_char) -> serde_json::Value {
    assert!(!p.is_null(), "the call answered NULL");
    // SAFETY: a non-null string this library allocated, freed once below.
    let text = unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned();
    // SAFETY: as above.
    unsafe { pf_string_free(p) };
    serde_json::from_str(&text).expect("JSON")
}

fn create_spec(dir: &Path, stem: &str, memory_mb: Option<u64>, count: u64) -> serde_json::Value {
    serde_json::json!({
        "kind": "create",
        "create": {
            "sources": [{ "path": dir.join(format!("{stem}.bin")), "recursive": false }],
            "path_mode": "basename",
            "block": { "size": 1_048_576 },
            "recovery": { "count": count },
            "output": dir.join(format!("{stem}.par2")),
            "volumes": { "scheme": "none" },
            "overwrite": true,
            "perf": { "memory_mb": memory_mb },
        }
    })
}

/// Submit `spec` and wait for it to finish.
fn run(s: *mut parfast_ffi::pf_session, spec: &serde_json::Value) -> serde_json::Value {
    let text = CString::new(spec.to_string()).expect("no NUL");
    // SAFETY: a live session and a NUL-terminated string.
    let id = unsafe { pf_job_submit(s, text.as_ptr()) };
    assert!(id > 0, "submit answered {id}");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(600);
    loop {
        // SAFETY: a live session.
        let snap = take(unsafe { pf_job_snapshot(s, id) });
        let state = snap["state"].as_str().unwrap_or_default().to_string();
        if ["done", "failed", "cancelled", "interrupted"].contains(&state.as_str()) {
            return snap;
        }
        assert!(std::time::Instant::now() < deadline, "{snap}");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[test]
fn the_preview_lists_the_volumes_the_run_writes_whatever_the_last_job_published() {
    nzbkit::mem::clear_process_budget();
    let d = std::env::temp_dir().join(format!("parfast-ffi-preview-budget-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("temp dir");
    std::fs::write(d.join("small.bin"), vec![3u8; 4_096]).expect("small");
    let member: Vec<u8> = (0..1_048_576u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(d.join("big.bin"), member).expect("big");

    // The session's Memory limit setting is 512 MB; the big create leaves
    // its own limit unset, so it runs under the setting.
    let settings = CString::new(r#"{"performance":{"memory_mb":512}}"#).expect("no NUL");
    // SAFETY: a NUL-terminated string.
    let s = unsafe { pf_session_new(settings.as_ptr()) };
    assert!(!s.is_null());

    // The job before it publishes a far larger budget: 8 GB, under which
    // 300 blocks of 1 MiB fit one volume.
    let first = run(s, &create_spec(&d, "small", Some(8_192), 1));
    assert_eq!(first["state"], "done", "{first}");
    assert_eq!(nzbkit::mem::process_budget().total, 8_192 << 20);

    // The preview, asked NOW, with 8 GB published.
    let big = create_spec(&d, "big", None, 300);
    let text = CString::new(big.to_string()).expect("no NUL");
    // SAFETY: a live session and a NUL-terminated string.
    let preview = take(unsafe { pf_plan_preview(s, text.as_ptr()) });
    let mut listed: Vec<String> = preview["files"]
        .as_array()
        .expect("files")
        .iter()
        .map(|f| f["name"].as_str().expect("name").to_string())
        .collect();
    listed.sort();

    let job = run(s, &big);
    assert_eq!(job["state"], "done", "{job}");
    let mut on_disk: Vec<String> = std::fs::read_dir(&d)
        .expect("dir")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("big.") && n.ends_with(".par2"))
        .collect();
    on_disk.sort();
    // SAFETY: from `pf_session_new`, freed once, nothing else using it.
    unsafe { pf_session_free(s) };
    let _ = std::fs::remove_dir_all(&d);

    assert_eq!(
        listed, on_disk,
        "the pane listed {listed:?} and the run wrote {on_disk:?}"
    );
    // And it is the split shape: 512 MB is a 256 MiB accumulator budget,
    // so 300 one-MiB blocks are two volumes, not one.
    assert_eq!(on_disk.len(), 3, "{on_disk:?}");
}
