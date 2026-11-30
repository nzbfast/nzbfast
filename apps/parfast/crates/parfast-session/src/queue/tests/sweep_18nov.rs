//! The 18 Nov 2026 parfast sweep's queue-level regressions
//! (findings 10, 11
//! and 18), split out of `queue.rs`'s test module at the size gate's
//! 4,000-line file ceiling. A child of that module, so its helpers
//! (`tmp`, `until`, `built_set`, ...) and imports are in scope.

use super::*;

/// 18 Nov 2026 sweep, finding 11: a checksum create's cancellation
/// boundary is the moment before it PUBLISHES. A Cancel accepted
/// while the last file hashed used to replace the existing manifest
/// and then report `cancelled`. Now a cancel that lands with the
/// manifest staged leaves the old one byte for byte, and a cancel
/// that lands after the rename reports Done and names the file.
#[test]
fn a_checksum_cancel_before_publication_keeps_the_old_manifest() {
    for after_publication in [false, true] {
        let d = tmp(&format!("cksum-cancel-publish-{after_publication}"));
        std::fs::write(d.join("payload.bin"), vec![9u8; 4_096]).expect("payload");
        let out = d.join("sums.sha256");
        const OLD: &[u8] = b"the manifest that was already here\n";
        std::fs::write(&out, OLD).expect("old manifest");
        let seam = if after_publication {
            &runner::CHECKSUM_PUBLISHED_SEAM
        } else {
            &runner::CHECKSUM_STAGED_SEAM
        };
        let _seam = {
            let out = out.clone();
            seam.add(Arc::new(move |job: &Job| {
                if let JobSpec::ChecksumCreate { checksum_create } = &job.spec
                    && checksum_create.output == out
                {
                    job.control.cancel();
                }
            }))
        };
        let s = Session::new(None);
        let id = s.submit(JobSpec::ChecksumCreate {
            checksum_create: ChecksumCreateSpec {
                sources: vec![Source {
                    path: d.join("payload.bin"),
                    recursive: false,
                }],
                format: ChecksumFormat::Sha256,
                output: out.clone(),
                relative: false,
            },
        });
        let q = until(&s, "the checksum create", |q| {
            q.jobs.iter().any(|j| j.id == id && j.state.finished())
        });
        let job = q.jobs.iter().find(|j| j.id == id).expect("the job");
        let now = std::fs::read(&out).expect("a manifest");
        if after_publication {
            assert_eq!(job.state, JobState::Done, "{job:?}");
            assert_ne!(now, OLD, "the published manifest is the new one");
            let r = job
                .result
                .as_ref()
                .expect("a published create names its result");
            assert_eq!(r.written.len(), 1, "{r:?}");
            assert_eq!(r.written[0].name, "sums.sha256", "{r:?}");
        } else {
            assert_eq!(job.state, JobState::Cancelled, "{job:?}");
            assert_eq!(
                now, OLD,
                "a cancelled create replaced the existing manifest"
            );
            assert!(job.result.is_none(), "{job:?}");
            // ...and left no staged file behind beside it.
            let names: Vec<String> = std::fs::read_dir(&d)
                .expect("dir")
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            assert_eq!(
                names.len(),
                2,
                "payload and the old manifest only: {names:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// 18 Nov 2026 sweep, finding 10's app half: `purged` reports what
/// HAPPENED. It was `purge && repaired`, so a rename-only repair -
/// which returned before the engine's cleanup - said "purged" over an
/// index and volumes still on disk. Whatever the engine does about
/// that case, the flag must agree with the disk; and an ordinary
/// purge repair, which does remove the set, still says so.
#[test]
fn a_repairs_purged_flag_agrees_with_the_disk() {
    for rename_only in [false, true] {
        let tag = format!("purged-truth-{rename_only}");
        let (d, s) = built_set(&tag);
        if rename_only {
            // The whole payload, under the wrong name: nothing to
            // rebuild, one member to rename back.
            std::fs::rename(d.join("alpha.bin"), d.join("renamed.bin")).expect("rename");
        } else {
            let mut alpha = std::fs::read(d.join("alpha.bin")).expect("member");
            for b in &mut alpha[1_000..1_400] {
                *b ^= 0x5a;
            }
            std::fs::write(d.join("alpha.bin"), &alpha).expect("damage");
        }
        let id = s.submit(JobSpec::Repair {
            repair: crate::job::RepairSpec {
                par2: d.join("set.par2"),
                extra_dirs: Vec::new(),
                options: Default::default(),
                purge: true,
                keep_damaged: false,
            },
        });
        let q = until(&s, "the repair", |q| {
            q.jobs
                .iter()
                .find(|j| j.id == id)
                .is_some_and(|j| j.state.finished())
        });
        let job = q.jobs.iter().find(|j| j.id == id).expect("the repair");
        assert_eq!(job.state, JobState::Done, "{tag}: {job:?}");
        assert!(d.join("alpha.bin").exists(), "{tag}: the restored member");
        let left: Vec<String> = std::fs::read_dir(&d)
            .expect("dir")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".par2"))
            .collect();
        let r = job.result.as_ref().expect("a result");
        assert_eq!(
            r.purged,
            left.is_empty(),
            "{tag}: purged={} with {left:?} still on disk",
            r.purged
        );
        if !rename_only {
            assert!(r.purged, "{tag}: an ordinary purge repair removes the set");
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// 18 Nov 2026 sweep, finding 18: a create's `written` lists only what
/// THIS create published. Two overwrite creates over one base, the
/// first from exponent 99 and the second from 0: the second used to
/// claim the first's `set.vol099+1.par2` - untouched, same bytes,
/// same mtime - as newly written.
#[test]
fn an_overwrite_create_does_not_claim_an_older_runs_volume() {
    use crate::job::{BlockSpec, CreateSpec, PathMode, RecoverySpec, UnicodePolicy, VolumeSpec};
    let d = tmp("written-is-this-run");
    std::fs::write(d.join("a.bin"), vec![3u8; 50_000]).expect("member");
    let spec = |first: u64| CreateSpec {
        sources: vec![Source {
            path: d.join("a.bin"),
            recursive: false,
        }],
        path_mode: PathMode::Basename,
        base_path: None,
        block: Some(BlockSpec::Size { size: 4_096 }),
        recovery: Some(RecoverySpec::Count { count: 1 }),
        output: d.join("set.par2"),
        volumes: VolumeSpec::Pow2,
        first_recovery_block: first,
        comment: String::new(),
        overwrite: true,
        std_naming: false,
        unicode: UnicodePolicy::Auto,
        perf: Default::default(),
    };
    let run = |spec: CreateSpec| {
        let s = Session::new(None);
        let id = s.submit(JobSpec::Create { create: spec });
        let q = until(&s, "the create", |q| {
            q.jobs.iter().any(|j| j.id == id && j.state.finished())
        });
        let job = q.jobs.iter().find(|j| j.id == id).expect("the job").clone();
        assert_eq!(job.state, JobState::Done, "create: {job:?}");
        let mut names: Vec<String> = job
            .result
            .expect("a result")
            .written
            .into_iter()
            .map(|w| w.name)
            .collect();
        names.sort();
        names
    };
    let first = run(spec(99));
    let old_volume: Vec<&String> = first.iter().filter(|n| n.contains(".vol")).collect();
    assert_eq!(old_volume.len(), 1, "{first:?}");
    let old_volume = old_volume[0].clone();
    assert!(old_volume.contains("99"), "{first:?}");
    let second = run(spec(0));
    assert!(
        d.join(&old_volume).exists(),
        "the old volume stays on disk under the overwrite rule"
    );
    assert!(
        !second.contains(&old_volume),
        "the second create claimed the first's {old_volume}: {second:?}"
    );
    assert_eq!(second.len(), 2, "index + one new volume: {second:?}");
    assert!(second.contains(&"set.par2".to_string()), "{second:?}");
    let _ = std::fs::remove_dir_all(&d);
}
