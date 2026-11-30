//! A set under a folder whose name carries `?` or `*` (18 Nov 2026
//! Mythos whole-tree sweep B190). Both are ordinary characters in a macOS
//! or Linux file name - `Who Framed Roger Rabbit? (1988)` - and the
//! app's paths come out of a picker or a drop, never a shell. The CLI's
//! refusal of a wildcard in the set name is par2cmdline conformance for a
//! TYPED name, and it failed every create, verify and repair under such a
//! folder with exit 3. A child of `queue::tests`; posix only, because the
//! refusal it is about is (`cli::refuse_wildcard_set_name`).
//!
//! Negative control: without `literal_set_name` in the runner, the
//! create fails `create_failed` and the verify `load_failed`.

use super::*;
use crate::job::{BlockSpec, CreateSpec, PathMode, RecoverySpec, UnicodePolicy, VolumeSpec};

fn finished(s: &Session, id: i64, what: &str) -> JobSnapshot {
    until(s, what, |q| {
        q.jobs.iter().any(|j| j.id == id && j.state.finished())
    });
    s.job(id).expect("the job")
}

#[test]
fn a_set_under_a_folder_named_with_a_wildcard_character_creates_verifies_and_repairs() {
    let d = tmp("literal-b190");
    for odd in ["odd?dir", "star*dir"] {
        let sub = d.join(odd);
        std::fs::create_dir_all(&sub).unwrap();
        let bytes: Vec<u8> = (0..30_001usize)
            .map(|i| (i.wrapping_mul(31) % 251) as u8)
            .collect();
        std::fs::write(sub.join("alpha.bin"), &bytes).unwrap();
        let s = Session::new(None);
        let made = s.submit(JobSpec::Create {
            create: CreateSpec {
                sources: vec![Source {
                    path: sub.join("alpha.bin"),
                    recursive: false,
                }],
                path_mode: PathMode::Basename,
                base_path: None,
                block: Some(BlockSpec::Size { size: 2_048 }),
                recovery: Some(RecoverySpec::Percent { percent: 40.0 }),
                output: sub.join("set.par2"),
                volumes: VolumeSpec::Pow2,
                first_recovery_block: 0,
                comment: String::new(),
                overwrite: false,
                std_naming: false,
                unicode: UnicodePolicy::Auto,
                perf: Default::default(),
            },
        });
        let job = finished(&s, made, "the create");
        assert_eq!(job.state, JobState::Done, "{odd}: create {:?}", job.error);
        let verify = s.submit(
            serde_json::from_value(serde_json::json!({
                "kind": "verify",
                "verify": { "par2": sub.join("set.par2") },
            }))
            .unwrap(),
        );
        let job = finished(&s, verify, "the verify");
        assert_eq!(job.state, JobState::Done, "{odd}: verify {:?}", job.error);
        let mut damaged = bytes.clone();
        damaged[100] ^= 0xFF;
        std::fs::write(sub.join("alpha.bin"), &damaged).unwrap();
        let repair = s.submit(
            serde_json::from_value(serde_json::json!({
                "kind": "repair",
                "repair": { "par2": sub.join("set.par2") },
            }))
            .unwrap(),
        );
        let job = finished(&s, repair, "the repair");
        assert_eq!(job.state, JobState::Done, "{odd}: repair {:?}", job.error);
        assert!(
            std::fs::read(sub.join("alpha.bin")).unwrap() == bytes,
            "{odd}: the member is not its original bytes"
        );
    }
    let _ = std::fs::remove_dir_all(&d);
}
