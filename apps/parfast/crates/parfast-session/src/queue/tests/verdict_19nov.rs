//! The desktop verify's verdict against the CLI's, 19 Nov 2026 parfast
//! sweep F29 and F30. A child of `queue::tests`, so `tmp`, `until` and
//! the set builders are in scope; in a file of its own for `queue.rs`'s
//! size ceiling.

use super::*;

/// The set `built_set` makes, with NO recovery volumes: an index alone.
fn index_only_set(tag: &str) -> (PathBuf, Session) {
    let (d, s) = built_set(tag);
    for e in std::fs::read_dir(&d).expect("dir").flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if n.contains(".vol") {
            std::fs::remove_file(e.path()).expect("drop a volume");
        }
    }
    (d, s)
}

fn verify(s: &Session, d: &Path) -> JobSnapshot {
    let id = s.submit(JobSpec::Verify {
        verify: VerifySpec {
            par2: d.join("set.par2"),
            extra_dirs: Vec::new(),
            options: Default::default(),
        },
    });
    until(s, "the verify", |q| {
        q.jobs
            .iter()
            .find(|j| j.id == id)
            .is_some_and(|j| j.state.finished())
    });
    s.job(id).expect("the verify snapshot")
}

/// F30: an index-only set with one member renamed in place is a RENAME,
/// which needs no parity: `parfast v` exits 1 ("Repair is possible") and
/// the session's own Repair finishes it. The session's Verify read only
/// the parity count, exited 2 and said Unrepairable. It credits the
/// whole-file donor the way the CLI does now, and the verdict agrees.
#[test]
fn an_index_only_rename_is_repairable_as_the_cli_says() {
    let (d, s) = index_only_set("f30-index-only-rename");
    std::fs::rename(d.join("charlie.bin"), d.join("IMG_4417.dat")).expect("rename");
    let snap = verify(&s, &d);
    let code = snap.result.as_ref().and_then(|r| r.exit_code);
    let survey = snap.survey.as_ref().expect("a survey");
    assert_eq!(code, Some(1), "{:?}", snap.log_tail);
    assert_eq!(survey.verdict, Verdict::Repairable);
    let row = survey
        .files
        .iter()
        .find(|f| f.name == "charlie.bin")
        .expect("the renamed member");
    assert_eq!(row.status, crate::survey::FileStatus::Misnamed, "{row:?}");
    // The control: the same set with the member GONE is unrepairable.
    std::fs::remove_file(d.join("IMG_4417.dat")).expect("remove");
    let gone = verify(&s, &d);
    assert_eq!(gone.result.as_ref().and_then(|r| r.exit_code), Some(2));
    assert_eq!(
        gone.survey.as_ref().map(|m| m.verdict),
        Some(Verdict::Unrepairable)
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// F29: the verdict a snapshot carries is the exit code's, whatever the
/// recovery-file arithmetic alone says. A set whose recovery members are
/// whole but whose NON-recovery member is missing exits 2, and the model
/// read only the recovery members and said Complete, in green, beside it.
#[test]
fn every_exit_code_has_one_verdict() {
    assert_eq!(Verdict::of_exit(0), Verdict::Complete);
    assert_eq!(Verdict::of_exit(1), Verdict::Repairable);
    for code in [2, 3, 5, 6] {
        assert_eq!(Verdict::of_exit(code), Verdict::Unrepairable, "exit {code}");
    }
}
