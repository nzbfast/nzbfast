//! Sweep 18 Nov 2026 B113, B115 and B116, the `extract_nested_capped`
//! defects about WHERE the recursion goes: a directory entered twice, a
//! scratch dir left holding fresh output when the recursion into it
//! errored, and a nested sweep parking its deletes inside the job.
use super::*;
use crate::rarfixtures::{Member, stored_archive};

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "nzbfast-nestvisit-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Every file name under `d`, relative, `.nzbfast*` scratch included,
/// its components joined with `/` on every platform so the expected
/// `Pack/Sub/b.txt` spellings below hold on Windows too (where the
/// native separator is `\`).
fn tree(d: &std::path::Path) -> Vec<String> {
    fn walk(root: &std::path::Path, d: &std::path::Path, out: &mut Vec<String>) {
        for e in std::fs::read_dir(d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(root, &p, out);
            } else {
                let rel: Vec<String> = p
                    .strip_prefix(root)
                    .unwrap()
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect();
                out.push(rel.join("/"));
            }
        }
    }
    let mut out = Vec::new();
    walk(d, d, &mut out);
    out.sort();
    out
}

/// B113: an outer archive unpacking to `Pack/a.rar` AND `Pack/Sub/{b,c}.rar`
/// put both `Pack` and `Pack/Sub` in the visit list. The visit to `Pack`
/// seeded and unpacked `Pack/Sub` (two stems, so it kept both archives),
/// and the second visit unpacked them again as `extracted-1-` copies.
#[test]
fn a_nested_directory_is_entered_once() {
    let d = tmpdir("b113");
    let a = stored_archive(&[Member::bare(b"a.txt", b"alpha\n")]);
    let b = stored_archive(&[Member::bare(b"b.txt", b"bravo\n")]);
    let c = stored_archive(&[Member::bare(b"c.txt", b"charlie\n")]);
    let outer = stored_archive(&[
        Member::unix(b"Pack/a.rar", &a),
        Member::unix(b"Pack/Sub/b.rar", &b),
        Member::unix(b"Pack/Sub/c.rar", &c),
    ]);
    std::fs::write(d.join("outer.rar"), outer).unwrap();
    assert_eq!(extract_nested(&d, None, 0).unwrap(), NestOutcome::Produced);
    let files = tree(&d);
    for want in ["Pack/a.txt", "Pack/Sub/b.txt", "Pack/Sub/c.txt"] {
        assert!(files.iter().any(|f| f == want), "{want} missing: {files:?}");
    }
    assert!(
        !files.iter().any(|f| f.contains("extracted-")),
        "nothing is unpacked twice: {files:?}"
    );
    std::fs::remove_dir_all(&d).unwrap();
}

/// B115: the `idir == dir` arm moved this pass's new top-level output
/// into `.nzbfast-nest`, then `?`-returned on a recursion error before
/// the lift, so the payload sat in a hidden directory every walker skips.
/// The error still propagates; the output comes back first.
#[test]
fn a_failed_nest_recursion_lifts_its_scratch_dir_back() {
    let d = tmpdir("b115");
    let inner = stored_archive(&[Member::bare(b"movie.mkv", b"movie bytes\n")]);
    let outer = stored_archive(&[Member::bare(b"inner.rar", &inner)]);
    std::fs::write(d.join("outer.rar"), outer).unwrap();
    let got = {
        let _fault = scratch_read_fault::Arm::new();
        extract_nested(&d, None, 1)
    };
    assert!(
        got.is_err(),
        "the injected failure still propagates: {got:?}"
    );
    let files = tree(&d);
    assert!(
        files.iter().any(|f| f == "inner.rar"),
        "the fresh output is back at the top level: {files:?}"
    );
    assert!(
        !files.iter().any(|f| f.starts_with(".nzbfast-nest")),
        "no scratch dir is left holding it: {files:?}"
    );
    std::fs::remove_dir_all(&d).unwrap();
}

/// B116: a nested level's obfuscated sweep computed its Trash staging
/// root from the LEVEL dir, so a set swept in `job/.nzbfast-nest` parked
/// its volumes in `job/.nzbfast-trash`, inside the job tree that
/// finalize renames or moves the moment the tail ends - the queued paths
/// went stale and the volumes rode into the library. The root is taken
/// once, beside the job the ladder entered at.
#[test]
fn a_nested_obfuscated_sweep_parks_beside_the_job_not_inside_it() {
    let root = tmpdir("b116");
    let job = root.join("job");
    std::fs::create_dir_all(&job).unwrap();
    let inner = stored_archive(&[Member::bare(b"movie.mkv", b"movie bytes\n")]);
    // A hash name with `Rar!` magic: the obfuscated arm's shape.
    let outer = stored_archive(&[Member::bare(b"9f2c4e1a7b3d5f60", &inner)]);
    std::fs::write(job.join("outer.rar"), outer).unwrap();
    super::obfuscated::LAST_SWEEP_STAGING.with(|l| *l.borrow_mut() = None);
    assert_eq!(
        extract_nested(&job, None, 1).unwrap(),
        NestOutcome::Produced
    );
    assert!(job.join("movie.mkv").exists());
    let used = super::obfuscated::LAST_SWEEP_STAGING.with(|l| l.borrow().clone());
    assert_eq!(
        used,
        Some(root.join(".nzbfast-trash")),
        "the nested sweep must park beside the job"
    );
    std::fs::remove_dir_all(&root).unwrap();
}

/// B113 x B114: a directory this pass PRODUCED an archive into, which
/// also holds the user's own pre-existing subfolder. The produced layer
/// is spent; the user's subfolder is visited on its own, unspendable, and
/// keeps its archive - on an offline `extract`, where depth 0 is theirs.
#[test]
fn a_users_subfolder_inside_a_produced_layer_is_still_theirs() {
    let d = tmpdir("b113x114");
    let new = stored_archive(&[Member::bare(b"new.txt", b"new\n")]);
    let mine = stored_archive(&[Member::bare(b"mine.txt", b"mine\n")]);
    std::fs::create_dir_all(d.join("X/Y")).unwrap();
    std::fs::write(d.join("X/Y/mine.rar"), &mine).unwrap();
    let outer = stored_archive(&[Member::unix(b"X/new.rar", &new)]);
    std::fs::write(d.join("outer.rar"), outer).unwrap();
    assert_eq!(extract_nested(&d, None, 0).unwrap(), NestOutcome::Produced);
    assert!(d.join("X/new.txt").exists());
    assert!(d.join("X/Y/mine.txt").exists());
    assert!(!d.join("X/new.rar").exists(), "the produced layer is spent");
    assert!(
        d.join("X/Y/mine.rar").exists(),
        "the user's archive is kept"
    );
    let files = tree(&d);
    assert!(!files.iter().any(|f| f.contains("extracted-")), "{files:?}");
    std::fs::remove_dir_all(&d).unwrap();
}
