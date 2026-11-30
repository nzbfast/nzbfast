//! Create-side unit pins for the 18 Nov 2026 Mythos parfast sweep: the
//! memory-cap notice (M42) and the `-l` layout (M40). The through-the-
//! binary half is `tests/integration/cli_mythos.rs`.

use super::*;

fn planned(counts: &[usize]) -> Vec<par2gen::PlannedFile> {
    let mut v = vec![par2gen::PlannedFile {
        name: "set.par2".into(),
        first_exponent: 0,
        blocks: 0,
        bytes: 1,
    }];
    let mut first = 0;
    for &c in counts {
        v.push(par2gen::PlannedFile {
            name: format!("set.vol{first}+{c}.par2"),
            first_exponent: first,
            blocks: c,
            bytes: 1,
        });
        first += c;
    }
    v
}

/// M42: the memory cap moving `-n`'s count is said, naming the memory
/// limit and `-m`, on stderr; a layout that matches the request says
/// nothing, and the default split (which asks for no count) says nothing
/// either however the cap reshapes it.
#[test]
fn the_memory_cap_overriding_n_is_said_and_names_m() {
    let n1 = Options {
        recovery_files: Some(1),
        ..Default::default()
    };
    let mut sink = Sink::buffered();
    sink.set_level(-2);
    say_when_the_cap_moved_the_count(&n1, &mut sink, 8, 67_108_864, &planned(&[4, 4]));
    let (out, err) = sink.take();
    assert_eq!(out, "");
    assert_eq!(
        err,
        "Writing 2 recovery files where -n1 asks for 1: one file can hold at most 4 recovery \
         blocks of 67108864 bytes under the memory limit (raise it with -m).\n"
    );

    // As asked: silent.
    let mut sink = Sink::buffered();
    say_when_the_cap_moved_the_count(&n1, &mut sink, 8, 67_108_864, &planned(&[8]));
    assert_eq!(sink.take(), (String::new(), String::new()));

    // `-u` asks for the variable count (8 blocks: 4 files) in equal sizes.
    let u = Options {
        uniform: true,
        ..Default::default()
    };
    let mut sink = Sink::buffered();
    say_when_the_cap_moved_the_count(&u, &mut sink, 8, 4096, &planned(&[1, 1, 1, 1, 1, 1, 1, 1]));
    assert!(
        sink.take()
            .1
            .starts_with("Writing 8 recovery files where -u asks for 4:")
    );

    // No `-n`, no `-u`: nothing was promised.
    let mut sink = Sink::buffered();
    say_when_the_cap_moved_the_count(
        &Options::default(),
        &mut sink,
        8,
        4096,
        &planned(&[1, 1, 2, 2, 2]),
    );
    assert_eq!(sink.take(), (String::new(), String::new()));
}

/// M40 (A-F4): `-l`'s ceiling is the largest member's block count rounded
/// UP, as the reference rounds it, and never below one.
#[test]
fn the_limit_ceiling_rounds_the_largest_member_up() {
    let l = Options {
        limit: true,
        ..Default::default()
    };
    assert_eq!(volume_ceiling(&l, 5, 4), Some(2));
    assert_eq!(volume_ceiling(&l, 8, 4), Some(2));
    assert_eq!(volume_ceiling(&l, 100_500, 1000), Some(101));
    assert_eq!(volume_ceiling(&l, 1, 4), Some(1));
    // `--volume-blocks` is still a ceiling beside it, and the tighter wins.
    let both = Options {
        limit: true,
        volume_blocks: Some(1),
        ..Default::default()
    };
    assert_eq!(volume_ceiling(&both, 5, 4), Some(1));
    assert_eq!(volume_ceiling(&Options::default(), 5, 4), None);
}

/// M38's belt in the engine: the PREVIEW of a set whose first exponent is
/// at the top of `usize` answers (with saturated exponents the create
/// would then refuse) rather than overflowing. `parfast c -f<u64 max> -c2`
/// panicked a debug build here, in `volume_layout`, before anything had
/// checked the range; the CLI now refuses that `-f` at the parse, so this
/// is reached only by a host building a plan by hand.
#[test]
fn a_preview_at_the_top_of_the_exponent_space_does_not_overflow() {
    let plan = par2gen::CreatePlan::ENGINE.with_first_exponent(usize::MAX);
    let files = par2gen::plan_files(&[("a.bin".to_string(), 4096)], "set", 512, 2, plan);
    assert_eq!(files.len(), 3, "{files:?}");
    assert!(files[1..].iter().all(|f| f.first_exponent == usize::MAX));
}

/// M39's truncated staging leftovers (`.<prefix>~.<pid>-<n>.tmp`) are this
/// set's own output when the kept part could only have come from one of
/// its names, and nothing else is.
#[test]
fn a_truncated_staging_leftover_is_the_sets_own_output() {
    let dir = std::env::temp_dir().join(format!("parfast-m39-guard-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let index = dir.join("arc.par2");
    for n in [
        ".arc.vol000+01.pa~.4242-0.tmp",
        ".arc.vol1~.4242-3.tmp",
        ".arc.pa~.4242-0.tmp",
        ".ar~.42-1.tmp",
        ".ARC.VOL7+8~.42-1.tmp",
    ] {
        assert!(is_own_output(&dir.join(n), Some(&index), "arc"), "{n}");
    }
    for n in [
        ".other~.4242-0.tmp",
        ".~.4242-0.tmp",
        ".arc.vol1~.tmp",
        ".arc.vol1~.4242-x.tmp",
        "arc.vol1~.4242-0.tmp",
        ".arcade~.4242-0.tmp",
    ] {
        assert!(!is_own_output(&dir.join(n), Some(&index), "arc"), "{n}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// M03: a stale volume the commit could NOT remove is a diagnosis on
/// stderr naming the file and the error (it still poisons the set), and
/// one it removed is a result line on stdout that `-q` keeps.
#[test]
fn each_swept_volume_is_said_and_a_failed_removal_is_a_diagnosis() {
    let swept = [
        par2gen::StaleVolume {
            name: "set.vol063+37.par2".into(),
            error: None,
        },
        par2gen::StaleVolume {
            name: "set.vol100+28.par2".into(),
            error: Some("Operation not permitted (os error 1)".into()),
        },
    ];
    let mut sink = Sink::buffered();
    sink.set_level(-1);
    say_what_the_commit_swept(&mut sink, &swept);
    let (out, err) = sink.take();
    assert_eq!(
        out,
        "Removed earlier recovery file set.vol063+37.par2: it describes content that has since \
         changed\n"
    );
    assert_eq!(
        err,
        "Could not remove earlier recovery file set.vol100+28.par2, which describes content \
         that has since changed and will make the new set fail to verify: Operation not \
         permitted (os error 1)\n"
    );
    // At `-q -q` the result line goes with every other result line; the
    // diagnosis does not.
    let mut silent = Sink::buffered();
    silent.set_level(-2);
    say_what_the_commit_swept(&mut silent, &swept);
    let (out, err) = silent.take();
    assert_eq!(out, "");
    assert!(err.starts_with("Could not remove earlier recovery file set.vol100+28.par2"));
}
