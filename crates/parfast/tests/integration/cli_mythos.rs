//! The create and argument findings of the 18 Nov 2026 Mythos parfast
//! sweep (M08, M09, M38, M41, M42, M45), driven through the real binary.
//!
//! Every expected line and exit code here was measured against
//! par2cmdline-turbo 1.5.0 and par2cmdline 1.3.0 on the same day with the
//! same argv (they agree on every row below). Each test asserts what was
//! WRITTEN as well as the exit code, because several of these were an
//! optimistic exit code over the wrong files.

use std::path::Path;
use std::process::{Command, Output};

use crate::scratch::scratch;

fn parfast(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_parfast"))
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run parfast")
}

/// Deterministic, distinct bytes, so no two members collide.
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

fn two_members(dir: &Path) {
    std::fs::write(dir.join("a.bin"), bytes(1, 40_000)).unwrap();
    std::fs::write(dir.join("b.bin"), bytes(2, 17_000)).unwrap();
}

/// Every `.par2` in `dir`, sorted.
fn par2_files(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.to_ascii_lowercase().ends_with(".par2"))
        .collect();
    v.sort();
    v
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// M08: a `--std-naming` re-create over a glob that sweeps the first
/// run's `vol<first>-<last>` volumes back in skips them as the set's own
/// files, protects the two real members only, and verifies clean. Before
/// the fix the guard knew only `+`, so the volumes became members and
/// were then overwritten under the same names: exit 0, then `v` exit 2.
#[test]
fn a_std_naming_recreate_over_a_glob_skips_its_own_volumes() {
    let dir = scratch("m08-std-naming");
    two_members(&dir);
    let first = parfast(
        &dir,
        &[
            "c",
            "-q",
            "--std-naming",
            "-s4000",
            "-c8",
            "set.par2",
            "a.bin",
            "b.bin",
        ],
    );
    assert_eq!(first.status.code(), Some(0), "{first:?}");
    let vols = par2_files(&dir);
    assert_eq!(
        vols,
        [
            "set.par2",
            "set.vol0-0.par2",
            "set.vol1-2.par2",
            "set.vol3-6.par2",
            "set.vol7-7.par2"
        ],
        "the first run's names"
    );

    // The re-run names every file in the directory, as `*` would.
    let mut argv = vec!["c", "--std-naming", "-s4000", "-c8", "set.par2"];
    let names: Vec<String> = {
        let mut v: Vec<String> = std::fs::read_dir(&*dir)
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .collect();
        v.sort();
        v
    };
    argv.extend(names.iter().map(String::as_str));
    let again = parfast(&dir, &argv);
    let out = text(&again.stdout);
    assert_eq!(again.status.code(), Some(0), "{again:?}");
    assert!(out.contains("Source file count: 2"), "{out}");
    // The line names the volume by a full path whose separator is the
    // platform's (`\` on Windows), so compare its final component and
    // require a directory in front of it, as `/{v}` used to.
    for v in &vols {
        assert!(
            out.lines().any(|l| {
                l.strip_prefix("Skipping the recovery set's own file: ")
                    .map(Path::new)
                    .is_some_and(|p| {
                        p.file_name().is_some_and(|n| n == v.as_str())
                            && p.parent().is_some_and(|q| !q.as_os_str().is_empty())
                    })
            }),
            "{v} was not skipped:\n{out}"
        );
    }
    assert!(
        !out.contains("Opening: set.vol"),
        "a volume became a member:\n{out}"
    );
    assert_eq!(par2_files(&dir), vols, "the re-run wrote other names");

    let v = parfast(&dir, &["v", "-q", "set.par2"]);
    assert_eq!(
        v.status.code(),
        Some(0),
        "{}\n{}",
        text(&v.stdout),
        text(&v.stderr)
    );
    assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), bytes(1, 40_000));
}

/// M09: a listfile entry is a data file wherever the list sits, so
/// `c @list.txt out.par2` writes `out.par2` over BOTH listed files. It
/// used to write `a.bin.par2` over `b.bin` alone, at exit 0.
#[test]
fn a_listfile_before_the_set_name_is_all_data() {
    let dir = scratch("m09-listfile");
    two_members(&dir);
    std::fs::write(dir.join("list.txt"), "a.bin\nb.bin\n").unwrap();

    let made = parfast(&dir, &["c", "-s4000", "@list.txt", "out.par2"]);
    assert_eq!(made.status.code(), Some(0), "{made:?}");
    let out = text(&made.stdout);
    assert!(out.contains("Source file count: 2"), "{out}");
    assert!(
        out.contains("Opening: a.bin") && out.contains("Opening: b.bin"),
        "{out}"
    );
    assert_eq!(par2_files(&dir), ["out.par2", "out.vol0+1.par2"]);
    let v = parfast(&dir, &["v", "-q", "out.par2"]);
    assert_eq!(v.status.code(), Some(0), "{}", text(&v.stdout));
    // Both members are in the set: one gone is a repair, not a clean set.
    std::fs::rename(dir.join("a.bin"), dir.join("a.moved")).unwrap();
    assert_ne!(
        parfast(&dir, &["v", "-q", "out.par2"]).status.code(),
        Some(0)
    );
    std::fs::rename(dir.join("a.moved"), dir.join("a.bin")).unwrap();

    // A list alone names no set, and nothing is written.
    let alone = scratch("m09-listfile-alone");
    two_members(&alone);
    std::fs::write(alone.join("list.txt"), "a.bin\nb.bin\n").unwrap();
    let r = parfast(&alone, &["c", "-s4000", "@list.txt"]);
    assert_eq!(r.status.code(), Some(3), "{r:?}");
    assert_eq!(text(&r.stderr), "You must specify a Recovery file.\n");
    assert!(par2_files(&alone).is_empty());
}

/// M41: `c <file>` with no other source protects that file as
/// `<file>.par2`, under either spelling of the set name, as the reference
/// does. `c x.par2` with nothing to protect stays the refusal.
#[test]
fn a_lone_existing_file_is_the_single_source_shorthand() {
    for spelling in [&["a.bin"][..], &["-a", "a.bin"][..], &["-aa.bin"][..]] {
        let dir = scratch("m41-shorthand");
        std::fs::write(dir.join("a.bin"), bytes(1, 40_000)).unwrap();
        let mut argv = vec!["c", "-q", "-s4000"];
        argv.extend_from_slice(spelling);
        let made = parfast(&dir, &argv);
        assert_eq!(made.status.code(), Some(0), "{spelling:?}: {made:?}");
        assert_eq!(text(&made.stdout), "Opening: a.bin\nDone\n", "{spelling:?}");
        assert_eq!(
            par2_files(&dir),
            ["a.bin.par2", "a.bin.vol0+1.par2"],
            "{spelling:?}"
        );
        let v = parfast(&dir, &["v", "-q", "a.bin.par2"]);
        assert_eq!(
            v.status.code(),
            Some(0),
            "{spelling:?}: {}",
            text(&v.stdout)
        );
    }
    // The control: a name ending in `.par2` is never a source.
    let dir = scratch("m41-shorthand-control");
    std::fs::write(dir.join("a.par2"), bytes(1, 4_000)).unwrap();
    let r = parfast(&dir, &["c", "-q", "-s4000", "a.par2"]);
    assert_eq!(r.status.code(), Some(3), "{r:?}");
    assert_eq!(
        text(&r.stderr),
        "You must specify a list of files when creating.\n"
    );
    assert_eq!(par2_files(&dir), ["a.par2"]);
}

/// M38: an out-of-range recovery count is refused at exit 3 BEFORE the
/// header lays a single volume out. `--volume-blocks=1 -c2000000` used to
/// build 280 MB of plan and fail at exit 6 after the header, and
/// `-f<u64 max> -c2` panicked a debug build at `par2gen.rs:1164`.
#[test]
fn an_out_of_range_recovery_count_is_refused_before_any_layout() {
    let cases: &[(&[&str], &str)] = &[
        (
            &["--volume-blocks=1", "-c2000000"],
            "Invalid recoveryblockcount option: -c2000000\n",
        ),
        (
            &["-f18446744073709551615", "-c2"],
            "Invalid first block option: -f18446744073709551615\n",
        ),
        (&["-rm1000"], "Too many recovery blocks requested.\n"),
        // A count the parser cannot see coming, from a percentage: 300% of
        // 14,250 source blocks is 42,750 recovery blocks, inside the
        // reference's 65536 (it writes this set: a STATED divergence, see
        // `par2gen::check_recovery_count`) and past parfast's own 32768
        // ceiling, refused at 3 now rather than at 6 after the header.
        (
            &["--volume-blocks=1", "-b20000", "-r300"],
            "WARNING: Creating recovery file(s) with 300% redundancy.\n\
             Failed to create the recovery set: 42750 recovery slices exceeds the PAR2 limit \
             of 32768 - lower the redundancy or raise the block size\n",
        ),
    ];
    for (extra, want) in cases {
        let dir = scratch("m38-range");
        two_members(&dir);
        let mut argv = vec!["c"];
        if !extra.contains(&"-b20000") {
            argv.push("-s4000");
        }
        argv.extend_from_slice(extra);
        argv.extend(["out.par2", "a.bin", "b.bin"]);
        let r = parfast(&dir, &argv);
        assert_eq!(r.status.code(), Some(3), "{argv:?}: {r:?}");
        assert_eq!(&text(&r.stderr), want, "{argv:?}");
        assert!(
            !text(&r.stdout).contains("Recovery file count"),
            "{argv:?}: the header was printed:\n{}",
            text(&r.stdout)
        );
        assert!(
            par2_files(&dir).is_empty(),
            "{argv:?}: {:?}",
            par2_files(&dir)
        );
    }
}

/// M41: the reference's refusals, through the binary: exit 3, its line
/// on stderr and nothing else, and no file written. Each of these exited
/// 0 and wrote a set before the fix.
#[test]
fn the_reference_refusals_write_nothing() {
    let cases: &[(&[&str], &str)] = &[
        (
            &["-p", "out.par2"],
            "Cannot specify purge unless repairing or verifying.\n",
        ),
        (
            &["-N", "out.par2"],
            "Cannot specify Data Skipping unless reparing or verifying.\n",
        ),
        (
            &["-r0", "out.par2"],
            "Redundancy and Redundancysize not set.\n",
        ),
        (&["-r+30", "out.par2"], "Invalid redundancy option: -r+30\n"),
        (
            &["-b32769", "out.par2"],
            "Invalid block count option: -b32769\n",
        ),
        (
            &["-f1", "-f2", "-c1", "out.par2"],
            "Cannot specify first block twice.\n",
        ),
        (
            &["-m100", "-m200", "out.par2"],
            "Cannot specify memory limit twice.\n",
        ),
        (&["-t0", "out.par2"], "Invalid thread option: -t0\n"),
        (&["-ufoo", "out.par2"], "Invalid option: -ufoo\n"),
        (&["-v", "-q", "out.par2"], "Cannot use both -v and -q.\n"),
        (&["-"], "Invalid option specified: -\n"),
    ];
    for (extra, want) in cases {
        let dir = scratch("m41-refusals");
        two_members(&dir);
        let mut argv = vec!["c"];
        if !extra.contains(&"-b32769") {
            argv.push("-s4000");
        }
        argv.extend_from_slice(extra);
        argv.extend(["a.bin", "b.bin"]);
        let r = parfast(&dir, &argv);
        assert_eq!(r.status.code(), Some(3), "{argv:?}: {r:?}");
        assert_eq!(&text(&r.stderr), want, "{argv:?}");
        assert_eq!(text(&r.stdout), "", "{argv:?}");
        assert!(
            par2_files(&dir).is_empty(),
            "{argv:?}: {:?}",
            par2_files(&dir)
        );
    }
    // And the one the reference ACCEPTS, which must stay accepted: `-vq`
    // is `-v` there (the sweep's `-vq` row was false).
    let dir = scratch("m41-vq");
    two_members(&dir);
    let ok = parfast(&dir, &["c", "-vq", "-s4000", "out.par2", "a.bin", "b.bin"]);
    assert_eq!(ok.status.code(), Some(0), "{ok:?}");
    assert_eq!(par2_files(&dir), ["out.par2", "out.vol0+1.par2"]);
}

/// M41: over 100 percent the reference warns on stderr, at every level,
/// and still writes the set.
#[test]
fn redundancy_past_a_hundred_percent_warns_and_writes() {
    let dir = scratch("m41-r150");
    two_members(&dir);
    let r = parfast(
        &dir,
        &[
            "c", "-q", "-q", "-r150", "-s4000", "out.par2", "a.bin", "b.bin",
        ],
    );
    assert_eq!(r.status.code(), Some(0), "{r:?}");
    assert_eq!(
        text(&r.stderr),
        "WARNING: Creating recovery file(s) with 150% redundancy.\n"
    );
    assert_eq!(text(&r.stdout), "");
    assert_eq!(par2_files(&dir).len(), 6, "{:?}", par2_files(&dir));
}

/// M45 (A-N1): the reference prints "Skipping 0 byte file" whatever the
/// noise level, so `-q -q` must too: on stdout, the line and nothing else.
#[test]
fn the_zero_byte_notice_survives_q_q() {
    let dir = scratch("m45-zero");
    two_members(&dir);
    std::fs::write(dir.join("zero.bin"), b"").unwrap();
    let r = parfast(
        &dir,
        &["c", "-q", "-q", "-s4000", "out.par2", "a.bin", "zero.bin"],
    );
    assert_eq!(r.status.code(), Some(0), "{r:?}");
    let out = text(&r.stdout);
    assert_eq!(out.lines().count(), 1, "{out}");
    assert!(
        out.starts_with("Skipping 0 byte file: ") && out.trim_end().ends_with("zero.bin"),
        "{out}"
    );
    assert_eq!(text(&r.stderr), "");
    assert_eq!(par2_files(&dir), ["out.par2", "out.vol0+1.par2"]);
}

/// M45 (A-N2): a raised block size is said on stderr at `-q`, where it
/// used to be a `Level::Normal` stdout line `-q` removed.
#[test]
fn a_raised_block_size_is_said_at_q() {
    let dir = scratch("m45-raise");
    std::fs::write(dir.join("a.bin"), bytes(5, 145_000)).unwrap();
    let r = parfast(&dir, &["c", "-q", "-s4", "-c1", "out.par2", "a.bin"]);
    assert_eq!(r.status.code(), Some(0), "{r:?}");
    let err = text(&r.stderr);
    assert!(
        err.starts_with("Block size raised from 4 to 8: at 4 this payload needs 36250 slices"),
        "{err}"
    );
    assert_eq!(text(&r.stdout), "Opening: a.bin\nDone\n");
}

/// M42 (A-F10): when a per-volume ceiling makes `-n` write more files
/// than it asked for, the CLI says so on stderr, naming the ceiling. The
/// memory cap is the ceiling in the field; `--volume-blocks` is the one a
/// test can set cheaply, and both go through the same line (the memory
/// arm's wording is pinned at the unit level).
#[test]
fn a_ceiling_that_overrides_n_is_said() {
    let dir = scratch("m42-ceiling");
    two_members(&dir);
    let r = parfast(
        &dir,
        &[
            "c",
            "-q",
            "-s4000",
            "-c8",
            "-n1",
            "--volume-blocks=4",
            "out.par2",
            "a.bin",
            "b.bin",
        ],
    );
    assert_eq!(r.status.code(), Some(0), "{r:?}");
    assert_eq!(
        text(&r.stderr),
        "Writing 2 recovery files where -n1 asks for 1: one file can hold at most 4 \
         recovery blocks of 4000 bytes under --volume-blocks=4.\n"
    );
    assert_eq!(
        par2_files(&dir),
        ["out.par2", "out.vol0+4.par2", "out.vol4+4.par2"]
    );
    // The control: a ceiling that does not bind says nothing.
    let quiet = scratch("m42-ceiling-control");
    two_members(&quiet);
    let r = parfast(
        &quiet,
        &[
            "c",
            "-q",
            "-s4000",
            "-c8",
            "-n1",
            "--volume-blocks=8",
            "out.par2",
            "a.bin",
            "b.bin",
        ],
    );
    assert_eq!(r.status.code(), Some(0), "{r:?}");
    assert_eq!(text(&r.stderr), "");
    assert_eq!(par2_files(&quiet), ["out.par2", "out.vol0+8.par2"]);
}

/// M40 (A-F4): `-l` caps a volume at the largest member's block count
/// ROUNDED UP, the reference's bound. Members of 5, 4 and 3 bytes at `-s4`
/// allow 2 blocks a volume, not 1, so `-c127 -l` writes the reference's 64
/// volumes where it wrote 127 - names checked against par2cmdline-turbo
/// 1.5.0 and 1.3.0, which agree.
#[test]
fn limit_caps_a_volume_at_the_rounded_up_largest_member() {
    let dir = scratch("m40-limit");
    std::fs::write(dir.join("c.bin"), b"xxxxx").unwrap();
    std::fs::write(dir.join("d.bin"), b"yyyy").unwrap();
    std::fs::write(dir.join("e.bin"), b"zzz").unwrap();
    let r = parfast(
        &dir,
        &[
            "c", "-q", "-s4", "-c127", "-l", "out.par2", "c.bin", "d.bin", "e.bin",
        ],
    );
    assert_eq!(r.status.code(), Some(0), "{r:?}");
    let mut want = vec!["out.par2".to_string(), "out.vol000+1.par2".to_string()];
    want.extend((0..63).map(|k| format!("out.vol{:03}+2.par2", 1 + 2 * k)));
    assert_eq!(par2_files(&dir), want);
    let v = parfast(&dir, &["v", "-q", "out.par2"]);
    assert_eq!(v.status.code(), Some(0), "{}", text(&v.stdout));
}

/// M40 (A-F4, F-F5): `-l` writes the reference's LIMITED layout - whole
/// volumes of the largest member's block count at the top of the exponent
/// range, the exponential remainder below - under the reference's names,
/// and the set verifies. Measured against par2cmdline-turbo 1.5.0 (and
/// 1.3.0, identical): this wrote `vol07+8 vol15+5` and `vol07+08 vol15+10
/// vol25+10 vol35+05` before.
#[test]
fn limit_writes_the_references_limited_layout() {
    for (count, want) in [
        ("-c20", &["00+01", "01+02", "03+04", "07+03", "10+10"][..]),
        (
            "-c40",
            &[
                "00+01", "01+02", "03+04", "07+03", "10+10", "20+10", "30+10",
            ][..],
        ),
    ] {
        let dir = scratch("m40-limited");
        two_members(&dir);
        let r = parfast(
            &dir,
            &[
                "c", "-q", "-s4000", count, "-l", "out.par2", "a.bin", "b.bin",
            ],
        );
        assert_eq!(r.status.code(), Some(0), "{count}: {r:?}");
        let mut names = vec!["out.par2".to_string()];
        names.extend(want.iter().map(|n| format!("out.vol{n}.par2")));
        assert_eq!(par2_files(&dir), names, "{count}");
        let v = parfast(&dir, &["v", "-q", "out.par2"]);
        assert_eq!(v.status.code(), Some(0), "{count}: {}", text(&v.stdout));
    }
}

/// A TRUNCATED staging leftover of this set (M39's `.<prefix>~.<pid>-<n>.tmp`,
/// what a killed re-create of a long-named set leaves) found by a `-R` walk
/// is the set's own file and skipped as such, never taken in as a member.
///
/// The walk root is a NAMED folder (`tree`) and not `.`, and the set
/// lives inside it so the leftover is beside its own index. On windows
/// `c -R set.par2 .` is exit 3 "You must specify a list of files" on
/// purpose: the reference's windows recursion guard drops a dot-named
/// directory, the argument included (`dot_named` in `create.rs`, and
/// the conformance rows that measure it). Walking `.` made this test a
/// posix-only test that ran on windows.
#[test]
fn a_walk_skips_a_truncated_staging_leftover_of_its_own_set() {
    let dir = scratch("m39-leftover");
    let tree = dir.join("tree");
    std::fs::create_dir(&tree).unwrap();
    std::fs::write(tree.join("a.bin"), bytes(1, 40_000)).unwrap();
    let leftover = ".set.vol000+01.pa~.999-0.tmp";
    std::fs::write(tree.join(leftover), bytes(7, 9_000)).unwrap();
    let r = parfast(&dir, &["c", "-R", "-s4000", "-c1", "tree/set.par2", "tree"]);
    assert_eq!(r.status.code(), Some(0), "{r:?}");
    let out = text(&r.stdout);
    let tail = format!("{}{leftover}", std::path::MAIN_SEPARATOR);
    assert!(
        out.lines()
            .any(|l| l.starts_with("Skipping the recovery set's own file: ") && l.ends_with(&tail)),
        "{out}"
    );
    assert!(out.contains("Source file count: 1"), "{out}");
    assert!(
        out.contains("Opening: a.bin") && !out.contains("Opening: ."),
        "{out}"
    );
    assert!(text(&r.stderr).is_empty(), "{}", text(&r.stderr));
}

/// M03 through the CLI (decision D2, engine half in `par2gen::stale`): an
/// overwriting re-create of an EDITED member at the same length keeps the
/// set id, and the old generation's volume the new layout does not replace
/// describes content that has changed. The create removes it and SAYS so,
/// one result line per file, and the set then verifies. Before the
/// engine sweep the leftover made `v` exit 6 on an intact file; before
/// this wiring the removal happened in silence.
#[test]
fn a_recreate_names_each_stale_volume_it_removes() {
    let dir = scratch("m03-stale");
    let mut data = bytes(9, 400_000);
    std::fs::write(dir.join("data.bin"), &data).unwrap();
    let first = parfast(&dir, &["c", "-q", "-q", "-r5", "set.par2", "data.bin"]);
    assert_eq!(first.status.code(), Some(0), "{first:?}");
    assert!(
        dir.join("set.vol063+37.par2").exists(),
        "{:?}",
        par2_files(&dir)
    );

    data[200_000..200_014].copy_from_slice(b"EDITED-BY-USER");
    std::fs::write(dir.join("data.bin"), &data).unwrap();
    let again = parfast(&dir, &["c", "-q", "-r10", "set.par2", "data.bin"]);
    assert_eq!(again.status.code(), Some(0), "{again:?}");
    assert_eq!(
        text(&again.stdout),
        "Opening: data.bin\n\
         Removed earlier recovery file set.vol063+37.par2: it describes content that has since \
         changed\n\
         Done\n"
    );
    assert_eq!(text(&again.stderr), "");
    assert!(!dir.join("set.vol063+37.par2").exists());
    assert_eq!(
        par2_files(&dir),
        [
            "set.par2",
            "set.vol000+01.par2",
            "set.vol001+02.par2",
            "set.vol003+04.par2",
            "set.vol007+08.par2",
            "set.vol015+16.par2",
            "set.vol031+32.par2",
            "set.vol063+64.par2",
            "set.vol127+73.par2"
        ]
    );
    let v = parfast(&dir, &["v", "-q", "set.par2"]);
    assert_eq!(v.status.code(), Some(0), "{}", text(&v.stdout));

    // The control: an UNCHANGED re-create finds nothing stale and says
    // nothing more than it always did.
    let quiet = parfast(&dir, &["c", "-q", "-r10", "set.par2", "data.bin"]);
    assert_eq!(text(&quiet.stdout), "Opening: data.bin\nDone\n");
}
