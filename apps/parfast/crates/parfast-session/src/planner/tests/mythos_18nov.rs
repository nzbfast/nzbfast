//! The planner regressions of the Mythos 18 Nov 2026 parfast sweep
//! (items M12, M46 and M47; lane ids G-F2, G-F4 and G-F5). A child of `planner::tests`, so
//! `tmp` and `spec_over` are in scope.

use super::*;

/// The argv the runner re-parses for this spec, parsed back by the CLI's
/// own parser, as `runner::run_create_banded` does.
fn reparsed(spec: &CreateSpec) -> parfast::cli::Options {
    let Expansion { members, .. } = expand_sources(
        &spec.sources,
        spec.path_mode,
        spec.base_path.as_deref(),
        SourceRules::Par2,
    )
    .expect("expand");
    let (members, _) = par2_members(spec, members).expect("members");
    let (o, _) = options_for(spec, &members).expect("options");
    let p = preview(spec).expect("preview");
    let args: Vec<String> = std::iter::once("c".to_string())
        .chain(command_args(&o, &members, spec, p.recovery_blocks))
        .collect();
    parfast::cli::parse("parfast", &args)
        .unwrap_or_else(|e| panic!("the run's argv does not parse: {}", e.message))
        .opts
}

/// G-F2: the DEFAULT block count is a goal, so it is never spelt as an
/// explicit `-b`. Both hosts send `{"count": 2000}` by default, and the
/// CLI (like par2cmdline) refuses an explicit `-b2000` over 2,001 non-empty
/// files where it accepts no `-b` at all. The run path itself is pinned
/// by `queue::tests::mythos_18nov::a_default_create_over_2001_files_is_done`.
#[test]
fn the_default_block_count_is_a_goal_and_not_a_b() {
    let d = tmp("mythos-default-count");
    let files: Vec<(String, usize)> = (0..2001).map(|i| (format!("p{i:04}.bin"), 3)).collect();
    let named: Vec<(&str, usize)> = files.iter().map(|(n, l)| (n.as_str(), *l)).collect();
    let mut spec = spec_over(&d, &named);
    spec.block = Some(BlockSpec::Count {
        count: parfast::help::DEFAULT_BLOCK_COUNT,
    });
    let p = preview(&spec).expect("the default count over 2,001 files is a plan");
    assert!(
        !p.command.split(' ').any(|a| a.starts_with("-b")),
        "the default count was spelt as a -b: {}",
        &p.command[..p.command.len().min(200)]
    );
    assert_eq!(p.source_files, 2001);
    let o = reparsed(&spec);
    assert_eq!(o.block_count, None, "the run gets no -b");
    // The same plan as no block spec at all, which is the CLI's default.
    spec.block = None;
    let none = preview(&spec).expect("preview with no block spec");
    assert_eq!(
        (p.block_size, p.block_count),
        (none.block_size, none.block_count)
    );
    // An explicit count is still an explicit count.
    spec.block = Some(BlockSpec::Count { count: 2001 });
    assert_eq!(reparsed(&spec).block_count, Some(2001));
    let _ = std::fs::remove_dir_all(&d);
}

/// G-F4: a block SIZE the create's parser refuses is refused by the
/// preview, never drawn rounded. 1001 is not a multiple of 4 and 0 is not
/// a size; 1000 is both.
#[test]
fn a_block_size_the_parser_refuses_is_refused_by_the_preview() {
    let d = tmp("mythos-bad-size");
    let mut spec = spec_over(&d, &[("a.bin", 50_000)]);
    for bad in [1001u64, 0, 2, 4097] {
        spec.block = Some(BlockSpec::Size { size: bad });
        let e = preview(&spec).expect_err("refused");
        assert_eq!(e.code, "bad_block_size", "{bad}: {e:?}");
    }
    spec.block = Some(BlockSpec::Size { size: 1000 });
    let p = preview(&spec).expect("1000 is a legal size");
    assert_eq!(p.block_size, 1000);
    assert_eq!(reparsed(&spec).block_size, Some(1000));
    let _ = std::fs::remove_dir_all(&d);
}

/// G-F5 (a): a byte target with a uniform volume COUNT is settled so the
/// create accepts it. 12,288,000 bytes at 4096-byte blocks with a
/// 1,999,872-byte target buys 359 blocks at the reference's nine files and
/// 11 at 31, so `-n31` is refused ("Too many recovery files specified").
/// The preview now lowers the count to one the create's own pricing
/// carries, and says so.
#[test]
fn a_byte_target_with_a_volume_count_previews_a_count_the_run_accepts() {
    let d = tmp("mythos-target-files");
    let mut spec = spec_over(&d, &[("big.bin", 12_288_000)]);
    spec.block = Some(BlockSpec::Size { size: 4096 });
    spec.recovery = Some(RecoverySpec::Size { size: 1_999_872 });
    spec.volumes = VolumeSpec::Uniform {
        files: Some(31),
        blocks_per_file: None,
        file_size: None,
    };
    let o = reparsed(&spec);
    let n = u64::from(o.recovery_files.expect("a volume count"));
    let blocks = parfast::create::slice_total(&[12_288_000], 4096);
    let buys = parfast::create::recovery_blocks_for(&o, blocks, 4096, Some(12_288_000));
    assert!(
        n <= buys,
        "-n{n} over {buys} recovery blocks: the create refuses this line"
    );
    assert!(n < 31, "the count was not lowered: -n{n}");
    let p = preview(&spec).expect("preview");
    assert_eq!(
        p.recovery_blocks, buys,
        "the preview prices the run's count"
    );
    assert_eq!(p.files.len() as u64, n + 1, "index plus {n} volumes");
    assert!(
        p.warnings.iter().any(|w| w.contains("31 recovery files")),
        "{:?}",
        p.warnings
    );

    // Control: a count the target does carry is left as asked.
    spec.volumes = VolumeSpec::Uniform {
        files: Some(4),
        blocks_per_file: None,
        file_size: None,
    };
    assert_eq!(reparsed(&spec).recovery_files, Some(4));
    let _ = std::fs::remove_dir_all(&d);
}

/// G-F5 (b): `-l` with a byte target is priced with the LARGEST member, as
/// the run prices it. Eight 409,600-byte members at `-s4096 -rm2 -l`: the
/// run (and par2cmdline 1.3.0) write 459 recovery blocks; priced without
/// the largest member the pane drew 467.
#[test]
fn a_byte_target_under_the_largest_source_limit_is_priced_as_the_run_prices_it() {
    let d = tmp("mythos-target-limit");
    let names: Vec<String> = (0..8).map(|i| format!("m{i}.bin")).collect();
    let files: Vec<(&str, usize)> = names.iter().map(|n| (n.as_str(), 409_600)).collect();
    let mut spec = spec_over(&d, &files);
    spec.block = Some(BlockSpec::Size { size: 4096 });
    spec.recovery = Some(RecoverySpec::Size { size: 2 << 20 });
    spec.volumes = VolumeSpec::Pow2Limit {
        limit: crate::job::Pow2Limit::Named("largest_source".into()),
    };
    let p = preview(&spec).expect("preview");
    assert_eq!(p.recovery_blocks, 459, "{:?}", p.warnings);
    let _ = std::fs::remove_dir_all(&d);
}

/// Review item 1: the preview refuses what the CLI's own PARSER refuses on
/// the line the run re-parses, in the parser's words. `-f` past 32768 is
/// "Invalid first block option" at exit 3 there; the preview checked only
/// the exponent end and drew a clean plan. Control: 32768 itself is a plan.
#[test]
fn a_switch_the_parser_refuses_is_refused_by_the_preview() {
    let d = tmp("mythos-f-range");
    let mut spec = spec_over(&d, &[("a.bin", 50_000)]);
    spec.recovery = Some(RecoverySpec::Count { count: 4 });
    spec.first_recovery_block = 40_000;
    let e = preview(&spec).expect_err("the parser refuses -f40000");
    assert_eq!(e.code, "bad_plan", "{e:?}");
    assert!(e.message.contains("Invalid first block option"), "{e:?}");
    spec.first_recovery_block = 32_768;
    let ok = preview(&spec).expect("-f32768 is in range");
    assert!(ok.command.contains("-f32768"), "{}", ok.command);
    let _ = std::fs::remove_dir_all(&d);
}

/// Review item 6a and 9: a re-create into its own folder walks over its own
/// index, volumes and a killed run's staging leftover, and those are this
/// set's own files: left out without being called "another set's recovery
/// files" or hidden user files. Named, the leftover is not a member either
/// (the CLI skips it as its own output).
#[test]
fn a_recreate_over_its_own_folder_does_not_report_its_own_files() {
    let d = tmp("mythos-own-files");
    for (p, n) in [
        ("a.bin", 9_000usize),
        ("set.par2", 900),
        ("set.vol00+01.par2", 900),
        (".set.par2.4242-7.tmp", 900),
        ("other.par2", 900),
    ] {
        std::fs::write(d.join(p), vec![1u8; n]).expect("fixture");
    }
    let mut spec = spec_over(&d, &[]);
    spec.sources = vec![Source {
        path: d.clone(),
        recursive: true,
    }];
    spec.overwrite = true;
    let p = preview(&spec).expect("preview");
    let said = p.warnings.join(" | ");
    assert!(
        said.contains("1 .par2 file(s)") && said.contains("other.par2"),
        "{said}"
    );
    for own in ["set.par2,", "set.vol00+01.par2", ".set.par2.4242-7.tmp"] {
        assert!(!said.contains(own), "{own} reported: {said}");
    }
    assert!(!said.contains("hidden item"), "{said}");
    assert_eq!(p.source_files, 1);

    // NAMED, a staging leftover of this set is not a member.
    spec.sources = ["a.bin", ".set.par2.4242-7.tmp"]
        .iter()
        .map(|n| Source {
            path: d.join(n),
            recursive: false,
        })
        .collect();
    let p = preview(&spec).expect("preview");
    assert_eq!(p.source_files, 1, "{:?}", p.warnings);
    let _ = std::fs::remove_dir_all(&d);
}

/// Review item 6b: a file both walked and NAMED is named, whichever source
/// comes first, so a name the set cannot hold is refused in both orders.
#[test]
fn a_named_source_wins_over_a_walk_in_either_order() {
    let d = tmp("mythos-named-wins");
    let odd = "b\u{202e}gpj.bin";
    std::fs::write(d.join("a.bin"), vec![1u8; 9_000]).expect("a");
    std::fs::write(d.join(odd), vec![2u8; 900]).expect("odd");
    let folder = Source {
        path: d.clone(),
        recursive: false,
    };
    let named = Source {
        path: d.join(odd),
        recursive: false,
    };
    let mut spec = spec_over(&d, &[]);
    for sources in [
        vec![folder.clone(), named.clone()],
        vec![named.clone(), folder.clone()],
    ] {
        spec.sources = sources;
        let e = preview(&spec).expect_err("a named name the set cannot hold is refused");
        assert_eq!(e.code, "unprotectable_name", "{e:?}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// 19 Nov 2026 sweeps N-APP-04 / F57: a block size of `u64::MAX - 3` (a
/// positive multiple of 4 the parser accepts) saturates the planned
/// volumes' bytes at `u64::MAX`, and the preview's unchecked sum and
/// product over them panicked a debug build. It is a preview now, with
/// its ceiling warning, and its wire form fits a signed 64-bit decoder.
#[test]
fn an_exabyte_block_size_is_a_preview_with_a_warning() {
    let d = tmp("n-app-04-exabyte");
    let mut spec = spec_over(&d, &[("a.bin", 5000), ("b.bin", 300)]);
    spec.block = Some(BlockSpec::Size { size: u64::MAX - 3 });
    spec.recovery = Some(RecoverySpec::Count { count: 3 });
    let mut p = preview(&spec).expect("a preview, not a panic");
    assert!(
        p.warnings.iter().any(|w| w.contains("block size")),
        "{:?}",
        p.warnings
    );
    p.bound_for_wire();
    let v = serde_json::to_value(&p).unwrap();
    for k in [
        "block_size",
        "recovery_bytes",
        "total_bytes",
        "padding_bytes",
    ] {
        assert!(v[k].as_i64().is_some(), "{k} = {} past i64", v[k]);
    }
    for f in v["files"].as_array().unwrap() {
        assert!(f["size"].as_i64().is_some(), "{f}");
    }
}

/// The argv the runner would re-parse for `members` under `spec`, parsed
/// back by the CLI's own parser - with no disk, for members whose paths
/// are relative to a working directory the test does not own.
fn line_for(spec: &CreateSpec, members: &[PlannedMember]) -> parfast::cli::Options {
    let (o, _) = options_for(spec, members).expect("options");
    let args: Vec<String> = std::iter::once("c".to_string())
        .chain(command_args(&o, members, spec, 0))
        .collect();
    parfast::cli::parse("parfast", &args)
        .unwrap_or_else(|e| panic!("the line does not parse: {}", e.message))
        .opts
}

fn bare(path: &str) -> PlannedMember {
    PlannedMember {
        path: PathBuf::from(path),
        name: path.to_string(),
        length: 10,
        named: true,
    }
}

/// 19 Nov 2026 sweeps N-APP-03: a cwd-relative source with no folder
/// (`a.bin`) has the parent `""`, which `basename_base` handed on as the
/// base and the line spelt as a bare `-B` - and the parser read the NEXT
/// argument into it, the set name or the comment. The base is the
/// working directory now, spelt absolute (the create refuses a member
/// against a lexical `-B.`), and the set name and the members come back
/// where they were put.
#[test]
fn a_relative_source_with_no_folder_spells_a_real_base() {
    let d = tmp("n-app-03");
    let mut spec = spec_over(&d, &[]);
    spec.output = d.join("out").join("set.par2");
    for comment in ["", "a note"] {
        spec.comment = comment.to_string();
        for members in [vec![bare("a.bin")], vec![bare("a.bin"), bare("b.bin")]] {
            let o = line_for(&spec, &members);
            assert_eq!(
                o.par2.as_deref(),
                Some(spec.output.as_path()),
                "{comment:?}"
            );
            let cwd = std::env::current_dir().expect("cwd");
            assert_eq!(o.basepath.as_deref(), Some(cwd.as_path()), "{comment:?}");
            assert_eq!(o.files.len(), members.len(), "{comment:?}");
        }
    }
}

/// N-APP-03's second half: a member or set name starting with `-` or `@`
/// is a switch or a listing to the parser unless a `--` ends the
/// switches first. It is spelt only when one is needed, so every other
/// line - and the preview's copied command - is unchanged.
#[test]
fn a_path_that_looks_like_a_switch_follows_a_double_dash() {
    let d = tmp("n-app-03-dash");
    let spec = spec_over(&d, &[]);
    let members = [bare("-dash.bin"), bare("@list.bin")];
    let o = line_for(&spec, &members);
    assert_eq!(
        o.files,
        vec![PathBuf::from("-dash.bin"), PathBuf::from("@list.bin")]
    );
    let (opts, _) = options_for(&spec, &[bare("plain.bin")]).expect("options");
    assert!(!command_args(&opts, &[bare("plain.bin")], &spec, 0).contains(&"--".to_string()));
}

/// N-APP-03's sibling: cwd-relative members in more than one folder meet
/// at the working directory, which is their base, and each is stored by
/// its path below it - never dropped as outside the set's folder.
#[test]
fn cwd_relative_members_in_two_folders_share_the_working_directory() {
    let d = tmp("n-app-03-mixed");
    let mut spec = spec_over(&d, &[]);
    spec.output = d.join("out").join("set.par2");
    let members = [bare("a.bin"), bare("sub/b.bin")];
    let o = line_for(&spec, &members);
    let cwd = std::env::current_dir().expect("cwd");
    assert_eq!(o.basepath.as_deref(), Some(cwd.as_path()));
    assert_eq!(o.files.len(), 2);
    let names: Vec<String> = members
        .iter()
        .map(|m| stored_name(&spec.output, o.basepath.as_deref(), &m.path))
        .collect();
    assert_eq!(names, ["a.bin", "sub/b.bin"]);
}

/// 19 Nov 2026 parfast sweep F31 (1): a NAMED file that is a symlink in
/// the set's folder, pointing outside it, was judged by its TARGET and
/// dropped as outside the folder - the set silently left the user's
/// named file unprotected, or a one-file create had no sources - where
/// `parfast c` protects it under its own name. The create places a file
/// by its folder, resolved, and its own name (`default_basepath_rel`),
/// and so does the planner now.
#[cfg(unix)]
#[test]
fn a_named_symlink_in_the_set_folder_is_protected_under_its_own_name() {
    let d = tmp("f31-leaf-link");
    let ext = tmp("f31-leaf-target");
    std::fs::write(ext.join("target.bin"), vec![3u8; 4000]).expect("target");
    let mut spec = spec_over(&d, &[("real_sibling.bin", 3000)]);
    std::os::unix::fs::symlink(ext.join("target.bin"), d.join("link.bin")).expect("link");
    spec.sources.push(Source {
        path: d.join("link.bin"),
        recursive: false,
    });
    let p = preview(&spec).expect("preview");
    assert_eq!(p.source_files, 2, "{:?}", p.warnings);
    assert!(p.command.contains("link.bin"), "{}", p.command);
    // The one-file shape, which had no sources at all.
    spec.sources.remove(0);
    let p = preview(&spec).expect("a one-file preview");
    assert_eq!(p.source_files, 1);
    let _ = std::fs::remove_dir_all(&ext);
}
