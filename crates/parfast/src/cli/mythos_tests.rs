//! The argument-dialect findings of the 18 Nov 2026 Mythos parfast
//! sweep (M09, M41), pinned at the parser.
//!
//! Every expectation here was MEASURED against par2cmdline-turbo 1.5.0
//! (the reference parfast's dialect follows; decision D5 says it wins
//! where 1.3.0 differs) and par2cmdline 1.3.0 on the same day, with the
//! same argv. The through-the-binary half, which also checks the bytes
//! written, is `tests/integration/cli_mythos.rs`.

use super::*;

fn parse_v(argv0: &str, args: &[&str]) -> Result<Parsed, ParseError> {
    let v: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    parse(argv0, &v)
}

fn refusal(args: &[&str]) -> String {
    match parse_v("parfast", args) {
        Ok(p) => panic!("{args:?} parsed as {:?}", p.opts),
        Err(e) => e.message,
    }
}

/// M09: a listfile line is ALWAYS a data file. The set name is the
/// first bare argument that did not come out of a list, wherever the
/// list sits on the line.
#[test]
fn a_listfile_entry_never_becomes_the_set_name() {
    let dir = std::env::temp_dir().join(format!("parfast-m09-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let list = dir.join("list.txt");
    std::fs::write(&list, "a.bin\nb.bin\n").unwrap();
    let at = format!("@{}", list.display());

    let p = parse_v("parfast", &["c", "-s4000", &at, "out.par2"]).expect("parses");
    assert_eq!(p.opts.par2.as_deref(), Some(Path::new("out.par2")));
    assert_eq!(
        p.opts.files,
        vec![PathBuf::from("a.bin"), PathBuf::from("b.bin")]
    );

    // List last is the control, and must be the same answer.
    let q = parse_v("parfast", &["c", "-s4000", "out.par2", &at]).expect("parses");
    assert_eq!(q.opts.par2, p.opts.par2);
    assert_eq!(q.opts.files, p.opts.files);

    // A list ALONE names no set: the reference's "You must specify a
    // Recovery file." comes from the create, so the parse leaves `par2`
    // empty rather than promoting `a.bin`.
    let r = parse_v("parfast", &["c", "-s4000", &at]).expect("parses");
    assert_eq!(r.opts.par2, None);
    assert_eq!(r.opts.files.len(), 2);

    // And on verify: the set first after the list.
    let v = parse_v("parfast", &["v", "-q", &at, "set.par2"]).expect("parses");
    assert_eq!(v.opts.par2.as_deref(), Some(Path::new("set.par2")));
    // On verify the lines are held in `listed` until `lib.rs` has settled
    // the set, so no list line can be walked as a set name (sweep F24).
    assert!(v.opts.files.is_empty());
    assert_eq!(v.opts.listed.len(), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

/// M41: each refusal the reference makes, in its words.
#[test]
fn the_reference_refusals_are_refused_in_its_words() {
    let base = |extra: &[&str]| -> Vec<String> {
        let mut v = vec!["c".to_string()];
        v.extend(extra.iter().map(|s| (*s).to_string()));
        v.extend(["out.par2", "a.bin"].map(String::from));
        v
    };
    let cases: &[(&[&str], &str)] = &[
        (
            &["-p"],
            "Cannot specify purge unless repairing or verifying.",
        ),
        (
            &["-O"],
            "Cannot specify rename-only unless repairing or verifying.",
        ),
        (
            &["-N"],
            "Cannot specify Data Skipping unless reparing or verifying.",
        ),
        (&["-S5"], "Cannot specify skip leaway when creating."),
        (&["-r+30"], "Invalid redundancy option: -r+30"),
        (&["-r30x"], "Invalid redundancy option: -r30x"),
        (&["-rK5"], "Invalid redundancy option: -rK5"),
        (&["-b32769"], "Invalid block count option: -b32769"),
        (&["-bx"], "Invalid block count option: -bx"),
        (&["-sx"], "Invalid block size option: -sx"),
        (&["-f32769", "-c1"], "Invalid first block option: -f32769"),
        (&["-f1", "-f2"], "Cannot specify first block twice."),
        (&["-m100", "-m200"], "Cannot specify memory limit twice."),
        (&["-m0"], "Invalid memory limit option: -m0"),
        (&["-m5x"], "Invalid memory limit option: -m5x"),
        (&["-t0"], "Invalid thread option: -t0"),
        (&["-tx"], "Invalid thread option: -tx"),
        (&["-T0"], "Invalid file-thread option: -T0"),
        (&["-ufoo"], "Invalid option: -ufoo"),
        (&["-lfoo"], "Invalid option: -lfoo"),
        (&["-v", "-q"], "Cannot use both -v and -q."),
        (&["-q", "-v"], "Cannot use both -v and -q."),
        (&["-vv", "-q"], "Cannot use both -v and -q."),
        (&["-c32769"], "Invalid recoveryblockcount option: -c32769"),
        (
            &["-c18446744073709551615"],
            "Invalid recoveryblockcount option: -c18446744073709551615",
        ),
        (
            &["-u", "-l"],
            "Cannot specify two recovery file size schemes.",
        ),
        (
            &["-l", "-u"],
            "Cannot specify two recovery file size schemes.",
        ),
        (
            &["-n2", "-l"],
            "Cannot specify two recovery file size schemes.",
        ),
        (
            &["-l", "-n2"],
            "Cannot specify limited size and number of files at the same time.",
        ),
        (&["-n0"], "Invalid recovery file count option: -n0"),
        (
            &["-n32"],
            "Invalid recovery file count option: 32\n  the maximum allowed recovery file count is 31",
        ),
        (
            &["-c0", "-n2"],
            "Cannot set file count when recovery block count is set to 0.",
        ),
        (
            &["-n2", "-c0"],
            "Cannot set recoveryblockcount to 0 and file count > 0",
        ),
        (
            &["-n2", "-r0"],
            "Cannot set redundancy to 0 and file count > 0",
        ),
    ];
    for (extra, want) in cases {
        let argv = base(extra);
        let got = match parse("parfast", &argv) {
            Ok(p) => panic!("{argv:?} was accepted: {:?}", p.opts),
            Err(e) => e.message,
        };
        assert_eq!(&got, want, "{argv:?}");
    }
    // The verify-side wordings.
    assert_eq!(
        refusal(&["v", "-R", "set.par2"]),
        "Cannot specific Recursive unless creating."
    );
    assert_eq!(
        refusal(&["v", "-f1", "set.par2"]),
        "Cannot specify first block number unless creating."
    );
    assert_eq!(
        refusal(&["v", "-l", "set.par2"]),
        "Cannot specify limit files unless creating."
    );
    // `-S` before `-N` is refused IN ORDER; after it, accepted.
    assert_eq!(
        refusal(&["v", "-S5", "-N", "set.par2"]),
        "Cannot specify skip leaway and no skipping."
    );
    assert_eq!(
        refusal(&["v", "-N", "-S0", "set.par2"]),
        "Invalid skipleaway option: -S0"
    );
    // A bare `-` where the set name would go.
    assert_eq!(
        refusal(&["c", "-q", "-", "a.bin"]),
        "Invalid option specified: -"
    );
}

/// The other half of the contract: none of the fixes refuses what the
/// reference ACCEPTS. Each of these exits 0 on Turbo 1.5.0.
#[test]
fn what_the_reference_accepts_still_parses() {
    let ok = |args: &[&str]| -> Options {
        match parse_v("parfast", args) {
            Ok(p) => p.opts,
            Err(e) => panic!("{args:?} refused: {}", e.message),
        }
    };
    // `-vq` is plain `-v` on the reference (the finder's row was FALSE).
    assert_eq!(ok(&["c", "-vq", "out.par2", "a.bin"]).level, 1);
    assert_eq!(ok(&["c", "-qv", "out.par2", "a.bin"]).level, -1);
    assert_eq!(ok(&["c", "-q", "-q", "out.par2", "a.bin"]).level, -2);
    // `-t` / `-T` read their leading digits (Turbo; 1.3.0's mac build has
    // no `-t`).
    assert_eq!(ok(&["c", "-t2x", "out.par2", "a.bin"]).threads, Some(2));
    assert_eq!(
        ok(&["c", "-T3y", "out.par2", "a.bin"]).file_threads,
        Some(3)
    );
    // A size target reads its leading digits too.
    assert_eq!(
        ok(&["c", "-rk5x", "out.par2", "a.bin"]).redundancy,
        Some(Redundancy::TargetBytes(5 * 1024))
    );
    // `-f0` does not count as a first `-f`.
    assert_eq!(
        ok(&["c", "-f0", "-f2", "-c1", "out.par2", "a.bin"]).first_block,
        2
    );
    assert_eq!(
        ok(&["c", "-f32768", "-c1", "out.par2", "a.bin"]).first_block,
        32768
    );
    assert_eq!(
        ok(&["c", "-b32768", "out.par2", "a.bin"]).block_count,
        Some(32768)
    );
    assert_eq!(
        ok(&["c", "-c32768", "out.par2", "a.bin"]).recovery_count,
        Some(32768)
    );
    // `-u -n` and `-n -u` are one scheme.
    assert!(ok(&["c", "-u", "-n2", "out.par2", "a.bin"]).uniform);
    assert!(ok(&["c", "-n2", "-u", "out.par2", "a.bin"]).uniform);
    // `-r0` and `-c0` parse; `-r0` is refused by the create.
    assert_eq!(
        ok(&["c", "-r0", "out.par2", "a.bin"]).redundancy,
        Some(Redundancy::Percent(0))
    );
    assert_eq!(
        ok(&["c", "-c0", "out.par2", "a.bin"]).recovery_count,
        Some(0)
    );
    // `-p`, `-O`, `-N -S` on verify.
    let v = ok(&["v", "-p", "-O", "-N", "-S5", "set.par2"]);
    assert!(v.purge && v.rename_only && v.data_skip);
    assert_eq!(v.skip_leaway, Some(5));
    // `-` AFTER the set name is a file, as on the reference.
    assert_eq!(
        ok(&["c", "out.par2", "-", "a.bin"]).files,
        vec![PathBuf::from("-"), PathBuf::from("a.bin")]
    );
}

/// M41: `-h`, `-V`, `-VV`, `--help`, `--version` are read before
/// argv[0], and argv[0] is matched case-insensitively with one `.exe`
/// taken off, as the reference reads it.
#[test]
fn argv0_names_and_the_early_switches_match_the_reference() {
    for (arg, want) in [
        ("-h", Command::Help),
        ("--help", Command::Help),
        ("-V", Command::Version),
        ("--version", Command::Version),
        ("-VV", Command::VersionCopyright),
    ] {
        for argv0 in ["par2create", "par2verify", "/usr/bin/par2repair", "parfast"] {
            let p =
                parse_v(argv0, &[arg]).unwrap_or_else(|e| panic!("{argv0} {arg}: {}", e.message));
            assert_eq!(p.command, want, "{argv0} {arg}");
        }
    }
    for argv0 in [
        "Par2Create.exe",
        "PAR2CREATE",
        "par2create.EXE",
        "/opt/x/Par2Create.exe",
    ] {
        let p = parse_v(argv0, &["-q", "out.par2", "a.bin"])
            .unwrap_or_else(|e| panic!("{argv0}: {}", e.message));
        assert_eq!(p.command, Command::Create, "{argv0}");
    }
    // `par2create.sh` is not the reference's name for anything.
    assert!(command_from_argv0("par2create.sh").is_none());
    // The operation word in any case.
    for w in ["C", "Create", "CREATE"] {
        assert_eq!(
            parse_v("parfast", &[w, "out.par2", "a.bin"])
                .unwrap()
                .command,
            Command::Create
        );
    }
    // One argument after the program is not enough.
    assert_eq!(
        parse_v("parfast", &["c"]).unwrap_err().message,
        "Not enough command line arguments."
    );
}
