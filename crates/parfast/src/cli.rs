//! par2cmdline's argument dialect: the commands, the switches, and the
//! refusals.
//!
//! # The refusals are half the interface
//!
//! A drop-in that ACCEPTS everything is not a drop-in - it silently
//! succeeds where a script expected exit 3 and branched on it. So this
//! parser refuses what the reference refuses, with the reference's own
//! wording and in its argument order, and `tools/conformance/run.py`
//! holds it to that per input shape: `sweep/b` is `-b` twice, `sweep/s`
//! is `-b` and `-s` together, `sweep/S` is a skip leaway with no data
//! skipping, and each is an exit 3 with a named line on stderr.
//!
//! THAT CLAIM USED TO SAY "EXACTLY", AND IT WAS NOT TRUE. The Mythos
//! sweep of 18 Nov 2026 (M41) found two dozen refusals the reference
//! makes that this parser did not - `-p`/`-O`/`-N`/`-S` on create, `-r0`,
//! `-r+30`, `-b`/`-c`/`-f` past 32768, `-f`/`-m` twice, `-t0`/`-T0`/`-m0`,
//! `-ufoo`/`-lfoo`, `-v` with `-q`, a bare `-` as the set name - and a
//! dozen more it made in other words. Each was then read out of
//! `commandline.cpp` (identical in par2cmdline 1.3.0 and Turbo 1.5.0 but
//! for the OpenMP `-t`) and measured against both binaries with the same
//! argv, and is now refused here as the reference refuses it; where the
//! two references differ, Turbo's answer is the one copied (decision D5).
//! `cli/mythos_tests.rs` pins every row and `tests/integration/
//! cli_mythos.rs` pins the bytes written. The table rows cannot: no
//! committed conformance row carries any of these argvs, and adding one
//! re-captures every committed par2 table, including the linux and
//! windows ones that only a fleet box can capture.
//!
//! WHAT IS STILL DIFFERENT, stated so nobody reads the paragraph above as
//! "exactly" again:
//!
//! - The reference stops reading switches at the first bare argument and
//!   takes a later `-s4000` as a FILE name; this parser reads switches
//!   anywhere on the line.
//! - A recovery count past 32768 is refused (parfast's own ceiling,
//!   `par2gen::check_recovery_count`) where the reference takes up to
//!   65535 through `-r`; a block size too small for the payload is
//!   RAISED, with a line on stderr, where the reference refuses with
//!   `Too many source blocks`.
//! - A create over an existing set overwrites it, where the reference
//!   refuses (`Options::no_clobber` says why).
//! - The reference's digit loops wrap a `u32` on a long number; the
//!   values here saturate or refuse instead.
//!
//! The other half is that it must not refuse anything the reference
//! accepts. `probe_refusals` in the harness checks precisely that, over
//! the whole captured inventory, and it is the check that makes "every
//! option" mechanical rather than a reading of the manual.
//!
//! # No new short switches, ever (spec R.3)
//!
//! Anything parfast can do that the reference cannot is a GNU-style long
//! option. A new single-dash letter would collide with the reference's
//! next release and break the drop-in claim in silence on the day it did.

use std::path::{Path, PathBuf};

/// What the command line asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Create,
    Verify,
    Repair,
    Help,
    Version,
    VersionCopyright,
}

impl Command {
    /// Is this one of the three that read a recovery set?
    fn is_create(self) -> bool {
        self == Command::Create
    }
}

/// `-r`'s two spellings: a percentage, or a target size with a
/// magnitude letter (`-r3m` is three megabytes of recovery data).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Redundancy {
    /// `-r<n>`: percent of the input's block count.
    Percent(u32),
    /// `-r<c><n>`: bytes of recovery data to aim for.
    TargetBytes(u64),
}

/// What a COMPLETED repair does with the `<name>.1` copies it made of
/// each damaged original before writing over it.
///
/// Not a switch, and no command line can spell it: the reference has no
/// such control, so the CLI always runs [`BackupPolicy::Reference`]. It
/// exists for the long-lived host (`parfast-session`), whose Repair pane
/// carries a "Keep damaged copies" tick beside "Delete the recovery
/// files" - two decisions the reference fuses into one `-p`. Until 14 Oct
/// 2026 the session documented that tick and never read it, so `-p`
/// deleted the copies the user had just asked to keep (sweep H7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BackupPolicy {
    /// par2cmdline's: `-p` removes this run's backups along with the
    /// recovery files, and without `-p` they stay.
    #[default]
    Reference,
    /// Keep them whatever `-p` says. `-p` still removes the recovery
    /// files.
    Keep,
    /// Remove them once the repair has completed and re-verified,
    /// whether or not `-p` was given.
    Remove,
}

/// Everything the switches said, already validated against each other.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// `-v` count minus `-q` count. 0 is the reference's default, which
    /// already prints the packet-load detail: see `out::Level`.
    pub level: i32,
    pub threads: Option<usize>,
    pub file_threads: Option<usize>,
    pub mem_mb: Option<u64>,
    pub basepath: Option<PathBuf>,
    pub purge: bool,
    pub rename_only: bool,
    pub data_skip: bool,
    pub skip_leaway: Option<u64>,
    pub block_count: Option<u64>,
    pub block_size: Option<u64>,
    pub redundancy: Option<Redundancy>,
    pub recovery_count: Option<u64>,
    pub first_block: u64,
    pub uniform: bool,
    pub limit: bool,
    pub recovery_files: Option<u32>,
    pub recurse: bool,
    /// `--slow`: verify and repair verdicts from the FileDesc whole-file
    /// MD5 chain, one serial thread over every byte, instead of the
    /// default per-block IFSC MD5 + CRC32 plus the 16 KiB head, which
    /// runs on every core (8.86 GB: 11 s against 0.5 s). The two agree
    /// on every honest set; they differ on one spec-legal crafted shape
    /// (a set pairing one file's descriptor with another's block list),
    /// which the whole-file digest rejects and par2cmdline rejects with
    /// it - `--slow` is the switch for someone who needs that verdict.
    /// Not a reference switch, so a long option per spec R.3; accepted
    /// on every command, as every parfast long option is (a wrapper that
    /// passes one set of switches to all three commands must not fail on
    /// the two where it does nothing). Sets the engine's one
    /// fast-check value (`nzbkit::par2::set_fast_check`), the same value
    /// the daemon's `fast_final_check` setting and `nzbfast verify --fast`
    /// set, so CLI and daemon answer under one rule.
    pub slow: bool,
    /// `--digest-cache`: use and keep the per-user store of validated
    /// whole-file digests (`nzbkit::digest_cache`). A create or a `--slow`
    /// verify of a large file records its MD5 beside a BLAKE3 of the same
    /// bytes, and a later one of the same, unchanged file takes the MD5
    /// from that record once a multi-threaded BLAKE3 pass has re-proved
    /// the content - never on a length or a timestamp. Opt-in; no
    /// environment variable turns it on. Not a reference switch, so a long
    /// option per spec R.3, and accepted on every command for `--slow`'s
    /// wrapper reason. Published to the engine in `run()`.
    pub digest_cache: bool,
    /// `--comment`: the set's comment, written as the spec's optional
    /// text packet. Not a reference switch either - par2cmdline
    /// implements neither comment packet, which is exactly why this is a
    /// long option and not a letter.
    ///
    /// Accepted on every command and read only by `create`, for
    /// `--fast`'s reason: refusing it on verify would break a wrapper
    /// that passes one set of switches to all three.
    pub comment: Option<String>,
    /// `--std-naming`: write the PAR2 spec's own `vol<first>-<last>`
    /// volume names rather than par2cmdline's `vol<first>+<count>`.
    /// Not a reference switch. See [`crate::create::final_volume_names`]
    /// for the two spellings and `apply_switch` for why the long form.
    pub std_naming: bool,
    /// `--volume-blocks=N`: the largest number of recovery slices ONE
    /// volume may carry. Not a reference switch, and the only way to
    /// say it: the reference's dialect has exactly one volume ceiling,
    /// `-l`, which is a bound on the largest SOURCE file and cannot
    /// express an arbitrary one. Both are ceilings, so when both are
    /// given the tighter wins - see [`crate::create::volume_ceiling`].
    pub volume_blocks: Option<u64>,
    /// `--no-clobber`: refuse to write over a file that is already
    /// sitting under one of the set's own names - the index, or any of
    /// its recovery volumes under either spelling - instead of
    /// truncating it.
    ///
    /// **Off by default, and that is a DELIBERATE DIVERGENCE from the
    /// reference, not a copy of it.** par2cmdline never overwrites a set:
    /// measured 18 Nov 2026 against both 1.3.0 and Turbo 1.5.0, a create
    /// over an existing index is refused with
    /// `Par2 file already exists: <base>` at exit 3, and one over leftover
    /// volumes alone fails with `Could not create <volume>: File exists` at
    /// exit 6. No conformance
    /// row re-runs a create, so neither table records that answer. (This
    /// doc said "par2cmdline overwrites" until the Mythos sweep of that
    /// date showed it false, M03.)
    ///
    /// parfast overwrites anyway because re-creating a set after its
    /// files changed is ordinary use for parfast's own callers - a
    /// script re-run, the desktop app's Overwrite setting - and the
    /// engine makes it safe to: an overwriting create stages every file
    /// it replaces and commits them only once the whole new set is
    /// written, so a failed or cancelled re-create leaves the previous
    /// set whole (`par2gen::control::CreateTrail`). Flipping the default
    /// now would break every script that already relies on it. So this
    /// is an opt-in switch for the caller who wants the reference's
    /// answer - a GUI's own no-overwrite setting, a batch job that must
    /// never destroy an earlier set - and a bare `parfast c` behaves
    /// exactly as it always has. It refuses at exit 6 in both of the
    /// shapes above, where the reference says 3 for the index one.
    ///
    /// Not a reference switch, so a long option per spec R.3, and
    /// accepted on every command for the wrapper reason the three
    /// long options above give: it does nothing on verify and repair,
    /// which write no set.
    ///
    /// It reaches the engine as `par2gen::CreatePlan::no_clobber`,
    /// which opens every member with `O_EXCL`. That matters more than a
    /// check here would: a look-before-you-write answers for the
    /// instant it looked, and two creates started together on one base
    /// both walk through it.
    pub no_clobber: bool,
    /// The recovery-file name is a LITERAL path, never a pattern: skip
    /// [`refuse_wildcard_set_name`]. NOT a switch, and [`parse`] never
    /// sets it - the refusal is par2cmdline conformance for a name typed
    /// at a shell, and the CLI keeps it byte for byte. It is for a
    /// library caller whose path came out of a file picker or a drop,
    /// where `?` and `*` are ordinary characters in a real file's name:
    /// the desktop app refused every set under `.../Who Framed Roger
    /// Rabbit? (1988)/` with exit 3 and "could not load", the real reason
    /// only in the log tail (18 Nov 2026 Mythos sweep B190).
    pub literal_set_name: bool,
    /// `--progress`: one bar, 0 to 100, over the whole run, drawn
    /// whatever `-q` says (GH #88, second round). The default meters
    /// follow par2cmdline: two labels in sequence on a create
    /// (`Processing:` then `Writing:`), and a `-q` casualty. A script
    /// that wants "nothing but a percentage" - parpar's `--progress`
    /// shape - gets it from `-q -q --progress`: the result lines go
    /// with the second `-q`, and this keeps the bar. Not a reference
    /// switch, so a long option per spec R.3, and accepted on every
    /// command for `--slow`'s wrapper reason; on verify and repair it
    /// only lifts the `-q` gate off the meters they already draw.
    pub progress: bool,
    /// `-a`. On verify and repair, with the reference's `.par2` suffix
    /// already appended when the switch did not carry one; on create,
    /// exactly as typed (the base name is the same either way, and only
    /// the typed spelling can tell the single-source shorthand `-a a.bin`
    /// from `-a a.bin.par2` - see `create::run`). NOT folded into `par2`
    /// at parse time, because the two commands resolve the pair
    /// differently: create always writes to `-a`, while verify and repair
    /// may fall back to the bare argument.
    ///
    /// WHEN the reference falls back is narrower than parfast's rule, and
    /// this doc used to state parfast's rule as the reference's. Read out
    /// of `CommandLine::SetParFilename` (identical in par2cmdline 1.3.0
    /// and Turbo 1.5.0) and measured by the Mythos sweep, 18 Nov 2026
    /// (A-F9): on verify and repair `-a X` names X when X carries a
    /// recovery-file extension, else `X.par2` (or `.PAR2`, `.par`,
    /// `.PAR`) when that exists. When neither names an existing file it
    /// FALLS BACK to the bare argument only if X itself exists - the
    /// shape the harness's `sweep/a` row uses, and why that row exits 0 -
    /// and is otherwise refused outright with "failed to set the main par
    /// file", exit 3 (`-anosuch`, `-anosuch.par2`). That rule is
    /// `verify::resolve_set_name`, which reads [`Options::archive_typed`]
    /// because the suffix appended here hides which spelling was typed.
    pub archive: Option<PathBuf>,
    /// `-a` exactly as typed, on every command - what
    /// `verify::resolve_set_name` applies the reference's rule to.
    pub archive_typed: Option<PathBuf>,
    /// The first bare argument: the recovery-set file on verify and
    /// repair, the set to write on create.
    pub par2: Option<PathBuf>,
    /// The data files named after it.
    pub files: Vec<PathBuf>,
    /// On VERIFY and REPAIR, the lines of every `@listfile`, held apart
    /// from [`Options::files`] until the set is settled. A list line is
    /// always a data file and never the set (par2cmdline pushes each line
    /// onto its file list), but `verify::set_name_candidates` walks
    /// `files`, so a `set.par2` line in `@list.txt` was promoted to the
    /// set and `parfast r -p @list.txt` deleted it (19 Nov 2026 sweep
    /// F24). `lib.rs` merges these into `files` once the set is chosen.
    /// Always empty on create, where the lines go straight to `files`.
    pub listed: Vec<PathBuf>,
    /// The `<name>.1` backups' fate after a completed repair. Never set
    /// by the parser; see [`BackupPolicy`].
    pub backups: BackupPolicy,
}

/// A parsed command line.
#[derive(Debug, Clone)]
pub struct Parsed {
    pub command: Command,
    pub opts: Options,
}

/// Why the command line was refused.
#[derive(Debug, Clone)]
pub struct ParseError {
    /// The reference's own wording, on stderr.
    pub message: String,
    /// `-h` given as an OPTION rather than as the command prints the
    /// help screen to stdout and still exits 3, which is the one refusal
    /// that says nothing on stderr.
    pub show_usage: bool,
}

impl ParseError {
    fn msg(m: impl Into<String>) -> ParseError {
        ParseError {
            message: m.into(),
            show_usage: false,
        }
    }
}

/// The argv[0] spellings that select a command by NAME. Part of the
/// drop-in claim because scripts invoke them, and exercised by the
/// harness's `argv0-*` rows through a symlink rather than through a flag.
///
/// Matched the reference's way (`commandline.cpp`, identical in 1.3.0 and
/// Turbo 1.5.0): the file name with ONE `.exe` suffix taken off, compared
/// whole and CASE-INSENSITIVELY. `Par2Create.exe` and `PAR2CREATE` select
/// create there and were refused here as `Invalid operation specified`;
/// `par2create.sh` selects nothing there and used to select create here
/// through `file_stem` (Mythos sweep M41).
fn command_from_argv0(argv0: &str) -> Option<Command> {
    let name = std::path::Path::new(argv0)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(argv0);
    let name = match name.len().checked_sub(4) {
        Some(cut) if name.is_char_boundary(cut) && name[cut..].eq_ignore_ascii_case(".exe") => {
            &name[..cut]
        }
        _ => name,
    };
    [
        ("par2create", Command::Create),
        ("par2verify", Command::Verify),
        ("par2repair", Command::Repair),
    ]
    .into_iter()
    .find(|(n, _)| name.eq_ignore_ascii_case(n))
    .map(|(_, c)| c)
}

/// The operation word, the reference's way: its first letter in either
/// case alone, or the whole word in any case (`C`, `create`, `Verify`).
fn command_word(word: &str) -> Option<Command> {
    let lower = word.to_ascii_lowercase();
    match lower.as_str() {
        "c" | "create" => Some(Command::Create),
        "v" | "verify" => Some(Command::Verify),
        "r" | "repair" => Some(Command::Repair),
        _ => None,
    }
}

/// Parse one command line.
pub fn parse(argv0: &str, args: &[String]) -> Result<Parsed, ParseError> {
    // `-h`, `-V`, `-VV`, `--help` and `--version` FIRST, before argv[0]
    // is read - the reference's order. Under `par2create` they used to
    // reach the option parser, so `par2create -V` was "Invalid option
    // specified" and `par2create -h` printed the usage at exit 3, where
    // the reference shows the version or the help and exits 0 (Mythos
    // sweep M41).
    //
    // `--help` AND `--version` ARE UNDOCUMENTED IN THE HELP SCREEN, AND
    // REAL. par2cmdline 1.3.0 answers `--help` with the usage screen and
    // `--version` with the version line, both exit 0, but neither appears
    // on the screen the inventory fixture is parsed from - so the
    // harness's switch-superset probe cannot see them and no captured row
    // covers them. Found 3 Sep 2026 by driving the two binaries side by
    // side (research/CLI-SUBSTITUTION-2026-09-03.md); spec section 6
    // lists both in the shared set, so they are part of the drop-in
    // whatever the help text omits. `--version` maps to -V, not -VV: the
    // reference prints no copyright for it.
    let early = match args.first().map(String::as_str) {
        Some("-h" | "--help") => Some(Command::Help),
        Some("-V" | "--version") => Some(Command::Version),
        Some("-VV") => Some(Command::VersionCopyright),
        _ => None,
    };
    if let Some(command) = early {
        return Ok(Parsed {
            command,
            opts: Options::default(),
        });
    }
    let (command, rest) = match command_from_argv0(argv0) {
        Some(c) => (c, args),
        None => {
            let Some(first) = args.first() else {
                return Err(ParseError::msg("Not enough command line arguments."));
            };
            match first.as_str() {
                // The reference wants an operation AND one more argument
                // before it reads either: `par2 c` alone is "Not enough
                // command line arguments.", not a missing recovery file.
                _ if args.len() < 2 => {
                    return Err(ParseError::msg("Not enough command line arguments."));
                }
                w if command_word(w).is_some() => {
                    (command_word(w).expect("matched above"), &args[1..])
                }
                // Any other first word, a long option included, is this
                // line - with two or more arguments; with one it is "Not
                // enough command line arguments.", above.
                other => {
                    return Err(ParseError::msg(format!(
                        "Invalid operation specified: {other}"
                    )));
                }
            }
        }
    };
    let opts = parse_options(command, rest)?;
    Ok(Parsed { command, opts })
}

/// A create-only switch handed to verify or repair, in the reference's
/// wording. `what` names the switch the way its message does.
fn creating_only(what: &str) -> ParseError {
    ParseError::msg(format!("Cannot specify {what} unless creating."))
}

/// A switch value that must be all digits, refused with `refusal` (the
/// reference's line for THAT switch, which names it) when it is empty,
/// carries anything else, or does not fit.
///
/// Each switch has its own refusal wording in par2cmdline -
/// `Invalid memory limit option: -m5x`, `Invalid first block option:
/// -fx` - and a shared `Invalid option specified:` line here answered
/// all of them in the wording the reference keeps for an UNKNOWN letter
/// (Mythos sweep M41, measured against Turbo 1.5.0 and 1.3.0).
fn digits_or(value: &str, refusal: &str) -> Result<u64, ParseError> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::msg(refusal));
    }
    value.parse::<u64>().map_err(|_| ParseError::msg(refusal))
}

/// The value's LEADING digits, the way the reference's `-t`, `-T` and
/// `-r<k|m|g>` loops read them: accumulate while the next character is a
/// digit and stop at the first one that is not, ignoring the rest. Zero
/// when there are none. Saturating, where the reference's `u32`/`u64`
/// accumulators wrap - the one place this does not copy it, because a
/// wrapped value is a number nobody typed.
fn leading_digits(value: &str) -> u64 {
    value
        .bytes()
        .take_while(u8::is_ascii_digit)
        .fold(0u64, |n, b| {
            n.saturating_mul(10).saturating_add(u64::from(b - b'0'))
        })
}

/// `--comment=`, spelled once so the parse, the refusal and the
/// value-taking list below cannot drift apart.
const COMMENT: &str = "comment=";
/// `--volume-blocks=`, spelled once so the parse and its refusal
/// cannot drift apart.
const VOLUME_BLOCKS: &str = "volume-blocks=";

/// Every long option that takes a VALUE, in the `name=` spelling its own
/// arm matches on - one entry per option and no second copy of a name.
///
/// It exists because a GNU-style long option has TWO spellings,
/// `--opt=value` and `--opt value`, and the second needs the argument
/// LOOP rather than [`apply_switch`]: only the loop holds the iterator
/// the value comes off. Listing them here is what lets the loop join the
/// separated form into the attached one without knowing what any of them
/// mean.
const LONG_OPTS_WITH_VALUE: [&str; 2] = [COMMENT, VOLUME_BLOCKS];

fn parse_options(command: Command, args: &[String]) -> Result<Options, ParseError> {
    let mut o = Options::default();
    // Every positional argument in the order it was given, each marked
    // with whether it came out of an `@listfile` (`true`). A LIST LINE IS
    // ALWAYS A DATA FILE, never the set name: par2cmdline's
    // `commandline.cpp` pushes each line straight onto its file list and
    // takes the par file only from a bare argument. Folding the two into
    // one list made `parfast c @list.txt out.par2` write `a.bin.par2`
    // over the list's second file and drop `out.par2` as a missing
    // source, at exit 0 (Mythos sweep M09).
    let mut bare: Vec<(PathBuf, bool)> = Vec::new();
    let mut archive: Option<PathBuf> = None;
    let mut end_of_switches = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if end_of_switches {
            bare.push((PathBuf::from(arg), false));
            continue;
        }
        if arg == "--" {
            end_of_switches = true;
            continue;
        }
        if let Some(list) = arg.strip_prefix('@') {
            for name in read_listing(list)? {
                bare.push((PathBuf::from(name), true));
            }
            continue;
        }
        let Some(body) = arg.strip_prefix('-') else {
            bare.push((PathBuf::from(arg), false));
            continue;
        };
        if body.is_empty() {
            // A BARE `-` WHERE THE SET NAME WOULD GO is the reference's
            // "Invalid option specified: -", exit 3: its parser is still
            // reading switches there, and `-` with no letter after it is
            // not one. Once a bare argument has been taken it stops
            // reading switches and `-` is an ordinary file name, so that
            // spelling stays a file here too. Accepting it as the set name
            // wrote `-.par2` at exit 0 (Mythos sweep M41).
            if !bare.iter().any(|(_, listed)| !listed) {
                return Err(ParseError::msg("Invalid option specified: -"));
            }
            bare.push((PathBuf::from(arg), false));
            continue;
        }
        // GNU-style long options that take a VALUE accept both spellings,
        // `--opt=text` and `--opt text`, because that is what "GNU-style"
        // means to anyone who types one. The separated form is joined
        // here, where the iterator is, and then falls through the
        // ordinary split - so `apply_switch` below sees exactly one shape
        // and the reference's own attached-value dialect (`-a<name>`) is
        // untouched. The reference has no long option at all, so nothing
        // it accepts can be swallowed by this.
        //
        // `body` is the argument with ONE dash already stripped, so a
        // long option reaches here as `-comment`; the list holds the
        // `comment=` spelling each arm below matches on, which is why
        // both ends are trimmed rather than a second spelling stored.
        //
        // `--volume-blocks` was attached-only when `91c643b134` landed
        // it hours before this; joining it here is strictly additive -
        // nothing that parsed before stops parsing - and keeps the
        // dialect ONE rule rather than two long options that disagree
        // about their own spelling. The one behaviour change is that a
        // missing value now says so instead of `Unknown option`.
        let body = match LONG_OPTS_WITH_VALUE
            .iter()
            .find(|n| body.strip_prefix('-') == Some(n.trim_end_matches('=')))
        {
            None => std::borrow::Cow::Borrowed(body),
            Some(name) => {
                let Some(v) = it.next() else {
                    return Err(ParseError::msg(format!("Option {arg} requires a value.")));
                };
                std::borrow::Cow::Owned(format!("-{name}{v}"))
            }
        };
        let mut chars = body.chars();
        let spell = chars.next().expect("body is non-empty");
        let mut value: String = chars.collect();

        // `-B` TAKES ITS PATH AS THE NEXT ARGUMENT WHEN IT IS BARE, and
        // it is the only switch in the dialect that does.
        //
        // Measured against par2cmdline 1.2.0 rather than assumed, and
        // the reference is not consistent about this: `-B <dir>` is
        // accepted (exit 0) while `-m 512` and `-t 2` are REFUSED
        // (exit 3) exactly as parfast refuses them. So this is one
        // special case in the reference, not a general separated-value
        // rule, and widening it to the other value switches would be a
        // divergence in the opposite direction.
        //
        // It matters because SABnzbd emits precisely this shape. It
        // probes `par2 -h`, and on seeing "Set the basepath" it does
        // `command.insert(2, "-B"); command.insert(3, parfolder)` -
        // two separate argv entries - for EVERY repair
        // (sabnzbd/newsunpack.py, par2cmdline_verify). Without this,
        // parfast took the empty attached value, consumed the FOLDER as
        // the par2 file and answered "failed to set the main par file",
        // exit 3, on every job. The drop-in claim was untrue for the
        // largest caller of par2 there is.
        //
        // `-a <file>` is the reference's SECOND such switch, which this
        // comment missed until 9 Nov 2026: par2cmdline 1.2.0 accepts
        // `par2 c -R -a out.par2 dirA dirB` (exit 0, both directories
        // stored), while parfast took the empty attached value as the
        // archive name and refused on an empty base name - the exact
        // command line the sweep's A5 report used, found re-running it
        // after the A5 fix had landed against the attached `-aout.par2`.
        if (spell == 'B' || spell == 'a') && value.is_empty() {
            let Some(v) = it.next() else {
                return Err(ParseError::msg(format!("Option {arg} requires a value.")));
            };
            value = v.to_string();
        }
        apply_switch(command, &mut o, &mut archive, spell, &value)?;
    }
    // `-S` without `-N`, `-u` with `-l` and `-n` with `-l` are refused IN
    // ARGUMENT ORDER by `apply_switch`, which is the reference's own order
    // and wording: its parser checks each against what it has already
    // seen, so `-N -S5` is accepted and `-S5 -N` is not, and `-n2 -l`
    // answers "two recovery file size schemes" where `-l -n2` answers
    // "limited size and number of files". These used to be checked here,
    // after the whole line, in words the reference never prints (Mythos
    // sweep M41). The two below are already refused in order too and stay
    // as a belt.
    if o.block_count.is_some() && o.block_size.is_some() {
        return Err(ParseError::msg(
            "Cannot specify both block count and block size.",
        ));
    }
    if o.redundancy.is_some() && o.recovery_count.is_some() {
        return Err(ParseError::msg(
            "Cannot specify both redundancy and recovery block count.",
        ));
    }
    // On CREATE the archive is kept AS TYPED: the base name is the same
    // with or without the suffix (`create::run` strips it), and only the
    // typed spelling can tell `-a a.bin` - the reference's single-source
    // shorthand, which protects `a.bin` itself - from `-a a.bin.par2`.
    o.archive_typed = archive.clone();
    o.archive = archive.map(|a| {
        if command.is_create() {
            a
        } else {
            with_par2_suffix(a)
        }
    });
    // The set name is the first bare argument that did NOT come from a
    // list (see `bare` above); everything else, list lines included, is
    // a data file in the order it was given.
    //
    // On VERIFY and REPAIR, `-a` has ALREADY named the set, so every bare
    // argument is a data file and none is the set: putting the first one
    // in `par2` made `v -a set.par2 'weird?.bin'` refuse a valid set over
    // the data file's wildcard (19 Nov 2026 sweep F23). On create `-a`
    // is handled by `create::run`, which reads `par2` as a member.
    if (command.is_create() || o.archive.is_none())
        && let Some(at) = bare.iter().position(|(_, listed)| !listed)
    {
        o.par2 = Some(bare.remove(at).0);
    }
    for (p, listed) in bare {
        if listed && !command.is_create() {
            o.listed.push(p);
        } else {
            o.files.push(p);
        }
    }
    Ok(o)
}

/// One switch. Split out of [`parse_options`] so neither function
/// approaches the size gate's 500-line ceiling as the dialect grows.
fn apply_switch(
    command: Command,
    o: &mut Options,
    archive: &mut Option<PathBuf>,
    spell: char,
    value: &str,
) -> Result<(), ParseError> {
    let creating = command.is_create();
    match spell {
        // ---- all uses ----
        'a' => *archive = Some(PathBuf::from(value)),
        'B' => o.basepath = Some(PathBuf::from(value)),
        // `-v` and `-q` TOGETHER are refused, in either order, with the
        // reference's line: its noise level is one state that a `-v`
        // moves up and a `-q` moves down, and each refuses a level the
        // other has already set. `-vq` and `-qv` are NOT that case - the
        // reference reads only the switch letter and whether the next
        // character repeats it, so `-vq` is plain `-v` - and the count
        // arithmetic here gives the same answer (Mythos sweep M41; the
        // finder's `-vq` row was FALSE and is pinned as accepted).
        'v' => {
            if o.level < 0 {
                return Err(ParseError::msg("Cannot use both -v and -q."));
            }
            o.level += 1 + value.chars().filter(|&c| c == 'v').count() as i32;
        }
        'q' => {
            if o.level > 0 {
                return Err(ParseError::msg("Cannot use both -v and -q."));
            }
            o.level -= 1 + value.chars().filter(|&c| c == 'q').count() as i32;
        }
        'm' => {
            if o.mem_mb.is_some() {
                return Err(ParseError::msg("Cannot specify memory limit twice."));
            }
            let refusal = format!("Invalid memory limit option: -m{value}");
            let mb = digits_or(value, &refusal)?;
            if mb == 0 {
                return Err(ParseError::msg(refusal));
            }
            o.mem_mb = Some(mb);
        }
        // `-t` and `-T` read their LEADING digits and ignore the rest,
        // refusing only a count of zero, which is par2cmdline-turbo
        // 1.5.0's parse (`-t2x` is two threads, `-t0` and `-tx` are
        // refused). par2cmdline 1.3.0 built WITH OpenMP reads it the same
        // way (Homebrew's: `-t4` and `-t2x` accepted, `-t0`, `-tx` and a
        // bare `-t` refused "Invalid thread option", measured 18 Nov 2026).
        // The 1.3.0 mac build the committed conformance inventory was
        // captured from was built WITHOUT OpenMP and has no `-t` at all,
        // which is why that table cannot show it; where the builds differ
        // the turbo reading is the one to match (decision D5: turbo wins).
        //
        // `try_from`, not `as`: on a 32-bit target (armv7) a usize is
        // 32 bits, so `as usize` truncated a value the user typed rather
        // than clamping it. Saturating to `usize::MAX` keeps the
        // thread-count clamps downstream in charge of the answer.
        't' => match leading_digits(value) {
            0 => return Err(ParseError::msg(format!("Invalid thread option: -t{value}"))),
            n => o.threads = Some(usize::try_from(n).unwrap_or(usize::MAX)),
        },
        'T' => match leading_digits(value) {
            0 => {
                return Err(ParseError::msg(format!(
                    "Invalid file-thread option: -T{value}"
                )));
            }
            n => o.file_threads = Some(usize::try_from(n).unwrap_or(usize::MAX)),
        },
        // ---- verify or repair ----
        //
        // Refused on CREATE, each in the reference's own words (the
        // `reparing` typo included: a script that greps stderr reads the
        // reference's spelling). They used to be accepted there and
        // silently do nothing (Mythos sweep M41).
        'p' if creating => {
            return Err(ParseError::msg(
                "Cannot specify purge unless repairing or verifying.",
            ));
        }
        'p' => o.purge = true,
        'O' if creating => {
            return Err(ParseError::msg(
                "Cannot specify rename-only unless repairing or verifying.",
            ));
        }
        'O' => o.rename_only = true,
        'N' if creating => {
            return Err(ParseError::msg(
                "Cannot specify Data Skipping unless reparing or verifying.",
            ));
        }
        'N' => o.data_skip = true,
        'S' => {
            if creating {
                return Err(ParseError::msg("Cannot specify skip leaway when creating."));
            }
            // In ARGUMENT ORDER, as the reference checks it: `-N -S5` is
            // accepted and `-S5 -N` is refused.
            if !o.data_skip {
                return Err(ParseError::msg(
                    "Cannot specify skip leaway and no skipping.",
                ));
            }
            let refusal = format!("Invalid skipleaway option: -S{value}");
            let n = digits_or(value, &refusal)?;
            if n == 0 {
                return Err(ParseError::msg(refusal));
            }
            o.skip_leaway = Some(n);
        }
        // ---- create ----
        'b' => {
            if !creating {
                return Err(creating_only("block count"));
            }
            // The "both" refusal comes FIRST, before the repeat and before
            // the value is read, which is the reference's order (`-b2 -s3`
            // and `-b2 -sx` both answer "both"; `-s3 -b2` answers the
            // multiple-of-4 line, because that refusal fired on `-s`).
            if o.block_size.is_some() {
                return Err(ParseError::msg(
                    "Cannot specify both block count and block size.",
                ));
            }
            if o.block_count.is_some() {
                return Err(ParseError::msg("Cannot specify block count twice."));
            }
            let count = digits_or(value, &format!("Invalid block count option: -b{value}"))?;
            // The reference's line for a zero count (par2cmdline 1.3.0,
            // exit 3), and for one past the PAR2 input limit: `-b32769`
            // was accepted and searched to some other size until the
            // Mythos sweep (M41); the reference refuses it here. A count
            // below the number of files is refused too, but only
            // `create::run` knows how many files there are.
            if count == 0 || count > MAX_SWITCH_COUNT {
                return Err(ParseError::msg(format!(
                    "Invalid block count option: -b{value}"
                )));
            }
            o.block_count = Some(count);
        }
        's' => {
            if !creating {
                return Err(creating_only("block size"));
            }
            if o.block_count.is_some() {
                return Err(ParseError::msg(
                    "Cannot specify both block count and block size.",
                ));
            }
            if o.block_size.is_some() {
                return Err(ParseError::msg("Cannot specify block size twice."));
            }
            let size = digits_or(value, &format!("Invalid block size option: -s{value}"))?;
            // REFUSED, as par2cmdline 1.3.0 refuses it (exit 3, nothing
            // written), rather than rounded up: `-s3` used to write a set
            // at 4 bytes nobody asked for (18 Nov parfast sweep finding
            // 15). Zero is the reference's own "Invalid block size
            // option" line, which `digits_or` above cannot say because 0
            // is a well-formed number.
            if size == 0 {
                return Err(ParseError::msg(format!(
                    "Invalid block size option: -s{value}"
                )));
            }
            if !size.is_multiple_of(4) {
                return Err(ParseError::msg("Block size must be a multiple of 4."));
            }
            o.block_size = Some(size);
        }
        'r' => {
            if !creating {
                return Err(creating_only("redundancy"));
            }
            // A REPEAT is refused, as the reference refuses it, and so is
            // `-r` after `-c`; each line is the reference's, in its order
            // (measured against par2cmdline 1.3.0, 18 Nov 2026: the two
            // "both" messages name the switches the other way round
            // depending on which came first). Taking the last value
            // silently was finding 15 of the 18 Nov sweep.
            if o.redundancy.is_some() {
                return Err(ParseError::msg("Cannot specify redundancy twice."));
            }
            if o.recovery_count.is_some() {
                return Err(ParseError::msg(
                    "Cannot specify both redundancy and recovery block count.",
                ));
            }
            let r = parse_redundancy(value)?;
            // The reference refuses a zero PERCENTAGE when `-n` came
            // first. `-r0` alone is refused too, but later and in other
            // words ("Redundancy and Redundancysize not set."), once the
            // create knows there is no `-c` either - see `create::run`.
            if r == Redundancy::Percent(0) && o.recovery_files.is_some() {
                return Err(ParseError::msg(
                    "Cannot set redundancy to 0 and file count > 0",
                ));
            }
            o.redundancy = Some(r);
        }
        'c' => {
            if !creating {
                return Err(creating_only("recovery block count"));
            }
            if o.recovery_count.is_some() {
                return Err(ParseError::msg(
                    "Cannot specify recovery block count twice.",
                ));
            }
            if o.redundancy.is_some() {
                return Err(ParseError::msg(
                    "Cannot specify both recovery block count and redundancy.",
                ));
            }
            // Past the input limit is refused HERE, at exit 3 with the
            // reference's line and nothing printed before it. It used to
            // reach the create, which laid every volume out for the header
            // and then failed at exit 6; `-c<u64 max>` was an unbounded
            // allocation before the refusal (Mythos sweep M38/M41).
            let refusal = format!("Invalid recoveryblockcount option: -c{value}");
            let count = digits_or(value, &refusal)?;
            if count > MAX_SWITCH_COUNT {
                return Err(ParseError::msg(refusal));
            }
            if count == 0 && o.recovery_files.is_some() {
                return Err(ParseError::msg(
                    "Cannot set recoveryblockcount to 0 and file count > 0",
                ));
            }
            o.recovery_count = Some(count);
        }
        'f' => {
            if !creating {
                return Err(creating_only("first block number"));
            }
            // A repeat is refused only once a NON-ZERO first block is in
            // hand, which is the reference's test (`-f0 -f2` is accepted
            // there, `-f1 -f2` is not). And a value past 32768 is refused
            // here rather than reaching the create, where `-f<u64 max>`
            // overflowed the volume layout (Mythos sweep M38/M41).
            if o.first_block > 0 {
                return Err(ParseError::msg("Cannot specify first block twice."));
            }
            let refusal = format!("Invalid first block option: -f{value}");
            let first = digits_or(value, &refusal)?;
            if first > MAX_SWITCH_COUNT {
                return Err(ParseError::msg(refusal));
            }
            o.first_block = first;
        }
        // `-u`, `-l` and `-n` are THREE spellings of one choice, the
        // reference's recovery-file SCHEME (`-n` selects uniform), so two
        // conflicting ones are refused in argument order with its lines.
        // `-u` and `-l` take no value: `-ufoo` used to be accepted as
        // `-u` (Mythos sweep M41).
        'u' => {
            if !creating {
                return Err(creating_only("uniform files"));
            }
            if !value.is_empty() {
                return Err(ParseError::msg(format!("Invalid option: -u{value}")));
            }
            if o.limit {
                return Err(two_schemes());
            }
            o.uniform = true;
        }
        'l' => {
            if !creating {
                return Err(creating_only("limit files"));
            }
            if !value.is_empty() {
                return Err(ParseError::msg(format!("Invalid option: -l{value}")));
            }
            if o.limit || o.uniform || o.recovery_files.is_some() {
                return Err(two_schemes());
            }
            o.limit = true;
        }
        'n' => {
            if !creating {
                return Err(creating_only("recovery file count"));
            }
            // The reference refuses a repeat rather than taking the last,
            // and checks it, the zero `-c` and `-l` BEFORE it reads the
            // value.
            if o.recovery_files.is_some() {
                return Err(ParseError::msg("Cannot specify recovery file count twice."));
            }
            if o.recovery_count == Some(0) {
                return Err(ParseError::msg(
                    "Cannot set file count when recovery block count is set to 0.",
                ));
            }
            if o.limit {
                return Err(ParseError::msg(
                    "Cannot specify limited size and number of files at the same time.",
                ));
            }
            let n = digits_or(
                value,
                &format!("Invalid recovery file count option: -n{value}"),
            )?;
            if n == 0 {
                return Err(ParseError::msg(format!(
                    "Invalid recovery file count option: -n{value}"
                )));
            }
            // Past the ceiling is TWO lines on the reference, the second
            // indented, and the first names the NUMBER rather than the
            // switch. `try_from` cannot truncate: `n` is above the ceiling
            // whenever it does not fit, and is refused before it narrows.
            if n > u64::from(crate::help::MAX_RECOVERY_FILES) {
                return Err(ParseError::msg(format!(
                    "Invalid recovery file count option: {n}\n  the maximum allowed recovery \
                     file count is {}",
                    crate::help::MAX_RECOVERY_FILES
                )));
            }
            o.recovery_files = Some(u32::try_from(n).expect("at most MAX_RECOVERY_FILES"));
        }
        'R' => {
            // The reference's line, typo and capital included.
            if !creating {
                return Err(ParseError::msg(
                    "Cannot specific Recursive unless creating.",
                ));
            }
            o.recurse = true;
        }
        // `-h` as an OPTION prints the help to STDOUT and still exits 3.
        // The captured `sweep/h` row is the whole reason this is not an
        // ordinary "invalid option": stdout carries the screen and
        // stderr is empty.
        'h' if value.is_empty() => {
            return Err(ParseError {
                message: String::new(),
                show_usage: true,
            });
        }
        // The first of the long options spec R.3 reserves for what
        // parfast can do and the reference cannot: it arms the joint
        // Forney solve for this process, the same arm
        // `NZBFAST_FORNEY_JOINT=1` sets.
        //
        // It was off by default for a measured reason, not a cautious
        // one: 15.9-39.7% off the whole repair wall at 13,104 to 29,484
        // missing blocks, and a small LOSS at 3,276, where stage 2 gave
        // back more than stage 1 won
        // (`research/JOINT-FORNEY-INTEGRATION-2026-09-10.md` sections
        // 6.5 and 6.7).
        //
        // The shallow loss was LOCALISED and gated out on 11 Sep 2026:
        // it was stage 2's factored evaluation alone, and the two
        // stages now take their arms separately, with stage 2's keyed
        // on `forney::joint::JOINT_FACTOR_MIN_M` = 8,192 measured
        // missing blocks (`research/JOINT-STAGE2-DEPTH-GATE-2026-09-11.md`).
        //
        // THE ROUND THIS COMMENT ASKED FOR HAS NOW RUN, and the default
        // moved with it on aarch64:
        // `research/JOINT-CROSSOVER-PER-CLASS-2026-09-11.md` re-measured
        // the WHOLE arm against the shipped solve with the split in, on
        // two Apple generations, 14 rungs, with a paired A/A at every
        // rung - not one rung is a loss, and the band that used to lose
        // is exactly the band where stage 2 now declines. So on aarch64
        // the switch is now redundant rather than inert: it forces on an
        // arm that is already the default, which is still worth keeping
        // because `NZBFAST_FORNEY_JOINT=0` can turn it off and this
        // overrides that.
        //
        // On x86 it remains the only way in, and that is provenance
        // rather than preference - both x86 boxes on the fleet held rig
        // locks for publication rounds the day the round ran, so neither
        // class has been measured with the split in. `joint_default_on`
        // carries the gap and the note carries the two command lines.
        //
        // Accepted on every command, including `create`, where it does
        // nothing. That is deliberate: refusing it there would make a
        // wrapper that passes `--fast` to all three commands fail on
        // one of them, and the reference's own `creating_only` refusals
        // exist to match par2cmdline, which has nothing to match here.
        // The whole-file verdict (see `Options::slow`). A long option and
        // not `-s`-anything for spec R.3's reason. `--fast` (the joint
        // solve, now the default everywhere) and `--fast-check` (the
        // per-block tier, now the default) were both dropped on 13 Sep
        // 2026 rather than kept as no-ops: neither had shipped past a
        // day-old beta, and a switch that does nothing is a lie a script
        // learns to rely on.
        '-' if value == "slow" => o.slow = true,
        // `--comment=<text>` (and `--comment <text>`, joined into this
        // shape by the loop above): the set's comment, written as the
        // spec's optional `CommASCI` / `CommUni` packet. The second of
        // the long options spec R.3 reserves, and it is a long option
        // for the strongest form of that rule's own reason - par2cmdline
        // implements NEITHER comment packet, so there is no reference
        // spelling to match and a short letter picked here would be a
        // letter its next release is free to take.
        //
        // The text is passed to the engine unchanged and is validated
        // THERE (`par2gen::check_comment`), not here: the rule about
        // what may be in a comment is the same rule the parser applies
        // when reading one back, and it belongs beside the packet
        // format rather than beside the argument dialect.
        '-' if let Some(text) = value.strip_prefix(COMMENT) => {
            o.comment = Some(text.to_string());
        }
        // The spec's own volume spelling, `vol<first>-<last>`, instead
        // of par2cmdline's `vol<first>+<count>`. A rename after the
        // writer has finished, exactly as the reference's own field
        // widths are - a PAR2 volume's packets carry no filename of
        // their own, so only the directory entry moves.
        //
        // Accepted on every command for the same reason `--fast` is:
        // a wrapper that passes one long option to all three must not
        // fail on the two where it does nothing.
        '-' if value == "std-naming" => o.std_naming = true,
        // The validated digest cache (see `Options::digest_cache`). A long
        // option for spec R.3's reason, accepted on every command for the
        // same wrapper reason as the two above.
        '-' if value == "digest-cache" => o.digest_cache = true,
        // Refuse an overwrite of the set's own files (see
        // `Options::no_clobber`). A long option for spec R.3's reason,
        // accepted on every command for the same wrapper reason as the
        // three above, and OFF by default - a stated divergence, since
        // the reference refuses every create over an existing set; the
        // reason is at `Options::no_clobber`.
        '-' if value == "no-clobber" => o.no_clobber = true,
        // One bar over the whole run, immune to `-q` (see
        // `Options::progress`). A long option for spec R.3's reason,
        // accepted on every command for the same wrapper reason.
        '-' if value == "progress" => o.progress = true,
        // An explicit ceiling on one volume's recovery slice count.
        // The engine has honoured an arbitrary ceiling all along
        // (`par2gen::CreatePlan::max_blocks_per_volume`); what was
        // missing was a way to SAY it, because the reference's dialect
        // has exactly one volume ceiling and `-l` means one specific
        // thing. A GNU-style long option is what spec R.3 leaves for
        // this: a new single-dash letter would collide with
        // par2cmdline's next release and break the drop-in claim in
        // silence.
        '-' if value.starts_with(VOLUME_BLOCKS) => {
            let rest = &value[VOLUME_BLOCKS.len()..];
            let n = rest.parse::<u64>().ok().filter(|&n| n > 0);
            match n {
                Some(n) => o.volume_blocks = Some(n),
                // Our own option, so our own wording: the reference
                // never emits this for a long switch and a script that
                // greps stderr cannot confuse the two.
                None => {
                    return Err(ParseError::msg(format!(
                        "Invalid option specified: --{VOLUME_BLOCKS}{rest}"
                    )));
                }
            }
        }
        // A LONG option the reference does not know is refused in
        // different words from a short one: `Unknown option: --zzz`
        // rather than `Invalid option specified: -Z`. Both exit 3, so an
        // exit-code table cannot see the difference and none of the
        // captured rows did; a script that greps stderr can. Measured
        // against par2cmdline 1.3.0 on 3 Sep 2026.
        '-' if !value.is_empty() => {
            return Err(ParseError::msg(format!("Unknown option: --{value}")));
        }
        _ => {
            return Err(ParseError::msg(format!(
                "Invalid option specified: -{spell}{value}"
            )));
        }
    }
    Ok(())
}

/// The reference's ceiling on `-b`, `-c` and `-f`: each is refused past
/// 32768 at parse time, with that switch's own "Invalid ... option" line.
const MAX_SWITCH_COUNT: u64 = 32768;

/// `-u` after `-l`, `-l` after `-u` or `-n`, or `-l` twice.
fn two_schemes() -> ParseError {
    ParseError::msg("Cannot specify two recovery file size schemes.")
}

/// `-r30` is 30 percent; `-r3m` is three megabytes of recovery data.
///
/// THE TWO FORMS ARE READ AS DIFFERENTLY AS THE REFERENCE READS THEM
/// (par2cmdline 1.3.0 and Turbo 1.5.0 share this parser, measured
/// 18 Nov 2026, Mythos sweep M41):
///
/// - A PERCENTAGE must be digits and nothing else. `-r+30` was accepted
///   through `str::parse` (which takes a leading `+`) and wrote 30%;
///   the reference says `Invalid redundancy option: -r+30`.
/// - A SIZE is the magnitude letter, LOWER CASE ONLY, then its LEADING
///   digits, the rest ignored: `-rk5x` is 5 KiB on the reference, and
///   `-rK5` is not a size at all there but a malformed percentage. A
///   size of zero (`-rk0`, `-rk`) is refused later, by the create, with
///   `-r0` (see `create::run`).
fn parse_redundancy(value: &str) -> Result<Redundancy, ParseError> {
    let scale = match value.as_bytes().first() {
        Some(b'k') => 1024u64,
        Some(b'm') => 1024 * 1024,
        Some(b'g') => 1024 * 1024 * 1024,
        _ => {
            let bad = || ParseError::msg(format!("Invalid redundancy option: -r{value}"));
            if !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad());
            }
            // Empty is zero on the reference (its digit loop runs no
            // times), which the create then refuses as `-r0`.
            if value.is_empty() {
                return Ok(Redundancy::Percent(0));
            }
            return value
                .parse::<u32>()
                .map(Redundancy::Percent)
                .map_err(|_| bad());
        }
    };
    Ok(Redundancy::TargetBytes(
        leading_digits(&value[1..]).saturating_mul(scale),
    ))
}

/// `-a` names a PAR2 archive, and the reference appends the extension
/// when the switch did not carry one: `-asweeplist.txt` looks for
/// `sweeplist.txt.par2`.
fn with_par2_suffix(p: PathBuf) -> PathBuf {
    let is_par2 = p
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("par2"));
    if is_par2 {
        return p;
    }
    let mut name = p.clone().into_os_string();
    name.push(".par2");
    PathBuf::from(name)
}

/// `@filelist.txt`, or a bare `@` for stdin. One name per line; blank
/// lines are skipped, as the reference's own listing reader does.
///
/// THE STDIN READ IS CACHED, and that is what makes [`parse`] safe to
/// call twice. On a Linux glibc build `main` parses argv once through
/// `memory_bounded` (to decide the mmap threshold) and again in
/// `run_controlled`; reading stdin CONSUMES it, so the second parse got
/// an empty listing and every file named on stdin was silently dropped.
/// A cache is the right shape rather than a second argv scanner:
/// `parse` stays the one place that knows what an argument means, and
/// the read still happens exactly once for the process.
fn read_listing(path: &str) -> Result<Vec<String>, ParseError> {
    use std::io::Read as _;
    let text = if path.is_empty() {
        static STDIN_LISTING: std::sync::OnceLock<Result<String, String>> =
            std::sync::OnceLock::new();
        STDIN_LISTING
            .get_or_init(|| {
                let mut s = String::new();
                std::io::stdin()
                    .read_to_string(&mut s)
                    .map(|_| s)
                    .map_err(|e| format!("Failed to read file list from stdin: {e}"))
            })
            .clone()
            .map_err(ParseError::msg)?
    } else {
        std::fs::read_to_string(path)
            .map_err(|e| ParseError::msg(format!("Failed to open file list {path}: {e}")))?
    };
    // A UTF-8 BYTE ORDER MARK comes off first. Windows editors commonly
    // write one, and `str::trim` does not take
    // it - U+FEFF is not White_Space - so the first line came out as
    // `\u{feff}movie.mkv`, named no file, and fell out of the member list
    // on the silent missing-literal drop below the parse: exit 0 with one
    // file unprotected (sweep A16).
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect())
}

/// The reference's SET-NAME wildcard refusal, which is POSIX-ONLY.
///
/// Returns the exit code to fail with when the recovery-file name the
/// user gave carries a wildcard, and `None` when it does not. Call it
/// for `c`, `v` and `r` alike - par2cmdline checks the par filename
/// once, wherever it came from, and refuses `-a*.par2` even when a real
/// `set.par2` was also named (measured, dev Mac, pinned 1.3.0,
/// 21 Sep 2026).
///
/// Both lines and exit 3 are the reference's, copied rather than
/// invented: `par2 file must not have a wildcard in it.` then
/// `failed to set the main par file`, both on stderr, nothing written.
///
/// # Why this is `cfg(not(windows))` and why that is not a rot hazard
///
/// **The two halves of par2cmdline do not agree here, and the windows
/// half never reaches this check.** Measured on a native x86-64
/// Windows box, 21 Sep 2026, against the pinned 1.3.0 and turbo 1.5.0 the
/// windows conformance tables are captured from: `par2 c -b32 *.par2
/// text.txt` there exits **6**, not 3, with an OS filename error
/// (`Could not create "...\*.check.par2"`) and leaves nothing behind,
/// because `*` is not a legal character in a Win32 filename and the
/// create falls through to the file-creation failure instead. `parfast`
/// exits 6 on the same line for the same reason, so **the two already
/// agree on windows** and refusing at exit 3 there would MANUFACTURE a
/// divergence out of a fix. The same applies to `v -q *.par2`, where
/// all three binaries print one line and exit 3 on windows and only the
/// posix reference prints the wildcard line above it.
///
/// The gate is pinned rather than trusted: the `create-wildcard-setname`
/// and `verify-wildcard-setname` rows in `tools/conformance/run.py` are
/// minted for EVERY platform, so the windows tables record the exit-6
/// agreement as their own expectation and deleting this `cfg` reds both
/// windows legs.
#[cfg(not(windows))]
pub fn refuse_wildcard_set_name(par2: &Path, sink: &mut crate::out::Sink) -> Option<u8> {
    if !has_wildcard(par2) {
        return None;
    }
    sink.err("par2 file must not have a wildcard in it.");
    sink.err("failed to set the main par file");
    Some(crate::EXIT_INVALID_ARGS)
}

/// The windows arm of [`refuse_wildcard_set_name`], which refuses
/// NOTHING on purpose. See that function's doc for the measurement.
#[cfg(windows)]
pub fn refuse_wildcard_set_name(_par2: &Path, _sink: &mut crate::out::Sink) -> Option<u8> {
    None
}

/// Does this argument carry a wildcard METACHARACTER - `*` or `?`?
///
/// # Why this exists and why it tests the WHOLE path
///
/// par2cmdline expands wildcards ITSELF, on every platform, in both
/// halves of `diskfile.cpp` - the unix arm calls `opendir`/`fnmatch`,
/// the windows arm hands the pattern to `FindFirstFileW`. `parfast`
/// expands none, so every caller of this function is a place where the
/// reference would have done something we cannot, and the answer is a
/// refusal rather than a guess. See `create::collect` and
/// `verify::locate` for the two of them and the argument at each.
///
/// The test is over the whole path string and not just the final
/// component, because that is what the reference's own set-name check
/// does: measured against the pinned 1.3.0 on 21 Sep 2026,
/// `par2 c -b32 'sub*/out.par2' text.txt` is refused with
/// `par2 file must not have a wildcard in it.` exactly as `'*.par2'`
/// is, so the directory half counts. `[` is deliberately NOT a
/// metacharacter here: par2cmdline's own matcher handles `*` and `?`
/// and nothing else, so treating a bracket as one would refuse an
/// ordinary filename the reference opens without comment.
pub fn has_wildcard(p: &Path) -> bool {
    p.to_string_lossy().contains(['*', '?'])
}

#[cfg(test)]
mod mythos_tests;
