//! Loading a recovery set the way par2cmdline loads one, verifying its
//! members through the engine, and printing the reference's lines.
//!
//! The arithmetic here is accounting, not coding theory: which blocks
//! are present, how many are owed, how many recovery blocks exist. Every
//! actual verification is `nzbkit::par2repair::verify_pass1`, and every
//! repair is `nzbkit::par2repair` - this module decides nothing about
//! bytes.
//!
//! WHICH ENGINE ENTRY POINT, AND WHY IT IS THIS ONE. The engine offers
//! two per-member verifiers and they cost very different amounts over
//! the SAME single read. `par2::verify_file_path` proves the FileDesc
//! MD5 *and* re-proves every block's IFSC MD5, so a clean member is
//! hashed by two full MD5 chains; `par2repair::verify_pass1` proves the
//! FileDesc MD5 and settles presence on the block CRC32 alone, which is
//! roughly free beside it. Measured 4 Sep 2026 on the published 1 GiB /
//! 21-volume corpus, retired instructions, output byte-identical and
//! `sha_ok 21/21` on every leg: 23.97 Gi through `verify_file_path`
//! against 12.28 Gi through `verify_pass1` - the CLI was doing 1.95x
//! the engine's work to reach the same verdict. On a quiet 32-core
//! machine that was the whole of a 0.199 s clean verify against the
//! 0.095 s the same engine takes for an entire `repair_dir` over the
//! same set; it reads 0.126 s through this entry point.
//!
//! So this is a COST constraint on `survey`, not a preference: whatever
//! else that function grows, the bytes of a clean member must be hashed
//! by one MD5 chain and not two. `verify_pass1` is also what the
//! engine's own `repair_dir_set_*` runs, so the CLI and the daemon now
//! reach one verdict through one function rather than two.
//!
//! `repair` shares the whole first half: par2cmdline verifies before it
//! repairs and prints the identical lines while doing so, so a second
//! copy of this would be a second answer to "is this file damaged".

use std::path::{Path, PathBuf};

use nzbkit::par2::{self, Par2Set};
use nzbkit::par2repair::{self, Pass1Out};

use crate::cli::Options;
use crate::out::{Level, Sink};

/// One member's verdict, in the form the `Target:` line needs.
#[derive(Clone)]
pub enum Target {
    /// Whole-file MD5 matched.
    Found,
    /// Present, and some blocks did not.
    Damaged { have: usize, total: usize },
    /// Not on disk at all.
    Missing,
}

/// A loaded set plus where it came from.
pub struct Loaded {
    pub set: Par2Set,
    /// Where the recovery FILES are.
    pub dir: PathBuf,
    /// Where the DATA files are: `-B` when it was given, otherwise the
    /// same directory. The reference honours a relative `-B` on verify
    /// and repair (the captured `sweep/B` row is `-Bsweepdir` and every
    /// target comes back missing), and refuses one on create - see
    /// `create::within` for that half.
    pub data_dir: PathBuf,
    /// Every `.par2` file the load walked, so `-p` knows what to purge.
    pub par_files: Vec<PathBuf>,
    /// Recovery packets the load framed but did not verify, per file
    /// (a quiet verify defers them - see [`load_with`]); empty when the
    /// load verified everything. Settled by [`ensure_recovery`], once,
    /// when a verdict needs the count.
    pub deferred: Vec<Deferred>,
    /// The settled recovery block count, once [`ensure_recovery`] ran.
    pub recovery_validated: Option<usize>,
}

/// One file's deferred recovery packets: skipped on disk by the seeking
/// walk (the ordinary case - nothing of them was read), or framed in a
/// whole read kept resident (the fallback for a file the seeking walk
/// could not frame).
pub enum Deferred {
    OnDisk(PathBuf, Vec<(u64, u64)>),
    Resident(Vec<u8>, Vec<(usize, usize)>),
}

impl Loaded {
    /// Where a FileDesc name lands on disk - THE one place parfast turns
    /// a packet field into a path.
    ///
    /// A FileDesc name is wire data from an untrusted file, and a bare
    /// `data_dir.join(&name)` trusts it twice over. `Path::join` DROPS
    /// the base when the name is absolute and keeps `..` intact, so
    /// `/etc/passwd` or `../../x` reaches outside `data_dir` - and both
    /// `repair::back_up_damaged` (a copy) and [`purge`] (a delete) write
    /// through this resolution. Separately, the engine resolves the same
    /// name for its own target walk, so any second rule here disagrees
    /// with it: parfast then reports a member missing that the engine
    /// just repaired, or checks one file while the engine writes another.
    ///
    /// So this is the engine's own resolver, `disk::member_path`, under
    /// the policy the CLI's engine doors pass (`NamePolicy::Declared`):
    /// the LITERAL declared name wherever it is a safe relative path this
    /// platform can hold, the downloader's sanitized form otherwise. It
    /// was the sanitized form for every name until 18 Nov 2026 (Mythos
    /// sweep M01, decision D1), and that is the downloader's rule: it maps
    /// a leading dot to `_` and trims trailing dots, so a par2cmdline set
    /// over `.env` was checked and repaired as `_env` - an unrelated user
    /// file of that name was overwritten, a damaged `.config` was called
    /// repaired, and an intact `.git/config` tree unrepairable. The
    /// traversal refusals, the control and format character mapping and
    /// the length and depth caps are unchanged; see
    /// `nzbkit::disk::member_out_name` for the exact rule.
    pub fn data_path(&self, name: &str) -> PathBuf {
        nzbkit::disk::member_path(&self.data_dir, name, nzbkit::disk::NamePolicy::Declared)
    }

    /// Every path the set PROTECTS, keyed for comparison - the guard
    /// that stops a member being mistaken for a disposable file.
    ///
    /// The key is case-folded because two member names that differ only
    /// in case are ONE file on macOS and Windows, so a byte-equal path
    /// test would miss the alias and hand the member to a delete. Over-
    /// matching on a case-sensitive filesystem is the safe direction:
    /// the only thing it can cost is a backup taking `.2` where `.1` was
    /// free, and the only thing under-matching costs is the payload.
    /// Name resolution is already handled - the keys come out of
    /// [`Loaded::data_path`], which is the one place a FileDesc name
    /// becomes a path, so an alias two names share resolves to one key.
    ///
    /// The NON-RECOVERY members are protected too: no parity covers them,
    /// which makes losing one worse, not better. They were left out, so
    /// `-O` adopted an intact one as the donor for a missing recovery
    /// member, renamed it away, and `-p` then purged the set (19 Nov 2026
    /// sweep F02).
    pub fn protected_keys(&self) -> std::collections::HashSet<String> {
        self.set
            .files
            .iter()
            .chain(&self.set.nonrecovery)
            .map(|f| path_key(&self.data_path(&f.name)))
            .collect()
    }

    /// The recovery members whose [`Loaded::data_path`] keys the SAME as
    /// another member's under [`path_key`] - `File.bin` and `file.bin`
    /// in one set, which on a case-insensitive volume are one file.
    ///
    /// The engine cannot write both there, so it moves the second to
    /// `<name>.dup-<fid>` (`dupclaim::disambiguate_colliding_targets`),
    /// and every report it hands back still speaks the declared NAME. So
    /// for one of these "the engine proved a member called this" is not
    /// "the file at its name is right" (sweep 20 Nov 2026, `par2-4`):
    /// `r` printed found, "Repair complete." and let `-p` purge while `v`
    /// kept reading the other member's bytes at that name. Every reader
    /// that matches the engine by name - [`survey_from_engine`] and the
    /// repair's `engine_proved` - consults this and falls back to looking
    /// at the bytes itself, the same answer 18 Nov's M02 gave the
    /// cross-set `.dup-` by keeping a neighbour set from steering it.
    ///
    /// `path_key` folds case on every platform, so on a case-SENSITIVE
    /// volume this can name a pair the engine did not divert; that costs
    /// only the slower re-read, never a wrong verdict. That fallback
    /// route's engine door takes no `RepairControl`, so a GUI cancel or
    /// pause during the fold is not honoured for such a set either.
    pub fn colliding_members(&self) -> std::collections::HashSet<String> {
        let mut by_key: std::collections::HashMap<String, Vec<&str>> =
            std::collections::HashMap::new();
        for f in &self.set.files {
            by_key
                .entry(path_key(&self.data_path(&f.name)))
                .or_default()
                .push(f.name.as_str());
        }
        by_key
            .into_values()
            .filter(|names| names.len() > 1)
            .flatten()
            .map(str::to_string)
            .collect()
    }
}

/// How a path is compared against [`Loaded::protected_keys`].
///
/// ONE KEY PER FILE HOWEVER THE PATH WAS SPELT. The keys used to be the
/// lowercased path string, and the two sides of every comparison are
/// spelt differently: `protected_keys` joins member names onto
/// `data_dir` (`./set.par2` in the working directory, `/abs/dir/...`
/// under SABnzbd's `-B "$PWD"`), while the paths checked against it are
/// argv's (`set.par2`) or a sibling walk's (`./set.vol00+01.par2`). So
/// `-p` deleted a `.par2` the set protects as a member, and a protected
/// member named on the command line was offered as an extra donor
/// (19 Nov 2026 sweeps, N-PAR-01 / F02).
///
/// The rule: the PARENT's deepest EXISTING ancestor is canonicalized and
/// the rest is appended lexically (`.` dropped, `..` popped), then the
/// whole is case-folded. Canonicalizing the whole path with a lexical
/// fallback is the trap: a missing member under a symlinked ancestor
/// (`/tmp` -> `/private/tmp` on macOS) would key as `/tmp/...` while an
/// existing one keyed as `/private/tmp/...`. The LEAF is never resolved,
/// so a member that is itself a symlink keys as its own name, not its
/// target's.
pub fn path_key(path: &Path) -> String {
    use std::path::Component;
    let leaf = match path.components().next_back() {
        Some(Component::Normal(n)) => Some(n.to_os_string()),
        _ => None,
    };
    let parent = match leaf {
        Some(_) => path.parent().unwrap_or(Path::new("")),
        None => path,
    };
    // Walk up until something exists, remembering what was stripped.
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut at = parent;
    let base = loop {
        let probe = if at.as_os_str().is_empty() {
            Path::new(".")
        } else {
            at
        };
        if let Ok(c) = std::fs::canonicalize(probe) {
            break c;
        }
        // The last component of any kind, `..` included: a missing `x`
        // followed by `..` is undone lexically below, which is right
        // because a directory that does not exist is not a symlink.
        match (at.components().next_back(), at.parent()) {
            (Some(c @ (Component::Normal(_) | Component::ParentDir)), Some(up)) => {
                tail.push(c.as_os_str().to_os_string());
                at = up;
            }
            // A root that does not resolve: nothing to anchor on, so the
            // lexical spelling is the best key there is.
            _ => break at.to_path_buf(),
        }
    };
    let mut out = base;
    let rest = tail
        .into_iter()
        .rev()
        .map(PathBuf::from)
        .chain(leaf.map(PathBuf::from));
    for part in rest {
        for c in part.components() {
            match c {
                Component::CurDir => {}
                Component::ParentDir => {
                    out.pop();
                }
                other => out.push(other.as_os_str()),
            }
        }
    }
    out.to_string_lossy().to_lowercase()
}

/// The line and code for a set the loaders gathered and could not parse.
///
/// A set with NO MAIN PACKET is par2cmdline's "Main packet not found.",
/// exit 4, which SABnzbd reads as its cue to fetch another par2 out of
/// the NZB and retry (see the same line in [`locate`]). One flipped byte
/// in the Main packet's body still passes `locate`, whose set-id probe
/// reads a header, so the parse is where the missing Main surfaces, and
/// it used to answer "You must specify a Recovery file." there (19 Nov
/// 2026 sweep F18). Every other refusal keeps the old line.
fn parse_refused(e: &par2::Par2Error, sink: &mut Sink) -> u8 {
    if matches!(e, par2::Par2Error::NoMainPacket) {
        sink.err("Main packet not found.");
    } else {
        sink.err("You must specify a Recovery file.");
    }
    crate::EXIT_INSUFFICIENT_DATA
}

/// The whole-set picture, once every member has been looked at.
pub struct Survey {
    pub targets: Vec<(String, Target)>,
    /// Data blocks the set declares, over every member.
    pub total_blocks: usize,
    /// Data blocks actually accounted for on disk.
    pub available_blocks: usize,
    /// Recovery blocks on hand.
    pub recovery_blocks: usize,
}

impl Survey {
    /// Blocks nothing on disk can supply.
    pub fn owed(&self) -> usize {
        self.total_blocks.saturating_sub(self.available_blocks)
    }

    /// Is anything wrong at all?
    pub fn damaged(&self) -> bool {
        self.targets
            .iter()
            .any(|(_, t)| !matches!(t, Target::Found))
    }

    /// Can the recovery data on hand cover what is owed?
    pub fn repairable(&self) -> bool {
        self.recovery_blocks >= self.owed()
    }
}

/// `-t`, defaulted the way the engine defaults it.
///
/// The default is `nzbkit::mem::cpu_workers()` and not the machine's raw
/// core count: that is the one place the whole workspace derives a pool
/// width from, it honours `NZBFAST_CPU_WORKERS`, and it is what every
/// other consumer of this engine hands the same functions. A CLI that
/// sized its pools by a private rule would measure differently from the
/// daemon running the identical code.
pub fn threads(opts: &Options) -> usize {
    opts.threads
        .filter(|&n| n > 0)
        .unwrap_or_else(nzbkit::mem::cpu_workers)
}

/// `-T`, the number of MEMBERS hashed at once, clamped to how many there
/// actually are.
///
/// This switch used to be parsed onto a field nothing read, and the cost
/// was not theoretical: `survey` walked the set one member at a time, so
/// a clean verify of a 1 GiB set in 21 files was a SERIAL chain of
/// whole-file MD5s - about 1.4 s at the measured 0.75 GB/s per core,
/// against par2cmdline-turbo's 0.30 s at `-T16`. Measured 4 Sep 2026 on
/// a 32-core desktop: 1.467 s here, 0.902 s for turbo's default and
/// 0.297 s for turbo at `-T16`, on the same corpus in the same round.
///
/// The engine's per-file entry point was already built for this: its
/// `threads` argument is documented as a hint "clamped to machine
/// parallelism, a hard thread ceiling, the block count and a byte
/// budget", explicitly so that it stays inside its budget "when nested
/// under file-parallel verification". Nothing nested it until now.
pub fn file_threads(opts: &Options, members: usize) -> usize {
    opts.file_threads
        .filter(|&n| n > 0)
        .unwrap_or_else(nzbkit::mem::cpu_workers)
        .max(1)
        .min(members.max(1))
}

/// The arguments that may name the set, in the reference's order: `-a`
/// as TYPED (the parser's appended suffix would hide which spelling it
/// was - an in-process caller that set only the suffixed form is read
/// as that), then every bare argument.
pub fn set_name_candidates(opts: &Options) -> Vec<PathBuf> {
    opts.archive_typed
        .clone()
        .or_else(|| opts.archive.clone())
        .into_iter()
        .chain(opts.par2.clone())
        .chain(opts.files.iter().cloned())
        .collect()
}

/// WHICH ARGUMENT IS THE RECOVERY SET on verify and repair, by
/// par2cmdline's own `CommandLine::SetParFilename` (identical in 1.3.0
/// and Turbo 1.5.0; measured against both, 18 Nov 2026, Mythos sweep
/// M41 rows A-F9 and B-F9). Walking `cands` in order:
///
///  1. A name with a RECOVERY extension (`.par2`, `.par`, or `.pNN`, any
///     case) is the set when it exists, and is otherwise refused: `v
///     nosuch.par2`, and `-aset.par` beside a real `set.par2`, both exit
///     3 "failed to set the main par file".
///  2. Otherwise `<name>.par2`, `.PAR2`, `.par`, `.PAR`, the first that
///     exists: `v set` verifies `set.par2` (the reference does this even
///     when a file literally named `set` exists).
///  3. Otherwise a name that exists AS A FILE is a data file and the walk moves on
///     to the next argument: `-ab.bin set.par2` verifies `set.par2`, and
///     so does the bare `b.bin set.par2`.
///  4. Otherwise the name exists nowhere and the run is refused, even
///     with a good set after it: `-anosuch set.par2` exits 3 there. That
///     is the row parfast got wrong: it fell back to the bare argument
///     whenever `-a`'s suffixed name was absent, so a typo exited 0 over
///     a set the user had not meant.
///
/// Running out of arguments is "You must specify a Recovery file."
/// The answer is the set and the INDEX of the argument that named it;
/// every argument before that index is an existing data file.
pub fn resolve_set_name(cands: &[PathBuf]) -> Result<(PathBuf, usize), &'static str> {
    const REFUSED: &str = "failed to set the main par file";
    for (at, c) in cands.iter().enumerate() {
        // What follows the LAST dot of the name, as the reference reads
        // it - so a file named exactly `.par2` is a recovery file, where
        // `Path::extension` calls it a dot-file with no extension.
        let name = c.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let ext = name.rfind('.').map_or("", |i| &name[i + 1..]);
        let b = ext.as_bytes();
        let recovery = ext.eq_ignore_ascii_case("par2")
            || ext.eq_ignore_ascii_case("par")
            || (b.len() == 3
                && b[0].eq_ignore_ascii_case(&b'p')
                && b[1].is_ascii_digit()
                && b[2].is_ascii_digit());
        if recovery {
            return if c.is_file() {
                Ok((c.clone(), at))
            } else {
                Err(REFUSED)
            };
        }
        for tail in [".par2", ".PAR2", ".par", ".PAR"] {
            let mut name = c.clone().into_os_string();
            name.push(tail);
            let p = PathBuf::from(name);
            if p.is_file() {
                return Ok((p, at));
            }
        }
        // A DATA file is a regular file: a directory on the way is
        // refused, as both references refuse `v sub set.par2`.
        if !c.is_file() {
            return Err(REFUSED);
        }
    }
    Err("You must specify a Recovery file.")
}

/// Load the named recovery file and every sibling volume beside it,
/// printing the reference's `Loading` / `Loaded` pair per file.
///
/// par2cmdline loads the file it was NAMED first, then walks the
/// directory for `<stem>*.par2` and loads each of those - which reaches
/// the named file a second time, and is why every captured table shows
/// `Loading "set.par2".` twice with `No new packets found` under the
/// second. That is not a bug being reproduced: it is the observable
/// behaviour a script's output parser sees, and the harness compares it.
/// WHICH set, and WHERE - the cheap prologue [`load`] opens with, split
/// out so a caller can have the answer before the expensive part runs.
///
/// It reads only the NAMED file, which on any ordinary set is the 25 KB
/// index; the recovery volumes, which are all the bytes, are [`load`]'s
/// business. `repair` uses it to start the engine's own pass - which
/// needs nothing from us but a directory and a set id - CONCURRENTLY
/// with the load, instead of after it.
///
/// WHICH FILE IS THE SET is [`resolve_set_name`], the reference's own
/// rule, and it lives here rather than in `load` so both callers get it.
pub fn locate(opts: &Options, sink: &mut Sink) -> Result<(PathBuf, PathBuf, [u8; 16]), u8> {
    // THE SET-NAME WILDCARD CHECK RUNS BEFORE THE `-a` FALLBACK, which
    // is the reference's own order: `par2 v -a*.par2 set.par2` is
    // refused there even though `set.par2` is a real set sitting beside
    // it, so the check is on the name the user TYPED and not on the one
    // the fallback would settle on. Both spellings are tested for that
    // reason. `parfast` already exited 3 on `v -q *.par2`, but on the
    // second line alone - the explanatory line above it was missing, so
    // a user (or a parser) was told the set could not be read rather
    // than that the argument was never a set name. See
    // `cli::refuse_wildcard_set_name`, including why it is posix-only.
    for cand in [opts.archive.as_deref(), opts.par2.as_deref()]
        .into_iter()
        .flatten()
        .filter(|_| !opts.literal_set_name)
    {
        if let Some(code) = crate::cli::refuse_wildcard_set_name(cand, sink) {
            return Err(code);
        }
    }
    let named = match resolve_set_name(&set_name_candidates(opts)) {
        Ok((named, _)) => named,
        Err(line) => {
            sink.err(line);
            return Err(crate::EXIT_INVALID_ARGS);
        }
    };
    let dir = named
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    // The set id, by the seeking framer when it can frame the file:
    // only the critical packets are read, and a volume's parity is never
    // brought into memory to learn 16 bytes (Mythos sweep M31, `B-F8`: a
    // named 50 MB volume cost 50 MB of RSS). A file the framer refuses
    // is read whole, as it always was.
    let Ok(file) = std::fs::File::open(&named) else {
        sink.err("failed to set the main par file");
        return Err(crate::EXIT_INVALID_ARGS);
    };
    let framed = file
        .metadata()
        .ok()
        .and_then(|m| par2::sparse_frame(&file, m.len()));
    let declared = match &framed {
        Some(frame) => Par2Set::set_id_of_frame(frame),
        None => match std::fs::read(&named) {
            Ok(first) => Par2Set::set_id_of(&first),
            Err(_) => {
                sink.err("failed to set the main par file");
                return Err(crate::EXIT_INVALID_ARGS);
            }
        },
    };
    drop(framed);
    let Some(want) = declared else {
        // A FILE NAMED `.par2` THAT CARRIES NO SET IS THE REFERENCE'S
        // "Main packet not found.", not a command-line mistake, and the
        // difference is worth four exit codes and a rescued job.
        //
        // par2cmdline decides what the par file IS by its extension and
        // only then tries to read packets out of it, so a `.par2`
        // argument whose bytes are damaged reaches its loader, finds no
        // Main packet and reports THAT (exit 4, eInsufficientCriticalData -
        // captured from v1.3.0 on 17 Sep 2026). An argument that is not
        // named `.par2` never becomes the par file at all and gets "You
        // must specify a Recovery file.", which is what this said for
        // both.
        //
        // SABnzbd BRANCHES ON IT (`newsunpack.py`, `par2cmdline_verify`):
        // "Main packet not found." is its signal to fetch a DIFFERENT
        // par2 file out of the NZB and retry the whole repair, which is
        // the ordinary cure for the first par2 arriving with bad
        // articles. Under the old line it read an unexplained failure
        // and failed the job with recovery data still waiting on the
        // server.
        //
        // BUT THE SIBLINGS ARE ASKED FIRST, because the reference does
        // not stop at the file it was named: it loads that one and then
        // globs `<stem>*.par2` and loads each of those, and par2cmdline
        // repeats the whole critical block through every volume - so an
        // index overwritten with junk while its volumes sit intact
        // beside it is a set the reference repairs and this used to
        // decline (measured 17 Sep 2026 against par2cmdline v1.3.0:
        // `r set.par2 '*'` reaches "Repair complete." and exit 0).
        // Nothing below this changes: a directory where no sibling can
        // supply the set id still answers "Main packet not found.",
        // which is SABnzbd's cue above and what `sab-parser-gate`'s
        // `corrupt-par2` fixture - every `.par2` in the directory
        // zeroed - still gets.
        if let Some(want) = sibling_set_id(&dir, &named) {
            return Ok((named, dir, want));
        }
        // By the LAST dot of the name, as `resolve_set_name` reads it, so
        // a file named exactly `.par2` - a dot-file to `Path::extension`
        // - is a par file here too (19 Nov 2026 sweep F41).
        let named_par2 = named
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.rfind('.').map(|i| &n[i + 1..]))
            .is_some_and(|e| e.eq_ignore_ascii_case("par2"));
        if named_par2 {
            sink.err("Main packet not found.");
            return Err(crate::EXIT_INSUFFICIENT_DATA);
        }
        sink.err("You must specify a Recovery file.");
        return Err(crate::EXIT_INVALID_ARGS);
    };
    Ok((named, dir, want))
}

/// The set id a SIBLING declares, for a named file that carries none -
/// [`locate`]'s last question before it refuses the run.
///
/// # Which set, which is the part with teeth
///
/// Taking the set id off the wrong neighbour would point the whole
/// repair at somebody else's files, and a directory holding two sets is
/// the ordinary shape of a season folder. So the rule is NARROWER than
/// the reference's glob, deliberately, and it errs by declining a set
/// rather than by adopting one:
///
/// 1. a sibling votes only if it parses ON ITS OWN to exactly one
///    recovery set. [`Par2Set::parse`] wants a Main packet
///    (`NoMainPacket` otherwise) and refuses a file carrying two sets
///    that each have one (`MixedRecoverySets`), so a vote is a whole,
///    self-describing set and not one stray packet's header - which is
///    also why this cannot adopt a set the load would then fail to
///    describe.
/// 2. only a sibling whose OWN [`set_stem`] equals the named file's may
///    vote, so the voters are the set's own volumes
///    (`set.vol00+1.par2` beside `set.par2`) and a prefix-collision
///    neighbour the glob also reaches (`Show.S01E01.Extra.par2` beside
///    `Show.S01E01.par2`) is not asked at all. The reference IS asked,
///    and gets it wrong: measured 17 Sep 2026, par2cmdline v1.3.0 on
///    exactly that directory with `Show.S01E01.par2` junked adopts
///    whichever set its readdir reached first, reports "There are 1
///    recoverable files", verifies the OTHER release's `b.bin` and
///    exits 0 with the damaged `a.bin` untouched. This lane's rule
///    repairs `a.bin`.
/// 3. the voters must AGREE. Two stem-equal volumes naming different
///    sets is a set that was re-created over its own leftovers, and
///    there is no evidence here about which one the run meant.
/// 4. anything else - no voter, or a disagreement - is `None`, and the
///    caller refuses the run exactly as it did before.
///
/// It is reached only when the named file holds no structurally valid
/// packet at all ([`Par2Set::set_id_of`] answers from ANY packet's
/// header and needs no Main packet), so this is the junk-index case and
/// never a merely damaged one.
fn sibling_set_id(dir: &Path, named: &Path) -> Option<[u8; 16]> {
    // Case-folded like `siblings` (sweep F21): `parfast v movie.par2`
    // over a junk `Movie.par2` must hear `Movie.vol0+4.par2`'s vote.
    let stem = set_stem(named).to_lowercase();
    let mut votes = siblings(dir, named).into_iter().filter_map(|path| {
        (path_key(&path) != path_key(named) && set_stem(&path).to_lowercase() == stem)
            .then(|| declared_set_id(&path))
            .flatten()
    });
    let first = votes.next()?;
    votes.all(|id| id == first).then_some(first)
}

/// The single recovery set one `.par2` file describes on its own, or
/// `None`.
///
/// CRITICAL PACKETS ONLY: a volume is almost entirely its own parity and
/// [`locate`] is the cheap prologue the whole load is split around, so
/// this frames the file by seeking ([`par2::sparse_frame`], the same
/// walk [`load_sparse`] uses) and parses the criticals it lifts out. A
/// file that will not frame - a header out of place - is read whole,
/// which is what the load itself falls back to.
fn declared_set_id(path: &Path) -> Option<[u8; 16]> {
    let file = std::fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    if let Some(frame) = par2::sparse_frame(&file, len)
        && let Ok(set) = Par2Set::parse(&[&frame.bytes])
        && set.describes_every_member()
    {
        return Some(set.recovery_set_id);
    }
    // The whole file, through the hashing walk's resync: a damaged
    // recovery LENGTH swallows the critical packets behind it from the
    // seeking frame (Gemini 4 sweep PF-01, `describes_every_member`).
    Par2Set::parse(&[&std::fs::read(path).ok()?])
        .ok()
        .map(|set| set.recovery_set_id)
}

/// [`load_with`] verifying every packet: the repair path's load, whose
/// cost hides under the engine's own survey on another thread anyway.
pub fn load(opts: &Options, sink: &mut Sink) -> Result<Loaded, u8> {
    load_with(opts, sink, false)
}

/// `NZBFAST_PARFAST_LOAD=whole`: the A/B arm that holds the old
/// whole-read load reachable, for BOTH loads that replaced it - the
/// repair's scan-report load (TODO 334) and the verify's seeking one.
/// The property each of them rests on is that it prints the same bytes
/// as the whole read, and an arm is how a test says so.
///
/// ONE spelling, because a second copy is a second answer: a run with
/// the variable set must take the whole read in every command, or the
/// arm proves nothing about the command whose copy disagreed.
pub fn whole_load_forced() -> bool {
    std::env::var_os("NZBFAST_PARFAST_LOAD").as_deref() == Some(std::ffi::OsStr::new("whole"))
}

/// The set from the named file and its siblings. With `may_defer`, a
/// QUIET load leaves the recovery packets unverified (see below); the
/// verify command asks for that, the repair command does not.
pub fn load_with(opts: &Options, sink: &mut Sink, may_defer: bool) -> Result<Loaded, u8> {
    let (named, dir, want) = locate(opts, sink)?;

    let mut order = vec![named.clone()];
    order.extend(siblings(&dir, &named));
    named_volumes(opts, &dir, &mut order);
    let mut seen: std::collections::HashSet<[u8; 16]> = std::collections::HashSet::new();
    // BORROWED from `read` below, never copied: these are the whole
    // recovery set's bytes - 108 MB on the published corpus - and
    // cloning them cost ~7.6 ms a run to fill a Vec the fast path never
    // reads at all.
    let mut members: Vec<&[u8]> = Vec::new();
    let mut par_files = Vec::new();
    let mut deferred_at: Vec<(usize, Vec<(usize, usize)>)> = Vec::new();
    // ONE scan of the candidate files, not two. Both `packet_census`
    // and `Par2Set::parse` walk through `scan_packets`, which
    // MD5-verifies every packet, so censusing each file for its
    // `Loaded N new packets` line and then parsing the set hashed the
    // recovery volumes TWICE - ~1.1G retired instructions over the
    // published corpus's 104 MB of them, measured 4 Sep 2026.
    //
    // The set is settled over EVERY candidate here, where the walk
    // below settles it over the filtered ones, so the two can disagree
    // about which set won on a directory holding more than one. That is
    // what `censused` being dropped on the guard below means: the fast
    // path is taken only where the answer is the set the named file
    // itself declares, and anything else re-parses the filtered blobs
    // exactly as before.
    // The candidate files read CONCURRENTLY, up to eight at a time: on a
    // Windows page cache a read is a ~2.9 GB/s kernel copy, so the
    // published corpus's 108 MB of volumes was ~37 ms read one after
    // another at the head of every verify and repair (i5-10600KF,
    // 5 Sep 2026, the parfast-overhead lane), against a 240 ms verify.
    // A VERIFY frames the volumes by SEEKING first: each packet's
    // header read at its offset, the recovery payloads (the bulk of
    // every volume) skipped and their spans kept, the critical packets
    // read whole - so a clean set never reads its parity at all, and a
    // damaged one reads it a PACKET at a time when its verdict asks
    // (`ensure_recovery`), rather than a volume at a time.
    // A file the walk cannot frame (a header out of place) sends the
    // whole load down the whole-read path below, which resyncs.
    //
    // The DEFAULT level takes the same door (10 Sep 2026). It cannot
    // defer - `Loaded N new packets including M recovery blocks` is a
    // count of packets that HASHED, and it prints before anything else
    // - so `load_sparse` checks each recovery span there and then; what
    // it stops doing is holding the volume while it does. Peak RSS on
    // the 2 GiB / 100%-parity fixture, damaged, M3 Ultra 10 Sep 2026:
    // 2.24 GB before at the default level and 2.30 GB under `-q`,
    // against 0.10 GB either way after - which is what a CLEAN quiet
    // verify of the same set already cost (0.09 GB), because holding
    // the volumes was the whole of the difference. Wall came down with
    // it, 0.55 s to 0.42 s and 0.66 s to 0.46 s, medians of three:
    // the bytes are read and hashed either way, so what went is the
    // page faults on 2.3 GB of heap.
    let defer = may_defer && !sink.shows(Level::Normal);
    let sparse: Option<Vec<Option<par2::SparseFrame>>> = if may_defer && !whole_load_forced() {
        let frames: Vec<Option<par2::SparseFrame>> = order
            .iter()
            .map(|p| {
                let f = std::fs::File::open(p).ok()?;
                let len = f.metadata().ok()?.len();
                par2::sparse_frame(&f, len)
            })
            .collect();
        // A missing sibling is "not present" on either path; a present
        // file that would not frame is the fallback's job.
        let framed_or_absent = order
            .iter()
            .zip(&frames)
            .all(|(p, fr)| fr.is_some() || !p.exists());
        framed_or_absent.then_some(frames)
    } else {
        None
    };
    // `None` from the seeking load is its "the frames came out short"
    // (PF-01): it has printed nothing, and the whole read below resyncs.
    if let Some(frames) = sparse
        && let Some(loaded) =
            load_sparse(opts, sink, dir.clone(), want, order.clone(), frames, defer)
    {
        return loaded;
    }
    let read: Vec<Option<Vec<u8>>> = {
        let fan = order.len().clamp(1, 8);
        let per = order.len().div_ceil(fan);
        std::thread::scope(|s| {
            let handles: Vec<_> = order
                .chunks(per)
                .map(|paths| {
                    s.spawn(move || -> Vec<Option<Vec<u8>>> {
                        paths.iter().map(|p| std::fs::read(p).ok()).collect()
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().expect("parfast volume reader panicked"))
                .collect()
        })
    };
    let present: Vec<&[u8]> = read.iter().flatten().map(Vec::as_slice).collect();
    // A QUIET verify defers the recovery packets: nothing printed at
    // `-q` carries their count, and a clean set never needs it, so
    // their MD5s (the bulk of the volumes' bytes) are not computed
    // unless a verdict asks - `ensure_recovery`, from the bytes kept
    // here. At the default level the per-file `Loaded N new packets
    // including M recovery blocks` lines print before anything else and
    // need the verified count, so that path hashes everything as it
    // always did. i5-10600KF, a clean 10 GiB set with 1 GiB of parity,
    // round AV (6 Sep 2026): 2.00-2.16 s against 2.10-2.13, CPU 16.2
    // against 17.6-17.8; reading the volumes is the part that stays
    // (the index alone verifies in 1.61-1.67).
    let (parsed, censuses, deferred_spans) = if defer {
        par2::Par2Set::parse_deferred_for(&present, want)
    } else {
        let (parsed, censuses) = par2::Par2Set::parse_censused_for(&present, want);
        (parsed, censuses, Vec::new())
    };
    let censused = match &parsed {
        Ok(set) if set.recovery_set_id == want => Some(censuses),
        _ => None,
    };
    // Another generation's files, whose parity the parse already left out
    // of its own count: the deferred count below must leave them out too
    // (see `Par2Set::disagreeing_criticals`).
    let stale = match &parsed {
        Ok(set) if defer && censused.is_some() => set.disagreeing_criticals(&present),
        _ => std::collections::HashSet::new(),
    };
    let mut nth = 0usize;
    for (path, bytes) in order.iter().zip(&read) {
        let Some(bytes) = bytes else {
            continue;
        };
        let at = nth;
        nth += 1;
        // A sibling that carries a DIFFERENT set is not ours, however
        // its name globbed. Two sets in one directory is the ordinary
        // shape of a season folder, and feeding both to `Par2Set::parse`
        // is two Main packets - `MixedRecoverySets`, which this caller
        // turns into "You must specify a Recovery file." over a set that
        // was perfectly repairable. The narrowed stem in `set_stem`
        // stops the common collision; this stops the rest, including a
        // genuine prefix collision the reference globs too.
        //
        // The test is MEMBERSHIP, not `set_id_of`: one `.par2` file can
        // carry two sets interleaved, and `set_id_of` answers with the
        // dominant one, which would drop a file that really does hold
        // packets we need. Admitting a mixed file costs nothing because
        // the parse is `Par2Set::parse_for(.., want)`, which takes only
        // `want`'s packets. Until 18 Nov 2026 this said the same of
        // `Par2Set::parse`, and it was false whenever the foreign packets
        // included a Main: that parse refuses two Main-bearing sets with
        // `MixedRecoverySets`, so `v` and `r` exited 4 over a set the
        // reference repairs (M27).
        //
        // The NAMED file is dropped only where it carries no packet of
        // this set at all, which since 17 Sep 2026 is reachable: `want`
        // comes out of a SIBLING when the named file is junk (see
        // `sibling_set_id`), and a junk index has nothing to admit. On
        // every ordinary set `want` still came out of the named file, so
        // this only ever filters siblings.
        let census = match &censused {
            Some(all) => all[at].clone(),
            None => par2::packet_census(bytes),
        };
        if !census.iter().any(|p| p.set_id == want) {
            continue;
        }
        let name = display_name(&dir, path);
        sink.line(Level::Terse, &format!("Loading \"{name}\"."));
        let mut new = 0usize;
        let mut new_recovery = 0usize;
        for p in &census {
            if seen.insert(p.md5) {
                new += 1;
                if p.recovery_exponent.is_some() {
                    new_recovery += 1;
                }
            }
        }
        sink.line(
            Level::Normal,
            &if new == 0 {
                "No new packets found".to_string()
            } else if new_recovery == 0 {
                format!("Loaded {new} new packets")
            } else {
                format!("Loaded {new} new packets including {new_recovery} recovery blocks")
            },
        );
        par_files.push(path.clone());
        members.push(bytes.as_slice());
        if let Some(spans) = deferred_spans.get(at).filter(|v| !v.is_empty())
            && !census.iter().any(|p| stale.contains(&p.md5))
        {
            deferred_at.push((at, spans.clone()));
        }
    }

    // The fast path already has the answer; only the fallback re-parses
    // - and a re-parse verifies everything, so it owes nothing.
    let (reparsed, deferred_at) = match censused {
        Some(_) => (parsed, deferred_at),
        None => (Par2Set::parse_for(&members, want), Vec::new()),
    };
    drop(members);
    // The deferred files' bytes move into the result (no copy); every
    // other file's are dropped here as before.
    let mut read = read;
    let deferred: Vec<Deferred> = deferred_at
        .into_iter()
        .filter_map(|(at, spans)| {
            read.iter_mut()
                .flatten()
                .nth(at)
                .map(|bytes| Deferred::Resident(std::mem::take(bytes), spans))
        })
        .collect();
    match reparsed {
        Ok(set) => Ok(Loaded {
            data_dir: opts.basepath.clone().unwrap_or_else(|| dir.clone()),
            set,
            dir,
            par_files,
            deferred,
            recovery_validated: None,
        }),
        Err(e) => Err(parse_refused(&e, sink)),
    }
}

/// The seeking load (see [`load_with`]): the same walk over the
/// candidates as the whole-read path - membership by census, the
/// `Loading` lines, `par_files` for `-p` - over each file's critical
/// packets, with the recovery packets never held.
///
/// `defer` is the `-q` half. Deferred, a recovery packet is censused
/// on its header's unverified CLAIMS and its span left on disk for
/// [`ensure_recovery`] to check if a verdict ever asks; nothing printed
/// at `-q` carries the count, so a clean set never reads its parity.
///
/// UNDEFERRED - the default level, whose `Loaded N new packets
/// including M recovery blocks` line is a count of packets that hashed
/// and prints before the first target is looked at - each span is read
/// and MD5-checked here, one packet at a time into a reused buffer
/// (`par2::verify_recovery_file`). The census is then the same packets
/// the whole read censused, minus the file order between criticals and
/// recovery, which no count on this walk reads: `new` and
/// `new_recovery` are first-seen-MD5 tallies over a file's packets as
/// a SET, and a duplicate inside one file is a duplicate whichever end
/// of the list it sits at.
///
/// The set's recovery block count cannot come from the parse here -
/// `members` is the criticals - so it is re-spelt from the verified
/// packets the same way [`load_scanned`] re-spells it: longest slice
/// per exponent over the admitted files' packets of THIS set, counted
/// where [`par2::slice_fits_block`] says the slice can serve. It lands
/// in `recovery_blocks_seen` AND in `recovery_validated`, so `survey`
/// and [`ensure_recovery`] read one number.
///
/// `None`, having printed NOTHING, when the frames do not describe the
/// whole set (`Par2Set::describes_every_member`): the frames are cut by
/// the recovery headers' unverified lengths, and a damaged one swallows
/// the critical packets behind it, which this walk cannot resync past and
/// the whole read can. The caller takes the whole read (Gemini 4 sweep
/// PF-01). The lines are held until the verdict for that reason.
fn load_sparse(
    opts: &Options,
    sink: &mut Sink,
    dir: PathBuf,
    want: [u8; 16],
    order: Vec<PathBuf>,
    frames: Vec<Option<par2::SparseFrame>>,
    defer: bool,
) -> Option<Result<Loaded, u8>> {
    let mut lines: Vec<(Level, String)> = Vec::new();
    let present: Vec<&[u8]> = frames
        .iter()
        .flatten()
        .map(|fr| fr.bytes.as_slice())
        .collect();
    let (parsed, censuses) = par2::Par2Set::parse_censused_for(&present, want);
    let censused = match &parsed {
        Ok(set) if set.recovery_set_id == want => Some(censuses),
        _ => None,
    };
    // Files of another generation of this set id: their parity is not
    // this set's, so neither count below takes it (M03's reader half,
    // the rule `Par2Set::parse_for` and the CLI repair door apply).
    let stale = match &parsed {
        Ok(set) if censused.is_some() => set.disagreeing_criticals(&present),
        _ => std::collections::HashSet::new(),
    };
    let mut seen: std::collections::HashSet<[u8; 16]> = std::collections::HashSet::new();
    let mut members: Vec<&[u8]> = Vec::new();
    let mut par_files = Vec::new();
    let mut deferred: Vec<Deferred> = Vec::new();
    // Exponent -> longest slice, over the admitted files' verified
    // recovery packets of THIS set; empty while deferring.
    let mut exps: std::collections::HashMap<u32, usize> = std::collections::HashMap::new();
    let mut nth = 0usize;
    for (path, frame) in order.iter().zip(&frames) {
        let Some(frame) = frame else {
            continue;
        };
        let at = nth;
        nth += 1;
        let mut census = match &censused {
            Some(all) => all[at].clone(),
            None => par2::packet_census(&frame.bytes),
        };
        let spans: Vec<(u64, u64)> = frame.recovery.iter().map(|r| (r.offset, r.len)).collect();
        // The recovery packets. Deferred, as their headers CLAIM them,
        // verified later if ever; otherwise read span by span and
        // censused exactly as a whole read would have censused them,
        // the packets that fail their own MD5 simply absent.
        //
        // Before the membership test, because that is where the whole
        // read applies it: a file whose criticals name another set but
        // whose parity is ours is admitted by both, and a file admitted
        // by neither costs the same hashes on either path.
        let verified: Vec<par2::PacketInfo> = if defer {
            Vec::new()
        } else {
            par2::verify_recovery_file(path, &spans)
        };
        // A NON-recovery packet out of a recovery span is a critical
        // packet a damaged length swallowed (the rescan of a failed span
        // found it). The frame does not carry it, so this walk cannot
        // describe the set it belongs to: the whole read can (PF-01).
        if verified.iter().any(|p| p.recovery_exponent.is_none()) {
            return None;
        }
        if defer {
            census.extend(frame.recovery.iter().map(|r| par2::PacketInfo {
                md5: r.md5,
                set_id: r.set_id,
                recovery_exponent: r.exponent,
                body_len: usize::try_from(r.len.saturating_sub(64)).unwrap_or(usize::MAX),
            }));
        } else {
            census.extend(verified.iter().copied());
        }
        if !census.iter().any(|p| p.set_id == want) {
            continue;
        }
        let stale_file = census.iter().any(|p| stale.contains(&p.md5));
        for p in verified.iter().filter(|_| !stale_file) {
            let Some(e) = p.recovery_exponent.filter(|_| p.set_id == want) else {
                continue;
            };
            // Keyed on the matrix ROW, as the parser's own count is
            // (`par2::recovery_row`): an exponent and its alias 65535
            // above it are one row, and a loader that counted them
            // apart would promise a block the solve does not have.
            let v = exps.entry(par2::recovery_row(e)).or_insert(0);
            *v = (*v).max(p.body_len.saturating_sub(4));
        }
        let name = display_name(&dir, path);
        lines.push((Level::Terse, format!("Loading \"{name}\".")));
        let mut new = 0usize;
        let mut new_recovery = 0usize;
        for p in &census {
            if seen.insert(p.md5) {
                new += 1;
                if p.recovery_exponent.is_some() {
                    new_recovery += 1;
                }
            }
        }
        lines.push((
            Level::Normal,
            if new == 0 {
                "No new packets found".to_string()
            } else if new_recovery == 0 {
                format!("Loaded {new} new packets")
            } else {
                format!("Loaded {new} new packets including {new_recovery} recovery blocks")
            },
        ));
        par_files.push(path.clone());
        members.push(frame.bytes.as_slice());
        if defer && !spans.is_empty() && !stale_file {
            deferred.push(Deferred::OnDisk(path.clone(), spans));
        }
    }
    let reparsed = match censused {
        Some(_) => parsed,
        None => Par2Set::parse_for(&members, want),
    };
    if !reparsed
        .as_ref()
        .is_ok_and(par2::Par2Set::describes_every_member)
    {
        return None;
    }
    for (level, line) in &lines {
        sink.line(*level, line);
    }
    Some(match reparsed {
        Ok(mut set) => {
            // The parse saw the criticals only, so its own count is 0
            // here whatever the volumes hold; undeferred, this walk has
            // the answer and both readers of it take the same number.
            let recovery_validated = if defer {
                None
            } else {
                let bs = usize::try_from(set.block_size).unwrap_or(usize::MAX);
                let n = exps
                    .values()
                    .filter(|slice| par2::slice_fits_block(**slice, bs))
                    .count();
                set.recovery_blocks_seen = n;
                Some(n)
            };
            Ok(Loaded {
                data_dir: opts.basepath.clone().unwrap_or_else(|| dir.clone()),
                set,
                dir,
                par_files,
                deferred,
                recovery_validated,
            })
        }
        Err(e) => Err(parse_refused(&e, sink)),
    })
}

/// The repair path's load since 10 Sep 2026 (TODO 334): the same walk,
/// the same lines and the same `Loaded` as [`load`], with the recovery
/// volumes' bytes READ AND HASHED BY NOBODY HERE. The engine's own
/// packet scan already validated every packet in the directory on the
/// repair thread, and `report` is what it found; this reads each
/// candidate file's critical packets through the seeking walk
/// (`par2::sparse_frame`, the quiet verify's path), parses the set from
/// those, and prints each file's `Loaded N new packets including M
/// recovery blocks` line from the report - first-seen by packet MD5 in
/// THIS walk's order, which is the reference's order and not the
/// catalog's.
///
/// WHY. `load` reads every volume whole and MD5s every packet to count
/// them, on the main thread, while the engine hashes the very same
/// bytes on the worker: 2 GiB read and hashed twice on a 2 GiB set with
/// 100% parity, and once the engine's catalog scan was overlapped with
/// its verify pass that duplicate was the entire critical path of the
/// CLI-versus-driver gap (~11% at m=1,500 on an M3 Ultra; Codex's
/// measurement; TODO 334).
/// The report is what the engine hashed, so printing from it is
/// printing what the reference prints: a corrupt packet is absent from
/// both.
///
/// THE COUNT is the parser's own rule, re-spelt from the same inputs:
/// distinct exponents among the admitted files' recovery packets of
/// THIS set, longest slice per exponent, counted where
/// [`par2::slice_fits_block`] says the slice can serve. That is
/// `Par2Set::recovery_blocks_seen` over the files `load` would have
/// admitted, and it lands in the same field so every reader downstream
/// is unchanged; `deferred` is empty and `recovery_validated` is set,
/// so [`ensure_recovery`] never hashes a byte.
///
/// FALLS BACK to [`load`] - the whole read, whose output is the pinned
/// one - whenever it cannot answer identically: a present candidate the
/// seeking walk cannot frame (a header out of place), or one the report
/// does not mention (the catalog skipped it, or it is not a packet file
/// at all). Both are exact conditions, not heuristics, so the fast path
/// never prints a line the slow one would not.
pub fn load_scanned(
    opts: &Options,
    sink: &mut Sink,
    report: &par2repair::ScanReport,
) -> Result<Loaded, u8> {
    let (named, dir, want) = locate(opts, sink)?;
    let mut order = vec![named.clone()];
    order.extend(siblings(&dir, &named));
    named_volumes(opts, &dir, &mut order);
    // By FILE NAME rather than path: the catalog lists `dir/<name>` and
    // the named file is spelt however argv spelt it, and every candidate
    // here lives in `dir` (the glob is one directory deep, and so is the
    // catalog's flat scope).
    let by_name: std::collections::HashMap<&std::ffi::OsStr, &par2repair::PacketFileScan> = report
        .files
        .iter()
        .filter_map(|f| f.path.file_name().map(|n| (n, f)))
        .collect();
    // WHICH FILES TO OPEN AT ALL. The bytes this loader needs for
    // itself are the CRITICAL packets, and only the first copy of each:
    // a volume repeats the index's Main/FileDesc/IFSC packets and adds
    // its recovery slices, and the report already names every one of
    // those slices. Until 10 Sep 2026 every present file was framed
    // (`sparse_frame`, two `pread`s per recovery packet, on this thread,
    // while the engine sat in `after_survey` waiting for the answer):
    // 65,000 seeks over a 2 GiB / 100%-parity set, 75 ms of a 1.5 s
    // repair, measured phase for phase against the bench driver
    // (`research/PARFAST-CLI-GAP-RESIDUE-2026-09-10.md`). A file is
    // framed only when the report shows a non-recovery packet whose MD5
    // no earlier admitted file carried; for an ordinary set that is the
    // index and nothing else. The frames the parser sees are the same
    // packets in the same order - a duplicate the parser would have
    // deduped by MD5 is simply never read.
    //
    // A present candidate the report does not mention, or one that must
    // be framed and cannot be, sends the whole load down `load`, before
    // a line is printed - the exact conditions the old check applied.
    let mut crit_seen: std::collections::HashSet<[u8; 16]> = std::collections::HashSet::new();
    let mut frames: Vec<Option<par2::SparseFrame>> = Vec::with_capacity(order.len());
    for p in &order {
        if !p.exists() {
            frames.push(None);
            continue;
        }
        // The exact name first; then the same FILE under another case,
        // because argv keeps the user's spelling (`movie.par2`) while the
        // catalog lists the directory's (`Movie.par2`), and on APFS or
        // NTFS those are one file. Missing it fell back to `load`, which
        // re-read and re-hashed every volume on this thread (19 Nov 2026
        // sweep N-PAR-08, its CLI half). Matched by file identity, never
        // by a folded name, so two files a case-sensitive volume holds
        // apart are never confused.
        let Some(scan) = p
            .file_name()
            .and_then(|n| by_name.get(n).copied())
            .or_else(|| {
                report
                    .files
                    .iter()
                    .find(|f| nzbkit::disk::same_file_object(&f.path, p))
            })
        else {
            return load(opts, sink);
        };
        let admitted = scan.packets.iter().any(|q| q.set_id == want);
        let mut need = false;
        if admitted {
            for q in scan.packets.iter().filter(|q| q.recovery.is_none()) {
                if crit_seen.insert(q.md5) {
                    need = true;
                }
            }
        }
        if !need {
            frames.push(None);
            continue;
        }
        let framed = std::fs::File::open(p)
            .ok()
            .and_then(|f| f.metadata().ok().map(|m| (f, m.len())))
            .and_then(|(f, len)| par2::sparse_frame(&f, len));
        match framed {
            Some(fr) => frames.push(Some(fr)),
            None => return load(opts, sink),
        }
    }

    let present: Vec<&[u8]> = frames
        .iter()
        .flatten()
        .map(|fr| fr.bytes.as_slice())
        .collect();
    let (parsed, _censuses) = par2::Par2Set::parse_censused_for(&present, want);
    let on_named_set = matches!(&parsed, Ok(set) if set.recovery_set_id == want);
    // Frames that came out short of the set the named file declares, or
    // that do not parse for any reason but a second set beside this one
    // (which the filtered re-parse below settles), go down the hashing
    // load before a line is printed: a damaged recovery LENGTH swallows
    // the critical packets behind it from a seeking frame (PF-01).
    let short = match &parsed {
        Ok(set) => on_named_set && !set.describes_every_member(),
        Err(e) => *e != par2::Par2Error::MixedRecoverySets,
    };
    if short {
        return load(opts, sink);
    }
    // Another generation's files, as `load_sparse` leaves them out.
    let stale = match &parsed {
        Ok(set) if on_named_set => set.disagreeing_criticals(&present),
        _ => std::collections::HashSet::new(),
    };
    let mut seen: std::collections::HashSet<[u8; 16]> = std::collections::HashSet::new();
    let mut members: Vec<&[u8]> = Vec::new();
    let mut par_files = Vec::new();
    // Exponent -> longest slice, over the admitted files' packets of
    // THIS set: the parser's own tally, and judged below the same way.
    let mut exps: std::collections::HashMap<u32, usize> = std::collections::HashMap::new();
    for (path, frame) in order.iter().zip(&frames) {
        if !path.exists() {
            continue;
        }
        let scan = path
            .file_name()
            .and_then(|n| by_name.get(n))
            .expect("every present candidate was checked against the report above");
        // Membership is the same test the other two loaders apply: a
        // sibling carrying none of THIS set's packets is not ours,
        // however its name globbed (see `load_with`).
        if !scan.packets.iter().any(|p| p.set_id == want) {
            continue;
        }
        let name = display_name(&dir, path);
        sink.line(Level::Terse, &format!("Loading \"{name}\"."));
        let mut new = 0usize;
        let mut new_recovery = 0usize;
        let stale_file = scan.packets.iter().any(|p| stale.contains(&p.md5));
        for p in &scan.packets {
            if seen.insert(p.md5) {
                new += 1;
                if p.recovery.is_some() {
                    new_recovery += 1;
                }
            }
            if let Some(r) = p.recovery.filter(|_| p.set_id == want && !stale_file) {
                let slice = usize::try_from(r.slice_len).unwrap_or(usize::MAX);
                // By matrix row, for the reason `load_sparse` gives.
                let e = exps.entry(par2::recovery_row(r.exponent)).or_insert(0);
                *e = (*e).max(slice);
            }
        }
        sink.line(
            Level::Normal,
            &if new == 0 {
                "No new packets found".to_string()
            } else if new_recovery == 0 {
                format!("Loaded {new} new packets")
            } else {
                format!("Loaded {new} new packets including {new_recovery} recovery blocks")
            },
        );
        par_files.push(path.clone());
        if let Some(frame) = frame {
            members.push(frame.bytes.as_slice());
        }
    }
    let reparsed = if on_named_set {
        parsed
    } else {
        Par2Set::parse_for(&members, want)
    };
    match reparsed {
        Ok(mut set) => {
            let bs = usize::try_from(set.block_size).unwrap_or(usize::MAX);
            let recovery_blocks = exps
                .values()
                .filter(|n| par2::slice_fits_block(**n, bs))
                .count();
            set.recovery_blocks_seen = recovery_blocks;
            Ok(Loaded {
                data_dir: opts.basepath.clone().unwrap_or_else(|| dir.clone()),
                set,
                dir,
                par_files,
                deferred: Vec::new(),
                recovery_validated: Some(recovery_blocks),
            })
        }
        Err(e) => Err(parse_refused(&e, sink)),
    }
}

/// The set's recovery block count, settled: what the load verified plus
/// every deferred packet that checks now, from the bytes the load kept,
/// hashed in parallel and then released. Runs once; a load that
/// deferred nothing answers from the parse.
/// Callers reach for this only when a verdict needs the count - a
/// damaged survey - which is the whole point of deferring.
pub fn ensure_recovery(loaded: &mut Loaded) -> usize {
    if let Some(n) = loaded.recovery_validated {
        return n;
    }
    let mut count = loaded.set.recovery_blocks_seen;
    if !loaded.deferred.is_empty() {
        let mut exps: std::collections::HashMap<u32, usize> = std::collections::HashMap::new();
        for d in std::mem::take(&mut loaded.deferred) {
            let found = match d {
                Deferred::Resident(bytes, spans) => par2::validate_recovery_spans(
                    &bytes,
                    &spans,
                    &loaded.set.recovery_set_id,
                    loaded.set.block_size,
                ),
                Deferred::OnDisk(path, spans) => par2::validate_recovery_file(
                    &path,
                    &spans,
                    &loaded.set.recovery_set_id,
                    loaded.set.block_size,
                ),
            };
            for (e, data) in found {
                let v = exps.entry(e).or_insert(0);
                *v = (*v).max(data);
            }
        }
        count += exps.len();
    }
    loaded.recovery_validated = Some(count);
    count
}

/// The base name a set's volumes share: the file name without `.par2`,
/// then without one trailing `.volNNN+NNN` component.
///
/// It used to be the name cut at its FIRST `.`, with a comment claiming
/// that was the reference's own rule. It is not. par2cmdline strips a
/// trailing `.par2`, then strips a trailing `.volNNN+NNN` component and
/// nothing else. The difference only shows on a DOTTED release name, and
/// there it refuses good sets: `Show.Name.S01E01.par2` cut at the first
/// dot is `Show`, which also prefix-matches `Show.Name.S01E02.par2`, so
/// a season folder loads two Main packets, [`Par2Set::parse`] returns
/// `MixedRecoverySets`, and parfast answers a repairable set with
/// "You must specify a Recovery file." and exit 4.
///
/// Both halves of the old rule mattered, so both are kept: this still
/// takes `set.vol00+1.par2` to `set`, which is what makes a volume named
/// on the command line find its own index.
fn set_stem(named: &Path) -> String {
    let name = named
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let base = name
        .len()
        .checked_sub(5)
        .filter(|_| name.to_ascii_lowercase().ends_with(".par2"))
        .map_or(name, |cut| &name[..cut]);
    // `.volNNN+NNN` / `.volNNN-NNN`, and only as the LAST component, so
    // a member called `vol2.of.3` in the middle of a name is untouched.
    match base.rsplit_once('.') {
        Some((head, tail)) if is_volume_component(tail) => head.to_string(),
        _ => base.to_string(),
    }
}

/// `volNNN+NNN` or `volNNN-NNN`, the volume component par2cmdline adds.
fn is_volume_component(tail: &str) -> bool {
    let Some(rest) = tail
        .get(..3)
        .filter(|p| p.eq_ignore_ascii_case("vol"))
        .map(|_| &tail[3..])
    else {
        return false;
    };
    let Some(at) = rest.find(['+', '-']) else {
        return false;
    };
    let (lo, hi) = (&rest[..at], &rest[at + 1..]);
    !lo.is_empty()
        && !hi.is_empty()
        && lo.bytes().all(|b| b.is_ascii_digit())
        && hi.bytes().all(|b| b.is_ascii_digit())
}

/// Every `.par2` the user NAMED in the SET'S OWN DIRECTORY is loaded as
/// packets too, after the `<stem>*.par2` siblings: par2cmdline 1.3.0 and
/// Turbo 1.5.0 both count such a file, so `parfast r set.par2 other.par2`
/// with a volume renamed to `other.par2` counted 7 recovery blocks and
/// refused where the references count 14 and repair (Mythos sweep M26,
/// `B-F2`). A named `.par2` in ANY OTHER directory is not loaded: both
/// references ignore it (4 available, exit 2, measured 18 Nov 2026), and
/// the engine's catalog, which is this directory's, never sees it, so
/// counting it made `v` promise a repair `r` could not do. Each loader
/// filters by set id as it filters the siblings, so a named file of
/// another set contributes nothing; a file already in `order` - the named
/// set itself, or a sibling - is not added twice. `-p` never deletes one
/// (see [`purge`]).
fn named_volumes(opts: &Options, dir: &Path, order: &mut Vec<PathBuf>) {
    let canon = |p: &Path| std::fs::canonicalize(p).ok();
    let home = canon(dir);
    let same = |a: &Path, b: &Path| match (canon(a), canon(b)) {
        (Some(x), Some(y)) => x == y,
        _ => a == b,
    };
    for f in &opts.files {
        let par2 = f
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("par2"));
        let here =
            home.is_some() && canon(f).and_then(|r| r.parent().map(Path::to_path_buf)) == home;
        if par2 && here && f.is_file() && !order.iter().any(|o| same(o, f)) {
            order.push(f.clone());
        }
    }
}

/// `<stem>*.par2` beside the named file, sorted, the named file
/// included - see [`load`] for why the duplicate matters.
fn siblings(dir: &Path, named: &Path) -> Vec<PathBuf> {
    // An EMPTY stem is a real one: a set named exactly `.par2` has
    // volumes `.vol0+4.par2`, and par2cmdline globs `*.par2` for it. The
    // loaders keep only the named set's packets, so reaching a
    // neighbour's file costs a read and admits nothing. Returning no
    // siblings there loaded the index alone and counted zero recovery
    // blocks (19 Nov 2026 sweep F41). Only a name that is not text at
    // all has no stem to match.
    if named.file_name().and_then(|s| s.to_str()).is_none() {
        return Vec::new();
    }
    let stem = set_stem(named);
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    // The STEM is compared without case too, as the suffix always was.
    // A byte-exact prefix meant `parfast r movie.par2` beside
    // `Movie.vol00+01.par2` - one file name typed in another case, which
    // a case-insensitive volume (Windows, default APFS) opens without
    // complaint - loaded the index alone, counted zero recovery blocks
    // and answered "Repair is not possible." (sweep A12, 9 Nov 2026).
    // Folding everywhere rather than probing the volume costs nothing a
    // probe would buy: what a sibling CONTRIBUTES is decided by set id
    // in the loaders (another set's file is skipped whatever its name),
    // so on a case-sensitive volume the only difference is that a
    // same-set volume spelt in another case is loaded too.
    let stem = stem.to_lowercase();
    let mut out: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let Some(n) = p.file_name().and_then(|s| s.to_str()) else {
                return false;
            };
            let n = n.to_lowercase();
            n.starts_with(&stem) && n.ends_with(".par2")
        })
        .collect();
    out.sort();
    out
}

/// How a path is printed: relative to the set's directory, so the tables
/// carry `set.vol00+1.par2` and not an absolute path that would differ
/// on every box.
/// A name as the reference PRINTS it: every byte below 0x20 becomes
/// `%XX` (par2cmdline's `DiskFile::TranslateFilename`, which says
/// `Found illegal character ... Changed it to "%0A"` and prints the
/// changed spelling). A FileDesc name is wire data, and printed raw a
/// crafted one injected whole lines into the stream SABnzbd parses - a
/// CR LF followed by `All files are correct, repair is not required.` -
/// and terminal escapes into a user's terminal (Mythos sweep M29,
/// `B-F6`). 0x7F and the non-ASCII format characters print raw there,
/// measured against 1.3.0 and Turbo 1.5.0, and so they do here.
pub fn shown(name: &str) -> std::borrow::Cow<'_, str> {
    if !name.bytes().any(|b| b < 0x20) {
        return std::borrow::Cow::Borrowed(name);
    }
    let mut out = String::with_capacity(name.len() + 8);
    for c in name.chars() {
        if (c as u32) < 0x20 {
            out.push_str(&format!("%{:02X}", c as u32));
        } else {
            out.push(c);
        }
    }
    std::borrow::Cow::Owned(out)
}

pub fn display_name(dir: &Path, path: &Path) -> String {
    path.strip_prefix(dir)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned()
}

/// Verify every member, printing the reference's `Opening` and `Target`
/// lines, and return the accounting.
pub fn survey(loaded: &Loaded, opts: &Options, sink: &mut Sink) -> Survey {
    survey_bits(loaded, opts, sink).0
}

/// What a LONG-LIVED caller is shown while the verify pass runs, and
/// the one point at which it may call the pass off.
///
/// The in-process caller needs neither: it reads its table when the
/// pass is done. A GUI needs both - a progress bar over a 200 GiB set
/// that says nothing for eleven minutes is indistinguishable from a
/// hang, and a Cancel button that cannot be honoured until the last
/// member is hashed is not a Cancel button. Since 12 Sep 2026 the binary
/// is a caller of the second kind too: `control::CliWatch` is Ctrl-C and
/// a `Scanning:` meter.
///
/// Both methods are called from the HASHING LANES, so an implementation
/// must be `Sync` and must not assume an order: `member_done` fires as
/// each member finishes, which is not the set's order. Blocking inside
/// [`should_continue`](Self::should_continue) is how a pause is
/// implemented and is safe HERE - a lane holds no engine scope between
/// members - but it parks a whole lane, so a paused verify is a stopped
/// verify and not a slowed one, which is what a Pause button means.
pub trait SurveyWatch: Sync {
    /// Before a lane picks up its next member. `false` abandons the
    /// pass: nothing has been written (a verify only reads), so the
    /// directory is untouched and [`survey_watched`] answers `None`.
    fn should_continue(&self) -> bool {
        true
    }
    /// One more member has been hashed. `done` counts members finished
    /// across every lane, out of `total` that exist on disk.
    fn member_done(&self, _done: usize, _total: usize) {}
}

/// The watch a caller that wants neither passes - the in-process one.
impl SurveyWatch for () {}

/// [`survey_bits`] that reports its progress and can be called off.
///
/// `None` is the caller's own refusal coming back, and it is the ONLY
/// thing it means: an I/O failure is a member verdict (`Missing`), not
/// an abandonment.
pub fn survey_watched(
    loaded: &Loaded,
    opts: &Options,
    sink: &mut Sink,
    watch: &dyn SurveyWatch,
) -> Option<(Survey, Vec<Vec<bool>>)> {
    let (survey, bits, stopped) = survey_inner(loaded, opts, sink, watch);
    (!stopped).then_some((survey, bits))
}

/// [`survey`], plus the per-block presence bitmap it already computed.
///
/// One pass, two answers. The bitmap is `scan_members_for_blocks`'s
/// output - the aligned grid reconciled with the engine's rolling scan -
/// indexed by the SET's file order and, within a file, by block index;
/// a missing member gets an empty row. It is what a block map DRAWS,
/// and until 12 Sep 2026 the only way to get it was to run the whole
/// verify a second time or to read `Pass1Out.present` (a `#[doc(hidden)]`
/// field whose tri-state a second reader would have to re-derive).
///
/// [`survey`] is this function with the bitmap dropped, deliberately:
/// two entry points that each decided a verdict would be two answers to
/// "is this file damaged", which is the thing this module exists not to
/// do.
pub fn survey_bits(loaded: &Loaded, opts: &Options, sink: &mut Sink) -> (Survey, Vec<Vec<bool>>) {
    let (survey, bits, _) = survey_inner(loaded, opts, sink, &());
    (survey, bits)
}

/// The one verify pass every entry above is a view of. The third
/// element is the watch's refusal.
fn survey_inner(
    loaded: &Loaded,
    opts: &Options,
    sink: &mut Sink,
    watch: &dyn SurveyWatch,
) -> (Survey, Vec<Vec<bool>>, bool) {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let bs = loaded.set.block_size;
    let mut total_blocks = 0usize;

    // The plan, in the SET's own order, which is the order every line
    // below is printed in. Hashing happens off this order; printing
    // never does.
    let mut names: Vec<&str> = Vec::with_capacity(loaded.set.files.len());
    let mut counts: Vec<usize> = Vec::with_capacity(loaded.set.files.len());
    let mut paths: Vec<Option<PathBuf>> = Vec::with_capacity(loaded.set.files.len());
    for file in &loaded.set.files {
        let blocks = if bs == 0 {
            0
        } else {
            // `try_from`, not `as`: `file.length` is a wire-supplied
            // FileDesc length, and a usize is 32 bits on armv7 - so the
            // count truncated per member there, and the running sum
            // below then panicked under overflow checks or reported a
            // silently wrong "You have X out of Y data blocks". A count
            // that does not fit the address space is a set this host
            // cannot verify either way; saturating says so without
            // inventing a small number.
            usize::try_from(file.length.div_ceil(bs)).unwrap_or(usize::MAX)
        };
        total_blocks = total_blocks.saturating_add(blocks);
        let path = loaded.data_path(&file.name);
        names.push(&file.name);
        counts.push(blocks);
        paths.push(path.exists().then_some(path));
    }

    // Members that exist are hashed CONCURRENTLY. Whole-file MD5 is
    // serial within one member and independent across members, so this
    // is the only axis that was left on the table.
    // BIGGEST FIRST, which is both a tail guard and what makes the lane
    // plan below mean anything: it hands worker `w` the share of the
    // machine that member `w` deserves, so the two must agree about which
    // member that is. This walk used to be in set order, which is why the
    // survey measured this door spreading 3.71-5.58 s on the skewed corpus
    // where `verify_dir`, which already sorted, sat stably at 3.87.
    // PRINTING is unaffected - every line below reads `verdicts[i]`, in the
    // set's own order.
    let mut present: Vec<usize> = (0..paths.len()).filter(|&i| paths[i].is_some()).collect();
    present.sort_unstable_by_key(|&i| std::cmp::Reverse(loaded.set.files[i].length));
    // One lane budget, split BY SIZE rather than uniformly. `machine /
    // width` handed every member the same width, which on a set with at
    // least as many members as the box has cores is one lane for all of
    // them INCLUDING THE LARGEST - and it stayed one after every other lane
    // had gone idle. That cost 8.6x on a 3 GiB member beside twenty 50 MiB
    // ones; `nzbkit::par2::lane_plan` carries the rule, the model and the
    // measurements (entry 1 of
    // research/SERIAL-BOUND-SURVEY-2026-09-16.md). `-T` is still a ceiling
    // on the outer width, and `-T1` still hands one member at a time the
    // whole machine.
    let sizes: Vec<u64> = present
        .iter()
        .map(|&i| loaded.set.files[i].length)
        .collect();
    let lane_widths =
        nzbkit::par2::lane_plan(&sizes, threads(opts), file_threads(opts, present.len()));
    let width = lane_widths.len().max(1);

    // `block_size == 0` never reaches here - the Main-packet parser
    // refuses it (`par2/packet.rs`, the `block_size == 0` arm), so a set
    // that parsed has a slice size of at least 4. The guard is here
    // because the alternative to a dead branch is `verify_pass1`
    // dividing by a WIRE-SUPPLIED zero, and a panic on a crafted file is
    // worse than an unreachable arm. Zero slices means nothing is
    // verifiable, which is the verdict the `None` below already carries.
    let slice = usize::try_from(bs).ok().filter(|&n| n > 0);

    let cursor = AtomicUsize::new(0);
    let done = AtomicUsize::new(0);
    let stop = std::sync::atomic::AtomicBool::new(false);
    let mut verdicts: Vec<Option<Pass1Out>> = (0..paths.len()).map(|_| None).collect();
    if let Some(slice) = slice.filter(|_| !present.is_empty()) {
        // Each lane keeps its OWN results and hands them back through the
        // scope. No shared lock on the hot path, and so no question about
        // what a poisoned one would mean here.
        // Shared by reference into every lane: the `move` below carries
        // that lane's own width, not the queue.
        let (present, paths, cursor, done, stop) = (&present, &paths, &cursor, &done, &stop);
        let lanes: Vec<Vec<(usize, Option<Pass1Out>)>> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..width)
                .map(|w| {
                    // This lane's share of the one budget, for every member
                    // it claims. A lane that started on the dominant member
                    // keeps its width for the short ones it picks up after.
                    let inner = lane_widths.get(w).copied().unwrap_or(1);
                    scope.spawn(move || {
                        let mut mine = Vec::new();
                        loop {
                            // The refusal is checked BEFORE the member is
                            // claimed, so a stopped pass leaves the
                            // remaining members unclaimed rather than
                            // claimed-and-unverified: the `verdicts`
                            // slot of anything this lane skips stays
                            // `None`, and a `None` slot is `Missing`,
                            // which is a verdict nobody should read off
                            // an abandoned pass. `survey_watched`
                            // answers `None` for exactly that reason.
                            if !watch.should_continue() {
                                stop.store(true, Ordering::Relaxed);
                                break;
                            }
                            let k = cursor.fetch_add(1, Ordering::Relaxed);
                            let Some(&i) = present.get(k) else { break };
                            let path = paths[i].as_ref().expect("present index has a path");
                            // An I/O error and a file that vanished
                            // between the `exists` probe above and
                            // this open are the same answer to the
                            // caller - nothing was verified - and
                            // that is what `None` means below. The
                            // engine reports the second as
                            // `exists: false` rather than an `Err`,
                            // so both are folded here.
                            let got =
                                par2repair::verify_pass1(path, &loaded.set.files[i], slice, inner)
                                    .ok()
                                    .filter(|p| p.exists);
                            mine.push((i, got));
                            watch.member_done(
                                done.fetch_add(1, Ordering::Relaxed) + 1,
                                present.len(),
                            );
                        }
                        mine
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| match h.join() {
                    Ok(mine) => mine,
                    // A lane that panicked must panic the run, exactly as
                    // the serial walk did. Swallowing it would report the
                    // members it never reached as MISSING, which is a
                    // wrong answer dressed as a verdict.
                    Err(payload) => std::panic::resume_unwind(payload),
                })
                .collect()
        });
        for lane in lanes {
            for (i, got) in lane {
                verdicts[i] = got;
            }
        }
    }

    // A REFUSED PASS PRINTS NOTHING AND DECIDES NOTHING. Everything
    // below this line - the rolling scan, the `Opening:` lines, the
    // per-member verdicts - reads `verdicts`, and a stopped pass left
    // part of it unvisited. Reporting from it would call every member a
    // lane never reached `Missing`.
    if stop.load(Ordering::Relaxed) {
        return (
            Survey {
                targets: Vec::new(),
                total_blocks,
                available_blocks: 0,
                recovery_blocks: loaded.set.recovery_blocks_seen,
            },
            Vec::new(),
            true,
        );
    }

    // THE ROLLING SCAN, over whatever the aligned pass above could not
    // prove. par2cmdline's default verify rolls a block-sized CRC32
    // window over every source file, so a member carrying a prefix or a
    // mid-file insertion still reports every block present at its real
    // offset; the aligned grid alone reported `Found 0 of 30 data
    // blocks` on a set the reference reads as `Found 30 of 30`, and the
    // repair behind it then refused work the reference completes
    // (`research/CLI-SUBSTITUTION-2026-09-03.md`, G4). It is the
    // ENGINE's scan - the same window `adopt::sliding_scan` runs for a
    // repair - and not a second spelling of it here.
    //
    // A CLEAN SET PAYS NOTHING: the engine's door opens no file when
    // every member is already proven whole, so the ordinary verify is
    // the same two passes it always was.
    //
    // OVER THE SLICE CEILING nothing is sized from the counts (see
    // [`within_slice_ceiling`]): the scan declines, a clean member hands
    // it no map, and the per-member count below falls back to
    // [`present_blocks`], which counts without building.
    let within = within_slice_ceiling(counts.iter().copied());
    let found = par2repair::scan_members_for_blocks(
        &loaded.set.files,
        &paths,
        &(0..names.len())
            .map(|i| match &verdicts[i] {
                Some(p) => proven_bits(p, counts[i], within),
                None => Vec::new(),
            })
            .collect::<Vec<_>>(),
        usize::try_from(bs).unwrap_or(0),
    );

    // And the output is emitted in the set's order, which is what makes
    // this change invisible to a script and to the conformance table:
    // nothing is interleaved between these lines, so the same bytes come
    // out in the same sequence as the serial walk produced.
    let mut targets = Vec::with_capacity(names.len());
    let mut available = 0usize;
    for i in 0..names.len() {
        let name = names[i].to_string();
        if paths[i].is_none() {
            targets.push((name, Target::Missing));
            continue;
        }
        sink.line(Level::Normal, &format!("Opening: \"{}\"", shown(names[i])));
        let blocks = counts[i];
        match &verdicts[i] {
            Some(p) => {
                // The scan's merged map holds every slice the aligned
                // pass proved, so inside the ceiling the `max` changes
                // nothing; outside it, it is the whole count.
                let have = found[i]
                    .iter()
                    .filter(|&&ok| ok)
                    .count()
                    .max(present_blocks(p, blocks))
                    .min(blocks);
                available += have;
                targets.push((
                    name,
                    if p.intact {
                        Target::Found
                    } else {
                        Target::Damaged {
                            have,
                            total: blocks,
                        }
                    },
                ));
            }
            None => targets.push((name, Target::Missing)),
        }
    }
    (
        Survey {
            targets,
            total_blocks,
            available_blocks: available,
            recovery_blocks: loaded.set.recovery_blocks_seen,
        },
        found,
        false,
    )
}

/// [`survey`]'s answer built from the ENGINE's verify pass instead of a
/// second one of our own, for the repair path.
///
/// `repair` used to survey the whole set here and then hand the
/// directory to `par2repair`, which surveys it AGAIN before it folds -
/// two complete passes over every payload byte on every damaged repair,
/// where the engine's own harness pays one. Measured on the 1 GiB /
/// 21-member rig corpus in retired instructions (4 Sep 2026), the
/// duplicate pass was 26.0G of the 3-block leg's 40.4G and 29.2G of the
/// 101-block leg's 106.3G. `par2repair::repair_dir_set_surveyed` shows
/// us its pass instead, and this turns that report into the same
/// [`Survey`] the printing already speaks.
///
/// The lines are OURS and unchanged: emitted in the SET's order (which
/// the engine's Main-packet order need not match), an `Opening:` line
/// only for a member that is actually there, and the verdict rule
/// member for member as [`survey`] applies it - `intact` is the engine's
/// name for "the FileDesc whole-file MD5 matched at the declared
/// length", which is exactly this module's `Target::Found` - the same
/// `verify_pass1` verdict, EARLY STOP included, that [`survey`] itself
/// reads through `present_blocks`. The two must agree or one tool
/// prints two answers for one set, which is why neither decides the
/// withheld digest.
///
/// `None` when the report cannot be matched to the set one-for-one -
/// two FileDescs sharing a name, two names that resolve to one file on
/// this volume ([`Loaded::colliding_members`]), or a name the engine
/// never described.
/// Each is answerable only by looking at the bytes ourselves, so the
/// caller falls back to [`survey`]. Guessing here would print a verdict
/// about the wrong member.
pub fn survey_from_engine(
    loaded: &Loaded,
    members: &[nzbkit::par2repair::MemberSurvey],
    sink: &mut Sink,
) -> Option<Survey> {
    let bs = loaded.set.block_size;
    let mut by_name: std::collections::HashMap<&str, &nzbkit::par2repair::MemberSurvey> =
        std::collections::HashMap::with_capacity(members.len());
    for m in members {
        // A duplicate name makes "which member is this line about"
        // unanswerable from the report alone.
        if by_name.insert(m.name.as_str(), m).is_some() {
            return None;
        }
    }
    // So do two DISTINCT names that are one file here: the engine
    // surveyed the second at its `.dup-` path, not at its name (sweep
    // 20 Nov 2026, `par2-4`; see [`Loaded::colliding_members`]).
    if !loaded.colliding_members().is_empty() {
        return None;
    }
    // Resolve EVERY member before printing a line. Bailing part way
    // through would leave a half-printed `Opening:` run behind, and the
    // caller's fallback re-runs the whole survey and prints it again.
    let resolved: Vec<&nzbkit::par2repair::MemberSurvey> = loaded
        .set
        .files
        .iter()
        .map(|f| by_name.get(f.name.as_str()).copied())
        .collect::<Option<Vec<_>>>()?;
    // THE ROLLING SCAN, exactly as [`survey`] runs it and for the same
    // reason - the repair prints the SAME `Target:` lines and then
    // decides on them, so a count that stops at the aligned grid here
    // refuses work the reference completes (G4; see [`survey`]).
    //
    // WHY NOTHING IS DECLARED PROVEN for a member that is not intact,
    // where [`survey`] hands the scan its real bitmap: a
    // [`nzbkit::par2repair::MemberSurvey`] carries a COUNT and not a
    // map, and guessing WHICH slices that count refers to would put
    // the wrong slices in the scan's wanted set. It costs nothing to
    // be honest about it - the scan reads a candidate file whole
    // whatever is wanted from it, and the rolling window passes over
    // the aligned offsets too, so the blocks the engine's pass already
    // proved are re-found where they sit.
    let paths: Vec<Option<PathBuf>> = resolved
        .iter()
        .zip(&loaded.set.files)
        .map(|(m, f)| m.exists.then(|| loaded.data_path(&f.name)))
        .collect();
    //
    // An intact member's all-present map is sized from its slice count,
    // so it is built only inside the slice ceiling, as [`survey`] builds
    // it (see [`within_slice_ceiling`]). Outside it nothing reads the map:
    // the scan declines and an intact member is counted whole below.
    let slice_counts: Vec<usize> = loaded
        .set
        .files
        .iter()
        .map(|f| {
            if bs == 0 {
                0
            } else {
                usize::try_from(f.length.div_ceil(bs)).unwrap_or(usize::MAX)
            }
        })
        .collect();
    let within = within_slice_ceiling(slice_counts.iter().copied());
    let proven: Vec<Vec<bool>> = resolved
        .iter()
        .zip(&slice_counts)
        .map(|(m, &blocks)| {
            if m.intact && within {
                vec![true; blocks]
            } else {
                Vec::new()
            }
        })
        .collect();
    let found = par2repair::scan_members_for_blocks(
        &loaded.set.files,
        &paths,
        &proven,
        usize::try_from(bs).unwrap_or(0),
    );

    let mut targets = Vec::with_capacity(loaded.set.files.len());
    let mut total_blocks = 0usize;
    let mut available = 0usize;
    for (i, (file, m)) in loaded.set.files.iter().zip(resolved).enumerate() {
        let blocks = if bs == 0 {
            0
        } else {
            // `try_from`, not `as`: `file.length` is a wire-supplied
            // FileDesc length, and a usize is 32 bits on armv7 - so the
            // count truncated per member there, and the running sum
            // below then panicked under overflow checks or reported a
            // silently wrong "You have X out of Y data blocks". A count
            // that does not fit the address space is a set this host
            // cannot verify either way; saturating says so without
            // inventing a small number.
            usize::try_from(file.length.div_ceil(bs)).unwrap_or(usize::MAX)
        };
        total_blocks = total_blocks.saturating_add(blocks);
        let name = file.name.clone();
        if !m.exists {
            targets.push((name, Target::Missing));
            continue;
        }
        sink.line(
            Level::Normal,
            &format!("Opening: \"{}\"", shown(&file.name)),
        );
        if m.intact {
            available += blocks;
            targets.push((name, Target::Found));
        } else {
            let have = found[i]
                .iter()
                .filter(|&&ok| ok)
                .count()
                .max(m.blocks_present)
                .min(blocks);
            available += have;
            targets.push((
                name,
                Target::Damaged {
                    have,
                    total: blocks,
                },
            ));
        }
    }
    Some(Survey {
        targets,
        total_blocks,
        available_blocks: available,
        recovery_blocks: loaded.set.recovery_blocks_seen,
    })
}

/// How many of a member's declared blocks the engine's pass found, and
/// the ONE place [`Pass1Out`]'s tri-state is read.
///
/// The three arms are not interchangeable and getting them wrong moves
/// a printed line:
///
/// * `intact` - the FileDesc MD5 matched over exactly the declared
///   length. This is the only verdict that prints `found.`, and it is
///   the exact condition `par2::verify_file_path`'s `md5_ok` carried,
///   which is why swapping the entry point left the table alone.
/// * `clean` without `intact` - a member LONGER than its declared
///   length whose declared prefix hashes correctly. Every declared
///   block IS present (the reference still calls it damaged and fixes
///   it by truncating), and the engine returns `present: None` there
///   precisely because the whole-file proof already answered for every
///   block. Counting the `None` as zero would report
///   `Found 0 of N data blocks` for a file that is entirely there.
/// * neither - `present` carries the per-block CRC32 verdicts. A set
///   with no IFSC packets has no bitmap at all and nothing is provable
///   block by block, which is zero.
///
/// The `clean` arm is COUNTED, never built: it is every declared slice,
/// and `blocks` is a wire-supplied FileDesc length over a wire-supplied
/// slice size, so building it to count it sized an allocation from the
/// packet (30 Nov 2026 sweep, item 24; see [`within_slice_ceiling`]).
fn present_blocks(pass: &Pass1Out, blocks: usize) -> usize {
    if pass.clean {
        return blocks;
    }
    proven_bits(pass, blocks, true)
        .iter()
        .filter(|&&ok| ok)
        .count()
}

/// Whether a set's declared input slices, summed over every member, are
/// within the PAR2 limit the engine holds a repair to
/// ([`par2repair::MAX_INPUT_SLICES`]: no PAR2 set can declare more, and
/// `par2repair` refuses one that does at its target walk).
///
/// A VERIFY DOES NOT REFUSE SUCH A SET, it only stops sizing anything
/// from its slice counts: every member is still opened, hashed and
/// reported, and the counts printed are the declared ones. What it
/// gives up is the per-slice bitmap - the rolling scan, which
/// `scan_members_for_blocks` already declines over the same limit, and
/// a clean member's all-present map, which was `vec![true; blocks]`.
/// That map is reachable with a real file on disk: the whole-file MD5
/// only has to match, so a forged set declaring a 4-byte slice beside a
/// large member asked for a quarter of the member's size in RAM, and
/// `parfast v` had no ceiling at all where `parfast r` refused the same
/// set (30 Nov 2026 sweep, item 24).
fn within_slice_ceiling(counts: impl IntoIterator<Item = usize>) -> bool {
    counts
        .into_iter()
        .try_fold(0usize, |acc, n| acc.checked_add(n))
        .is_some_and(|total| total <= par2repair::MAX_INPUT_SLICES)
}

/// The same three arms as [`present_blocks`], as a BITMAP rather than a
/// count, because the rolling scan needs to know WHICH slices are still
/// owed and not merely how many.
///
/// One rule, one place: [`present_blocks`] is this function counted, so
/// the tri-state above cannot be read two ways.
///
/// `within` is [`within_slice_ceiling`] over the whole set. Outside it a
/// clean member answers an EMPTY map ("nothing proven slice by slice"),
/// because the scan that would read the map does not run there and the
/// count comes from [`present_blocks`], which never builds one.
fn proven_bits(pass: &Pass1Out, blocks: usize, within: bool) -> Vec<bool> {
    if pass.clean {
        return if within {
            vec![true; blocks]
        } else {
            Vec::new()
        };
    }
    // NO LONGER THAN THE ENGINE'S OWN BITMAP, never `blocks` long: a
    // bitmap shorter than the slice count means "the rest unproven" to
    // both readers (a count of `true`s, and the rolling scan's
    // `proven`), and `blocks` comes from a wire-supplied FileDesc
    // length. A crafted one beside a small file on disk made this a
    // multi-exabyte `vec![false; blocks]` and aborted the verify on the
    // allocation (sweep A19, 9 Nov 2026). `clean` above cannot be
    // reached that way: it needs the declared prefix on disk.
    match pass.present.as_ref() {
        Some(present) => present.iter().take(blocks).copied().collect(),
        None => Vec::new(),
    }
}

/// Verify ONE member and print its `Opening` and `Target` lines. The
/// post-repair pass uses this rather than a second whole-set survey:
/// the reference re-opens only the files it wrote, so a full survey
/// would put an `Opening:` line under every clean member as well.
///
/// BY SLOT, NOT BY NAME: `slot` is the member's index in the set, which
/// is its index in every [`Survey::targets`]. A FileDesc name is not
/// unique, and a lookup by name re-verified the FIRST descriptor under a
/// shared name once per member that carried it - so a set whose two
/// members share one name, one of them rebuilt at a `.dup-` path, read
/// "found" twice off the first member's bytes, printed "Repair
/// complete." and let `-p` purge (30 Nov 2026 sweep, item 23; the case
/// variant of the same pair is `par2-4`, see
/// [`Loaded::colliding_members`]). A slot that does not hold `name`
/// falls back to the first match, as `SurveyModel::from_parfast` does.
pub fn verify_one(
    loaded: &Loaded,
    opts: &Options,
    slot: usize,
    name: &str,
    sink: &mut Sink,
) -> Target {
    let Some(file) = loaded
        .set
        .files
        .get(slot)
        .filter(|f| f.name == name)
        .or_else(|| loaded.set.files.iter().find(|f| f.name == name))
    else {
        return Target::Missing;
    };
    let bs = loaded.set.block_size;
    let blocks = if bs == 0 {
        0
    } else {
        // See the note at `plan_targets`: a wire length narrowed
        // with `as` truncates on a 32-bit host.
        usize::try_from(file.length.div_ceil(bs)).unwrap_or(usize::MAX)
    };
    let path = loaded.data_path(&file.name);
    if !path.exists() {
        return Target::Missing;
    }
    sink.line(
        Level::Normal,
        &format!("Opening: \"{}\"", shown(&file.name)),
    );
    // Same entry point as `survey`, for the same reason: one MD5 chain
    // over the member rather than two. This pass runs over the files the
    // repair just WROTE, so it is not the hot one, but a second verifier
    // here would be a second answer to "is this file damaged".
    let Some(slice) = usize::try_from(bs).ok().filter(|&n| n > 0) else {
        return Target::Missing;
    };
    match par2repair::verify_pass1(&path, file, slice, threads(opts)) {
        Ok(pass) if !pass.exists => Target::Missing,
        Ok(pass) if pass.intact => Target::Found,
        Ok(pass) => Target::Damaged {
            have: present_blocks(&pass, blocks),
            total: blocks,
        },
        Err(_) => Target::Missing,
    }
}

/// The `Target:` lines, in the set's own order. The harness sorts this
/// family before comparing, so the ORDER here is not load-bearing; the
/// SET of lines and their exact wording are.
pub fn print_targets(survey: &Survey, sink: &mut Sink) {
    for (name, t) in &survey.targets {
        let name = shown(name);
        let line = match t {
            Target::Found => format!("Target: \"{name}\" - found."),
            Target::Missing => format!("Target: \"{name}\" - missing."),
            Target::Damaged { have, total } => {
                format!("Target: \"{name}\" - damaged. Found {have} of {total} data blocks.")
            }
        };
        sink.line(Level::Terse, &line);
    }
}

/// The set summary par2cmdline prints before it starts verifying.
pub fn print_set_summary(loaded: &Loaded, sink: &mut Sink) {
    if !sink.shows(Level::Normal) {
        return;
    }
    // Saturating, not `sum()`: every length is a wire-supplied FileDesc
    // field, and two crafted ones near `u64::MAX` overflowed the sum -
    // a panic under overflow checks, a wrapped total without them.
    let total_bytes: u64 = loaded
        .set
        .files
        .iter()
        .fold(0u64, |acc, f| acc.saturating_add(f.length));
    let blocks: u64 = if loaded.set.block_size == 0 {
        0
    } else {
        loaded.set.files.iter().fold(0u64, |acc, f| {
            acc.saturating_add(f.length.div_ceil(loaded.set.block_size))
        })
    };
    sink.line(Level::Normal, "");
    // The count the Main packet DECLARES, undescribed members included,
    // which is the reference's: it printed 3 where this printed 2 on a
    // three-member set with one FileDesc stripped (17 Sep 2026). The
    // block and byte totals below can only cover what is described.
    // "Other files" are the Main packet's own verify-only members, so an
    // orphan descriptor it never listed is not counted (sweep 20 Nov
    // 2026, `par2-1`; see `Par2Set::declared_nonrecovery`).
    sink.line(
        Level::Normal,
        &format!(
            "There are {} recoverable files and {} other files.",
            loaded.set.files.len() + loaded.set.undescribed.len(),
            loaded.set.declared_nonrecovery().len()
        ),
    );
    sink.line(
        Level::Normal,
        &format!("The block size used was {} bytes.", loaded.set.block_size),
    );
    sink.line(
        Level::Normal,
        &format!("There are a total of {blocks} data blocks."),
    );
    sink.line(
        Level::Normal,
        &format!("The total size of the data files is {total_bytes} bytes."),
    );
    sink.line(Level::Normal, "");
    sink.line(Level::Normal, "Verifying source files:");
    sink.line(Level::Normal, "");
}

/// The verdict block a verify ends on, and the exit code that goes with
/// it. The ORDER is the reference's: the extra-file scan, then the
/// verdict sentence, then the census that explains it. `repair` prints the first half of the same block and then carries
/// on, which is why the tail is a separate function.
pub fn print_verdict(loaded: &Loaded, survey: &Survey, sink: &mut Sink) -> u8 {
    print_verdict_with(loaded, survey, &[], sink)
}

/// [`print_verdict`] with the whole-file donors a verify found for
/// itself ([`whole_file_donors`]): each one is a missing member whose
/// every block is on disk under another name, so the census reads it as
/// "wrong name" and the block count it owes is paid. Empty is exactly
/// [`print_verdict`].
pub fn print_verdict_with(
    loaded: &Loaded,
    survey: &Survey,
    matches: &[par2repair::ExtraFileMatch],
    sink: &mut Sink,
) -> u8 {
    let adjusted = credit_matches(survey, matches);
    let survey = &adjusted;
    sink.line(Level::Terse, "");
    // BEFORE the clean arm, which is the whole point: a member the Main
    // packet declares with no usable FileDesc is not in `survey` at all,
    // so a survey of the rest reads clean - and this printed "All files
    // are correct", exited 0 and let `-p` purge the recovery files of a
    // set with a member nothing had looked at (sweep A1, 9 Nov 2026).
    // Exit 6 is the reference's for this condition (eFileIOError,
    // measured against par2cmdline v1.3.0 on 17 Sep 2026,
    // `research/SAB-PARFAST-METER-DROPIN-2026-09-17.md`).
    if refuse_undescribed(loaded, sink) {
        return crate::EXIT_FILE_IO_ERROR;
    }
    // On EVERY arm, not only the clean one: with a recovery member damaged
    // too, `v` said "Repair is possible." and `r -p` repaired it, printed
    // "Repair complete." and purged the only MD5 of a non-recovery member
    // that was still damaged (review of M30; both references segfault on
    // such a set, so there is no row to match).
    if refuse_nonrecovery(loaded, sink, false) {
        return crate::EXIT_REPAIR_NOT_POSSIBLE;
    }
    if !survey.damaged() {
        sink.line(
            Level::Terse,
            "All files are correct, repair is not required.",
        );
        return crate::EXIT_SUCCESS;
    }
    print_extra_scan(loaded, survey, matches, sink);
    sink.line(Level::Terse, "Repair is required.");
    print_damage_detail(survey, matches, sink);
    if survey.repairable() {
        sink.line(Level::Terse, "Repair is possible.");
        print_repairable_detail(survey, sink);
        crate::EXIT_REPAIR_POSSIBLE
    } else {
        sink.line(Level::Terse, "Repair is not possible.");
        sink.line(
            Level::Terse,
            &format!(
                "You need {} more recovery blocks to be able to repair.",
                survey.owed() - survey.recovery_blocks
            ),
        );
        crate::EXIT_REPAIR_NOT_POSSIBLE
    }
}

/// Missing members whose complete bytes are on disk under another name,
/// found the read-only way: a whole-file MD5 of each candidate of the
/// member's exact length. Candidates are the flat walk of the data
/// directory ([`extra_candidates`]) plus every file named on the command
/// line, and the flat contents of every directory named there - the
/// same donors `repair` hands the engine.
///
/// WHY VERIFY NEEDS IT (parfast sweep finding 08, 18 Nov 2026): with
/// only the index on hand and the intact member moved to `renamed.bin`,
/// `parfast v set.par2 renamed.bin` exited 2 ("not possible") while
/// `parfast r` with the same arguments restored the exact bytes and
/// par2cmdline's verify exited 1. A script deciding whether to repair
/// from verify's exit code skipped a repair parfast could complete.
///
/// Only consulted when the set is otherwise NOT repairable, so every
/// verdict the recovery blocks already settle prints exactly what it
/// printed before. Block-level partial donors are the engine's job and
/// stay with `repair`; this answers the whole-file case, which is the
/// one a verify can settle without the fold.
pub fn whole_file_donors(
    loaded: &Loaded,
    opts: &Options,
    survey: &Survey,
) -> Vec<par2repair::ExtraFileMatch> {
    if !survey.damaged() || survey.repairable() || !loaded.set.undescribed.is_empty() {
        return Vec::new();
    }
    let bs = loaded.set.block_size.max(1);
    let missing: Vec<&nzbkit::par2::Par2File> = survey
        .targets
        .iter()
        .filter(|(_, t)| matches!(t, Target::Missing))
        .filter_map(|(n, _)| loaded.set.files.iter().find(|f| &f.name == n))
        // An empty member matches every empty file: no evidence.
        .filter(|f| f.length > 0)
        .collect();
    if missing.is_empty() {
        return Vec::new();
    }
    let mut cands = donor_candidates(loaded, opts, survey);
    let protected = loaded.protected_keys();
    let mut out = Vec::new();
    for file in missing {
        let own = path_key(&loaded.data_path(&file.name));
        let Some(pos) = cands.iter().position(|c| {
            let key = path_key(c);
            (key == own || !protected.contains(&key))
                && std::fs::metadata(c).is_ok_and(|m| m.len() == file.length)
                && nzbkit::par2::verify_file_md5_path(c, file).unwrap_or(false)
        }) else {
            continue;
        };
        let donor = cands.remove(pos);
        let blocks = usize::try_from(file.length.div_ceil(bs)).unwrap_or(usize::MAX);
        out.push(par2repair::ExtraFileMatch {
            donor: display_name(&loaded.data_dir, &donor),
            target: Some(file.name.clone()),
            blocks,
            target_blocks: blocks,
            whole_file: true,
        });
    }
    out
}

/// Every file a whole-file match may be taken from: the data
/// directory's unclaimed files ([`extra_candidates`]) and what the
/// command line names - a file, or a directory's flat entries - never a
/// `.par2`, each file once however often it was reached. One list for
/// `v`'s donor count and `r -O`'s renames, so the two cannot disagree
/// (19 Nov 2026 sweeps N-PAR-06 / F17: `-O` read the directory alone and
/// ignored a donor `v` had just counted). A member the set protects may
/// still be listed; every caller screens by [`Loaded::protected_keys`].
pub fn donor_candidates(loaded: &Loaded, opts: &Options, survey: &Survey) -> Vec<PathBuf> {
    let mut cands: Vec<PathBuf> = extra_candidates(loaded, survey);
    let is_par2 = |p: &Path| {
        p.extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("par2"))
    };
    for arg in &opts.files {
        if arg.is_file() {
            if !is_par2(arg) {
                cands.push(arg.clone());
            }
        } else if arg.is_dir()
            && let Ok(rd) = std::fs::read_dir(arg)
        {
            cands.extend(
                rd.flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_file() && !is_par2(p)),
            );
        }
    }
    // The same file reached twice (named, and in the walk) is one donor.
    let mut seen = std::collections::HashSet::new();
    cands.retain(|p| seen.insert(std::fs::canonicalize(p).unwrap_or_else(|_| p.clone())));
    cands
}

/// Say, in the reference's two sentences, that the set declares a
/// recovery member nothing describes, and answer whether it did.
///
/// THE SENTENCES ARE THE ENGINE'S REPAIR REFUSAL, word for word
/// (`par2repair`'s target walk), because a caller PARSES them: SABnzbd
/// fails the job with any line containing "No details available for
/// recoverable file" as the reason it shows. The ordinal is the member's
/// real position in the Main packet's list, which is the engine's
/// deliberate divergence from the reference's constant 1 and is argued
/// at that site. On stderr, like the repair's line, so `-q -q` cannot
/// silence the one line that explains a non-zero exit.
pub fn refuse_undescribed(loaded: &Loaded, sink: &mut Sink) -> bool {
    for (at, _) in &loaded.set.undescribed {
        sink.err(&format!(
            "No details available for recoverable file number {}.",
            at + 1
        ));
        sink.err("Recovery will not be possible.");
    }
    !loaded.set.undescribed.is_empty()
}

/// `survey` with the blocks the extra-file matches supply counted as
/// available: a WHOLE-FILE match pays its target's every block. A partial
/// match is not credited: its blocks can overlap what the survey already
/// counts present (an in-set harvest), and the engine's own outlook is
/// the arbiter there - crediting them printed "8 out of 10" over a set
/// the engine then refused as 7 of 10. The one census rule for
/// "how much of the set is on disk", shared by `v` (over the whole-file
/// donors it found itself) and the repair's tail (over the engine's
/// matches), so the two cannot print different arithmetic for one set
/// (Mythos sweep M33, `B-F11`).
pub fn credit_matches(survey: &Survey, matches: &[par2repair::ExtraFileMatch]) -> Survey {
    let paid: usize = matches
        .iter()
        .filter(|m| m.whole_file)
        .map(|m| m.target_blocks)
        .sum();
    Survey {
        targets: survey
            .targets
            .iter()
            .map(|(n, t)| (n.clone(), t.clone()))
            .collect(),
        total_blocks: survey.total_blocks,
        available_blocks: (survey.available_blocks + paid).min(survey.total_blocks),
        recovery_blocks: survey.recovery_blocks,
    }
}

/// The members the Main packet declares but carries NO parity for (its
/// non-recovery list): each is checked by length and whole-file MD5, and
/// any that is missing or does not match is named, with the reason it
/// cannot be repaired. `true` when one failed, so the caller does not
/// answer "All files are correct".
///
/// ORPHAN descriptors - a FileDesc the Main packet lists in neither half,
/// which share `Par2Set::nonrecovery` with the declared members - are NOT
/// checked here. This used to say they were, and did it: one absent
/// `.nfo` that nobody listed made `v` exit 2 on an intact set and `r`
/// stop before repairing a member it could repair (sweep 20 Nov 2026,
/// `par2-1`), against the parser's own rule that a descriptor nobody
/// asked for is never a verdict. They stay naming evidence and stay
/// protected ([`Loaded::protected_keys`]); the split is
/// `Par2Set::declared_nonrecovery`.
///
/// They were never opened, so a set with a damaged one read "All files
/// are correct, repair is not required.", exit 0, and `-p` deleted the
/// only MD5 anyone held for it (Mythos sweep M30, `B-F7`). par2cmdline
/// 1.3.0 opens such a member and then crashes, so there is no reference
/// answer to match; "not possible", exit 2, is the honest one, because
/// no recovery data covers the file. They stay out of every block count.
///
/// `lead_blank` prints the blank line the verdict block opens with ahead
/// of the first line this prints, for a caller that has not printed it
/// yet; nothing is printed at all when every member checks out.
pub fn refuse_nonrecovery(loaded: &Loaded, sink: &mut Sink, lead_blank: bool) -> bool {
    use nzbkit::md5fast::{Digest, Md5};
    let mut failed = false;
    for f in loaded.set.declared_nonrecovery() {
        let path = loaded.data_path(&f.name);
        let intact = std::fs::File::open(&path).ok().is_some_and(|mut file| {
            use std::io::Read as _;
            let mut h = Md5::new();
            let mut buf = vec![0u8; 1 << 20];
            let mut total = 0u64;
            loop {
                match file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        h.update(&buf[..n]);
                        total += n as u64;
                    }
                    Err(_) => return false,
                }
            }
            total == f.length && <[u8; 16]>::from(h.finalize()) == f.md5
        });
        if intact {
            continue;
        }
        let state = if path.exists() { "damaged" } else { "missing" };
        if lead_blank && !failed {
            sink.line(Level::Terse, "");
        }
        sink.line(
            Level::Terse,
            &format!("Target: \"{}\" - {state}.", shown(&f.name)),
        );
        sink.err(&format!(
            "\"{}\" is described by the set but has no recovery data, so it cannot be repaired.",
            shown(&f.name)
        ));
        failed = true;
    }
    if failed {
        sink.line(Level::Terse, "Repair is required.");
        sink.line(Level::Terse, "Repair is not possible.");
    }
    failed
}

/// The members the extra-file scan proved are sitting under another
/// name: the reference's `renamedfilecount`, and the set the other three
/// census counters must not also count.
///
/// DISTINCT TARGETS, not donors and not scanned files, which is the one
/// thing about this count that has to be measured rather than assumed.
/// Measured against the reference 17 Sep 2026, three shapes that
/// separate the three candidate rules:
///
///   * two donors wholly matching ONE member (a payload copied to two
///     hash names): the reference says `1 file(s) have the wrong name.`
///     and calls the second donor `no data found.`, so it is per
///     TARGET, not per donor.
///   * one donor carrying TWO members' blocks (a joined set): the
///     reference counts NOTHING and leaves both members in
///     `2 file(s) are missing.`, which is why [`ExtraFileMatch::target`]
///     being `None` is excluded here rather than counted as one.
///   * a member damaged and THEN renamed (a partial match under a hash
///     name): the reference counts nothing and keeps it missing, which
///     is why the filter is `whole_file` and not "has a target".
///
/// Fixtures and the captured transcripts:
/// `research/SAB-PARFAST-METER-DROPIN-2026-09-17.md` addendum A.
fn wrong_name_targets(matches: &[par2repair::ExtraFileMatch]) -> std::collections::BTreeSet<&str> {
    matches
        .iter()
        .filter(|m| m.whole_file)
        .filter_map(|m| m.target.as_deref())
        .collect()
}

/// The per-file damage census.
///
/// DEFAULT level, not `-v`. The captured `sweep/B` row passes neither
/// `-q` nor `-v` and carries all five of these lines, and `verify-damaged`
/// passes `-q` and carries none of them, which fixes the rung exactly.
///
/// THE FOUR COUNTERS ARE MUTUALLY EXCLUSIVE, as the reference's are, and
/// that is what `matches` is for. A member the extra-file scan just
/// proved is lying under a hash name is `Target::Missing` in the survey,
/// because the survey ran BEFORE that scan and looked only at the
/// member's own name. The reference reclassifies it: it prints
/// `N file(s) have the wrong name.` and does NOT also print it as
/// missing. Adding our line without the subtraction would have given a
/// three-member set a census counting four files, which is a worse
/// answer than the silence it replaced - so the two halves land
/// together or not at all.
///
/// `matches` is empty on every route with no engine answer (`v`, and
/// the repair's own fallback), and an empty list prints exactly what
/// this printed before 18 Sep 2026. See the deferral comment in
/// `repair::announce` for where the answer comes from and why it is
/// late.
pub fn print_damage_detail(
    survey: &Survey,
    matches: &[par2repair::ExtraFileMatch],
    sink: &mut Sink,
) {
    if !sink.shows(Level::Normal) {
        return;
    }
    let renamed = wrong_name_targets(matches);
    let count = |pred: fn(&Target) -> bool| {
        survey
            .targets
            .iter()
            .filter(|(name, t)| pred(t) && !renamed.contains(name.as_str()))
            .count()
    };
    let damaged = count(|t| matches!(t, Target::Damaged { .. }));
    let ok = count(|t| matches!(t, Target::Found));
    let missing = count(|t| matches!(t, Target::Missing));
    if !renamed.is_empty() {
        sink.line(
            Level::Normal,
            &format!("{} file(s) have the wrong name.", renamed.len()),
        );
    }
    // MISSING BEFORE DAMAGED, which is the reference's order and was
    // not ours until 18 Sep 2026. It is only visible on a set carrying
    // BOTH, and no captured conformance row does: measured that day on
    // a four-member set (one renamed, one missing, one damaged, one ok)
    // the reference prints wrong-name, missing, damaged, ok and we
    // printed the middle pair the other way round. Same block, same
    // claim, zero rows moved.
    if missing > 0 {
        sink.line(Level::Normal, &format!("{missing} file(s) are missing."));
    }
    if damaged > 0 {
        sink.line(
            Level::Normal,
            &format!("{damaged} file(s) exist but are damaged."),
        );
    }
    if ok > 0 {
        sink.line(Level::Normal, &format!("{ok} file(s) are ok."));
    }
    sink.line(
        Level::Normal,
        &format!(
            "You have {} out of {} data blocks available.",
            survey.available_blocks, survey.total_blocks
        ),
    );
    // Only when there are any, as the reference prints it (M33).
    if survey.recovery_blocks > 0 {
        sink.line(
            Level::Normal,
            &format!(
                "You have {} recovery blocks available.",
                survey.recovery_blocks
            ),
        );
    }
}

/// Files in the data directory that are not this set's own recovery
/// files and are not sitting at a FileDesc name - the engine's adoption
/// candidates, and what "Scanning extra files:" is a header for.
///
/// This is a NAME walk only. It answers "is there anything here the
/// engine could adopt", which is all its two callers need: whether to
/// let the engine decide, and what to print. Deciding whether a
/// candidate actually MATCHES is the engine's `adopt_blocks`, by
/// checksum, and duplicating that here would be a second answer to the
/// same question over the same bytes.
///
/// AND IT IS NOT THE ROLLING SCAN, which a reader has mistaken it for
/// once already: a member sitting AT its FileDesc name is claimed here
/// and so never a candidate, however far its bytes have been shifted
/// inside it. That question - "is this member's block anywhere in this
/// file" - belongs to [`survey`] and is answered by
/// `nzbkit::par2repair::scan_members_for_blocks`. Reading this walk as
/// the whole of parfast's misplaced-block story is what left G4 open
/// (`research/CLI-SUBSTITUTION-2026-09-03.md`).
///
/// AND IT IS THE WHOLE CANDIDATE SET, WHATEVER ARGV LISTED. par2cmdline
/// scans exactly the extra files it was handed; this walk reads the
/// data directory, and nothing on the command line narrows it. The
/// trailing `[files]` arguments are not consulted here at all: the
/// repair route forwards them to the engine, where they are APPENDED to
/// the engine's own walk of the same directory as further donors
/// (`adoption_candidates` in `par2repair/adopt.rs`), so an argv list can
/// ADD a candidate from outside the directory and can never REMOVE one
/// from inside it. That asymmetry is a deliberate drop-in divergence,
/// and SABnzbd is what makes it load-bearing: on a job with two or more
/// par2 sets it narrows its trailing wildcard to `<dir>/<setname>*` and
/// runs the binary with no shell, so the binary decides what the
/// argument means. par2cmdline-turbo 1.4.0 takes it at its word, the
/// narrowed pattern excludes an obfuscated member of its own set along
/// with every other set's files, and the job FAILS for want of blocks
/// the directory was holding. parfast completes the identical command
/// line, because the members are candidates whatever the pattern says
/// (six real SABnzbd 5.1.2 arms, `research/SAB-MULTISET-WILDCARD-2026-09-20.md`
/// sections 3 and 5).
///
/// THE COST IS TWO REGIMES, NOT ONE SIZE, and this sentence used to say
/// "real and small" over both of them. Measured 20 Sep 2026,
/// `research/PARFAST-WHOLE-DIR-EXTRA-SCAN-COST-2026-09-20.md`:
///
/// * On the shape this divergence EXISTS for - a complete member under
///   an obfuscated name - it is free. The engine's whole-file fast path
///   rejects a neighbouring set's member on a `u64` length compare
///   against metadata the walk already had, so an 8 GiB neighbouring set
///   costs -0.02 G instructions against a 12.72 G repair, inside the
///   instrument's noise. Eight neighbours at exactly our member length
///   cost +0.46 G, which is eight 16 KiB head hashes and nothing more.
/// * On a donor the ROLLING scan has to find - shifted, split, embedded
///   - the neighbour's bytes really are read, at 39.3 G instructions per
///   neighbour GiB. That is bounded only when our own donors sort EARLY:
///   at 8 and 16 GiB of neighbour the early-ordered cost saturates at
///   about +193 G (the adoption fan-out is capped at 8), and the
///   late-ordered cost is linear and unbounded, extrapolating to
///   ~1,967 G on a 50 GiB neighbour. Which of the two a given job gets
///   is decided by the FIRST CHARACTER of the obfuscated filename,
///   because the candidate order is `sort()` over the path.
///
/// AND THE OPENING AND HASHING IS NOT THIS FUNCTION'S. This is a name
/// walk; it opens nothing. The bytes are read by the engine's
/// `adopt::adoption_candidates`, which does its OWN walk of the same
/// directory - recursive, where this one is flat - so narrowing this
/// walk would change what is PRINTED and not one byte of what is read.
///
/// A caller who narrows the list to keep parfast away from a
/// neighbouring set's bytes does not get what it asked for. That is not
/// a correctness risk, because adoption is by checksum in the engine's
/// `adopt_blocks` and a file that matches nothing contributes nothing.
/// DO NOT "FIX" IT BY HONOURING THE LIST:
/// that would re-open the SABnzbd failure above, and it is a drop-in
/// contract decision rather than a defect - see "A deliberate divergence
/// no row of this matrix reaches" in `tools/conformance/README.md`,
/// which is also why the oracle will never flag it.
pub fn extra_candidates(loaded: &Loaded, survey: &Survey) -> Vec<PathBuf> {
    // Compared by [`path_key`], never as raw paths: `par_files` holds
    // argv's spelling (`set.par2`) where this walk yields `dir/set.par2`,
    // and the non-recovery members are the set's too (sweep F02).
    let claimed: std::collections::HashSet<String> = survey
        .targets
        .iter()
        .map(|(name, _)| path_key(&loaded.data_path(name)))
        .chain(
            loaded
                .set
                .nonrecovery
                .iter()
                .map(|f| path_key(&loaded.data_path(&f.name))),
        )
        .collect();
    let par: std::collections::HashSet<String> =
        loaded.par_files.iter().map(|p| path_key(p)).collect();
    let Ok(rd) = std::fs::read_dir(&loaded.data_dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .filter(|p| {
            let key = path_key(p);
            !claimed.contains(&key) && !par.contains(&key)
        })
        // A `.par2` in the data directory belongs to some set, ours or a
        // neighbour's, and is never payload.
        .filter(|p| {
            !p.extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("par2"))
        })
        // The `<name>.1` copies a previous repair left are our own
        // backups, not somebody's stray payload.
        .filter(|p| {
            !p.file_name()
                .and_then(|s| s.to_str())
                .and_then(|n| n.rsplit_once('.'))
                .is_some_and(|(head, tail)| {
                    tail.len() == 1
                        && tail.bytes().all(|b| b.is_ascii_digit())
                        && claimed.contains(&path_key(&loaded.data_path(head)))
                })
        })
        .collect();
    out.sort();
    out
}

/// The reference's result line for one adopted extra file, in its own
/// three shapes.
///
/// PHRASING IS THE CONTRACT, not a style choice. SABnzbd matches these
/// with two regexes it compiled against par2cmdline's exact wording
/// (`newsunpack.py:84-85`), and the `File:` prefix is load-bearing: its
/// `PAR2_TARGET_RE` takes `File` or `Target`, but both rename regexes
/// take only `File`, which is what separates "an extra file turned out
/// to be this member" from "this member is damaged". Captured from
/// par2cmdline v1.3.0 on 17 Sep 2026, and its source prints them at
/// `noiselevel > nlSilent` - one level BELOW the section header, so
/// `-q` silences the header and keeps these, which is why they are
/// [`Level::Terse`].
fn extra_match_line(m: &par2repair::ExtraFileMatch) -> String {
    let donor = shown(&m.donor);
    let target = m.target.as_deref().map(shown);
    match (&target, m.whole_file) {
        (Some(t), true) => format!("File: \"{donor}\" - is a match for \"{t}\"."),
        (Some(t), false) => format!(
            "File: \"{donor}\" - found {} of {} data blocks from \"{t}\".",
            m.blocks, m.target_blocks
        ),
        // One donor feeding several members. The reference names no
        // target here and neither do we - there is no single name to
        // rename to, which is exactly why SAB's two regexes miss it.
        (None, _) => format!(
            "File: \"{donor}\" - found {} data blocks from several target files.",
            m.blocks
        ),
    }
}

/// The extra-file scan announcement, which the reference prints only
/// when something is actually wrong - `verify-intact-verbose` runs at
/// the same level and has no such line.
///
/// It used to print this header over a walk of NOTHING. The header is
/// the reference's, and on the reference it is what an actual scan of
/// the working directory prints under - the scan that lets a payload
/// under a hash name be adopted. Printing the header while scanning
/// nothing made the drop-in claim something it did not do; the files
/// are now named under it.
///
/// `matches` is the ENGINE's answer to "which of these files fed which
/// member", and it is empty on every caller that has not got one yet:
/// the `v` command never repairs, and the repair's own fallback route
/// runs the engine without an observer. An empty list prints exactly
/// what this printed before 17 Sep 2026 - the header and the candidate
/// names - so a route with no answer degrades to the old silence rather
/// than to a wrong claim. Where the answer comes from, and why it
/// cannot be worked out here, is at
/// [`par2repair::ExtraFileMatch`].
pub fn print_extra_scan(
    loaded: &Loaded,
    survey: &Survey,
    matches: &[par2repair::ExtraFileMatch],
    sink: &mut Sink,
) {
    if !survey.damaged() {
        return;
    }
    // The header is `noiselevel > nlQuiet` on the reference and the
    // result lines are `> nlSilent`, so at `-q` the lines print under no
    // header at all. That is the reference's own shape, and a caller
    // that reads the lines (SABnzbd does not pass `-q`) sees the same
    // thing from either binary.
    let header = sink.shows(Level::Normal);
    if !header && matches.is_empty() {
        // Nothing to say and no header to say it under: skip the
        // directory walk, which is what this did at `-q` before the
        // result lines existed.
        return;
    }
    if header {
        sink.line(Level::Normal, "Scanning extra files:");
        sink.line(Level::Normal, "");
    }
    let mut said: Vec<bool> = vec![false; matches.len()];
    for path in extra_candidates(loaded, survey) {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_string();
        if header {
            sink.line(Level::Normal, &format!("Opening: \"{}\"", shown(&name)));
        }
        // The engine names a candidate relative to the repair directory
        // and this walk is flat, so the two agree on every shape this
        // walk can produce; a donor it cannot pair with a candidate is
        // printed after the loop rather than dropped.
        let rel = display_name(&loaded.data_dir, &path);
        for (i, m) in matches.iter().enumerate() {
            if !said[i] && (m.donor == rel || m.donor == name) {
                said[i] = true;
                sink.line(Level::Terse, &extra_match_line(m));
            }
        }
    }
    for (i, m) in matches.iter().enumerate() {
        if !said[i] {
            sink.line(Level::Terse, &extra_match_line(m));
        }
    }
    if header {
        sink.line(Level::Normal, "");
    }
}

/// The excess/needed pair, `-v` only, printed between "Repair is
/// required." and "Repair is possible.".
/// The lines under "Repair is possible.", by the reference's rule
/// (`Par2Repairer::CheckVerificationResults`, measured against 1.3.0 and
/// Turbo 1.5.0 on 18 Nov 2026): the excess only when there IS one, and
/// "N recovery blocks will be used" only when N > 0, else "None of the
/// recovery blocks will be used for the repair." when there are any.
/// parfast printed "You have an excess of 0 recovery blocks." and
/// "0 recovery blocks will be used" over sets the reference describes
/// without them (Mythos sweep M33). `v` and `r` both print through this.
pub fn print_repairable_detail(survey: &Survey, sink: &mut Sink) {
    if !sink.shows(Level::Normal) {
        return;
    }
    let owed = survey.owed();
    if survey.recovery_blocks > owed {
        sink.line(
            Level::Normal,
            &format!(
                "You have an excess of {} recovery blocks.",
                survey.recovery_blocks - owed
            ),
        );
    }
    if owed > 0 {
        sink.line(
            Level::Normal,
            &format!("{owed} recovery blocks will be used to repair."),
        );
    } else if survey.recovery_blocks > 0 {
        sink.line(
            Level::Normal,
            "None of the recovery blocks will be used for the repair.",
        );
    }
}

/// `-p`: remove the backup files a repair left and then the par files
/// themselves. Only ever called on a clean or repaired set.
///
/// `created` is the provenance list: the backup copies THIS run made
/// (`repair::back_up_damaged`), and nothing else. It used to be derived
/// instead - synthesise `<member>.1` through `<member>.9` for every
/// member of the set, keep whatever `exists()`, delete it - and a name
/// is not provenance. A set that legitimately protects both `payload.bin`
/// and `payload.bin.1` had its SECOND MEMBER deleted by `parfast r -p`
/// on a CLEAN set, the recovery volumes went in the same run, and every
/// step exited 0: unrecoverable data loss with no diagnostic. Any
/// pre-existing numbered file went the same way, member or not.
///
/// This is also what the reference does. par2cmdline's `-p` removes its
/// own `backuplist`, populated as it renames each damaged original
/// aside; it never walks the directory for things that look like
/// backups. So a second `-p` run over an already-repaired set leaves the
/// earlier `.1` alone on both, and the captured `repair-purge` row -
/// whose `rand.bin.1` this run made - is unchanged.
///
/// The protected-member screen below is belt to that braces. Provenance
/// alone would do it, but a delete list is the one place in this crate
/// where being wrong costs the payload, so a path that is a member's is
/// refused however it got here.
pub fn purge(loaded: &Loaded, created: &[PathBuf], sink: &mut Sink) {
    sink.line(Level::Terse, "");
    purge_backups(loaded, created, sink);
    sink.line(Level::Terse, "Purge par files.");
    // The same belt on the par half (Gemini 4 sweep PF-03): a `.par2`
    // that is itself one of the set's protected members is data, not a
    // recovery file; and one that also carries ANOTHER set's packets
    // (the loaders admit a mixed file by membership, see `load_with`) is
    // that set's recovery data too, which this run has no say over.
    let protected = loaded.protected_keys();
    let want = loaded.set.recovery_set_id;
    // ONLY THE SET'S OWN-NAMED FILES: the named set's stem, in its own
    // directory. A `.par2` the user named beside it under another name is
    // loaded for its packets (see `named_volumes`) and kept, as par2cmdline
    // 1.3.0 and Turbo 1.5.0 keep it - both purge `set*` and leave
    // `other.par2` (Mythos sweep review of M26).
    // Case-folded, as `siblings` folds it (sweep A12): `parfast r -p
    // movie.par2` beside `Movie.vol00+01.par2` loaded that volume and
    // then kept it, because the byte-equal stem test said it was another
    // set's (19 Nov 2026 sweeps, N-PAR-01 / F21).
    let stem = loaded.par_files.first().map(|p| set_stem(p).to_lowercase());
    for path in &loaded.par_files {
        let name = display_name(&loaded.dir, path);
        if protected.contains(&path_key(path)) {
            continue;
        }
        // Every loaded file is in the set's directory (`named_volumes`
        // admits no other), so the stem is the whole test.
        if stem.as_deref() != Some(set_stem(path).to_lowercase().as_str()) {
            continue;
        }
        if carries_another_set(path, want) {
            sink.line(
                Level::Terse,
                &format!("Keep \"{name}\": it also holds another recovery set."),
            );
            continue;
        }
        if path.exists() && std::fs::remove_file(path).is_ok() {
            sink.line(Level::Terse, &format!("Remove \"{}\".", shown(&name)));
        }
    }
}

/// Whether the `.par2` at `path` holds any packet of a set other than
/// `want`. Read the cheap way first - the seeking walk reads headers and
/// the critical packets, never the parity - and whole only when that
/// walk cannot frame the file. A file that cannot be read at all is
/// kept: not knowing is not a licence to delete.
fn carries_another_set(path: &Path, want: [u8; 16]) -> bool {
    let Ok(f) = std::fs::File::open(path) else {
        return !matches!(path.try_exists(), Ok(false));
    };
    let Ok(len) = f.metadata().map(|m| m.len()) else {
        return true;
    };
    if let Some(frame) = par2::sparse_frame(&f, len) {
        return frame.recovery.iter().any(|r| r.set_id != want)
            || par2::packet_census(&frame.bytes)
                .iter()
                .any(|p| p.set_id != want);
    }
    match std::fs::read(path) {
        Ok(bytes) => par2::packet_census(&bytes).iter().any(|p| p.set_id != want),
        Err(_) => true,
    }
}

/// The backup half of [`purge`] on its own, under the same provenance
/// and protected-member rules: what a host that keeps the recovery files
/// but not the damaged copies asks for (`cli::BackupPolicy::Remove`).
/// Prints nothing when there is nothing to remove.
pub fn purge_backups(loaded: &Loaded, created: &[PathBuf], sink: &mut Sink) {
    // The backup half is announced ONLY when there is a backup to
    // remove: the captured `sweep/p` row purges an intact set and prints
    // `Purge par files.` with no backup header above it, while
    // `repair-purge` has a `rand.bin.1` and prints both.
    let protected = loaded.protected_keys();
    let mut seen = std::collections::HashSet::new();
    let backups: Vec<(String, PathBuf)> = created
        .iter()
        .filter(|p| !protected.contains(&path_key(p)))
        .filter(|p| seen.insert(path_key(p)))
        .filter(|p| p.exists())
        .map(|p| (display_name(&loaded.data_dir, p), p.clone()))
        .collect();
    if !backups.is_empty() {
        sink.line(Level::Terse, "Purge backup files.");
        for (name, path) in &backups {
            if std::fs::remove_file(path).is_ok() {
                sink.line(Level::Terse, &format!("Remove \"{}\".", shown(name)));
            }
        }
        sink.line(Level::Terse, "");
    }
}

/// `v` / `verify`, and the first half of `r` / `repair`.
pub fn run(opts: &Options, sink: &mut Sink, repairing: bool) -> u8 {
    run_watched(opts, sink, repairing, &())
}

/// [`run`] with a [`SurveyWatch`] over the pass. A refusal comes back
/// as "repair possible" with nothing printed past the set summary: a
/// verify only reads, so the directory is as it was, and the caller
/// that refused (the binary's Ctrl-C, through `lib.rs`) says so.
pub fn run_watched(
    opts: &Options,
    sink: &mut Sink,
    _repairing: bool,
    watch: &dyn SurveyWatch,
) -> u8 {
    sink.set_level(opts.level);
    let mut loaded = match load_with(opts, sink, true) {
        Ok(l) => l,
        Err(code) => return code,
    };
    print_set_summary(&loaded, sink);
    let Some((mut survey, _bits)) = survey_watched(&loaded, opts, sink, watch) else {
        return crate::EXIT_REPAIR_POSSIBLE;
    };
    // The verdict on a damaged set reads the recovery count; a clean
    // one never does, and a quiet load deferred it - see `load`.
    if survey.damaged() {
        survey.recovery_blocks = ensure_recovery(&mut loaded);
    }
    print_targets(&survey, sink);
    let donors = whole_file_donors(&loaded, opts, &survey);
    let code = print_verdict_with(&loaded, &survey, &donors, sink);
    // A verify made no backups, so there is nothing but the par files
    // to purge. That is the reference's answer too: `-p` removes the
    // run's own backup list, and a run that repaired nothing has none.
    if opts.purge && code == crate::EXIT_SUCCESS {
        purge(&loaded, &[], sink);
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scratch directory under the system temp dir, canonicalized and
    /// fresh, for the path-identity tests below.
    fn key_scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("parfast-key-{tag}.{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::canonicalize(&dir).unwrap()
    }

    fn member(name: &str) -> nzbkit::par2::Par2File {
        nzbkit::par2::Par2File {
            file_id: [1; 16],
            name: name.to_string(),
            length: 4,
            md5: [0; 16],
            md5_16k: [0; 16],
            blocks: Vec::new(),
        }
    }

    fn loaded_over(data_dir: &Path, files: &[&str], par_files: Vec<PathBuf>) -> Loaded {
        Loaded {
            set: nzbkit::par2::Par2Set {
                recovery_set_id: [7; 16],
                block_size: 4096,
                files: files.iter().map(|n| member(n)).collect(),
                undescribed: Vec::new(),
                nonrecovery: Vec::new(),
                recovery_blocks_seen: 0,
                comment: None,
            },
            dir: data_dir.to_path_buf(),
            data_dir: data_dir.to_path_buf(),
            par_files,
            deferred: Vec::new(),
            recovery_validated: Some(0),
        }
    }

    /// N-PAR-01 / F02: argv's `set.par2`, a sibling walk's
    /// `./set.par2` and `-B "$PWD"`'s absolute spelling are one file and
    /// must be one key, present or not.
    #[test]
    fn path_key_is_one_key_per_file_however_it_is_spelt() {
        let cwd = std::env::current_dir().unwrap();
        for leaf in ["parfast-no-such-file.bin", "Cargo.toml"] {
            let bare = path_key(Path::new(leaf));
            assert_eq!(bare, path_key(&Path::new(".").join(leaf)), "{leaf}");
            assert_eq!(bare, path_key(&cwd.join(leaf)), "{leaf}");
            assert_eq!(
                bare,
                path_key(&cwd.join("x").join("..").join(leaf)),
                "{leaf}"
            );
        }
        // Case-folded, as it always was.
        assert_eq!(path_key(Path::new("A.BIN")), path_key(Path::new("a.bin")));
    }

    /// The fix trap the Carbon verifier named: a MISSING member under a
    /// symlinked ancestor (`/tmp` -> `/private/tmp`) must key the same as
    /// the canonical spelling, or every missing-member guard misses.
    #[cfg(unix)]
    #[test]
    fn path_key_resolves_a_symlinked_ancestor_for_a_missing_leaf() {
        let dir = key_scratch("alias");
        let real = dir.join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("present.bin"), b"x").unwrap();
        let alias = dir.join("alias");
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        for leaf in ["present.bin", "missing.bin"] {
            assert_eq!(
                path_key(&alias.join(leaf)),
                path_key(&real.join(leaf)),
                "{leaf}"
            );
        }
        // A missing DIRECTORY on the way is appended lexically too.
        assert_eq!(
            path_key(&alias.join("sub").join("deep.bin")),
            path_key(&real.join("sub").join("deep.bin"))
        );
        // The leaf itself is not resolved: a symlink member is its own key.
        std::os::unix::fs::symlink(real.join("present.bin"), real.join("link.bin")).unwrap();
        assert_ne!(
            path_key(&real.join("link.bin")),
            path_key(&real.join("present.bin"))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// N-PAR-01 / F02 end to end in `purge`: the set protects a `.par2`
    /// named like its own volume, the loaders list it under one spelling
    /// and `data_dir` is another. It must survive; the real index goes.
    #[cfg(unix)]
    #[test]
    fn purge_keeps_a_protected_par2_member_spelt_another_way() {
        let dir = key_scratch("purge-spelling");
        let alias = dir.join("alias");
        let real = dir.join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        std::fs::write(real.join("set.par2"), b"junk").unwrap();
        std::fs::write(real.join("set.vol00+01.par2"), b"data").unwrap();
        let loaded = loaded_over(
            &real,
            &["set.vol00+01.par2"],
            vec![alias.join("set.par2"), alias.join("set.vol00+01.par2")],
        );
        let mut sink = crate::out::Sink::buffered();
        purge(&loaded, &[], &mut sink);
        let (out, _) = sink.take();
        assert!(
            real.join("set.vol00+01.par2").exists(),
            "protected member deleted:\n{out}"
        );
        assert!(
            !real.join("set.par2").exists(),
            "the index still goes:\n{out}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F21 / N-PAR-01 scenario 4: the set named in one case, its volumes
    /// on disk in another. Every volume the load listed is purged.
    #[test]
    fn purge_folds_the_stem_as_siblings_does() {
        let dir = key_scratch("purge-stem-case");
        std::fs::write(dir.join("movie.par2"), b"junk").unwrap();
        std::fs::write(dir.join("Movie.vol0+3.par2"), b"junk").unwrap();
        let loaded = loaded_over(
            &dir,
            &["a.bin"],
            vec![dir.join("movie.par2"), dir.join("Movie.vol0+3.par2")],
        );
        let mut sink = crate::out::Sink::buffered();
        purge(&loaded, &[], &mut sink);
        let (out, _) = sink.take();
        assert!(
            !dir.join("Movie.vol0+3.par2").exists(),
            "volume stranded:\n{out}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F02 part 2: a non-recovery member is protected and is never an
    /// extra candidate, so `-O` cannot rename it away.
    #[test]
    fn a_nonrecovery_member_is_protected_and_never_a_candidate() {
        let dir = key_scratch("nonrecovery");
        std::fs::write(dir.join("b.bin"), b"same").unwrap();
        std::fs::write(dir.join("stray.bin"), b"else").unwrap();
        let mut loaded = loaded_over(&dir, &["a.bin"], Vec::new());
        loaded.set.nonrecovery.push(member("b.bin"));
        assert!(
            loaded
                .protected_keys()
                .contains(&path_key(&dir.join("b.bin")))
        );
        let survey = Survey {
            targets: vec![("a.bin".to_string(), Target::Missing)],
            total_blocks: 1,
            available_blocks: 0,
            recovery_blocks: 0,
        };
        let cands = extra_candidates(&loaded, &survey);
        assert_eq!(cands, vec![dir.join("stray.bin")]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Sweep 20 Nov 2026 `par2-1`: an ORPHAN descriptor (a FileDesc the
    /// Main packet lists in neither half) whose file is absent must not
    /// fail the verdict, while a DECLARED verify-only member in the same
    /// state still does (M30). The set id is the MD5 of the Main body, as
    /// the spec writes it, which is what lets the two be told apart.
    #[test]
    fn an_absent_orphan_descriptor_is_not_a_verdict() {
        use nzbkit::md5fast::{Digest, Md5};
        let dir = key_scratch("orphan-verdict");
        let mut loaded = loaded_over(&dir, &["a.bin"], Vec::new());
        let mut declared = member("d.nfo");
        declared.file_id = [2; 16];
        let mut orphan = member("o.nfo");
        orphan.file_id = [3; 16];
        let (bs, rec) = (loaded.set.block_size, loaded.set.files[0].file_id);
        let main_body = |non: &[[u8; 16]]| {
            let mut b = bs.to_le_bytes().to_vec();
            b.extend_from_slice(&1u32.to_le_bytes());
            b.extend_from_slice(&rec);
            for id in non {
                b.extend_from_slice(id);
            }
            b
        };
        // Main declares no verify-only member; o.nfo is an orphan.
        let id: [u8; 16] = Md5::digest(main_body(&[])).into();
        loaded.set.recovery_set_id = id;
        loaded.set.nonrecovery = vec![orphan.clone()];
        let mut sink = crate::out::Sink::buffered();
        assert!(
            !refuse_nonrecovery(&loaded, &mut sink, false),
            "an orphan nobody listed failed the set:\n{:?}",
            sink.take()
        );
        // Control: the same absent file DECLARED by Main still refuses.
        let id: [u8; 16] = Md5::digest(main_body(&[declared.file_id])).into();
        loaded.set.recovery_set_id = id;
        loaded.set.nonrecovery = vec![declared, orphan];
        let mut sink = crate::out::Sink::buffered();
        assert!(refuse_nonrecovery(&loaded, &mut sink, false));
        let (out, _) = sink.take();
        assert!(out.contains("\"d.nfo\" - missing"), "{out}");
        assert!(!out.contains("o.nfo"), "{out}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Sweep 20 Nov 2026 `par2-4`: `File.bin` and `file.bin` in one set
    /// are one file on a case-insensitive volume, and the engine diverts
    /// the second to `.dup-`. Its per-name survey is then about a path
    /// that is not the member's, so [`survey_from_engine`] must refuse to
    /// stand in for the CLI's own look at the bytes. Distinct names that
    /// do not collide still match as before (the control).
    #[test]
    fn case_colliding_members_are_never_matched_to_the_engine_by_name() {
        let dir = key_scratch("case-collide");
        let ms = |names: &[&str]| -> Vec<nzbkit::par2repair::MemberSurvey> {
            names
                .iter()
                .map(|n| nzbkit::par2repair::MemberSurvey {
                    name: n.to_string(),
                    exists: false,
                    intact: false,
                    blocks_present: 0,
                    blocks_total: 1,
                })
                .collect()
        };
        let loaded = loaded_over(&dir, &["File.bin", "file.bin"], Vec::new());
        let got = loaded.colliding_members();
        assert!(
            got.contains("File.bin") && got.contains("file.bin"),
            "{got:?}"
        );
        let mut sink = crate::out::Sink::buffered();
        assert!(
            survey_from_engine(&loaded, &ms(&["File.bin", "file.bin"]), &mut sink).is_none(),
            "a case-colliding pair was matched to the engine by name"
        );
        let control = loaded_over(&dir, &["a.bin", "b.bin"], Vec::new());
        assert!(control.colliding_members().is_empty());
        let mut sink = crate::out::Sink::buffered();
        assert!(survey_from_engine(&control, &ms(&["a.bin", "b.bin"]), &mut sink).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn a_match(donor: &str, target: Option<&str>) -> par2repair::ExtraFileMatch {
        par2repair::ExtraFileMatch {
            donor: donor.to_string(),
            target: target.map(str::to_string),
            blocks: 0,
            target_blocks: 0,
            whole_file: false,
        }
    }

    /// The three lines the reference prints under "Scanning extra
    /// files:", byte for byte. Captured from par2cmdline v1.3.0 on
    /// 17 Sep 2026 over a set with one whole misnamed member and one
    /// damaged misnamed member, and SABnzbd's two regexes were written
    /// against exactly these strings - so a spelling change here is a
    /// silent loss of every rename on every obfuscated post, which is
    /// the defect this test stands against.
    #[test]
    fn the_extra_file_lines_are_the_references_own_spelling() {
        let whole = par2repair::ExtraFileMatch {
            whole_file: true,
            blocks: 10,
            target_blocks: 10,
            ..a_match("9f8a7b6c5d4e3f2a1b0c", Some("alpha.bin"))
        };
        assert_eq!(
            extra_match_line(&whole),
            "File: \"9f8a7b6c5d4e3f2a1b0c\" - is a match for \"alpha.bin\"."
        );
        let partial = par2repair::ExtraFileMatch {
            blocks: 9,
            target_blocks: 10,
            ..a_match("deadbeefcafe1234", Some("beta.bin"))
        };
        assert_eq!(
            extra_match_line(&partial),
            "File: \"deadbeefcafe1234\" - found 9 of 10 data blocks from \"beta.bin\"."
        );
        let several = par2repair::ExtraFileMatch {
            blocks: 4,
            ..a_match("joined.001", None)
        };
        assert_eq!(
            extra_match_line(&several),
            "File: \"joined.001\" - found 4 data blocks from several target files."
        );
    }

    fn whole(donor: &str, target: &str) -> par2repair::ExtraFileMatch {
        par2repair::ExtraFileMatch {
            whole_file: true,
            blocks: 10,
            target_blocks: 10,
            ..a_match(donor, Some(target))
        }
    }

    fn census(targets: Vec<(&str, Target)>, matches: &[par2repair::ExtraFileMatch]) -> Vec<String> {
        let survey = Survey {
            targets: targets
                .into_iter()
                .map(|(n, t)| (n.to_string(), t))
                .collect(),
            total_blocks: 100,
            available_blocks: 50,
            recovery_blocks: 5,
        };
        let mut sink = crate::out::Sink::buffered();
        print_damage_detail(&survey, matches, &mut sink);
        sink.take()
            .0
            .lines()
            .filter(|l| l.contains("file(s)"))
            .map(str::to_string)
            .collect()
    }

    /// The whole damage census against the reference, on the four-way
    /// shape that separates every counter: one member renamed to a hash,
    /// one gone, one damaged at its own name, one clean.
    ///
    /// Captured from par2cmdline v1.3.0 on 18 Sep 2026 (`par2cmdline130
    /// r set.par2 *` over that set), which prints these four lines in
    /// THIS order. Two things fail without the production change: the
    /// wrong-name line is absent, and the renamed member is counted a
    /// second time as missing - a three-line census over a four-member
    /// set that adds up to five.
    #[test]
    fn the_census_is_the_references_four_counters_in_its_order() {
        assert_eq!(
            census(
                vec![
                    ("w.bin", Target::Missing),
                    ("m.bin", Target::Missing),
                    (
                        "d.bin",
                        Target::Damaged {
                            have: 24,
                            total: 25
                        }
                    ),
                    ("o.bin", Target::Found),
                ],
                &[whole("0123456789abcdef", "w.bin")],
            ),
            [
                "1 file(s) have the wrong name.",
                "1 file(s) are missing.",
                "1 file(s) exist but are damaged.",
                "1 file(s) are ok.",
            ]
        );
    }

    /// DISTINCT TARGETS, which is the whole content of the count and the
    /// one part of it that cannot be guessed from the struct.
    ///
    /// Three shapes, all measured against the reference on 18 Sep 2026:
    /// two donors carrying ONE member's bytes is `1`, not 2, and the
    /// reference calls the loser `no data found.`; a donor feeding
    /// SEVERAL members is not counted at all and its members stay
    /// missing; and a PARTIAL match under a hash name is not a rename
    /// either. Counting donors passes the first assertion here and
    /// fails the second one it is paired with.
    #[test]
    fn the_wrong_name_count_is_targets_and_not_donors() {
        let two_donors_one_member = vec![("s.bin", Target::Missing), ("t.bin", Target::Found)];
        assert_eq!(
            census(
                two_donors_one_member,
                &[whole("copy1aaaa", "s.bin"), whole("copy2bbbb", "s.bin")],
            ),
            ["1 file(s) have the wrong name.", "1 file(s) are ok."]
        );
        // A joined donor: no single target, so the reference counts
        // nothing and both members stay missing.
        assert_eq!(
            census(
                vec![
                    ("p.bin", Target::Missing),
                    ("q.bin", Target::Missing),
                    ("r.bin", Target::Found),
                ],
                &[par2repair::ExtraFileMatch {
                    blocks: 65,
                    ..a_match("joined.dat", None)
                }],
            ),
            ["2 file(s) are missing.", "1 file(s) are ok."]
        );
        // Damaged and THEN renamed: a partial match, and the reference
        // leaves it missing rather than calling it a wrong name.
        assert_eq!(
            census(
                vec![("u.bin", Target::Missing), ("v.bin", Target::Found)],
                &[par2repair::ExtraFileMatch {
                    blocks: 49,
                    target_blocks: 50,
                    ..a_match("deadbeefcafe0001", Some("u.bin"))
                }],
            ),
            ["1 file(s) are missing.", "1 file(s) are ok."]
        );
    }

    /// No engine answer prints what this printed before the wrong-name
    /// line existed. `v` never repairs and the repair's own fallback
    /// route runs the engine without an observer, so both hand an empty
    /// list here, and a route with no answer must degrade to the old
    /// census rather than to a wrong claim.
    #[test]
    fn an_empty_match_list_is_the_old_census() {
        assert_eq!(
            census(
                vec![
                    ("w.bin", Target::Missing),
                    ("d.bin", Target::Damaged { have: 1, total: 2 }),
                ],
                &[],
            ),
            ["1 file(s) are missing.", "1 file(s) exist but are damaged.",]
        );
    }

    /// The prefix is `File:` and never `Target:`. SAB's
    /// `PAR2_TARGET_RE` takes either, but both rename regexes take only
    /// `File`, and that is what separates "an extra file turned out to
    /// be this member" from "this member is damaged" - a `Target:`
    /// spelling here would read as a verify row and rename nothing.
    #[test]
    fn every_extra_file_line_is_a_file_line() {
        for m in [
            par2repair::ExtraFileMatch {
                whole_file: true,
                ..a_match("x", Some("y"))
            },
            a_match("x", Some("y")),
            a_match("x", None),
        ] {
            assert!(
                extra_match_line(&m).starts_with("File: \""),
                "{}",
                extra_match_line(&m)
            );
        }
    }

    /// The stem a set's volumes share. The old rule cut at the FIRST
    /// `.`, which made every dotted release name a prefix of its
    /// neighbours - `Show.Name.S01E01.par2` stemmed to `Show`, globbed
    /// `Show.Name.S01E02.par2` too, and the two Main packets made
    /// `Par2Set::parse` refuse a set that was perfectly repairable.
    #[test]
    fn the_set_stem_strips_par2_and_one_volume_component_and_stops() {
        let stem = |s: &str| set_stem(Path::new(s));
        // The volume component is the one thing that must still come
        // off, so a volume named on the command line finds its index.
        assert_eq!(stem("set.par2"), "set");
        assert_eq!(stem("set.vol00+1.par2"), "set");
        assert_eq!(stem("set.vol123+456.par2"), "set");
        assert_eq!(stem("set.vol07-6.par2"), "set");
        // A dotted release name keeps every one of its dots.
        assert_eq!(stem("Show.Name.S01E01.par2"), "Show.Name.S01E01");
        assert_eq!(stem("Show.Name.S01E01.vol00+1.par2"), "Show.Name.S01E01");
        // And so the neighbouring episode is no longer under the stem.
        assert!(!"Show.Name.S01E02.par2".starts_with(&stem("Show.Name.S01E01.par2")));
        // Case-insensitive on the extension, as the glob is.
        assert_eq!(stem("set.PAR2"), "set");
    }

    /// Only a trailing `volNNN+NNN` is a volume component. A name that
    /// merely contains the letters is not one.
    #[test]
    fn a_name_that_merely_looks_volume_shaped_is_not_stripped() {
        let stem = |s: &str| set_stem(Path::new(s));
        assert_eq!(stem("movie.vol2of3.par2"), "movie.vol2of3");
        assert_eq!(stem("movie.volume.par2"), "movie.volume");
        assert_eq!(stem("movie.vol+.par2"), "movie.vol+");
        assert_eq!(stem("movie.vol00+.par2"), "movie.vol00+");
        assert_eq!(stem("movie.vol+01.par2"), "movie.vol+01");
        // Only the LAST component, so an inner one survives.
        assert_eq!(stem("a.vol00+1.b.par2"), "a.vol00+1.b");
        assert!(is_volume_component("vol00+1"));
        assert!(!is_volume_component("vol"));
        assert!(!is_volume_component("volaa+bb"));
    }

    /// A FileDesc name is untrusted wire data, and parfast writes AND
    /// deletes through the path it resolves to (`repair::back_up_damaged`
    /// copies, [`purge`] unlinks). A bare `join` keeps `..` and drops the
    /// base entirely on an absolute name, so both escaped `data_dir`.
    /// Held under the policy `data_path` actually uses, since the literal
    /// join of 18 Nov 2026 (M01) is the one that could have reopened it.
    #[test]
    fn a_hostile_filedesc_name_cannot_escape_the_data_directory() {
        let root = PathBuf::from("/work");
        let at = |n: &str| nzbkit::disk::member_path(&root, n, nzbkit::disk::NamePolicy::Declared);
        for hostile in [
            "/etc/passwd",
            "../../../etc/passwd",
            "..",
            "sub/../../escape",
            "C:\\evil",
            "\\\\server\\share\\x",
        ] {
            let p = at(hostile);
            assert!(
                p.starts_with(&root)
                    && p.components()
                        .all(|c| !matches!(c, std::path::Component::ParentDir)),
                "{hostile:?} resolved to {p:?}, outside the data directory"
            );
        }
        // The names the downloader's sanitizer used to rewrite now land
        // where they are, as the reference finds them (M01). Windows
        // keeps its own trailing-dot and device-name rules.
        let unix_only: &[&str] = if cfg!(windows) {
            &[]
        } else {
            &["notes.", "aux"]
        };
        for literal in [".env", "tree/.git/config"].iter().chain(unix_only) {
            assert_eq!(at(literal), root.join(literal), "{literal:?}");
        }
        assert_eq!(at("movie.mkv"), root.join("movie.mkv"));
    }

    /// Item 24 of the 30 Nov 2026 sweep, the count: a clean member's
    /// slice count is a wire figure, and counting it must not build it.
    /// `usize::MAX` slices is the figure a 64-bit length saturates to;
    /// building `vec![true; usize::MAX]` to count it panicked on capacity.
    #[test]
    fn a_clean_member_is_counted_without_building_its_slice_map() {
        let clean = Pass1Out {
            exists: true,
            intact: true,
            clean: true,
            present: None,
            resume: None,
            md5_unfinished: false,
        };
        assert_eq!(present_blocks(&clean, usize::MAX), usize::MAX);
    }

    /// Item 24, through the real survey: a member whose whole-file MD5
    /// matches, under a forged 4-byte slice size that makes it declare
    /// more slices than any PAR2 set can hold. The verify still reports
    /// it found with the declared count, and hands back no slice map
    /// sized from that count - before the ceiling it built one entry per
    /// declared slice, a quarter of the member's size in RAM.
    #[test]
    fn a_set_over_the_slice_ceiling_verifies_without_a_slice_sized_map() {
        use nzbkit::md5fast::{Digest, Md5};
        let dir = key_scratch("slice-ceiling");
        let slices = par2repair::MAX_INPUT_SLICES + 4_000;
        let bytes: Vec<u8> = (0..slices * 4).map(|i| (i * 31 + i / 7) as u8).collect();
        std::fs::write(dir.join("big.bin"), &bytes).unwrap();
        let mut loaded = loaded_over(&dir, &["big.bin"], Vec::new());
        loaded.set.block_size = 4;
        let f = &mut loaded.set.files[0];
        f.length = bytes.len() as u64;
        f.md5 = Md5::digest(&bytes).into();
        f.md5_16k = Md5::digest(&bytes[..16 * 1024]).into();

        let mut sink = crate::out::Sink::buffered();
        let (survey, bits) = survey_bits(&loaded, &Options::default(), &mut sink);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            matches!(survey.targets[..], [(_, Target::Found)]),
            "the member is whole and must read found"
        );
        assert_eq!(survey.total_blocks, slices);
        assert_eq!(survey.available_blocks, slices);
        assert!(
            bits.iter().all(|b| b.len() <= par2repair::MAX_INPUT_SLICES),
            "a slice map of {} entries was built from the declared count",
            bits.iter().map(Vec::len).max().unwrap_or(0)
        );
    }
}
