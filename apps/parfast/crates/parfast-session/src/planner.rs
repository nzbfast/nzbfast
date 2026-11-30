//! What a create WOULD do, before it does any of it.
//!
//! # Every number here comes from somebody else
//!
//! The Create pane shows a block size, a block count, the padding, the
//! efficiency, a recovery block count and a table of the files that
//! will be written. Not one of those is computed in this file. The
//! selection rules are `parfast::create`'s, measured against
//! par2cmdline and pinned by `tools/conformance/run.py`; the file names
//! and byte sizes are `nzbkit::par2gen::plan_files`', which builds the
//! critical block the creator would build and adds up the packets the
//! writer would write. This module's whole job is to turn one
//! [`crate::job::CreateSpec`] into the `parfast::cli::Options` those
//! two speak, and to turn the answers back into JSON.
//!
//! That is the point. The maintainer notes record what it costs when
//! two callers of one engine each
//! carry their own arithmetic: the numbers diverge, both look
//! plausible, and nothing in either tree says which is right. A preview
//! that disagreed with the create it previews would be that defect with
//! a progress bar on it.
//!
//! # The command line is generated, not described
//!
//! "Copy command" hands a human a `parfast c ...` line. It is built
//! from the same `Options` this module built the preview from and is
//! asserted to parse BACK into an equal `Options` through
//! `parfast::cli::parse` - so a line that would not do what the pane
//! shows cannot be shown.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::job::{BlockSpec, CreateSpec, PathMode, Pow2Limit, RecoverySpec, Source, VolumeSpec};

/// One file a create would write, as the preview table lists them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlannedFile {
    pub name: String,
    pub size: u64,
    /// Recovery slices in this file; 0 for the index.
    pub blocks: u64,
    /// Recovery payload as a percentage of the file's own size - how
    /// much of what a downloader fetches is parity rather than packet
    /// overhead.
    pub efficiency_pct: f64,
}

/// What `pf_plan_preview` answers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanPreview {
    pub block_size: u64,
    pub block_count: u64,
    /// Bytes of zero padding in the last block of each member: the
    /// slice grid is per FILE, so this is the sum of every member's own
    /// remainder and never one pooled figure.
    pub padding_bytes: u64,
    pub padding_pct: f64,
    /// Payload as a percentage of the padded grid.
    pub efficiency_pct: f64,
    pub recovery_blocks: u64,
    pub recovery_percent: f64,
    pub recovery_bytes: u64,
    /// Every byte the create writes, index and volumes together.
    pub total_bytes: u64,
    pub files: Vec<PlannedFile>,
    /// The `parfast c` line equivalent to this plan.
    pub command: String,
    /// Things worth saying before a human presses Create. Never a
    /// refusal - a preview that refuses is a pane that cannot be
    /// filled in from left to right.
    pub warnings: Vec<String>,
    /// The source bytes the grid is over. An ADDITION to section 4.5:
    /// the padding percentage is unreadable without it.
    pub source_bytes: u64,
    /// How many member files the set protects. An ADDITION, for the
    /// same reason.
    pub source_files: u64,
}

impl PlanPreview {
    /// Clamp every integer to what the hosts decode: a byte figure to
    /// `i64::MAX` (Swift's `Int64`, C#'s `long`), a count to `i32::MAX`,
    /// and a non-finite percentage to 0. `JobSnapshot::bound_for_wire`'s
    /// rule, applied by `pf_plan_preview` at the boundary so this crate's
    /// own tests still see the unclamped plan. A preview of a block size
    /// past the ceiling saturates at `u64::MAX`, which the Swift decoder
    /// refused outright and so lost the preview AND its warning
    /// (19 Nov 2026 sweeps N-APP-04).
    pub fn bound_for_wire(&mut self) {
        let big = |n: u64| n.min(i64::MAX as u64);
        let count = |n: u64| n.min(i32::MAX as u64);
        let finite = |x: f64| if x.is_finite() { x } else { 0.0 };
        self.block_size = big(self.block_size);
        self.block_count = count(self.block_count);
        self.padding_bytes = big(self.padding_bytes);
        self.padding_pct = finite(self.padding_pct);
        self.efficiency_pct = finite(self.efficiency_pct);
        self.recovery_blocks = count(self.recovery_blocks);
        self.recovery_percent = finite(self.recovery_percent);
        self.recovery_bytes = big(self.recovery_bytes);
        self.total_bytes = big(self.total_bytes);
        self.source_bytes = big(self.source_bytes);
        self.source_files = count(self.source_files);
        for f in &mut self.files {
            f.size = big(f.size);
            f.blocks = count(f.blocks);
            f.efficiency_pct = finite(f.efficiency_pct);
        }
    }
}

/// Why a plan could not be built at all. Each is a state a pane can be in
/// halfway through being filled - so the host shows the message and keeps
/// the pane open.
///
/// `missing_source`, `no_sources`, `unsupported_source`,
/// `unprotectable_name` (a NAMED source the set could never find again),
/// the two block refusals the create's own parser and `run` would make,
/// `bad_block_size` (a size that is not a positive multiple of 4) and
/// `block_count_below_files` (an explicit count below the member count),
/// and `bad_plan`: anything else the CLI's own parser refuses on the line
/// the run re-parses, in the parser's words (an `-f` past 32768, say),
/// found by running that parser over the line ([`options_for`]). What a
/// walk merely could not READ is NOT in here: that is [`LeftOut`], and it
/// is reported rather than refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanError {
    pub code: &'static str,
    pub message: String,
}

impl PlanError {
    fn new(code: &'static str, message: impl Into<String>) -> PlanError {
        PlanError {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for PlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// One member of the set: where it is, and what it is called inside the
/// packets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedMember {
    pub path: PathBuf,
    /// The FileDesc name - a basename, or a path relative to the base.
    pub name: String,
    pub length: u64,
    /// The user NAMED this file as a source, rather than a walk finding
    /// it. Decides what a name the set cannot hold costs: a named one is
    /// refused (the CLI refuses it at exit 3), a walked one is left out
    /// and counted ([`par2_members`]).
    pub named: bool,
}

/// Which files a source expansion leaves out. It is a PAR2 question and
/// not a general one, which is the whole reason this is a parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceRules {
    /// The desktop's PAR2 rule, decision D4 of the Mythos sweep (18 Nov
    /// 2026): a file the user NAMED is protected whatever it is called, a
    /// dot-file and a `.par2` included; a dot-entry (file OR folder) or a
    /// `.par2` that a WALK finds is left out, and COUNTED in [`LeftOut`],
    /// so the preview and the result both say so.
    ///
    /// NOT the reference's rule, whatever this used to say. Measured
    /// against par2cmdline 1.3.0 on 18 Nov 2026 (G-F3, G-N2): a `-R` walk
    /// takes dot-files and other sets' `.par2` files too. The desktop
    /// leaves them out because a dropped project folder is mostly version
    /// control and `.DS_Store` furniture, and a `.par2` beside the sources
    /// is usually some set's recovery data; it says so rather than dropping
    /// them quietly, which is what it used to do (and a walked dot-folder's
    /// file used to fail the whole create at exit 3, G-F1). A named file
    /// goes in.
    Par2,
    /// Everything the user pointed at. A CHECKSUM file is not a PAR2
    /// set and has no such rule: `md5sum` and `sha256sum` hash what they
    /// are given, dot-file or not, and a `.par2` is an ordinary file to
    /// take a digest of - protecting a folder of recovery volumes with a
    /// SHA-256 manifest is a thing people do.
    ///
    /// Sharing `Par2`'s rule was silently wrong in both directions: a
    /// checksum job over a folder holding a PAR2 set wrote a manifest
    /// with every `.par2` missing from it, and a dot-file named
    /// EXPLICITLY as a source was dropped with nothing said. The
    /// manifest still verified clean, because what is not in it is not
    /// checked - which is the worst shape a "verified" answer can have.
    All,
}

/// What an expansion could not take in, so the caller can SAY so.
///
/// The doc on [`expand_sources`] is the whole reason this type exists:
/// a named source that is not there is an error, because a job that
/// quietly protects four of five named files is the worst outcome
/// available - and until 17 Sep 2026 a whole SUBTREE that could not be
/// enumerated took the opposite route and vanished, with the plan
/// reporting success over what was left. One unreadable `.Trashes` on
/// a volume must not refuse a 400 GB create, so this is not a refusal;
/// it is the count that turns a silent omission into a stated one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeftOut {
    /// Folders `read_dir` could not enumerate, with the reason the OS
    /// gave. A folder whose listing failed part-way is in here too: the
    /// entries before the failure are still members, so this is "not
    /// complete" rather than "not read".
    pub dirs: Vec<(PathBuf, String)>,
    /// Links found during a walk. Never followed - see [`walk`].
    pub links: u64,
    /// Entries that are neither a folder nor an ordinary file: fifos,
    /// sockets, devices.
    pub special: u64,
    /// Under [`SourceRules::Par2`], dot-entries a walk found and did not
    /// take: a dot-FILE, or a dot-FOLDER, which is not entered, so it
    /// counts once however much is under it. In walk order.
    pub hidden: Vec<PathBuf>,
    /// Under [`SourceRules::Par2`], `.par2` files a walk found and did
    /// not take.
    pub par2: Vec<PathBuf>,
    /// Entries whose name is not valid Unicode, which no set or manifest
    /// can record. Left out under either rule, and counted: they used to
    /// vanish with nothing said.
    pub unspellable: u64,
}

impl LeftOut {
    /// Forget the files a create of `output` writes itself. A re-create
    /// into its own folder walks over its own index and volumes (and any
    /// staging leftover of a killed run), and those are not "another set's
    /// recovery files" or hidden user files to report: the create skips
    /// them as its own output without a word, as the CLI does.
    pub fn drop_own_outputs(&mut self, output: &Path) {
        let own = own_outputs(output);
        self.hidden.retain(|p| !own(p));
        self.par2.retain(|p| !own(p));
    }

    pub fn is_empty(&self) -> bool {
        self.dirs.is_empty()
            && self.links == 0
            && self.special == 0
            && self.hidden.is_empty()
            && self.par2.is_empty()
            && self.unspellable == 0
    }

    /// One line per kind, for a preview's `warnings` and a job's result.
    ///
    /// The unreadable folders are NAMED, up to three of them, because
    /// "1 folder could not be read" is not actionable and the path is
    /// the whole of the fix. The other two are counted: a folder of
    /// links is an ordinary shape and thirty paths would bury the
    /// sentence that matters.
    pub fn lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.dirs.is_empty() {
            let named: Vec<String> = self
                .dirs
                .iter()
                .take(3)
                .map(|(p, e)| format!("{} ({e})", p.display()))
                .collect();
            let more = self.dirs.len().saturating_sub(named.len());
            let tail = if more > 0 {
                format!(", and {more} more")
            } else {
                String::new()
            };
            out.push(format!(
                "{} folder(s) could not be read and are NOT protected: {}{tail}",
                self.dirs.len(),
                named.join(", ")
            ));
        }
        if self.links > 0 {
            out.push(format!(
                "{} link(s) were found and are not protected: a walk never leaves \
                 the folder you chose. Add what a link points at as its own source.",
                self.links
            ));
        }
        if self.special > 0 {
            out.push(format!(
                "{} item(s) are not ordinary files (a pipe, a socket, a device) \
                 and are not protected",
                self.special
            ));
        }
        if !self.hidden.is_empty() {
            out.push(format!(
                "{} hidden item(s) (a name starting with a dot) in the folders you chose are \
                 NOT protected: {}. Add one as its own source to protect it.",
                self.hidden.len(),
                first_names(&self.hidden)
            ));
        }
        if !self.par2.is_empty() {
            out.push(format!(
                "{} .par2 file(s) in the folders you chose are NOT protected, as another \
                 set's recovery files: {}. Add one as its own source to protect it.",
                self.par2.len(),
                first_names(&self.par2)
            ));
        }
        if self.unspellable > 0 {
            out.push(format!(
                "{} file(s) have a name that is not valid Unicode, which a recovery set \
                 cannot record, and are NOT protected",
                self.unspellable
            ));
        }
        out
    }
}

/// Up to three names out of `paths`, by their last component, and how many
/// more: the name is the whole of the fix, as for the folders above.
fn first_names(paths: &[PathBuf]) -> String {
    let named: Vec<String> = paths
        .iter()
        .take(3)
        .map(|p| {
            p.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| p.display().to_string())
        })
        .collect();
    let more = paths.len().saturating_sub(named.len());
    if more > 0 {
        format!("{}, and {more} more", named.join(", "))
    } else {
        named.join(", ")
    }
}

/// The members a create would protect, and what the expansion could not
/// take in on the way to them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Expansion {
    pub members: Vec<PlannedMember>,
    pub left_out: LeftOut,
}

/// Expand the spec's sources into the members a create would protect,
/// in the order the create would see them.
///
/// A directory contributes the files directly in it, or the whole tree
/// under it when `recursive`. What is left out is [`SourceRules`]'s to
/// say; a path that does not exist is an error rather than a silent
/// omission either way, because a pane that quietly protects four of
/// five named files is the worst outcome available.
///
/// # A NAMED source is the user's spelling; a WALK is not
///
/// The two halves deliberately answer differently, and the rule is
/// whose choice the path was:
///
/// * A source the user NAMED is followed as spelled, link or not. `/tmp`
///   is a symlink on macOS and NAS mounts are full of them; refusing one
///   because of what it is made of would be refusing the thing the user
///   pointed at. Only a named path that is neither a folder nor an
///   ordinary file is refused (`unsupported_source`), because there is
///   nothing there a create could hash.
/// * A path the WALK found is taken only when it is an ordinary file or
///   a real directory. See [`walk`] for what that buys and what it
///   costs.
///
/// Everything the walk declined is in [`Expansion::left_out`], and every
/// caller is expected to put it in front of the user. It is not an error
/// and must not become one: an unreadable `.Trashes` or `.Spotlight-V100`
/// is the ordinary state of a mac volume's root.
pub fn expand_sources(
    sources: &[Source],
    mode: PathMode,
    base: Option<&Path>,
    rules: SourceRules,
) -> Result<Expansion, PlanError> {
    // An empty base strips from every path and so names each member by
    // its whole path; it means "no base", as it does in `options_for`.
    let base = base.filter(|b| !b.as_os_str().is_empty());
    let mut out: Vec<PlannedMember> = Vec::new();
    let mut seen: std::collections::HashMap<PathBuf, usize> = std::collections::HashMap::new();
    let mut left_out = LeftOut::default();
    for src in sources {
        let meta = std::fs::metadata(&src.path).map_err(|e| {
            PlanError::new("missing_source", format!("{}: {e}", src.path.display()))
        })?;
        if meta.is_dir() {
            let mut found = Vec::new();
            walk(&src.path, src.recursive, rules, &mut found, &mut left_out);
            found.sort();
            for p in found {
                add(&mut out, &mut seen, p, mode, base, false)?;
            }
        } else if meta.is_file() {
            // NAMED, so taken whatever it is called (decision D4): a named
            // `.env` or `old.par2` is protected, as the reference protects
            // it. It used to be dropped here with nothing said (G-F3).
            if src.path.file_name().and_then(|n| n.to_str()).is_none() {
                return Err(PlanError::new(
                    "unsupported_source",
                    format!(
                        "{}: the name is not valid Unicode, so a recovery set cannot record it",
                        src.path.display()
                    ),
                ));
            }
            add(&mut out, &mut seen, src.path.clone(), mode, base, true)?;
        } else {
            // A fifo named as a source is the case that makes this a
            // refusal rather than a skip: `checksum::write_text_watched`
            // OPENS every member, and opening a fifo for reading blocks
            // until a writer appears - forever, inside the one call the
            // cancel gate cannot interrupt. Silently dropping it would
            // be the four-of-five outcome the doc above refuses.
            return Err(PlanError::new(
                "unsupported_source",
                format!(
                    "{}: not an ordinary file or folder, so there is nothing here to protect",
                    src.path.display()
                ),
            ));
        }
    }
    // A file a walk left out that the user ALSO named is a member, and the
    // count must not call it unprotected.
    left_out.hidden.retain(|p| !seen.contains_key(&identity(p)));
    left_out.par2.retain(|p| !seen.contains_key(&identity(p)));
    if out.is_empty() {
        // Say what the walk left out, when it left something: a folder of
        // dot-files alone is "nothing to protect" for a reason.
        return Err(PlanError::new(
            "no_sources",
            match left_out.lines().first() {
                Some(why) => format!("no files to protect: {why}"),
                None => "no files to protect: add at least one file or a folder that holds one"
                    .to_string(),
            },
        ));
    }
    Ok(Expansion {
        members: out,
        left_out,
    })
}

/// Every ordinary file directly under `dir`, or in its whole tree when
/// `recursive`, with what could not be taken in RECORDED rather than
/// dropped.
///
/// # A walk never leaves the folder it was pointed at
///
/// A link found during a walk is not followed and not protected. That
/// is the reference's own rule, measured rather than read: par2cmdline
/// 1.2.0 over a folder holding `dirlink -> ../other` and
/// `filelink -> real.bin` reports `Source file count: 1` and opens only
/// the real file, and it refuses an explicitly named link outright with
/// "You must specify a list of files when creating." It lstats, and a
/// link is never a source.
///
/// This walk used to follow them, with three consequences, all of them
/// found on 17 Sep 2026 by pointing a fixture's `loop` at its own
/// parent:
///
/// * **The walk left the tree.** The link's target is walked as if the
///   user had chosen it, so a link to `$HOME` in a folder being
///   protected puts `$HOME` in the recovery set.
/// * **A loop multiplied the set.** `a/loop -> ../a` is entered again at
///   each level until the kernel's symlink limit (32 on macOS) makes the
///   `stat` fail, so one file became 33 members - 33 FileDesc packets
///   with ONE name, over one file's bytes, in a set 33 times the size it
///   should be. `add`'s dedupe did not catch it because the 33 spellings
///   are 33 different paths.
/// * **A stranger's file could refuse the create.** The escaped walk
///   reached `$TMPDIR`, found a PowerShell named pipe, and `add` failed
///   the whole expansion on it - a create refused because of a file in a
///   folder the user never chose.
///
/// A visited-inode set would have fixed the second of those and neither
/// of the others, which is why the answer is the reference's and not a
/// cycle guard.
///
/// The measurement is the reference's UNIX half, and the windows half
/// DOES follow where this refuses - read out of v1.3.0's source
/// 20 Sep 2026 and RUN on a fleet Windows box on 21 Sep, which confirmed
/// the reading on every arm (claim
/// `par2-conformance-windows-link-rows-20sep`). It branches on
/// `FILE_ATTRIBUTE_DIRECTORY` and on nothing else, and
/// `FILE_ATTRIBUTE_REPARSE_POINT` occurs nowhere in that tag, so a file
/// link is taken as a source and a directory link is recursed into. That
/// makes this rule a STATED windows-only divergence rather than a defect
/// to fix toward; see `parfast::create::walk`, which carries the whole
/// note, and `tools/conformance/README.md`'s "Links, and the one answer
/// that came out of the source".
///
/// WHAT THE WINDOWS RUN ADDED: the two TYPED rows are on the windows
/// tables too and are CLEAN there, because we honour a typed link and so
/// does the reference on that platform - the divergence closes. This
/// WALK's own row is posix-only, and not because links are hard there:
/// windows can spell "walk this whole tree" only as `.`, which the
/// reference refuses on its own dot guard, or as a wildcard, which is a
/// separate axis. So the rule this function carries is pinned on the two
/// posix legs and on no windows one, which is worth knowing before
/// reading a green windows leg as cover for it.
///
/// # And nothing that is not an ordinary file
///
/// A fifo stats as zero length and OPENS by blocking until a writer
/// appears; a socket and a device are not hashable either. The
/// reference drops all three during a walk (measured: a `mkfifo`d entry
/// does not appear in its source count, and not as a "Skipping 0 byte
/// file" line either - it is gone before that). The PAR2 create's own
/// `parfast::create::collect` happened to drop a fifo as a zero-byte
/// file; the CHECKSUM create has no such rule and hashed it, which is
/// the hang this closes.
///
/// # An unreadable folder is reported and never fatal
///
/// `read_dir` refusing is the ordinary state of `.Trashes`,
/// `.Spotlight-V100` and `.fseventsd` on a mac volume, so refusing the
/// create would make "protect this drive" impossible. It goes in
/// `left` and every caller states it.
fn walk(
    dir: &Path,
    recursive: bool,
    rules: SourceRules,
    out: &mut Vec<PathBuf>,
    left: &mut LeftOut,
) {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) => {
            left.dirs.push((dir.to_path_buf(), e.to_string()));
            return;
        }
    };
    for e in rd {
        // An entry the directory could not describe is the same kind of
        // hole as a directory that could not be opened, and it used to
        // go the same silent way (`rd.flatten()`).
        let e = match e {
            Ok(e) => e,
            Err(err) => {
                left.dirs.push((dir.to_path_buf(), err.to_string()));
                continue;
            }
        };
        // `DirEntry::file_type` does NOT follow a link, which is the
        // whole point - `Path::is_dir` does, and that was the bug.
        let ft = match e.file_type() {
            Ok(ft) => ft,
            Err(err) => {
                left.dirs.push((dir.to_path_buf(), err.to_string()));
                continue;
            }
        };
        if ft.is_symlink() {
            left.links += 1;
            continue;
        }
        let path = e.path();
        match walk_rule(&path, rules) {
            WalkRule::Take => {}
            WalkRule::Hidden => {
                left.hidden.push(path);
                continue;
            }
            WalkRule::Par2 if ft.is_file() => {
                left.par2.push(path);
                continue;
            }
            WalkRule::Par2 => {}
            WalkRule::Unspellable => {
                left.unspellable += 1;
                continue;
            }
        }
        if ft.is_dir() {
            if recursive {
                walk(&path, recursive, rules, out, left);
            }
        } else if ft.is_file() {
            out.push(path);
        } else {
            left.special += 1;
        }
    }
}

/// What a WALK does with one entry it found.
enum WalkRule {
    Take,
    /// A dot-entry under [`SourceRules::Par2`]: not taken, not entered.
    Hidden,
    /// A `.par2` name under [`SourceRules::Par2`] (left out when it is a
    /// file; a FOLDER of that name is an ordinary folder).
    Par2,
    /// A name this process cannot spell, under either rule: nothing
    /// downstream could record it.
    Unspellable,
}

/// The desktop's walk rule, [`SourceRules`]'s doc. This used to be asked
/// of NAMED sources too, under a doc saying "the reference skips
/// dot-files", which it does not (par2cmdline 1.3.0 protects a named and a
/// walked `.env` alike, measured 18 Nov 2026); a named source is now never
/// asked.
fn walk_rule(path: &Path, rules: SourceRules) -> WalkRule {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return WalkRule::Unspellable;
    };
    if rules == SourceRules::All {
        return WalkRule::Take;
    }
    if name.starts_with('.') {
        WalkRule::Hidden
    } else if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("par2"))
    {
        WalkRule::Par2
    } else {
        WalkRule::Take
    }
}

/// The key two spellings of ONE file share, so the set cannot carry the
/// same bytes twice under two names.
///
/// The CANONICAL PATH and deliberately not dev+ino, which is the other
/// obvious answer and is wrong here: two HARD LINKS are one inode and
/// two real names, and a create asked to protect both is being asked
/// for both - PAR2 protects names. `realpath` collapses exactly the
/// aliasing a symlink creates and leaves a hard link alone, which is
/// also what par2cmdline dedupes on (its own `GetCanonicalPathname`,
/// lexically).
///
/// Falls back to the path as given when it cannot be resolved, so a
/// path that vanished between the walk and here is still deduped
/// against itself rather than silently against everything.
fn identity(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Where the create PLACES a member: its folder resolved, and its own
/// name - `parfast::create::default_basepath_rel`'s rule, and its `-B`
/// arm's lexical one, which neither follows a leaf symlink. Not
/// [`identity`], which follows it: a named `link.bin` in the set's folder
/// pointing outside it was judged by its target and dropped as outside
/// the folder, where `parfast c` protects it as `link.bin` (19 Nov 2026
/// parfast sweep F31). `identity` stays the dedup key.
fn located(path: &Path) -> PathBuf {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    match (std::fs::canonicalize(parent), path.file_name()) {
        (Ok(dir), Some(name)) => dir.join(name),
        _ => identity(path),
    }
}

fn add(
    out: &mut Vec<PlannedMember>,
    seen: &mut std::collections::HashMap<PathBuf, usize>,
    path: PathBuf,
    mode: PathMode,
    base: Option<&Path>,
    named: bool,
) -> Result<(), PlanError> {
    // The same file twice is ONE member, and it is NAMED when either
    // spelling named it, whichever source came first: the order of the
    // pane's list must not decide whether a name is refused or skipped.
    let key = identity(&path);
    if let Some(&at) = seen.get(&key) {
        out[at].named |= named;
        return Ok(());
    }
    seen.insert(key, out.len());
    let length = std::fs::metadata(&path)
        .map_err(|e| PlanError::new("missing_source", format!("{}: {e}", path.display())))?
        .len();
    let name = match (mode, base) {
        // The literal strip first; then both sides RESOLVED, as the
        // create's `-B` arm now resolves them (`create::resolved_rel`),
        // because one folder spelt through a symlinked alias on one side
        // only (`/tmp` -> `/private/tmp`) never stripped, kept the whole
        // absolute path as the name and was refused `unprotectable_name`
        // (19 Nov 2026 parfast sweep F31, part 2). The member keeps its
        // own name ([`located`]), so a symlink member is stored as itself.
        (PathMode::Relative, Some(b)) => path
            .strip_prefix(b)
            .map(Path::to_path_buf)
            .ok()
            .or_else(|| {
                located(&path)
                    .strip_prefix(identity(b))
                    .ok()
                    .map(Path::to_path_buf)
            })
            .unwrap_or_else(|| path.clone())
            .to_string_lossy()
            .replace('\\', "/"),
        _ => path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
    };
    out.push(PlannedMember {
        path,
        name,
        length,
        named,
    });
    Ok(())
}

/// The members a PAR2 create actually takes, out of an expansion, and a
/// line for each kind it leaves out.
///
/// The create drops two kinds of file on its own, as the reference does:
/// an EMPTY file ("Skipping 0 byte file" - PAR2 has nothing to protect
/// in one) and, under an explicit `-B`, a file outside it ("Ignoring out
/// of basepath source file"). The pane counted both, in its file count,
/// its block grid and its volume sizes, and the run then wrote a set
/// without them (9 Nov 2026 sweep, planner B1). Both sides now take the
/// members from here, so the pane draws the set the create writes and
/// says what it left out.
///
/// The basepath test is the create's own shape - the CANONICAL paths,
/// since that is what `parfast::create`'s `within` compares - so a base
/// reached through a symlink agrees with the run.
pub fn par2_members(
    spec: &CreateSpec,
    members: Vec<PlannedMember>,
) -> Result<(Vec<PlannedMember>, Vec<String>), PlanError> {
    let explicit_base = (spec.path_mode == PathMode::Relative)
        .then_some(spec.base_path.as_deref())
        .flatten()
        .filter(|b| !b.as_os_str().is_empty())
        .map(identity);
    let (mut empty, mut outside, mut outside_dir) = (0u64, 0u64, 0u64);
    let mut kept: Vec<PlannedMember> = members
        .into_iter()
        .filter(|m| {
            if m.length == 0 {
                empty += 1;
            }
            m.length != 0
        })
        .collect();
    // Where the create will look for each member's name: an explicit
    // `-B`, the `-B` Basename mode is given (every member under it by
    // construction), or - with none - the folder the `.par2` is written
    // in, OUTSIDE which the create now ignores a source ("Ignoring out of
    // basepath source file"). That last case is Relative mode with no
    // base path, and Basename sources that share no folder (two drives, a
    // UNC share beside a local disk); the pane counted those members and
    // the run dropped them. Compared on resolved paths, as the create
    // compares them.
    let basename = (spec.path_mode == PathMode::Basename)
        .then(|| basename_base(&spec.output, &kept))
        .flatten();
    let out_dir = match spec.output.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let anchor = match (&explicit_base, &basename) {
        (Some(b), _) => Some((b.clone(), true)),
        (None, Some(_)) => None,
        (None, None) => Some((identity(&out_dir), false)),
    };
    if let Some((anchor, explicit)) = &anchor {
        kept.retain(|m| {
            let inside = located(&m.path).starts_with(anchor);
            if !inside {
                if *explicit {
                    outside += 1;
                } else {
                    outside_dir += 1;
                }
            }
            inside
        });
    }
    // Each member under the name the create will store: its bare name
    // whenever Basename members share one folder, else its path below
    // the base or the output folder - see `basename_base`, which
    // `options_for` reads for these same members. Relative mode with a
    // base keeps the name `expand_sources` gave it, which is that strip.
    if explicit_base.is_none() {
        let base = (spec.path_mode == PathMode::Basename)
            .then(|| basename_base(&spec.output, &kept))
            .flatten()
            .map(|(b, _)| b);
        for m in &mut kept {
            m.name = stored_name(&spec.output, base.as_deref(), &m.path);
        }
    }
    // THE SET'S OWN FILES are not members of it. Only a NAMED `.par2` can
    // reach here (a walk leaves every `.par2` out), and the create skips
    // the set's own index and volumes as sources ("Skipping the recovery
    // set's own file"), so the pane must not list one as protected.
    let own = own_outputs(&spec.output);
    let before = kept.len();
    kept.retain(|m| !own(&m.path));
    let own_skipped = before - kept.len();
    // A NAME THE SET CANNOT FIND AGAIN, by the CLI's own test: the create
    // stores the name and verify looks for it through
    // `nzbkit::disk::member_out_name` under `NamePolicy::Declared`, and a
    // name that does not read back as itself (a control or format
    // character other than a joiner, a path past the depth cap, and on
    // Windows a trailing dot or space or a device name) is refused when
    // TYPED and skipped when walked. The desktop hands the CLI every
    // member as a typed argument, so one such name anywhere in a dropped
    // folder failed the whole job at exit 3 with the preview showing it
    // as protected (Mythos sweep 18 Nov 2026, G-F1). So the same test runs
    // here, with the CLI's two answers: a NAMED one is refused before
    // anything is written, a walked one is left out and counted.
    let mut unholdable: Vec<String> = Vec::new();
    let mut refused: Option<PlanError> = None;
    kept.retain(|m| {
        let back = nzbkit::disk::member_out_name(&m.name, nzbkit::disk::NamePolicy::Declared);
        if back == m.name {
            return true;
        }
        if m.named && refused.is_none() {
            refused = Some(PlanError::new(
                "unprotectable_name",
                format!(
                    "Cannot protect {}: verify and repair would look for it as {back}, so the \
                     set could never find it. Rename it or leave it out.",
                    m.name
                ),
            ));
        }
        unholdable.push(m.name.clone());
        false
    });
    if let Some(e) = refused {
        return Err(e);
    }
    let mut said = Vec::new();
    if own_skipped > 0 {
        said.push(format!(
            "{own_skipped} of the files you named are this recovery set's own files and are \
             not protected by it"
        ));
    }
    if !unholdable.is_empty() {
        let shown: Vec<&str> = unholdable.iter().take(3).map(String::as_str).collect();
        let more = unholdable.len() - shown.len();
        let tail = if more > 0 {
            format!(", and {more} more")
        } else {
            String::new()
        };
        said.push(format!(
            "{} file(s) in the folders you chose are NOT protected: verify and repair could \
             never find them again under their names ({}{tail}). Rename them, or leave them out.",
            unholdable.len(),
            shown.join(", ")
        ));
    }
    if empty > 0 {
        said.push(format!(
            "{empty} empty file(s) are not protected: a PAR2 set has nothing to protect in a \
             file with no bytes, and the create skips them"
        ));
    }
    if outside > 0 {
        said.push(format!(
            "{outside} file(s) are outside the base path and are not protected; choose a base \
             path that holds every source"
        ));
    }
    if outside_dir > 0 {
        said.push(format!(
            "{outside_dir} file(s) are outside the folder the recovery set is written to and \
             are not protected; write the set into a folder that holds every source, or set \
             a base path"
        ));
    }
    if kept.is_empty() {
        return Err(PlanError::new(
            "no_sources",
            match said.first() {
                Some(why) => format!("nothing left to protect: {why}"),
                None => "no files to protect".to_string(),
            },
        ));
    }
    Ok((kept, said))
}

/// Whether `path` is one of the files a create of `output` writes: the
/// index itself (by identity, as the create judges it), a volume of its
/// base in its folder under either volume spelling (`vol0+1`, and the
/// `--std-naming` `vol0-0`), or a STAGING LEFTOVER of either that a killed
/// run left there: `.<name>.<pid>-<n>.tmp`, or the `~`-cut form a long
/// name stages under (`.<prefix>~.<pid>-<n>.tmp`). The create skips all of
/// these as sources, so the pane must too, named or walked.
///
/// A COPY of `parfast::create::is_own_output`, which is private to the
/// CLI crate; the rule is that function's, clause for clause, and the two
/// must move together. Exporting the CLI's predicate would retire this.
fn own_outputs(output: &Path) -> impl Fn(&Path) -> bool {
    let index = identity(output);
    let dir = identity(
        output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    );
    let base = base_name(output).to_ascii_lowercase();
    move |path: &Path| {
        if identity(path) == index {
            return true;
        }
        let in_dir = path.parent().map(identity).is_some_and(|p| p == dir);
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return false;
        };
        let lower = name.to_ascii_lowercase();
        let digits = |x: &str| !x.is_empty() && x.bytes().all(|c| c.is_ascii_digit());
        let staged_for = lower
            .strip_prefix('.')
            .and_then(|r| r.strip_suffix(".tmp"))
            .and_then(|r| r.rsplit_once('.'))
            .filter(|(_, run)| {
                run.split_once('-')
                    .is_some_and(|(p, n)| digits(p) && digits(n))
            })
            .map(|(staged, _)| staged);
        let looked_at = staged_for.unwrap_or(lower.as_str());
        let prefix = format!("{base}.vol");
        let index_name = format!("{base}.par2");
        let is_volume = looked_at
            .strip_prefix(&prefix)
            .and_then(|r| r.strip_suffix(".par2"))
            .and_then(|r| r.split_once(['+', '-']))
            .is_some_and(|(a, b)| digits(a) && digits(b));
        let truncated_own = staged_for
            .and_then(|s| s.strip_suffix('~'))
            .filter(|kept| !kept.is_empty())
            .is_some_and(|kept| index_name.starts_with(kept) || kept.starts_with(&prefix));
        in_dir && (is_volume || truncated_own || (staged_for.is_some() && looked_at == index_name))
    }
}

/// The `parfast::cli::Options` this spec means, and the warnings the
/// translation produced.
///
/// Split out of [`preview`] because the RUNNER needs the identical
/// `Options`: a create that ran off a second translation could write a
/// set the preview never described.
///
/// # It has to be the WHOLE translation, and for a while it was not
///
/// The volume scheme was resolved in [`preview`] and nowhere else, so
/// the `Options` this returned carried no `-n`, no `-u` and no ceiling
/// - and `runner::run_create`, which builds the create's argv from
/// exactly this, wrote the exponential default over every scheme a user
/// picked. A pane showing four equal volumes, four equal volumes in the
/// copied command line, and 1+2+4+8+5 on disk. Found 12 Sep 2026 by
/// `queue::tests::a_create_writes_exactly_the_files_its_preview_drew`,
/// which compares a real create's files against its own preview rather
/// than comparing two previews.
///
/// So the grid is resolved HERE, where the scheme needs it, and
/// `preview` adds nothing to what comes back: everything the create
/// gets, this function put there.
pub fn options_for(
    spec: &CreateSpec,
    members: &[PlannedMember],
) -> Result<(parfast::cli::Options, Vec<String>), PlanError> {
    let mut warnings = Vec::new();
    let mut o = parfast::cli::Options {
        par2: Some(spec.output.clone()),
        files: members.iter().map(|m| m.path.clone()).collect(),
        first_block: spec.first_recovery_block,
        // 0 is UNSET, as `runner::apply_knobs` reads it. Spelt through, it
        // became `-t0` / `-m0`, which the create's parser refuses at exit 3
        // (as par2cmdline-turbo does) since the Mythos sweep's M41.
        threads: spec.perf.threads.filter(|&t| t > 0),
        mem_mb: spec.perf.memory_mb.filter(|&m| m > 0),
        std_naming: spec.std_naming,
        // The pane's Overwrite tick, inverted: unticked means the
        // engine must refuse a file already under one of the set's
        // names rather than truncate it. Resolved HERE, with every
        // other switch, because this is the one translation the runner
        // and the copied command line both read - see `command_args`,
        // which spells it.
        no_clobber: !spec.overwrite,
        ..Default::default()
    };
    // An EMPTY base path is no base path. Sent as-is it spelt a bare
    // `-B` on the line, which the parser then read the NEXT argument
    // into.
    if spec.path_mode == PathMode::Relative {
        o.basepath = spec.base_path.clone().filter(|b| !b.as_os_str().is_empty());
    } else if let Some((b, warning)) = basename_base(&spec.output, members) {
        o.basepath = Some(b);
        warnings.extend(warning);
    }
    // An untouched Comment field is the absence of a comment and not an
    // empty one, so the run and the copied command line both omit it.
    if !spec.comment.is_empty() {
        o.comment = Some(spec.comment.clone());
    }
    match spec.block {
        // A size the create's parser refuses is refused HERE, with the
        // parser's rule: `-s` must be a positive multiple of 4, and
        // `parfast::cli` (like the reference) refuses anything else at
        // exit 3. `create::block_size` rounds it up, so the pane used to
        // draw a rounded plan and the run, which re-parses the raw `-s`
        // this spells, then failed `bad_plan` (Mythos sweep 18 Nov 2026,
        // G-F4).
        Some(BlockSpec::Size { size }) if size == 0 || !size.is_multiple_of(4) => {
            return Err(PlanError::new(
                "bad_block_size",
                format!(
                    "a block size of {size} bytes cannot be used: PAR2 needs a block size \
                     that is a positive multiple of 4"
                ),
            ));
        }
        Some(BlockSpec::Size { size }) => o.block_size = Some(size),
        // THE DEFAULT COUNT IS A GOAL, NOT A `-b`. Both hosts and the
        // settings default send `{"count": 2000}`, which is
        // `parfast::help::DEFAULT_BLOCK_COUNT`, the count the CLI (like
        // par2cmdline) aims for when NO `-b` is given. Spelt as `-b2000`
        // it became the explicit switch the CLI refuses below the member
        // count, so every desktop create over more than 2,000 non-empty
        // files failed at exit 3 (Mythos sweep 18 Nov 2026, G-F2). So the
        // default is left off the line, and the create takes it as the
        // goal it is: the reference's own default sizing, which also
        // differs from `-b2000`'s search on some multi-file sets (see
        // `parfast::create::default_block_size`). A host cannot tell "the
        // default" from "typed 2000", and nor can this, so 2000 always
        // means the default.
        Some(BlockSpec::Count { count }) if count == parfast::help::DEFAULT_BLOCK_COUNT => {}
        Some(BlockSpec::Count { count }) => o.block_count = Some(count),
        None => {}
    }
    match spec.recovery {
        Some(RecoverySpec::Percent { percent }) => {
            // `-r` is an INTEGER percentage in the reference's dialect,
            // so a fractional ask is rounded and said out loud rather
            // than silently taken as something else. A poster who wants
            // 7.5% of 1,000 blocks wants `-c75`, and the pane's Count
            // spelling is how they say it.
            let rounded = percent.max(0.0).round();
            if (rounded - percent).abs() > f64::EPSILON {
                warnings.push(format!(
                    "the reference's -r takes whole percents, so {percent}% was taken as \
                     {rounded}%; use a recovery block count for finer control"
                ));
            }
            // NO RECOVERY IS `-c0`, never `-r0`. The create refuses `-r0`
            // with no `-c` ("Redundancy and Redundancysize not set.", exit
            // 3, the reference's own refusal) since the Mythos sweep's M41,
            // and an index-only set is spelt `-c0`, which it accepts. A
            // percentage that ROUNDS to zero is the same ask.
            if rounded == 0.0 {
                o.recovery_count = Some(0);
            } else {
                o.redundancy = Some(parfast::cli::Redundancy::Percent(rounded as u32));
            }
        }
        Some(RecoverySpec::Count { count }) => o.recovery_count = Some(count),
        // A zero-byte target is no recovery too, for the same reason: as a
        // `-rk0` it is refused, and the reference's byte pricing would
        // otherwise answer ONE block for it (an overhead larger than the
        // target buys one, `parfast::create::recovery_blocks_for`).
        Some(RecoverySpec::Size { size: 0 }) => o.recovery_count = Some(0),
        Some(RecoverySpec::Size { size }) => {
            o.redundancy = Some(parfast::cli::Redundancy::TargetBytes(size))
        }
        None => {}
    }
    // The scheme resolves `blocks_per_file` and `file_size` into a
    // volume COUNT, so it needs the block size and the recovery count -
    // both pure functions of the options so far, so this is the same
    // grid `preview` goes on to show.
    let lengths: Vec<u64> = members.iter().map(|m| m.length).collect();
    let (block_size, block_count, raised_from) = grid(&o, &lengths);
    if let Some(asked) = raised_from {
        warnings.push(format!(
            "a block size of {asked} would put the set over the spec's \
             {} input slices, so {block_size} is used",
            nzbkit::par2gen::MAX_INPUT_SLICES
        ));
    }
    // AN EXPLICIT BLOCK COUNT BELOW THE MEMBER COUNT IS REFUSED, because the
    // create refuses it. A slice never spans a file boundary, so every
    // non-empty member costs one, and since the first 18 Nov 2026 sweep
    // (finding 15) `parfast::create::run` answers an explicit `-b` below the
    // non-empty member count with the reference's own line at exit 3,
    // writing nothing. This used to be a note over a drawn plan ("the engine
    // still does not refuse it"), so the pane showed a set the run then
    // refused (Mythos sweep 18 Nov 2026, G-F2). `members` here are the ones
    // the create takes, empty files already gone (`par2_members`), which is
    // exactly the count the create compares with. The DEFAULT count never
    // reaches this: it is not spelt as `-b` at all (see above).
    if let Some(count) = o.block_count {
        let files = members.len() as u64;
        if count < files {
            return Err(PlanError::new(
                "block_count_below_files",
                format!(
                    "a block count of {count} is fewer than the {files} files in the set, and \
                     every file needs at least one block, so the create would refuse it: ask \
                     for at least {files} blocks, or use the default"
                ),
            ));
        }
    }
    let largest = lengths.iter().copied().max().unwrap_or(0);
    let recovery = parfast::create::recovery_blocks_for(&o, block_count, block_size, Some(largest));
    apply_scheme(&mut o, spec, block_size, recovery, &mut warnings);
    settle_target_files(&mut o, block_count, block_size, largest, &mut warnings);
    // THE CLI'S OWN PARSER, over the line the run re-parses. Every switch
    // above has a range the parser enforces, and each copy of a range kept
    // here drifts: `-f` past 32768 is refused by the parser ("Invalid first
    // block option") while this checked only the exponent end, so the pane
    // drew a clean plan, the run failed at exit 3, and a two-pass posting
    // set did so after writing its whole archive (Mythos sweep review). So
    // the parser is asked, and what it refuses is refused here in its words.
    let recovery = parfast::create::recovery_blocks_for(&o, block_count, block_size, Some(largest));
    let args: Vec<String> = std::iter::once("c".to_string())
        .chain(command_args(&o, members, spec, recovery))
        .collect();
    // A recovery COUNT past the ceiling is the one refusal the preview
    // already states as a warning over a bounded layout (see `preview`),
    // and it keeps that answer.
    if let (Err(e), None) = (
        parfast::cli::parse("parfast", &args),
        recovery_refusal(recovery),
    ) {
        return Err(PlanError::new("bad_plan", e.message));
    }
    Ok((o, warnings))
}

/// A byte-target recovery (`-r<k|m|g>`) with a volume COUNT, settled so the
/// create accepts it.
///
/// The create prices a byte target by the reference's accounting, which
/// charges every recovery FILE the critical packets it repeats
/// (`parfast::create::recovery_blocks_for`), so the block count a target
/// buys FALLS as `-n` rises. [`apply_scheme`] judged `-n` against the count
/// priced at the DEFAULT file count, so a uniform 31 files over a target
/// that buys 359 blocks at nine files was kept, and the create, pricing 31
/// files' overhead, got 11 blocks and refused "Too many recovery files
/// specified" (Mythos sweep 18 Nov 2026, G-F5). So the count is lowered
/// here until it is no more than the blocks it buys, by the create's own
/// predicate, and the note says so.
fn settle_target_files(
    o: &mut parfast::cli::Options,
    block_count: u64,
    block_size: u64,
    largest: u64,
    warnings: &mut Vec<String>,
) {
    if !matches!(o.redundancy, Some(parfast::cli::Redundancy::TargetBytes(_)))
        || o.recovery_count.is_some()
    {
        return;
    }
    let Some(asked) = o.recovery_files else {
        return;
    };
    let buys = |o: &parfast::cli::Options| {
        parfast::create::recovery_blocks_for(o, block_count, block_size, Some(largest))
    };
    let mut n = asked;
    while n > 1 && u64::from(n) > buys(o) {
        n -= 1;
        o.recovery_files = Some(n);
    }
    let blocks = buys(o);
    if blocks == 0 {
        // Nothing to lay out at any count: no volumes, as `apply_scheme`
        // answers a zero recovery count.
        o.recovery_files = None;
    } else if n != asked {
        warnings.push(format!(
            "{asked} recovery files were asked for, and each one repeats the set's critical \
             packets out of the recovery size, which leaves room for fewer blocks than files; \
             {n} file(s) holding {blocks} recovery block(s) is the most that size carries"
        ));
    }
}

/// The `-B` a BASENAME-mode create needs, when it needs one, and the
/// note to show with it.
///
/// # Why Basename mode can need a base path at all
///
/// The create stores each member's name relative to `-B` and, with no
/// `-B`, relative to the folder the `.par2` is written in. A member under
/// NEITHER was stored under its raw path (`/abs/a.bin`, joined as
/// `//abs/a.bin`), and since the CLI's own A6 fix (9 Nov 2026) it is
/// IGNORED instead, the reference's "Ignoring out of basepath source
/// file" - so a set written into a different folder from its sources,
/// the ordinary GUI shape, would protect nothing and fail at exit 3. This
/// pane names every member by its basename, so the run is given the base
/// that makes the create store exactly that:
///
/// * every member under the output folder: `None`, the reference's own
///   default, and the line stays as it always was. Each is stored by its
///   path below the output folder - its bare name when it sits right in
///   it, `sub/a.bin` when it sits in a subfolder - which is what a verify
///   of that `.par2` from that folder resolves. (A `-B sub` here stored
///   `a.bin`, and the verify then looked for `/out/a.bin` and called the
///   member missing.)
/// * every member in ONE folder that is not under it: that folder, so
///   each is stored by its name alone - what Basename promises - wherever
///   the set is written.
/// * members in several folders, some outside it: their nearest common
///   folder, so each is stored by its path below that, and a note says
///   so. No single `-B` can store bare names for files in different
///   folders, and the create takes no per-file name.
///
/// [`par2_members`] renames the pane's members to match ([`stored_name`]),
/// so the preview's names - and the packet sizes built on them - are the
/// run's. `None` too when the members share no folder at all (two Windows
/// drives), which no `-B` can answer.
fn basename_base(output: &Path, members: &[PlannedMember]) -> Option<(PathBuf, Option<String>)> {
    let out_dir = output.parent().unwrap_or(Path::new(""));
    let mut parents = members.iter().filter_map(|m| m.path.parent());
    let first = parents.next()?.to_path_buf();
    let mut common = first.clone();
    let mut several = false;
    for p in parents {
        if p != first {
            several = true;
        }
        while !p.starts_with(&common) {
            if !common.pop() {
                return None;
            }
        }
    }
    if members.iter().all(|m| m.path.strip_prefix(out_dir).is_ok()) {
        return None;
    }
    if !several {
        // A cwd-relative member with no folder (`a.bin`) has the parent
        // `""`, which spelt a bare `-B` and let the parser read the next
        // argument into it (19 Nov 2026 sweeps N-APP-03). Its folder is
        // the working directory, spelt ABSOLUTE: the create resolves the
        // member to an absolute path and holds a lexical `-B.` against it,
        // so `-B.` refuses `a.bin` as outside its base (checked against
        // the CLI on the day), where the absolute folder takes it. `.` only
        // if the working directory cannot be read. And NOT "no base": with
        // none, the create bases on the set's own folder and leaves `a.bin`
        // out as outside it.
        if first.as_os_str().is_empty() {
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            return Some((cwd, None));
        }
        return Some((first, None));
    }
    // Several cwd-relative folders (`a.bin` beside `sub/b.bin`) meet at
    // `""`, the working directory, which is a base like any other: it
    // used to answer "no base", and the create then dropped every member
    // as outside the set's folder (N-APP-03's sibling). Absolute, for the
    // reason the single-folder arm gives.
    if common.as_os_str().is_empty() {
        if members.iter().any(|m| m.path.is_absolute()) {
            return None;
        }
        common = std::env::current_dir().ok()?;
    }
    let note = format!(
        "these files are in more than one folder, so each is stored by its path below {} \
         rather than by its name alone",
        common.display()
    );
    Some((common, Some(note)))
}

/// The name the create stores for `path`: its path below `base` (the
/// `-B` [`basename_base`] chose) or, with none, below the output folder,
/// `/`-joined as the create joins it. The basename when neither strips,
/// which `basename_base` never leaves to happen.
fn stored_name(output: &Path, base: Option<&Path>, path: &Path) -> String {
    let out_dir = output.parent().unwrap_or(Path::new(""));
    // `.` is the working directory, which a relative path is already
    // below: `strip_prefix(".")` refuses `a.bin`, `strip_prefix("")` is it.
    let base = base.map(|b| {
        if b == Path::new(".") {
            Path::new("")
        } else {
            b
        }
    });
    // A relative member under an ABSOLUTE base (the working directory
    // `basename_base` spells for cwd-relative members) is judged as the
    // create judges it, from the working directory.
    let resolved;
    let path = match (base, path.is_relative(), std::env::current_dir()) {
        (Some(b), true, Ok(cwd)) if b.is_absolute() => {
            resolved = cwd.join(path);
            resolved.as_path()
        }
        _ => path,
    };
    match path.strip_prefix(base.unwrap_or(out_dir)) {
        Ok(rel) => rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/"),
        Err(_) => path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
    }
}

/// The block size and block count this spec resolves to - the two
/// numbers every other number below depends on.
fn grid(o: &parfast::cli::Options, lengths: &[u64]) -> (u64, u64, Option<u64>) {
    let (bs, raised_from) = parfast::create::block_size(o, lengths);
    (bs, parfast::create::slice_total(lengths, bs), raised_from)
}

/// Finish the `Options` with the volume scheme, which needs the block
/// size and the recovery count to resolve `blocks_per_file` and
/// `file_size` into a volume COUNT.
fn apply_scheme(
    o: &mut parfast::cli::Options,
    spec: &CreateSpec,
    block_size: u64,
    recovery: u64,
    warnings: &mut Vec<String>,
) {
    // One recovery slice costs its 4-byte exponent and a 64-byte packet
    // head on top of the slice itself - the writer's own 68, read out
    // of `par2gen` rather than restated as a literal.
    let per_block = block_size.saturating_add(68);
    // `-n` above the recovery count is a REFUSAL in the create ("Too many
    // recovery files specified", exit 3), not a clamp - so a count this
    // pane would lay out happily had to be resolved here, where the pane
    // and the run both read it, or the preview drew a set the run then
    // refused (9 Nov 2026 sweep, A38). No recovery blocks means no
    // volumes at all, so no `-n`; more files than blocks is one block
    // per file, said out loud.
    match &spec.volumes {
        VolumeSpec::None if recovery == 0 => {}
        VolumeSpec::None => o.recovery_files = Some(1),
        VolumeSpec::Uniform {
            files,
            blocks_per_file,
            file_size,
        } => {
            let named = [
                files.map(u64::from),
                blocks_per_file.map(|b| recovery.div_ceil(b.max(1))),
                file_size.map(|s| recovery.div_ceil((s / per_block.max(1)).max(1))),
            ];
            if named.iter().filter(|n| n.is_some()).count() > 1 {
                warnings.push(
                    "the uniform scheme takes one of files, blocks_per_file or file_size; \
                     the first one given was used"
                        .to_string(),
                );
            }
            let n = named.into_iter().flatten().next().unwrap_or(0);
            // `-u` with no count is the variable plan's OWN count made
            // equal-sized, which is what `recovery_file_count` answers
            // when `recovery_files` is None.
            if n == 0 || recovery == 0 {
                o.uniform = true;
            } else {
                let mut n = n.clamp(1, u64::from(parfast::help::MAX_RECOVERY_FILES));
                if n > recovery {
                    warnings.push(format!(
                        "{n} recovery files were asked for and the set has {recovery} \
                         recovery block(s), so it gets {recovery} file(s) of one block each"
                    ));
                    n = recovery;
                }
                o.recovery_files = Some(n as u32);
            }
        }
        VolumeSpec::Pow2 => {}
        // All three ceilings are CARRIED since 12 Sep 2026, and
        // `pf_capabilities.volume_limit_explicit` says so. `-l` is the
        // only one the reference's dialect can spell - no volume larger
        // than the largest source file - and the other two reach
        // `par2gen::CreatePlan::max_blocks_per_volume` through
        // `parfast`'s `--volume-blocks=N` long option. The preview and
        // the run both resolve through `parfast::create::create_plan`,
        // so neither can describe a layout the other would not write.
        VolumeSpec::Pow2Limit { limit } => match limit {
            Pow2Limit::Named(_) => o.limit = true,
            Pow2Limit::Blocks { blocks } => o.volume_blocks = Some((*blocks).max(1)),
            // A ceiling in BYTES becomes one in slices at this block
            // size, by the same arithmetic the uniform scheme's
            // `file_size` already uses - one slice costs its own bytes
            // plus the writer's 68. It is a floor division, so the
            // resolved ceiling never exceeds what was asked; a volume
            // still carries copies of the critical block on top, which
            // is what the note says out loud rather than leaving the
            // file a little larger than the number the user typed.
            Pow2Limit::Size { size } => {
                let blocks = (size / per_block.max(1)).max(1);
                warnings.push(format!(
                    "a ceiling of {size} bytes per volume is {blocks} recovery block(s) at \
                     this block size; each volume also carries a copy of the set's critical \
                     packets, so a file is a little larger than that"
                ));
                o.volume_blocks = Some(blocks);
            }
        },
    }
}

/// Everything the Create pane shows, for one spec, under the DEFAULT
/// settings (no memory limit). A host's preview goes through
/// [`preview_under`] with its session's settings; this door is for a
/// caller with no settings to hand, which in this crate is the tests.
pub fn preview(spec: &CreateSpec) -> Result<PlanPreview, PlanError> {
    preview_under(spec, &crate::settings::Settings::default())
}

/// The process memory budget, in bytes, a create of `spec` RUNS under in a
/// session holding `settings`: the job's own limit, else the settings',
/// else the engine's `MemBudget::auto()`. It is `runner::apply_knobs`'
/// answer, from the same `runner::memory_limit_bytes`, without
/// PUBLISHING anything: `MemBudget::with_total` is the total
/// `MemBudget::from_user_limit` computes, less that funnel's provenance
/// store and warning, which a preview must not touch while a job runs.
pub fn job_budget_total(spec: &CreateSpec, settings: &crate::settings::Settings) -> u64 {
    match crate::runner::memory_limit_bytes(crate::runner::knob(
        spec.perf.memory_mb,
        settings.performance.memory_mb,
    )) {
        Some(bytes) => nzbkit::mem::MemBudget::with_total(bytes).total,
        None => nzbkit::mem::MemBudget::auto().total,
    }
}

/// Everything the Create pane shows, for one spec, in a session holding
/// `settings`.
///
/// # The volume layout is priced under the JOB'S memory budget
///
/// The engine splits a volume whose accumulators would not fit the memory
/// budget (`par2gen`: THE CAP OUTRANKS THE PLAN), so the files a create
/// writes depend on the budget it runs under. The plain door reads the
/// PROCESS budget, and in the desktop session that is whatever the LAST
/// job published (`runner::apply_knobs` publishes per job and nothing
/// restores it): a preview of a 512 MB job drawn after an Auto job listed
/// one `vol0+300` where the run wrote `vol0+256` and `vol256+44` (Mythos
/// sweep 18 Nov 2026, G-F6). So the layout is asked of
/// `plan_files_with_comment_under` with [`job_budget_total`].
pub fn preview_under(
    spec: &CreateSpec,
    settings: &crate::settings::Settings,
) -> Result<PlanPreview, PlanError> {
    let Expansion {
        members,
        mut left_out,
    } = expand_sources(
        &spec.sources,
        spec.path_mode,
        spec.base_path.as_deref(),
        SourceRules::Par2,
    )?;
    left_out.drop_own_outputs(&spec.output);
    let (members, dropped) = par2_members(spec, members)?;
    // EVERYTHING the create is told is in here, and nothing is added to
    // it below: `runner::run_create` builds its argv from this same
    // call, so a switch this pane resolved on its own would be a switch
    // the create never gets. That is not hypothetical - see
    // [`options_for`].
    let (o, translation_warnings) = options_for(spec, &members)?;
    // WHAT IS NOT COVERED GOES FIRST, ahead of the translation's own
    // rounding notes. It is the only line here that changes whether a
    // user should press Create at all, and a pane that shows it fourth
    // under three notes about `-r` has published it without saying it.
    let mut warnings = left_out.lines();
    warnings.extend(dropped);
    warnings.extend(translation_warnings);
    let lengths: Vec<u64> = members.iter().map(|m| m.length).collect();
    let (block_size, block_count, _raised) = grid(&o, &lengths);
    let largest = lengths.iter().copied().max().unwrap_or(0);
    // `_for` with the largest member, as `parfast::create::run` prices it:
    // `-l` with a byte target sizes its volume count by that member, and the
    // plain door priced it as the default scheme, so the pane drew 467
    // blocks where the run wrote 459 (Mythos sweep 18 Nov 2026, G-F5).
    let recovery = parfast::create::recovery_blocks_for(&o, block_count, block_size, Some(largest));
    // A RECOVERY COUNT THE CREATE WOULD REFUSE is found HERE, before any
    // volume is laid out, and through the create's own predicate. The
    // pane once laid out 32,769 slices as eighteen confident files with
    // no warning, and the create then refused the set; a percentage or a
    // recovery SIZE resolves far past that (a size is bytes over the
    // block size, so a large ask at a small block is millions of slices),
    // and the layout below builds one entry per volume on the host's UI
    // thread. So a refused count lays out the index alone and says why,
    // which is bounded whatever was asked. See `layout_recovery`.
    let refused = recovery_refusal(recovery);

    let base = base_name(&spec.output);
    // The plan is `parfast::create::create_plan`'s and nothing is added
    // to it here, which is the whole invariant: a preview must show what
    // the create will actually write.
    //
    // It once took an explicit `pow2_limit` ceiling on top, which made
    // the PREVIEW right and the RUN wrong - the job goes through
    // `parfast::create::run`, which knows only what the command line can
    // spell. The answer was never to add the ceiling here; it was to
    // give the CLI a spelling for it (`--volume-blocks=N`, 12 Sep 2026),
    // so ONE function resolves it for both sides. Nothing is added here
    // still, and nothing should be: a number this pane can reach and
    // `run` cannot is the same defect in a new place.
    let plan = parfast::create::create_plan(&o, recovery, largest, block_size);
    // The COMMENT-aware door, because a comment packet is bytes in the
    // critical block and the critical block is in every file this pane
    // shows a size for. A preview built on the plain `plan_files` would
    // under-report the index and every volume by exactly the packet -
    // the same preview/run disagreement `volume_limit_explicit` records
    // and that this whole crate exists to remove.
    let planned = nzbkit::par2gen::plan_files_with_comment_under(
        &members
            .iter()
            .map(|m| (m.name.clone(), m.length))
            .collect::<Vec<_>>(),
        &base,
        block_size,
        layout_recovery(recovery, refused.as_deref()),
        plan,
        Some(spec.comment.as_str()),
        job_budget_total(spec, settings),
    );

    // SATURATING throughout: the engine already saturates each planned
    // file's `bytes` at `u64::MAX` for a block size nobody can create, and
    // an unchecked sum or product over those panicked a debug build (an
    // `internal` error where the pane wanted the preview and its block
    // ceiling warning) and wrapped a release one (19 Nov 2026 sweeps
    // N-APP-04 / F57).
    let source_bytes: u64 = lengths.iter().fold(0u64, |a, &l| a.saturating_add(l));
    let padded = block_count.saturating_mul(block_size);
    let padding_bytes = padded.saturating_sub(source_bytes);
    let recovery_bytes = recovery.saturating_mul(block_size);
    let total_bytes: u64 = planned.iter().fold(0u64, |a, f| a.saturating_add(f.bytes));

    // `plan_files` answers in the plan's own naming, which `create_plan`
    // sets to the reference's (`par2gen::VolumeNaming::Reference`), so these
    // ARE the names the create writes. Until 9 Nov 2026 the engine wrote its
    // fixed widths and the create renamed afterwards, and this pane mapped
    // the list through `parfast::create::final_volume_names` to match (it
    // once said `set.vol000+01.par2` where the disk said `set.vol00+1.par2`);
    // the engine names the files itself now, through the same rule.
    let files = planned
        .iter()
        .map(|f| PlannedFile {
            name: f.name.clone(),
            size: f.bytes,
            blocks: f.blocks as u64,
            efficiency_pct: pct((f.blocks as u64).saturating_mul(block_size), f.bytes),
        })
        .collect();

    if block_count > nzbkit::par2gen::MAX_INPUT_SLICES as u64 {
        warnings.push(format!(
            "block count {block_count} exceeds the spec's {}; increase the block size",
            nzbkit::par2gen::MAX_INPUT_SLICES
        ));
    }
    // The engine refuses a block over its ceiling, so say so here rather
    // than when the queued job fails: 30 GiB in 100 blocks is a 307 MiB
    // block (Gemini 4 sweep PF-06).
    if block_size > nzbkit::par2gen::MAX_CREATE_BLOCK_SIZE {
        warnings.push(format!(
            "block size {block_size} is over the {} PAR2 allows, so the create will refuse \
             this set; ask for more blocks",
            nzbkit::par2gen::MAX_CREATE_BLOCK_SIZE
        ));
    }
    if recovery == 0 {
        warnings.push("no recovery blocks: this set can verify but never repair".to_string());
    }
    if let Some(why) = refused {
        warnings.push(format!(
            "the create will refuse this set, so no recovery files are listed: {why}"
        ));
    }
    // A SET THE CREATE WOULD REFUSE, said in the pane rather than discovered
    // when the job fails. PAR2's exponents stop at 65535 and
    // `par2gen::check_create_inputs` refuses a create that would run past it,
    // but nothing here looked - so a `-f` near the ceiling drew a complete,
    // confident preview of a set that cannot exist. The predicate is the
    // engine's own (`pub` since 12 Sep 2026) rather than a second reading of
    // the rule, which is the same discipline the comment check below follows.
    if let Some((first, last)) = nzbkit::par2gen::spec_exponent_end(
        spec.first_recovery_block as usize,
        Some(recovery as usize),
    ) {
        warnings.push(format!(
            "recovery exponents {first}..{last} run past the PAR2 limit of 65535, so the \
             create will refuse this set: lower the recovery block count or the first \
             recovery block"
        ));
    }
    if spec.comment.is_empty() {
        // Nothing to say; the field is simply unused.
    } else if !capabilities_comment() {
        warnings.push(
            "this build writes no PAR2 comment packet, so the comment will not be stored"
                .to_string(),
        );
    } else if let Err(e) = nzbkit::par2gen::check_comment(&spec.comment) {
        // The create would REFUSE this comment, so say so in the pane
        // that is showing the user what the create will do rather than
        // letting them find out when it fails. The predicate is the
        // engine's own, not a second reading of the rule.
        warnings.push(format!("the comment will be refused: {e}"));
    }

    Ok(PlanPreview {
        block_size,
        block_count,
        padding_bytes,
        padding_pct: pct(padding_bytes, padded),
        efficiency_pct: pct(source_bytes, padded),
        recovery_blocks: recovery,
        recovery_percent: pct(recovery, block_count),
        recovery_bytes,
        total_bytes,
        files,
        command: command_line(&o, &members, spec, recovery),
        warnings,
        source_bytes,
        source_files: members.len() as u64,
    })
}

/// Whether this build writes the PAR2 comment packet. One predicate,
/// read by the planner and by `pf_capabilities`, so a pane that shows
/// the field and a capability that hides it cannot disagree.
///
/// TRUE since 12 Sep 2026: `par2gen::create_into_exact_with_comment`
/// writes the spec's optional `CommASCI` / `CommUni` packet and
/// `par2::Par2Set::comment` reads one back. What may be IN a comment is
/// not free-form - one carrying a control character other than newline,
/// carriage return or tab is REFUSED at the create
/// (`par2gen::check_comment`), and so is one past
/// `par2gen::MAX_COMMENT_BYTES` - so a host that lets a user paste
/// arbitrary bytes into the field must be ready for the create to fail
/// with that message rather than assume every field value is writable.
pub fn capabilities_comment() -> bool {
    true
}

/// Why the create would refuse `recovery` recovery blocks, or `None`
/// when it would write them. The predicate is the engine's
/// (`par2gen::check_recovery_count`, which the create's own shape check
/// calls), never a second copy of the ceiling here.
fn recovery_refusal(recovery: u64) -> Option<String> {
    nzbkit::par2gen::check_recovery_count(recovery)
        .err()
        .map(|e| e.to_string())
}

/// The recovery count the preview LAYS OUT: the resolved count when the
/// create would write it, and zero (the index alone) when it would not.
///
/// This is the seam that keeps the layout bounded. Every count it can
/// return is at most the creator's ceiling, so the volume list built
/// from it is at most that many entries however large the request
/// resolved - a recovery size of `u64::MAX` bytes included.
fn layout_recovery(recovery: u64, refused: Option<&str>) -> usize {
    match refused {
        Some(_) => 0,
        None => usize::try_from(recovery).unwrap_or(0),
    }
}

/// `x / y` as a percentage, with the only division-by-zero this file
/// can reach answered once.
fn pct(x: u64, y: u64) -> f64 {
    if y == 0 {
        return 0.0;
    }
    (x as f64) * 100.0 / (y as f64)
}

/// The set's base name: the output path without its `.par2` suffix,
/// which is what every volume's name is built on.
///
/// The suffix in ANY case, as `parfast::create` strips it: the engine
/// names `set.Par2`'s volumes `set.vol...par2`, and this used to answer
/// `set.Par2` for it, so the preview drew volumes the create never wrote
/// and the run's written-file report found none of its own files
/// (Gemini sweep H9).
pub fn base_name(output: &Path) -> String {
    let name = output
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    match name.len().checked_sub(5) {
        Some(cut)
            if name
                .get(cut..)
                .is_some_and(|tail| tail.eq_ignore_ascii_case(".par2")) =>
        {
            name[..cut].to_string()
        }
        _ => name,
    }
}

/// The `parfast c` line that would do this. See [`round_trips`] in the
/// tests: it is asserted to parse back into the same `Options`.
pub fn command_line(
    o: &parfast::cli::Options,
    members: &[PlannedMember],
    spec: &CreateSpec,
    recovery: u64,
) -> String {
    let mut parts = vec!["parfast".to_string(), "c".to_string()];
    for arg in command_args(o, members, spec, recovery) {
        parts.push(quote(&arg));
    }
    parts.join(" ")
}

/// The argv the line spells, unquoted - what the round-trip test feeds
/// back to `parfast::cli::parse`.
pub fn command_args(
    o: &parfast::cli::Options,
    members: &[PlannedMember],
    spec: &CreateSpec,
    recovery: u64,
) -> Vec<String> {
    let mut a = Vec::new();
    if let Some(s) = o.block_size {
        a.push(format!("-s{s}"));
    }
    if let Some(b) = o.block_count {
        a.push(format!("-b{b}"));
    }
    match o.redundancy {
        Some(parfast::cli::Redundancy::Percent(p)) => a.push(format!("-r{p}")),
        // `-r<c><n>` is a SCALED integer - k, m or g - and nothing
        // else, so a byte target that is not a clean multiple of one
        // of them has no `-r` spelling at all. It has an exact `-c`
        // one, because that is what the size resolves to anyway
        // (`parfast::create::recovery_blocks`: `bytes.div_ceil(block)`),
        // so the line says the same thing in the dialect that can hold
        // it rather than saying something close.
        Some(parfast::cli::Redundancy::TargetBytes(b)) => match scaled(b) {
            Some(spelling) => a.push(format!("-r{spelling}")),
            None => a.push(format!("-c{recovery}")),
        },
        None => {}
    }
    if let Some(c) = o.recovery_count {
        a.push(format!("-c{c}"));
    }
    if let Some(n) = o.recovery_files {
        a.push(format!("-n{n}"));
    }
    if o.uniform {
        a.push("-u".to_string());
    }
    if o.limit {
        a.push("-l".to_string());
    }
    // The two non-reference long options, spelled here for the same
    // reason every switch above is: `runner::run_create` re-parses this
    // argv and runs off the result, so a switch the line does not carry
    // is a switch the create does not get - however carefully the
    // `Options` it was resolved into were built.
    if let Some(n) = o.volume_blocks {
        a.push(format!("--volume-blocks={n}"));
    }
    if o.std_naming {
        a.push("--std-naming".to_string());
    }
    // And the third, which is the pane's Overwrite tick turned off.
    // It has to be ON THE LINE and not set on the far side of the
    // re-parse: the line is what the pane SHOWS, and a create the pane
    // says is protected whose copied command silently overwrites is the
    // pane lying about the one thing that tick is for.
    if o.no_clobber {
        a.push("--no-clobber".to_string());
    }
    if o.first_block != 0 {
        a.push(format!("-f{}", o.first_block));
    }
    if let Some(t) = o.threads {
        a.push(format!("-t{t}"));
    }
    if let Some(m) = o.mem_mb {
        a.push(format!("-m{m}"));
    }
    if let Some(b) = &o.basepath {
        a.push(format!("-B{}", b.display()));
    }
    if let Some(c) = &o.comment {
        a.push(format!("--comment={c}"));
    }
    // A set name or member that starts with `-` or `@` is a switch or a
    // listing to the parser unless the switches are ended first
    // (N-APP-03). Only then, so every other line - and the copied command
    // the preview shows - reads as it always did.
    let looks_like_a_switch = |p: &Path| p.to_string_lossy().starts_with(['-', '@']);
    if looks_like_a_switch(&spec.output) || members.iter().any(|m| looks_like_a_switch(&m.path)) {
        a.push("--".to_string());
    }
    a.push(spec.output.to_string_lossy().into_owned());
    for m in members {
        a.push(m.path.to_string_lossy().into_owned());
    }
    a
}

/// `-r`'s scaled spelling for a byte count, largest unit first, or
/// `None` for a count no unit divides.
fn scaled(bytes: u64) -> Option<String> {
    for (letter, unit) in [('g', 1u64 << 30), ('m', 1 << 20), ('k', 1 << 10)] {
        if bytes >= unit && bytes.is_multiple_of(unit) {
            return Some(format!("{letter}{}", bytes / unit));
        }
    }
    None
}

/// Shell quoting for the copied line, and nothing more: a path with a
/// space in it must survive a paste into a terminal.
pub(crate) fn quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./=+,:@%".contains(&b))
    {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::job::Perf;

    /// The Mythos 18 Nov 2026 sweep's planner regressions (G-F2, G-F4,
    /// G-F5), in a child file so this module's helpers are in scope.
    mod mythos_18nov;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "parfast-session-plan-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("temp dir");
        p
    }

    fn spec_over(dir: &Path, files: &[(&str, usize)]) -> CreateSpec {
        for (name, len) in files {
            std::fs::write(dir.join(name), vec![7u8; *len]).expect("fixture");
        }
        CreateSpec {
            sources: files
                .iter()
                .map(|(n, _)| Source {
                    path: dir.join(n),
                    recursive: false,
                })
                .collect(),
            path_mode: PathMode::Basename,
            base_path: None,
            block: None,
            recovery: None,
            output: dir.join("set.par2"),
            volumes: VolumeSpec::Pow2,
            first_recovery_block: 0,
            comment: String::new(),
            overwrite: false,
            std_naming: false,
            unicode: crate::job::UnicodePolicy::Auto,
            perf: Perf::default(),
        }
    }

    /// THE PROPERTY THAT MAKES THE PLANNER SAFE: the numbers are
    /// `parfast::create`'s own, so a preview and the create it previews
    /// cannot disagree. `-b` is a SEARCH and not a division (the
    /// per-file grid does not pool remainders), and this is the shape
    /// that proved it.
    #[test]
    fn the_grid_is_parfasts_own_search_and_not_a_division() {
        let d = tmp("grid");
        let mut spec = spec_over(&d, &[("a.bin", 40_000), ("b.bin", 17_000)]);
        spec.block = Some(BlockSpec::Count { count: 64 });
        let p = preview(&spec).expect("preview");
        assert_eq!(p.block_size, 896, "the reference's answer, not 40000/64");
        assert_eq!(p.block_count, 64);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Gemini 4 sweep PF-06: a block over the engine's ceiling is a create
    /// the engine refuses, and the pane says so before the job is queued.
    /// A sparse 600 MiB member in two blocks is a 300 MiB block.
    #[test]
    fn a_block_over_the_ceiling_is_warned_in_the_preview() {
        let d = tmp("bigblock");
        let mut spec = spec_over(&d, &[("a.bin", 4_096)]);
        std::fs::File::options()
            .write(true)
            .open(d.join("a.bin"))
            .unwrap()
            .set_len(600 << 20)
            .unwrap();
        spec.block = Some(BlockSpec::Count { count: 2 });
        let p = preview(&spec).expect("preview");
        assert!(
            p.block_size > nzbkit::par2gen::MAX_CREATE_BLOCK_SIZE,
            "{}",
            p.block_size
        );
        assert!(
            p.warnings.iter().any(|w| w.contains("over the")),
            "{:?}",
            p.warnings
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The padding is per FILE and never one pooled remainder.
    #[test]
    fn padding_is_the_sum_of_every_members_own_remainder() {
        let d = tmp("pad");
        let mut spec = spec_over(&d, &[("a.bin", 5_000), ("b.bin", 5_000)]);
        spec.block = Some(BlockSpec::Size { size: 4_096 });
        let p = preview(&spec).expect("preview");
        // Two members, two blocks each, 8,192 - 5,000 = 3,192 wasted in
        // each. A pooled division would have said 6,192.
        assert_eq!(p.block_count, 4);
        assert_eq!(p.padding_bytes, 2 * (8_192 - 5_000));
        assert_eq!(p.source_bytes, 10_000);
        assert!((p.efficiency_pct - 61.03515625).abs() < 1e-9, "{p:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The reference's percentage rule is round-to-nearest with a floor
    /// of one block, and the planner reads it rather than restating it.
    #[test]
    fn the_recovery_percentage_is_the_references_rounding() {
        let d = tmp("pct");
        let mut spec = spec_over(&d, &[("a.bin", 32_768)]);
        spec.block = Some(BlockSpec::Size { size: 1_024 });
        for (ask, want) in [(49u32, 16u64), (50, 16), (51, 16), (52, 17), (1, 1)] {
            spec.recovery = Some(RecoverySpec::Percent {
                percent: f64::from(ask),
            });
            let p = preview(&spec).expect("preview");
            assert_eq!(p.block_count, 32);
            assert_eq!(p.recovery_blocks, want, "-r{ask}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The comment reaches the run AND is priced in the preview, and
    /// the capability that lets a host show the field at all is on.
    ///
    /// The preview half is the one that has gone wrong before
    /// (`volume_limit_explicit`): a pane whose sizes are built on a
    /// different call from the create's writes a size the create then
    /// contradicts.
    #[test]
    fn the_comment_is_carried_and_priced() {
        assert!(capabilities_comment(), "the engine writes the packet now");
        let d = tmp("comment");
        let mut spec = spec_over(&d, &[("a.bin", 40_000)]);
        spec.block = Some(BlockSpec::Size { size: 2_048 });
        spec.recovery = Some(RecoverySpec::Count { count: 6 });

        let plain = preview(&spec).expect("preview");
        spec.comment = "a comment worth some bytes".to_string();
        let with = preview(&spec).expect("preview");
        assert!(
            with.warnings.iter().all(|w| !w.contains("comment")),
            "{:?}",
            with.warnings
        );
        assert!(
            with.total_bytes > plain.total_bytes,
            "the comment packet is priced: {} vs {}",
            with.total_bytes,
            plain.total_bytes
        );
        assert!(with.command.contains("--comment="));

        let members = expand_sources(&spec.sources, spec.path_mode, None, SourceRules::Par2)
            .expect("members")
            .members;
        let (o, _) = options_for(&spec, &members).expect("options");
        assert_eq!(o.comment.as_deref(), Some("a comment worth some bytes"));

        // A comment the ENGINE would refuse is said in the pane rather
        // than discovered when the create fails.
        spec.comment = "wipe \u{1b}[2J screen".to_string();
        let bad = preview(&spec).expect("preview");
        assert!(
            bad.warnings.iter().any(|w| w.contains("refused")),
            "{:?}",
            bad.warnings
        );

        // An untouched field is the absence of a comment: no switch on
        // the line and no bytes in the plan.
        spec.comment = String::new();
        let none = preview(&spec).expect("preview");
        assert!(!none.command.contains("--comment"));
        assert_eq!(none.total_bytes, plain.total_bytes);
        let (o, _) = options_for(&spec, &members).expect("options");
        assert_eq!(o.comment, None);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// THE ROUND TRIP. Every line the pane can copy must parse back
    /// into the same `Options` it was built from, or the command shown
    /// is not the command described.
    #[test]
    fn round_trips() {
        let d = tmp("cmd");
        let schemes = [
            VolumeSpec::Pow2,
            VolumeSpec::None,
            VolumeSpec::Uniform {
                files: Some(7),
                blocks_per_file: None,
                file_size: None,
            },
            VolumeSpec::Uniform {
                files: None,
                blocks_per_file: Some(4),
                file_size: None,
            },
            VolumeSpec::Pow2Limit {
                limit: Pow2Limit::Named("largest_source".to_string()),
            },
            // The two ceilings only parfast can spell, which makes
            // `--volume-blocks=N` part of the round trip rather than a
            // switch nothing reads back.
            VolumeSpec::Pow2Limit {
                limit: Pow2Limit::Blocks { blocks: 3 },
            },
            VolumeSpec::Pow2Limit {
                limit: Pow2Limit::Size { size: 100_000 },
            },
        ];
        let recoveries = [
            None,
            Some(RecoverySpec::Percent { percent: 10.0 }),
            Some(RecoverySpec::Count { count: 12 }),
            Some(RecoverySpec::Size { size: 1_000_000 }),
        ];
        for scheme in schemes {
            for recovery in recoveries {
                let mut spec = spec_over(&d, &[("a.bin", 40_000), ("b b.bin", 17_000)]);
                spec.volumes = scheme.clone();
                spec.recovery = recovery;
                spec.block = Some(BlockSpec::Size { size: 2_048 });
                spec.perf.threads = Some(3);
                // A comment with a space and an `=` in it, so the line
                // the pane copies survives both the shell quoting and
                // the parser's own `--opt=value` split.
                spec.comment = "ripped 2026-09-12 = retail".to_string();
                // Flipped across the sweep rather than doubling it: the
                // naming switch is independent of every other field on
                // the line, so one arm of each is the whole property.
                spec.std_naming = recovery.is_none();
                // The Overwrite tick, flipped across the sweep for the
                // same reason and with the OTHER parity, so both arms
                // of both switches are reached and the two are not
                // accidentally tested only together.
                spec.overwrite = recovery.is_some();
                let members =
                    expand_sources(&spec.sources, spec.path_mode, None, SourceRules::Par2)
                        .expect("members")
                        .members;
                // The WHOLE translation, scheme included - `options_for`
                // is what the runner gets, so it is what this must spell.
                let (o, _) = options_for(&spec, &members).expect("options");
                let lengths: Vec<u64> = members.iter().map(|m| m.length).collect();
                let (bs, bc, _) = grid(&o, &lengths);
                let rec = parfast::create::recovery_blocks(&o, bc, bs);
                let args = command_args(&o, &members, &spec, rec);
                let back = parfast::cli::parse("parfast", &{
                    let mut v = vec!["c".to_string()];
                    v.extend(args.iter().cloned());
                    v
                })
                .unwrap_or_else(|e| panic!("{args:?}: {}", e.message));
                assert_eq!(back.command, parfast::cli::Command::Create);
                let b = &back.opts;
                // Compared by what the options MEAN and not field for
                // field: a byte target that no `-r` unit divides is
                // spelled `-c`, which is the same set and a different
                // field. The assertion that matters is that the line
                // would build the set the pane just described.
                let (bs2, bc2, _) = grid(b, &lengths);
                assert_eq!((bs2, bc2), (bs, bc), "{args:?}: grid");
                let rec2 = parfast::create::recovery_blocks(b, bc2, bs2);
                assert_eq!(rec2, rec, "{args:?}: recovery blocks");
                let mut warn2 = Vec::new();
                let mut b2 = b.clone();
                apply_scheme_is_not_reapplied(&mut b2, &mut warn2);
                assert_eq!(
                    parfast::create::recovery_file_count(b, rec2),
                    parfast::create::recovery_file_count(&o, rec),
                    "{args:?}: volume count"
                );
                assert_eq!(
                    parfast::create::create_plan(b, rec2, 40_000, bs2),
                    parfast::create::create_plan(&o, rec, 40_000, bs),
                    "{args:?}: volume plan"
                );
                assert_eq!(b.std_naming, o.std_naming, "{args:?}: volume naming");
                // The one switch on this line that decides whether a
                // file survives, so the round trip is the whole of its
                // guarantee: a pane that says the set is protected and
                // hands over a line that overwrites has told the user
                // the opposite of the truth.
                assert_eq!(b.no_clobber, o.no_clobber, "{args:?}: no-clobber");
                assert_eq!(
                    o.no_clobber, !spec.overwrite,
                    "{args:?}: the Overwrite tick is what sets it"
                );
                assert_eq!(b.volume_blocks, o.volume_blocks, "{args:?}: volume ceiling");
                assert_eq!(b.threads, o.threads, "{args:?}");
                assert_eq!(b.comment, o.comment, "{args:?}: comment");
                assert_eq!(b.files.len(), o.files.len(), "{args:?}");
            }
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The scheme is already IN the parsed line's switches, so
    /// re-applying it would be applying it twice. Named rather than
    /// left as a bare comment so the round trip cannot quietly grow a
    /// second application later.
    fn apply_scheme_is_not_reapplied(_o: &mut parfast::cli::Options, _w: &mut Vec<String>) {}

    /// The pane SHOWS a command line, and with Overwrite unticked that
    /// line must carry `--no-clobber`.
    ///
    /// `round_trips` above proves the argv parses back; this proves the
    /// switch reaches the string a user can actually select and paste,
    /// which is a different claim and the one a user is hurt by. It was
    /// wrong for the first hour of `--no-clobber`'s life: the runner set
    /// the field on the far side of the re-parse, so the create WAS
    /// protected and the line the pane displayed beside it would have
    /// overwritten the set if anyone ran it.
    #[test]
    fn the_copied_line_carries_the_overwrite_decision() {
        let d = tmp("cmdclobber");
        let mut spec = spec_over(&d, &[("a.bin", 40_000)]);
        spec.block = Some(BlockSpec::Size { size: 2_048 });
        spec.recovery = Some(RecoverySpec::Count { count: 2 });

        spec.overwrite = false;
        let guarded = preview(&spec).expect("preview");
        assert!(
            guarded.command.contains("--no-clobber"),
            "the pane protects the set and its own line does not: {}",
            guarded.command
        );

        // And the control arm: ticking Overwrite takes it back off,
        // rather than the switch being unconditional.
        spec.overwrite = true;
        let plain = preview(&spec).expect("preview");
        assert!(
            !plain.command.contains("--no-clobber"),
            "Overwrite is ticked and the line still refuses: {}",
            plain.command
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A path with a space survives the paste, and a plain one is not
    /// dressed up in quotes nobody needs.
    #[test]
    fn the_copied_line_quotes_only_what_has_to_be_quoted() {
        assert_eq!(quote("/abs/a.bin"), "/abs/a.bin");
        assert_eq!(quote("-s1024"), "-s1024");
        assert_eq!(quote("/abs/b b.bin"), "'/abs/b b.bin'");
        assert_eq!(quote("it's"), r"'it'\''s'");
    }

    /// The five schemes each reach a DIFFERENT layout, which is the one
    /// thing a scheme picker has to be true for.
    #[test]
    fn each_scheme_reaches_its_own_layout() {
        let d = tmp("scheme");
        let mut spec = spec_over(&d, &[("a.bin", 200_000)]);
        spec.block = Some(BlockSpec::Size { size: 2_048 });
        spec.recovery = Some(RecoverySpec::Count { count: 20 });

        spec.volumes = VolumeSpec::Pow2;
        let pow2 = preview(&spec).expect("pow2");
        // 1 + 2 + 4 + 8 + 5, so five volumes plus the index.
        assert_eq!(pow2.files.len(), 6, "{:?}", pow2.files);
        assert_eq!(pow2.files[1].blocks, 1);
        assert_eq!(pow2.files[2].blocks, 2);

        spec.volumes = VolumeSpec::None;
        let one = preview(&spec).expect("none");
        assert_eq!(one.files.len(), 2);
        assert_eq!(one.files[1].blocks, 20);

        spec.volumes = VolumeSpec::Uniform {
            files: Some(4),
            blocks_per_file: None,
            file_size: None,
        };
        let even = preview(&spec).expect("uniform");
        assert_eq!(even.files.len(), 5);
        assert!(
            even.files[1..].iter().all(|f| f.blocks == 5),
            "{:?}",
            even.files
        );

        spec.volumes = VolumeSpec::Uniform {
            files: None,
            blocks_per_file: Some(5),
            file_size: None,
        };
        let per = preview(&spec).expect("blocks_per_file");
        assert_eq!(per.files.len(), 5);
        assert!(per.files[1..].iter().all(|f| f.blocks == 5));

        // `-l` caps a volume at the largest SOURCE file, which over a
        // single 200,000-byte member at 2,048 is 97 blocks - well above
        // the 20 this set has - so the ceiling changes nothing here.
        // That is the point: the preview shows what the create will
        // actually write.
        spec.volumes = VolumeSpec::Pow2Limit {
            limit: Pow2Limit::Named("largest_source".to_string()),
        };
        let limited = preview(&spec).expect("pow2_limit");
        assert_eq!(
            limited.files.iter().map(|f| f.blocks).collect::<Vec<_>>(),
            pow2.files.iter().map(|f| f.blocks).collect::<Vec<_>>()
        );

        // An EXPLICIT ceiling IS carried since 12 Sep 2026, through
        // parfast's own `--volume-blocks=N`. Three is under the
        // eight-block volume the exponential plan above has, so the
        // layout must actually move - a ceiling that changed nothing
        // would pass an "is it honoured?" assertion by doing nothing.
        spec.volumes = VolumeSpec::Pow2Limit {
            limit: Pow2Limit::Blocks { blocks: 3 },
        };
        let capped = preview(&spec).expect("pow2_limit blocks");
        assert!(
            capped.warnings.is_empty(),
            "an exact ceiling has nothing to apologise for: {:?}",
            capped.warnings
        );
        assert!(
            capped.files[1..].iter().all(|f| f.blocks <= 3),
            "the ceiling must bind: {:?}",
            capped.files
        );
        assert!(
            capped.files.len() > pow2.files.len(),
            "a binding ceiling splits further than the plan it caps"
        );
        // The copied command line carries it too, which is the whole
        // reason the run honours it: `runner::run_create` re-parses
        // exactly this.
        assert!(
            capped.command.contains("--volume-blocks=3"),
            "{}",
            capped.command
        );

        // A ceiling in BYTES becomes one in blocks at this block size,
        // and the preview says which number it became rather than
        // leaving the user to work it out from the file sizes.
        spec.volumes = VolumeSpec::Pow2Limit {
            limit: Pow2Limit::Size {
                size: 3 * (2_048 + 68),
            },
        };
        let sized = preview(&spec).expect("pow2_limit size");
        assert!(
            sized.files[1..].iter().all(|f| f.blocks <= 3),
            "{:?}",
            sized.files
        );
        assert!(
            sized
                .warnings
                .iter()
                .any(|w| w.contains("3 recovery block(s)")),
            "the resolved block count must be said out loud: {:?}",
            sized.warnings
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Every planned file's size is `par2gen`'s, and their sum is what
    /// the pane calls "total".
    #[test]
    fn the_total_is_the_sum_of_the_planned_files() {
        let d = tmp("total");
        let mut spec = spec_over(&d, &[("a.bin", 100_000)]);
        spec.block = Some(BlockSpec::Size { size: 4_096 });
        spec.recovery = Some(RecoverySpec::Count { count: 8 });
        let p = preview(&spec).expect("preview");
        assert_eq!(p.total_bytes, p.files.iter().map(|f| f.size).sum::<u64>());
        assert_eq!(p.recovery_bytes, 8 * 4_096);
        assert!(p.files[0].blocks == 0, "the index carries no parity");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A SET THE CREATE WOULD REFUSE is said in the pane, because a
    /// preview of an impossible set is worse than no preview.
    ///
    /// PAR2's exponents stop at 65535 and `par2gen::check_create_inputs`
    /// refuses a create that would run past it. `preview` did not look
    /// until 12 Sep 2026, so `-f` near the ceiling drew a complete,
    /// confident pane for a set that cannot exist - and the predicate
    /// here is the engine's own rather than a second reading of `>
    /// 65535`, so the two cannot drift.
    #[test]
    fn a_set_whose_exponents_run_past_the_spec_is_said_out_loud() {
        let d = tmp("exponents");
        let mut spec = spec_over(&d, &[("a.bin", 200_000)]);
        spec.block = Some(BlockSpec::Size { size: 2_048 });
        spec.recovery = Some(RecoverySpec::Count { count: 40 });

        // Far from the ceiling: nothing to say.
        spec.first_recovery_block = 0;
        let fine = preview(&spec).expect("preview");
        assert!(
            fine.warnings.iter().all(|w| !w.contains("65535")),
            "{:?}",
            fine.warnings
        );

        // 65_500 + 40 runs past it, and since the Mythos sweep's M41 the
        // CLI's PARSER refuses the switch first: `-f` past 32768 is
        // "Invalid first block option" at exit 3, so the preview refuses
        // it in those words (`options_for` runs the parser over the line).
        // The exponent-end warning stays for a count a percentage or a
        // size resolves to, which no switch range bounds.
        spec.first_recovery_block = 65_500;
        let over = preview(&spec).expect_err("the parser refuses -f65500");
        assert_eq!(over.code, "bad_plan", "{over:?}");
        assert!(
            over.message.contains("Invalid first block option"),
            "{over:?}"
        );

        // The highest `-f` the parser takes, with a count that ends well
        // inside 65535, says nothing.
        spec.first_recovery_block = 32_768;
        let exact = preview(&spec).expect("preview");
        assert!(
            exact.warnings.iter().all(|w| !w.contains("65535")),
            "{:?}",
            exact.warnings
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Every volume scheme the Create pane can ask for, so a refusal is
    /// checked under each one rather than under the default alone.
    fn every_volume_scheme() -> Vec<VolumeSpec> {
        let mib = 1u64 << 20;
        vec![
            VolumeSpec::None,
            VolumeSpec::Pow2,
            VolumeSpec::Uniform {
                files: None,
                blocks_per_file: None,
                file_size: None,
            },
            VolumeSpec::Uniform {
                files: Some(7),
                blocks_per_file: None,
                file_size: None,
            },
            VolumeSpec::Uniform {
                files: None,
                blocks_per_file: Some(1),
                file_size: None,
            },
            VolumeSpec::Uniform {
                files: None,
                blocks_per_file: None,
                file_size: Some(64 * mib),
            },
            VolumeSpec::Pow2Limit {
                limit: Pow2Limit::Named("largest_source".to_string()),
            },
            VolumeSpec::Pow2Limit {
                limit: Pow2Limit::Blocks { blocks: 1 },
            },
            VolumeSpec::Pow2Limit {
                limit: Pow2Limit::Size { size: 64 * mib },
            },
        ]
    }

    /// The recovery count `preview` resolves for `spec`, by the same
    /// calls it makes, without laying anything out.
    fn resolved_recovery(spec: &CreateSpec) -> u64 {
        let Expansion { members, .. } = expand_sources(
            &spec.sources,
            spec.path_mode,
            spec.base_path.as_deref(),
            SourceRules::Par2,
        )
        .expect("sources");
        let (o, _) = options_for(spec, &members).expect("options");
        let lengths: Vec<u64> = members.iter().map(|m| m.length).collect();
        let (block_size, block_count, _) = grid(&o, &lengths);
        parfast::create::recovery_blocks(&o, block_count, block_size)
    }

    /// A RECOVERY COUNT THE CREATE REFUSES is said in the pane, and no
    /// volume is laid out for it, under every volume scheme.
    ///
    /// The reviewer's repro: a 4-byte source at a 1 MiB block asking for
    /// 32,769 recovery blocks drew eighteen files and no warning, and
    /// the same request through `parfast c` failed with "32769 recovery
    /// slices exceeds the PAR2 limit of 32768". The boundary is the
    /// engine's (`par2gen::check_recovery_count`), so 32,768 is a full
    /// layout and 32,769 is the index alone plus the create's own words.
    #[test]
    fn a_recovery_count_the_create_refuses_is_said_before_any_layout() {
        let d = tmp("recovceil");
        let ceiling = nzbkit::par2gen::MAX_INPUT_SLICES as u64;
        for volumes in every_volume_scheme() {
            let mut spec = spec_over(&d, &[("data.bin", 4)]);
            spec.block = Some(BlockSpec::Size { size: 1 << 20 });
            spec.volumes = volumes.clone();

            spec.recovery = Some(RecoverySpec::Count { count: ceiling });
            let fine = preview(&spec).expect("preview");
            assert_eq!(fine.recovery_blocks, ceiling, "{volumes:?}");
            assert!(
                fine.warnings.iter().all(|w| !w.contains("will refuse")),
                "{volumes:?}: {:?}",
                fine.warnings
            );
            assert!(fine.files.len() > 1, "{volumes:?}: volumes are listed");
            assert_eq!(
                fine.files.iter().map(|f| f.blocks).sum::<u64>(),
                ceiling,
                "{volumes:?}: every slice is in some volume"
            );

            spec.recovery = Some(RecoverySpec::Count { count: ceiling + 1 });
            let over = preview(&spec).expect("a refusal is a warning, not an error");
            assert_eq!(over.recovery_blocks, ceiling + 1, "{volumes:?}");
            assert!(
                over.warnings.iter().any(|w| w.contains("will refuse")
                    && w.contains("32769 recovery slices exceeds the PAR2 limit")),
                "{volumes:?}: {:?}",
                over.warnings
            );
            assert_eq!(over.files.len(), 1, "{volumes:?}: the index alone");
            assert_eq!(over.files[0].blocks, 0, "{volumes:?}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A recovery SIZE or PERCENTAGE can resolve far past the ceiling, and
    /// the count the layout is handed stays bounded whatever was asked.
    ///
    /// Tested at the seam (`layout_recovery`) and not by previewing the
    /// huge ask, so a regression fails here as an assertion rather than as
    /// an allocation the size of the request. The preview half uses a
    /// size that is over the ceiling but cheap to lay out either way.
    #[test]
    fn a_huge_recovery_ask_never_reaches_the_layout() {
        let d = tmp("recovhuge");
        let ceiling = nzbkit::par2gen::MAX_INPUT_SLICES;
        for volumes in every_volume_scheme() {
            let mut spec = spec_over(&d, &[("data.bin", 4)]);
            spec.block = Some(BlockSpec::Size { size: 1 << 20 });
            spec.volumes = volumes.clone();
            for ask in [
                RecoverySpec::Size { size: u64::MAX },
                RecoverySpec::Size { size: 1 << 50 },
                RecoverySpec::Percent { percent: 1e12 },
                RecoverySpec::Count { count: u64::MAX },
            ] {
                spec.recovery = Some(ask);
                let recovery = resolved_recovery(&spec);
                assert!(
                    recovery > ceiling as u64,
                    "{ask:?} resolves past the ceiling"
                );
                let refused = recovery_refusal(recovery);
                assert!(refused.is_some(), "{volumes:?} {ask:?}");
                assert_eq!(layout_recovery(recovery, refused.as_deref()), 0);
            }
            // Every count the seam passes on is one the create writes.
            for recovery in [0u64, 1, ceiling as u64] {
                let refused = recovery_refusal(recovery);
                assert!(refused.is_none(), "{recovery}");
                assert_eq!(
                    layout_recovery(recovery, refused.as_deref()),
                    recovery as usize
                );
            }

            // Through the whole preview, at a size just over the ceiling.
            spec.recovery = Some(RecoverySpec::Size {
                size: (ceiling as u64 + 100) << 20,
            });
            let p = preview(&spec).expect("preview");
            // 97 past the ceiling and not 100: a byte target is priced by
            // the reference's accounting since the 18 Nov parfast sweep's
            // finding 16 (`parfast::create::recovery_blocks_for`), which
            // charges every recovery block its 70-byte packet header and
            // every file 21 bytes a source block, rounding down - so
            // (ceiling + 100) MiB over a 1 MiB block buys 32,865 blocks,
            // not 32,868. Measured against par2cmdline 1.3.0 at a scale it
            // will create (`-s65536 -rk6400` over one 4-byte member):
            // 99 blocks, where the old divide-and-round-up answered 100.
            assert_eq!(p.recovery_blocks, ceiling as u64 + 97, "{volumes:?}");
            assert_eq!(p.files.len(), 1, "{volumes:?}");
            assert!(
                p.warnings.iter().any(|w| w.contains("will refuse")),
                "{volumes:?}: {:?}",
                p.warnings
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// An explicit block COUNT below the file count is REFUSED by the
    /// preview, because the create refuses it ("Block count (2) cannot be
    /// smaller than the number of files(3).", exit 3, as par2cmdline).
    ///
    /// It used to be drawn as a plan with a note, under a comment saying
    /// the engine accepts it; the run then failed (Mythos sweep 18 Nov
    /// 2026, G-F2). A reachable count is spelt as `-b` exactly as before,
    /// and the DEFAULT count is not spelt at all: see
    /// `mythos_18nov::the_default_block_count_is_a_goal_and_not_a_b`.
    #[test]
    fn a_block_count_below_the_file_count_is_refused_as_the_create_refuses_it() {
        let d = tmp("unreachable");
        let mut spec = spec_over(
            &d,
            &[("a.bin", 10_000), ("b.bin", 10_000), ("c.bin", 10_000)],
        );
        spec.block = Some(BlockSpec::Count { count: 2 });
        let e = preview(&spec).expect_err("a count below the file count is refused");
        assert_eq!(e.code, "block_count_below_files", "{e:?}");
        assert!(e.message.contains("fewer than the 3 files"), "{e:?}");

        // The boundary: a count equal to the file count is a plan, and it
        // is spelt on the line the run re-parses.
        spec.block = Some(BlockSpec::Count { count: 3 });
        let ok = preview(&spec).expect("preview");
        assert_eq!(ok.block_count, 3);
        assert!(ok.command.split(' ').any(|a| a == "-b3"), "{}", ok.command);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A directory source contributes its files; `recursive` reaches
    /// the tree; a `.par2` and a dot-file the WALK finds are not members,
    /// and are counted in `left_out` (decision D4; a named one is a
    /// member, `queue::tests::mythos_18nov`). Not the reference's walk,
    /// which takes both: see `SourceRules::Par2`.
    #[test]
    fn a_directory_source_expands_the_way_the_reference_walks_it() {
        let d = tmp("walk");
        std::fs::create_dir_all(d.join("sub")).expect("sub");
        for (p, n) in [
            ("a.bin", 10usize),
            (".hidden", 10),
            ("old.par2", 10),
            ("sub/b.bin", 10),
        ] {
            std::fs::write(d.join(p), vec![1u8; n]).expect("fixture");
        }
        let flat = expand_sources(
            &[Source {
                path: d.clone(),
                recursive: false,
            }],
            PathMode::Basename,
            None,
            SourceRules::Par2,
        )
        .expect("flat");
        assert_eq!(
            flat.members
                .iter()
                .map(|m| m.name.as_str())
                .collect::<Vec<_>>(),
            vec!["a.bin"]
        );
        let deep = expand_sources(
            &[Source {
                path: d.clone(),
                recursive: true,
            }],
            PathMode::Relative,
            Some(&d),
            SourceRules::Par2,
        )
        .expect("deep");
        let mut names: Vec<&str> = deep.members.iter().map(|m| m.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, vec!["a.bin", "sub/b.bin"]);
        assert_eq!(deep.left_out.hidden, vec![d.join(".hidden")]);
        assert_eq!(deep.left_out.par2, vec![d.join("old.par2")]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_source_that_is_not_there_is_an_error_and_not_a_quiet_omission() {
        let e = expand_sources(
            &[Source {
                path: PathBuf::from("/nonexistent/parfast-session/x.bin"),
                recursive: false,
            }],
            PathMode::Basename,
            None,
            SourceRules::Par2,
        )
        .expect_err("a missing source refuses");
        assert_eq!(e.code, "missing_source");
    }

    #[cfg(unix)]
    fn mkfifo_at(p: &Path) {
        unsafe extern "C" {
            #[link_name = "mkfifo"]
            fn mkfifo(path: *const std::ffi::c_char, mode: u32) -> i32;
        }
        let c = std::ffi::CString::new(p.to_string_lossy().as_bytes()).expect("cstr");
        // SAFETY: `c` is a NUL-terminated C string that outlives the
        // call, which is all `mkfifo(2)` asks of its argument.
        assert_eq!(unsafe { mkfifo(c.as_ptr(), 0o644) }, 0, "mkfifo {p:?}");
    }

    /// The sentences a user actually reads, spelled out - the three are
    /// built with `\` line continuations, and the classic slip there is
    /// a word joined to the next with no space. A `contains` assertion
    /// cannot see it.
    #[test]
    fn the_coverage_lines_read_as_sentences() {
        let l = LeftOut {
            dirs: vec![
                (PathBuf::from("/vol/.Trashes"), "Permission denied".into()),
                (PathBuf::from("/vol/a"), "Permission denied".into()),
                (PathBuf::from("/vol/b"), "Permission denied".into()),
                (PathBuf::from("/vol/c"), "Permission denied".into()),
            ],
            links: 2,
            special: 1,
            hidden: ["/vol/x/.git", "/vol/.env", "/vol/.DS_Store", "/vol/x/.idea"]
                .iter()
                .map(PathBuf::from)
                .collect(),
            par2: vec![PathBuf::from("/vol/old.par2")],
            unspellable: 1,
        };
        assert_eq!(
            l.lines(),
            vec![
                "4 folder(s) could not be read and are NOT protected: \
                 /vol/.Trashes (Permission denied), /vol/a (Permission denied), \
                 /vol/b (Permission denied), and 1 more"
                    .to_string(),
                "2 link(s) were found and are not protected: a walk never leaves \
                 the folder you chose. Add what a link points at as its own source."
                    .to_string(),
                "1 item(s) are not ordinary files (a pipe, a socket, a device) \
                 and are not protected"
                    .to_string(),
                "4 hidden item(s) (a name starting with a dot) in the folders you chose are \
                 NOT protected: .git, .env, .DS_Store, and 1 more. Add one as its own source \
                 to protect it."
                    .to_string(),
                "1 .par2 file(s) in the folders you chose are NOT protected, as another \
                 set's recovery files: old.par2. Add one as its own source to protect it."
                    .to_string(),
                "1 file(s) have a name that is not valid Unicode, which a recovery set \
                 cannot record, and are NOT protected"
                    .to_string(),
            ]
        );
        assert!(LeftOut::default().is_empty());
        assert!(LeftOut::default().lines().is_empty());
    }

    /// A WALK NEVER LEAVES THE FOLDER IT WAS POINTED AT, and `loop -> .`
    /// is the shape that proved it did.
    ///
    /// Before 17 Sep 2026 this walked the link, and then walked it
    /// again from inside itself, until macOS's 32-link `stat` limit
    /// stopped it: one file, 33 members, 33 FileDesc packets carrying
    /// ONE name. `add`'s path dedupe cannot see it - the 33 spellings
    /// are 33 different paths.
    #[cfg(unix)]
    #[test]
    fn a_link_that_points_back_up_the_tree_does_not_multiply_the_set() {
        let d = tmp("loop");
        std::fs::write(d.join("f.bin"), vec![3u8; 10]).expect("fixture");
        std::os::unix::fs::symlink(".", d.join("loop")).expect("symlink");
        let got = expand_sources(
            &[Source {
                path: d.clone(),
                recursive: true,
            }],
            PathMode::Basename,
            None,
            SourceRules::Par2,
        )
        .expect("expand");
        let names: Vec<&str> = got.members.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, vec!["f.bin"], "one file, protected once");
        assert_eq!(got.left_out.links, 1, "and the link is STATED: {got:?}");
        assert!(
            got.left_out.lines().iter().any(|w| w.contains("link")),
            "{:?}",
            got.left_out.lines()
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The same defect's other half, and the worse one: a link in a
    /// source folder used to put its TARGET in the recovery set. The
    /// first fixture written for the test above pointed at the system
    /// temp directory by accident and the walk protected it.
    #[cfg(unix)]
    #[test]
    fn a_walk_never_protects_what_is_outside_the_folder_it_was_given() {
        let d = tmp("escape");
        let inside = d.join("chosen");
        let outside = d.join("elsewhere");
        std::fs::create_dir_all(&inside).expect("inside");
        std::fs::create_dir_all(&outside).expect("outside");
        std::fs::write(inside.join("mine.bin"), vec![3u8; 10]).expect("fixture");
        std::fs::write(outside.join("theirs.bin"), vec![4u8; 10]).expect("fixture");
        std::os::unix::fs::symlink(&outside, inside.join("out")).expect("symlink");
        let got = expand_sources(
            &[Source {
                path: inside.clone(),
                recursive: true,
            }],
            PathMode::Basename,
            None,
            SourceRules::Par2,
        )
        .expect("expand");
        let names: Vec<&str> = got.members.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, vec!["mine.bin"], "the link's target is not ours");
        assert_eq!(got.left_out.links, 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A fifo stats as a zero-length file and OPENS by blocking until a
    /// writer appears. `checksum::write_text_watched` opens every
    /// member, inside the one call the cancel gate cannot interrupt, so
    /// a fifo reaching a member list is a hang and not an oddity. It
    /// reached one until 17 Sep 2026, under `SourceRules::All` - the
    /// checksum rule, which is exactly the caller that opens.
    #[cfg(unix)]
    #[test]
    fn a_fifo_in_the_folder_is_never_a_member() {
        let d = tmp("fifo");
        std::fs::write(d.join("f.bin"), vec![3u8; 10]).expect("fixture");
        mkfifo_at(&d.join("pipe"));
        let got = expand_sources(
            &[Source {
                path: d.clone(),
                recursive: true,
            }],
            PathMode::Basename,
            None,
            SourceRules::All,
        )
        .expect("expand");
        let names: Vec<&str> = got.members.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, vec!["f.bin"], "the fifo is not an ordinary file");
        assert_eq!(got.left_out.special, 1, "and it is STATED: {got:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A fifo NAMED as a source is refused rather than dropped, for the
    /// reason the missing-source test below gives: what the user
    /// pointed at is not something the manifest can quietly leave out.
    #[cfg(unix)]
    #[test]
    fn a_named_source_that_is_not_an_ordinary_file_is_refused() {
        let d = tmp("named-fifo");
        let pipe = d.join("pipe");
        mkfifo_at(&pipe);
        let e = expand_sources(
            &[Source {
                path: pipe,
                recursive: false,
            }],
            PathMode::Basename,
            None,
            SourceRules::All,
        )
        .expect_err("a fifo is not protectable");
        assert_eq!(e.code, "unsupported_source");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A SUBTREE THAT CANNOT BE ENUMERATED IS REPORTED, NOT DROPPED -
    /// and not refused either. One unreadable `.Trashes` must not stop
    /// a create over the volume that holds it, so the walk keeps going
    /// and the folder's name reaches `warnings`.
    #[cfg(unix)]
    #[test]
    fn a_folder_that_cannot_be_read_is_named_and_the_plan_still_builds() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmp("unreadable");
        let shut = d.join("shut");
        std::fs::create_dir_all(&shut).expect("shut");
        std::fs::write(shut.join("hidden.bin"), vec![5u8; 10]).expect("fixture");
        std::fs::write(d.join("seen.bin"), vec![3u8; 10]).expect("fixture");
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o000)).expect("chmod");
        // root reads a 0o000 directory anyway, and then there is nothing
        // to observe. Say so rather than asserting something false.
        if std::fs::read_dir(&shut).is_ok() {
            let _ = std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o755));
            let _ = std::fs::remove_dir_all(&d);
            eprintln!("skipped: this user can read a 0o000 directory");
            return;
        }
        let got = expand_sources(
            &[Source {
                path: d.clone(),
                recursive: true,
            }],
            PathMode::Basename,
            None,
            SourceRules::Par2,
        )
        .expect("an unreadable subtree is not a refusal");
        let names: Vec<&str> = got.members.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, vec!["seen.bin"]);
        assert_eq!(got.left_out.dirs.len(), 1, "{got:?}");
        assert_eq!(got.left_out.dirs[0].0, shut);
        let said = got.left_out.lines();
        assert!(
            said.iter().any(|w| w.contains("shut") && w.contains("NOT")),
            "the folder is NAMED, because the path is the whole of the fix: {said:?}"
        );

        // And the pane says it, ahead of the arithmetic's own notes.
        let spec = CreateSpec {
            sources: vec![Source {
                path: d.clone(),
                recursive: true,
            }],
            ..spec_over(&d, &[])
        };
        let p = preview(&spec).expect("preview");
        assert!(
            p.warnings.first().is_some_and(|w| w.contains("shut")),
            "coverage comes first: {:?}",
            p.warnings
        );
        assert_eq!(p.source_files, 1);

        let _ = std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o755));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Two spellings of ONE file are one member, or the set carries two
    /// FileDesc packets with the same name over the same bytes.
    #[cfg(unix)]
    #[test]
    fn two_spellings_of_one_file_are_one_member() {
        let d = tmp("alias");
        std::fs::create_dir_all(d.join("real")).expect("real");
        std::fs::write(d.join("real/f.bin"), vec![3u8; 10]).expect("fixture");
        std::os::unix::fs::symlink("real", d.join("link")).expect("symlink");
        let got = expand_sources(
            &[
                Source {
                    path: d.join("real/f.bin"),
                    recursive: false,
                },
                Source {
                    path: d.join("link/f.bin"),
                    recursive: false,
                },
            ],
            PathMode::Basename,
            None,
            SourceRules::Par2,
        )
        .expect("expand");
        assert_eq!(got.members.len(), 1, "one file, one member: {got:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The other half of that rule, and why the key is the canonical
    /// PATH and not the inode: two HARD LINKS are one inode and two real
    /// names, and a create asked for both is being asked for both.
    #[cfg(unix)]
    #[test]
    fn two_hard_links_are_two_members_because_par2_protects_names() {
        let d = tmp("hardlink");
        std::fs::write(d.join("a.bin"), vec![3u8; 10]).expect("fixture");
        std::fs::hard_link(d.join("a.bin"), d.join("b.bin")).expect("hard link");
        let got = expand_sources(
            &[Source {
                path: d.clone(),
                recursive: false,
            }],
            PathMode::Basename,
            None,
            SourceRules::Par2,
        )
        .expect("expand");
        let mut names: Vec<&str> = got.members.iter().map(|m| m.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, vec!["a.bin", "b.bin"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_base_name_drops_one_par2_suffix_and_no_more() {
        assert_eq!(base_name(Path::new("/abs/set.par2")), "set");
        assert_eq!(base_name(Path::new("/abs/set.part1.par2")), "set.part1");
        assert_eq!(base_name(Path::new("/abs/set")), "set");
        // Any case, as the engine strips it.
        assert_eq!(base_name(Path::new("/abs/set.PAR2")), "set");
        assert_eq!(base_name(Path::new("/abs/set.Par2")), "set");
        // A multi-byte name shorter-than-it-looks is not sliced mid-char.
        assert_eq!(
            base_name(Path::new("/abs/\u{e9}\u{20ac}\u{20ac}")),
            "\u{e9}\u{20ac}\u{20ac}"
        );
    }

    /// A6: Basename mode with the set written somewhere else is given
    /// the source folder as `-B`, so the run stores the bare names the
    /// pane shows; with the set beside its sources nothing changes.
    #[test]
    fn a_basename_set_written_elsewhere_gets_its_source_folder_as_base() {
        let d = tmp("basename-elsewhere");
        let src = d.join("src");
        let out = d.join("out");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&out).unwrap();
        let mut spec = spec_over(&src, &[("a.bin", 9_000), ("b.bin", 4_000)]);
        let beside = preview(&spec).expect("beside");
        assert!(!beside.command.contains("-B"), "{}", beside.command);
        spec.output = out.join("set.par2");
        let members = expand_sources(&spec.sources, spec.path_mode, None, SourceRules::Par2)
            .unwrap()
            .members;
        let (o, warnings) = options_for(&spec, &members).expect("options");
        assert_eq!(o.basepath.as_deref(), Some(src.as_path()));
        assert!(warnings.is_empty(), "{warnings:?}");
        // Two folders: their common folder, said out loud.
        std::fs::create_dir_all(src.join("deeper")).unwrap();
        std::fs::write(src.join("deeper/c.bin"), vec![3u8; 100]).unwrap();
        spec.sources.push(Source {
            path: src.join("deeper/c.bin"),
            recursive: false,
        });
        let members = expand_sources(&spec.sources, spec.path_mode, None, SourceRules::Par2)
            .unwrap()
            .members;
        let (o, warnings) = options_for(&spec, &members).expect("options");
        assert_eq!(o.basepath.as_deref(), Some(src.as_path()));
        assert!(
            warnings.iter().any(|w| w.contains("more than one folder")),
            "{warnings:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Planner B2: an EMPTY base path is no base path - never a bare
    /// `-B` that would swallow the next argument.
    #[test]
    fn an_empty_base_path_spells_no_dash_b() {
        let d = tmp("empty-base");
        let mut spec = spec_over(&d, &[("a.bin", 9_000)]);
        spec.path_mode = PathMode::Relative;
        spec.base_path = Some(PathBuf::new());
        let p = preview(&spec).expect("preview");
        assert!(!p.command.contains(" -B"), "{}", p.command);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A38: a volume count the create would REFUSE is resolved before
    /// either side sees it - none at all with no recovery blocks, and no
    /// more files than blocks.
    #[test]
    fn a_volume_count_the_create_refuses_is_resolved_for_both_sides() {
        let d = tmp("volcount");
        let mut spec = spec_over(&d, &[("a.bin", 64_000)]);
        spec.block = Some(BlockSpec::Size { size: 4_096 });
        spec.recovery = Some(RecoverySpec::Count { count: 0 });
        spec.volumes = VolumeSpec::None;
        let members = expand_sources(&spec.sources, spec.path_mode, None, SourceRules::Par2)
            .unwrap()
            .members;
        let (o, _) = options_for(&spec, &members).expect("options");
        assert_eq!(
            o.recovery_files, None,
            "-n1 over no recovery blocks is refused"
        );
        spec.recovery = Some(RecoverySpec::Count { count: 4 });
        spec.volumes = VolumeSpec::Uniform {
            files: Some(30),
            blocks_per_file: None,
            file_size: None,
        };
        let (o, warnings) = options_for(&spec, &members).expect("options");
        assert_eq!(o.recovery_files, Some(4));
        assert!(
            warnings.iter().any(|w| w.contains("30 recovery files")),
            "{warnings:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Planner B1: the empty files the create skips are not counted by
    /// the pane either, and it says so.
    #[test]
    fn empty_files_are_left_out_of_the_preview_and_said() {
        let d = tmp("empties");
        let spec = spec_over(&d, &[("a.bin", 9_000), ("empty.bin", 0)]);
        let p = preview(&spec).expect("preview");
        assert_eq!(p.source_files, 1, "{p:?}");
        assert!(
            p.warnings.iter().any(|w| w.contains("1 empty file")),
            "{:?}",
            p.warnings
        );
        assert!(!p.command.contains("empty.bin"), "{}", p.command);
        let only_empty = spec_over(&d, &[("empty.bin", 0)]);
        assert_eq!(
            preview(&only_empty).expect_err("nothing to protect").code,
            "no_sources"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review item 3: sources all in a SUBFOLDER of the output folder
    /// keep the reference's default - no `-B`, stored as `sub/a.bin` -
    /// because that is what a verify of the set from its own folder
    /// resolves. And the pane names them that way too.
    #[test]
    fn sources_in_a_subfolder_of_the_output_keep_their_folder_in_the_name() {
        let d = tmp("subfolder");
        let sub = d.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let mut spec = spec_over(&sub, &[("a.bin", 9_000), ("b.bin", 4_000)]);
        spec.output = d.join("set.par2");
        let members = expand_sources(&spec.sources, spec.path_mode, None, SourceRules::Par2)
            .unwrap()
            .members;
        let (kept, said) = par2_members(&spec, members).expect("members");
        assert!(said.is_empty(), "{said:?}");
        let names: Vec<&str> = kept.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, ["sub/a.bin", "sub/b.bin"]);
        let (o, _) = options_for(&spec, &kept).expect("options");
        assert_eq!(o.basepath, None, "no -B: the reference's default");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// 19 Nov 2026 parfast sweep F31 part 2: a Relative base spelt
    /// through a symlinked alias (`/tmp/...`) over members spelt through
    /// the real path (`/private/tmp/...`). The member is named by its
    /// place below the base and the preview succeeds, as with the base
    /// spelt the members' way.
    #[cfg(unix)]
    #[test]
    fn a_relative_base_through_an_alias_names_members_below_it() {
        let d = tmp("relative-alias");
        let real = std::fs::canonicalize(&d).unwrap().join("real");
        std::fs::create_dir_all(real.join("sub")).unwrap();
        let alias = d.join("alias");
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        let mut spec = spec_over(&real.join("sub"), &[("a.bin", 9_000)]);
        spec.output = real.join("set.par2");
        spec.path_mode = PathMode::Relative;
        spec.base_path = Some(alias.clone());
        let p = preview(&spec).expect("preview");
        assert_eq!(p.source_files, 1, "{p:?}");
        assert!(
            p.command.contains("sub/a.bin") || p.command.contains("a.bin"),
            "{}",
            p.command
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review item 4a: Relative mode with NO base path, over sources
    /// outside the output folder, which the create now ignores - the pane
    /// leaves them out too and says so, or refuses when nothing is left.
    #[test]
    fn relative_without_a_base_leaves_out_what_the_create_ignores() {
        let d = tmp("relative-nobase");
        let (src, out) = (d.join("src"), d.join("out"));
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&out).unwrap();
        let mut spec = spec_over(&src, &[("far.bin", 9_000)]);
        std::fs::write(out.join("near.bin"), vec![1u8; 5_000]).unwrap();
        spec.sources.push(Source {
            path: out.join("near.bin"),
            recursive: false,
        });
        spec.output = out.join("set.par2");
        spec.path_mode = PathMode::Relative;
        let p = preview(&spec).expect("preview");
        assert_eq!(p.source_files, 1, "{p:?}");
        assert!(
            p.warnings
                .iter()
                .any(|w| w.contains("outside the folder the recovery set")),
            "{:?}",
            p.warnings
        );
        assert!(!p.command.contains("far.bin"), "{}", p.command);
        spec.sources.pop();
        assert_eq!(preview(&spec).expect_err("nothing left").code, "no_sources");
        let _ = std::fs::remove_dir_all(&d);
    }
}
