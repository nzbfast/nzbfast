//! The posting set: files in, a RAR 5 archive or volume set and a PAR2
//! set over it out, as one job (plan B1,
//! `research/PLAN-PARFAST-APP-RARFAST-AND-1.0-2026-10-25.md`).
//!
//! # Two routes, and why only one of them is one pass
//!
//! The design target was ONE pass: the archive's bytes fed into the PAR2
//! create as they are written, so the set is never read back. That is
//! possible for exactly one shape, and the reason is the PAR2 format,
//! not this code.
//!
//! PAR2's recovery data is a sum over GLOBAL input-slice indices, and the
//! index space runs over the files in the order of their file ids, which
//! the Main packet sorts. A file id hashes the file's LENGTH. So no slice
//! of a volume set can be folded until every volume's length is known,
//! which is the moment the last volume is finished - and the fold is the
//! whole cost of creating over volumes (measured: 1.08 s of a 1.23 s
//! create over 41 volumes of 100 MB). Holding the volumes in memory
//! until then is holding the archive. So:
//!
//! - **`one_pass`**: ONE archive (`volumes: none`), STORED. Its PAR2 set
//!   has one member, the index of a slice is its position in the stream,
//!   and [`nzbkit::par2gen::StreamCreate`] folds each slice as it is
//!   written. What this saves is the archive write itself, which runs
//!   under the PAR2 create's whole-file MD5 chain instead of before it.
//! - **`two_pass`**: everything else. The archive or volumes are written
//!   to files that can be patched (so rarkit holds nothing), then the
//!   ordinary create runs over them through [`super::run_create`], the
//!   same code the Create pane runs.
//!
//! STORED, because rarkit can only stream a member to an output that
//! cannot be patched when it knows the member's CRC32 and PACKED size
//! before the member's header: a stored member's packed size is its
//! size, and its CRC32 comes from a parallel pre-read of the sources
//! ([`source_crcs`]). A compressed member's packed size is known only
//! after it is compressed, so rarkit would hold the whole member in
//! memory; that shape takes `two_pass`. Measured 25 Oct 2026 against
//! rarkit 0.9.0: with an output that cannot patch and no CRC given, a
//! stored 1 GiB member is held whole (1.09 GB RSS); with the CRC given,
//! nothing is held.
//!
//! The source files ARE read twice on the one-pass route (the CRC
//! pre-read, then the archive write). That read is of the sources, in
//! parallel, usually from the page cache the user just filled; the
//! archive's own bytes are never read back.
//!
//! # Every filesystem effect is here
//!
//! rarkit does none: it is handed readers and writers. Output names,
//! volume names (decided once the volume count is known, because the
//! number's width depends on it), the overwrite rule, removal of a
//! failed or cancelled job's files, and the archive members' stored
//! times and modes are all this module's.

use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use nzbkit::par2gen::StreamCreate;

use super::*;
use crate::job::{
    CreateSpec, PathMode, PostingResult, PostingSetSpec, RarVolumes, Source, UnicodePolicy,
    VolumeSpec,
};
use crate::planner::PlannedMember;

/// A refusal on its way back to `run`, boxed because an [`Outcome`] is
/// large and travels in an `Err`.
type Refused = Box<Outcome>;

fn refuse(code: &'static str, message: impl Into<String>) -> Refused {
    Box::new(Outcome::failed(code, message))
}

/// The route names a result reports.
const ONE_PASS: &str = "one_pass";
const TWO_PASS: &str = "two_pass";

/// The share of the bar the RAR half takes on the two-pass route; the
/// PAR2 create fills the rest.
const RAR_BAND: f64 = 0.45;

/// Run one posting-set job.
pub(super) fn run(job: &Job, spec: &PostingSetSpec, _started: Instant) -> Outcome {
    if let Err(e) = check_spec(spec) {
        return *e;
    }
    let password = match &spec.rar.password {
        None => None,
        Some(p) => match p.given() {
            Some(pw) if !pw.is_empty() => Some(pw.to_string()),
            Some(_) => return Outcome::failed("bad_spec", "the password is empty"),
            None => {
                return Outcome::failed(
                    "password_required",
                    "this posting set was saved without its password; submit it again \
                     with the password",
                );
            }
        },
    };
    let planner::Expansion {
        members,
        mut left_out,
    } = match planner::expand_sources(
        &spec.sources,
        spec.path_mode,
        spec.base_path.as_deref(),
        planner::SourceRules::Par2,
    ) {
        Ok(m) => m,
        Err(e) => return Outcome::failed(e.code, e.message),
    };
    // A re-post into its own source folder walks over this set's own
    // PAR2 files, which are not "another set's" (see `drop_own_outputs`).
    left_out.drop_own_outputs(&spec.output_dir.join(format!("{}.par2", spec.name)));
    let coverage = left_out.lines();
    let mut sink = sink_for(job);
    for line in &coverage {
        sink.line(Level::Terse, line);
    }
    if let Err(e) = distinct_names(&members) {
        return *e;
    }
    // Before `clear_or_refuse`, which with `overwrite` on removes the old
    // set: a recovery count the engine can never write must not cost the
    // poster the set it was meant to replace (bug sweep 18 Nov 2026 F03).
    if let Err(e) = check_recovery(job, spec) {
        return *e;
    }
    // And every member: its name the archive can store, its bytes this
    // job can open. Both used to be found only after the clear, by
    // `Writer::add` and `open_members`, so with Overwrite on a source the
    // job could not read or a name the archive refuses deleted the set it
    // was meant to replace and then failed the same way on every retry
    // (18 Nov 2026 Mythos sweep B191).
    if let Err(e) = check_members(&members) {
        return *e;
    }
    // And what the two writers refuse whatever the archive turns out to
    // be: the RAR options, the PAR2 comment and a block size past the
    // engine's ceiling. Each was found only after the clear, by
    // `Writer::new` or the PAR2 half, so with Overwrite on the old set
    // was gone before the job failed (19 Nov 2026 sweeps N-APP-01 / F03).
    if let Err(e) = check_writers(job, spec, &members, password.as_deref()) {
        return *e;
    }
    if let Err(e) = clear_or_refuse(spec, &members) {
        return *e;
    }
    apply_knobs(
        knob(spec.perf.threads, job.settings.performance.threads),
        knob(spec.perf.memory_mb, job.settings.performance.memory_mb),
        job.settings.performance.digest_cache,
    );
    let source_bytes: u64 = members.iter().map(|m| m.length).sum();
    let ctx = Ctx {
        job,
        spec,
        members: &members,
        password: password.as_deref(),
        source_bytes,
        created: std::cell::RefCell::new(Vec::new()),
    };
    let why_not = one_pass_refusal(spec);
    let outcome = match why_not {
        None => one_pass(&ctx, &mut sink),
        Some(reason) => {
            sink.line(Level::Normal, &format!("Two passes: {reason}"));
            two_pass(&ctx, reason)
        }
    };
    // Whatever a failed or cancelled job wrote is removed, both halves:
    // a partial archive beside a PAR2 set that does not describe it is
    // the one thing a posting must never carry. The PAR2 half removes
    // its own files (`par2gen`'s `CreateTrail`), so what is left is the
    // RAR half, and ONLY the paths this job created: a set that appeared
    // under the same name after `clear_or_refuse` (a sibling queue job,
    // or anything else racing the source pre-read) is what made a
    // `create_new` refuse with `exists`, and it is not ours to delete
    // (Gemini 4 sweep PF-13).
    if outcome.state != JobState::Done {
        remove_created(&ctx.created.borrow());
    }
    with_coverage(outcome, coverage)
}

/// Everything both routes read.
struct Ctx<'a> {
    job: &'a Job,
    spec: &'a PostingSetSpec,
    members: &'a [PlannedMember],
    password: Option<&'a str>,
    source_bytes: u64,
    /// Every RAR-half path this job created with `create_new` and still
    /// holds under that name: the only files a failure may unlink.
    created: std::cell::RefCell<Vec<PathBuf>>,
}

impl Ctx<'_> {
    fn note_created(&self, path: &Path) {
        self.created.borrow_mut().push(path.to_path_buf());
    }
}

/// The refusals a spec earns before anything is read.
fn check_spec(spec: &PostingSetSpec) -> Result<(), Refused> {
    let name = spec.name.trim();
    if name.is_empty()
        || name != spec.name
        || name.contains(['/', '\\'])
        || name == "."
        || name == ".."
    {
        return Err(refuse(
            "bad_spec",
            format!(
                "{:?} is not a name a set can take: one file name, no folders",
                spec.name
            ),
        ));
    }
    // TODO 358 sweep F3: `.name.rar` is a dot-file, which the PAR2 half's
    // source rule (`planner::SourceRules::Par2`) then dropped, so a two-pass
    // job wrote the whole archive, found no sources and deleted it. That
    // rule now takes a NAMED dot-file (decision D4 of the Mythos sweep,
    // 18 Nov 2026), so the archive would be protected; the refusal stays
    // because hidden files are no posting anyway, and any walk over the
    // output folder (a downloader's, or this app's own) leaves them out.
    if name.starts_with('.') {
        return Err(refuse(
            "bad_spec",
            format!(
                "{:?} starts with a dot, which hides the files and leaves them out of \
                 the PAR2 set; choose a name that does not",
                spec.name
            ),
        ));
    }
    // A NAME THE PAR2 HALF CANNOT FIND AGAIN, by the CLI's own read-back
    // test (`nzbkit::disk::member_out_name` under `NamePolicy::Declared`):
    // a control or format character other than a joiner, and on Windows a
    // trailing dot or space or a device name. The two routes went two
    // different wrong ways over one (Mythos sweep 18 Nov 2026, G-F12): the
    // one-pass route wrote a set parfast's own verify then could not
    // resolve, and the two-pass route wrote the whole archive and then the
    // create refused its member at exit 3, and the job deleted it. Refused
    // here, before anything is written. Every archive and set name is this
    // name plus an ASCII suffix, so the `.rar` spelling decides for all.
    let archive = format!("{name}.rar");
    let back = nzbkit::disk::member_out_name(&archive, nzbkit::disk::NamePolicy::Declared);
    if back != archive {
        return Err(refuse(
            "bad_spec",
            format!(
                "{:?} cannot be a set name: verify and repair would look for {archive} as \
                 {back}, so the recovery set could never find it; choose a name without it",
                spec.name
            ),
        ));
    }
    if !spec.output_dir.is_dir() {
        return Err(refuse(
            "bad_spec",
            format!("{} is not a folder", spec.output_dir.display()),
        ));
    }
    if spec.rar.compression > 5 {
        return Err(refuse(
            "bad_spec",
            format!(
                "compression {} is not a level: 0 is store, 1 to 5 compress",
                spec.rar.compression
            ),
        ));
    }
    match spec.rar.volumes {
        RarVolumes::Size { size } if size < 64 << 10 => Err(refuse(
            "bad_spec",
            format!("a volume of {size} bytes is too small; the least is 64 KiB"),
        )),
        RarVolumes::Count { count } if count < 2 => Err(refuse(
            "bad_spec",
            "a volume count is at least 2; for one archive choose no split",
        )),
        _ => Ok(()),
    }
}

/// Why this spec cannot take the one-pass route, or `None` when it can.
/// The memory check comes later, once the PAR2 geometry is known.
fn one_pass_refusal(spec: &PostingSetSpec) -> Option<String> {
    if spec.rar.volumes != RarVolumes::None {
        return Some(
            "a volume set's PAR2 recovery data can only be computed once every volume \
             is written (PAR2 orders its files by an id that hashes each file's length)"
                .to_string(),
        );
    }
    if spec.rar.compression != 0 {
        return Some(
            "a compressed archive streams only to a file that can be rewritten in place, \
             so it is written first and its PAR2 set made from the file"
                .to_string(),
        );
    }
    if spec.rar.recovery_percent > 0 {
        return Some(
            "a RAR recovery record is computed over the finished archive, which a file \
             that can be read back provides and a stream does not"
                .to_string(),
        );
    }
    if std::env::var("PARFAST_POSTING_TWO_PASS").as_deref() == Ok("1") {
        // The measurement control: the same job, forced the other way.
        return Some("forced by PARFAST_POSTING_TWO_PASS=1".to_string());
    }
    None
}

// ---------------------------------------------------------------------
// Names on disk
// ---------------------------------------------------------------------

/// Whether `file` belongs to the set called `name`: its RAR half
/// (`name.rar`, `name.partN.rar`, and the `.partial` names this module
/// writes volumes under before their final names are known) or its PAR2
/// half (`super::set_member`'s rule).
fn posting_member(name: &str, file: &str) -> bool {
    let Some(rest) = file.strip_prefix(name) else {
        return false;
    };
    let lower = rest.to_ascii_lowercase();
    if lower == ".rar" || super::set_member(name, file) {
        return true;
    }
    let lower = lower.strip_suffix(PARTIAL).unwrap_or(&lower);
    lower
        .strip_prefix(".part")
        .and_then(|r| r.strip_suffix(".rar"))
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

/// The suffix a volume is written under until the set's volume count,
/// and so its final name, is known.
const PARTIAL: &str = ".partial";

/// Every file of a set called `spec.name` in the output folder.
fn existing_members(spec: &PostingSetSpec) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(&spec.output_dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| posting_member(&spec.name, &e.file_name().to_string_lossy()))
        .map(|e| e.path())
        .collect();
    found.sort();
    found
}

/// Two members under one name in the archive is two files that extract
/// over each other, so the posting carries one of them and a recipient
/// never learns there was a second. A Basename-mode walk over a tree
/// reaches exactly that (`a/notes.txt` and `b/notes.txt` are both
/// `notes.txt`). Refused, naming both, rather than written: which of the
/// two a poster wanted is not this job's to guess. Exact comparison, as
/// the Create pane's `par2gen::check_create_inputs` makes for a PAR2 set,
/// so the two panes agree.
///
/// Found twice on 9 Nov 2026: by the parfast sweep (this function, code
/// `duplicate_name`) and by TODO 358 sweep F2 (`check_member_names`,
/// code `bad_spec`, landed first). Reconciled at the merge into this one
/// copy with the dedicated code, because `duplicate_name` is the one the
/// FFI contract (`parfast-ffi/API.md`) and both hosts already name.
fn distinct_names(members: &[PlannedMember]) -> Result<(), Refused> {
    let mut seen: std::collections::HashMap<&str, &Path> = std::collections::HashMap::new();
    for m in members {
        if let Some(first) = seen.insert(m.name.as_str(), &m.path) {
            return Err(refuse(
                "duplicate_name",
                format!(
                    "{} and {} would both be stored in the archive as {:?}; keep folder \
                     names (relative paths) or leave one of them out",
                    first.display(),
                    m.path.display(),
                    m.name
                ),
            ));
        }
    }
    Ok(())
}

/// The per-member refusals `rarkit::Writer::add` and [`open_members`]
/// would give, asked BEFORE [`clear_or_refuse`] (B191): the member name
/// rule and "can this job open it". NOT every refusal the writer has -
/// `Writer::new`'s option checks and `add`'s member-table limit still run
/// after the clear - so a case missed here is still refused later, by the
/// writer itself, and what it costs then is the old set.
///
/// THE NAME RULE IS RARKIT'S `check_name` (`write.rs`, pinned tag
/// `rarfast-v0.9.0`), which the crate does not export, for the RAR 5
/// family this job always writes: non-empty, no NUL, not rooted at `/` or
/// a backslash, no `..` component behind either separator, no drive (a
/// letter, a colon and a separator). The likeliest way to meet it is a
/// Relative member outside its base path, which `planner::add` names by
/// its ABSOLUTE path.
fn check_members(members: &[PlannedMember]) -> Result<(), Refused> {
    for m in members {
        let n = m.name.as_bytes();
        let bad = n.is_empty()
            || n.contains(&0)
            || matches!(n.first(), Some(b'/' | b'\\'))
            || n.split(|b| *b == b'/' || *b == b'\\')
                .any(|part| part == b"..")
            || (n.len() >= 3
                && n[0].is_ascii_alphabetic()
                && n[1] == b':'
                && matches!(n[2], b'/' | b'\\'));
        if bad {
            return Err(refuse(
                "bad_spec",
                format!(
                    "{} would be stored in the archive as {:?}, which a RAR archive cannot \
                     hold (an absolute path, a drive or a `..` step); with relative paths, \
                     choose a base folder that holds every source",
                    m.path.display(),
                    m.name
                ),
            ));
        }
        // Opened and dropped: `open_members`' own test, asked early.
        if let Err(e) = File::open(&m.path) {
            return Err(refuse(
                "io",
                format!("{} could not be opened: {e}", m.path.display()),
            ));
        }
    }
    Ok(())
}

/// The overwrite rule: refuse if a set is there and the spec did not
/// say replace it; remove all of it if the spec did.
///
/// # Never one of the job's own sources
///
/// Checked for EVERY file in the way, before the first unlink. With
/// overwrite on, this deleted whatever matched the set's names and only
/// then went on to open the sources - so posting `Movie.rar` as the set
/// `Movie`, or re-running a folder job into the folder it reads (whose
/// last run's `Movie.rar` is now one of its inputs), deleted the input
/// and then failed on "could not be opened". The checksum create's
/// `output_is_a_source` is the same rule; matched by identity, so a
/// link (or a hard link, or a `..` spelling) of a source is caught too.
/// TODO 358 sweep F1 found the same defect and landed a canonical-path
/// version first under `bad_spec`; this identity match is a superset of
/// it, and keeps the `output_is_a_source` code the checksum create and
/// the FFI contract already use.
fn clear_or_refuse(spec: &PostingSetSpec, members: &[PlannedMember]) -> Result<(), Refused> {
    let there = existing_members(spec);
    if there.is_empty() {
        return Ok(());
    }
    if let Some((p, m)) = there.iter().find_map(|p| {
        members
            .iter()
            .find(|m| m.path == *p || super::same_file(&m.path, p))
            .map(|m| (p, m))
    }) {
        return Err(refuse(
            "output_is_a_source",
            format!(
                "{} is one of this set's files and also a source ({}); choose a different \
                 set name or output folder",
                p.display(),
                m.path.display()
            ),
        ));
    }
    if !spec.overwrite {
        return Err(refuse(
            "exists",
            format!("{} already exists", there[0].display()),
        ));
    }
    for p in there {
        if let Err(e) = std::fs::remove_file(&p) {
            return Err(refuse(
                "exists",
                format!("{} could not be replaced: {e}", p.display()),
            ));
        }
    }
    Ok(())
}

/// Remove what this job wrote, on a failure or a cancel. Not "every file
/// under the set's name": the set was absent when the job started
/// (`clear_or_refuse`), but a file that arrived since is somebody else's,
/// and its arrival is exactly what fails a `create_new` here with
/// `exists` (PF-13).
fn remove_created(paths: &[PathBuf]) {
    for p in paths {
        let _ = std::fs::remove_file(p);
    }
}

fn with_coverage(mut o: Outcome, coverage: Vec<String>) -> Outcome {
    if coverage.is_empty() {
        return o;
    }
    let result = o.result.get_or_insert_with(JobResult::default);
    let mut w = coverage;
    w.append(&mut result.warnings);
    result.warnings = w;
    o
}

// ---------------------------------------------------------------------
// The RAR half
// ---------------------------------------------------------------------

/// The writer options a spec asks for. `volume_cap` is the resolved
/// volume FILE size, or `None` for one archive.
fn write_options(
    spec: &PostingSetSpec,
    password: Option<&str>,
    volume_cap: Option<u64>,
    threads: Option<usize>,
) -> rarkit::WriteOptions {
    rarkit::WriteOptions {
        format: rarkit::WriteFormat::Rar5,
        method: if spec.rar.compression == 0 {
            rarkit::WriteMethod::Stored
        } else {
            rarkit::WriteMethod::Compressed {
                level: spec.rar.compression,
                dictionary: None,
            }
        },
        solid: spec.rar.solid,
        password: password.map(|p| rarkit::Password::new(p.as_bytes().to_vec())),
        encrypt_headers: password.is_some() && spec.rar.encrypt_headers,
        volume_file_size: volume_cap,
        recovery_percent: (spec.rar.recovery_percent > 0).then_some(spec.rar.recovery_percent),
        workers: threads.filter(|&t| t > 0),
        // Every member is its own file, so its reader shares no source
        // with another: the promise the read-ahead asks a caller to
        // make, and the one rarfast makes for the same reason.
        encrypted_read_ahead: true,
        ..Default::default()
    }
}

/// The volume FILE size a spec resolves to. A count divides an
/// estimate of the archive - the payload, each member's header and each
/// volume's own - rounded up to 4 KiB, so the set comes out at about the
/// count asked; the result lists what was written.
fn volume_cap(spec: &PostingSetSpec, members: &[PlannedMember]) -> Option<u64> {
    match spec.rar.volumes {
        RarVolumes::None => None,
        RarVolumes::Size { size } => Some(size),
        RarVolumes::Count { count } => {
            let count = u64::from(count.max(1));
            let estimate: u64 = members
                .iter()
                .map(|m| m.length + 128 + m.name.len() as u64)
                .sum::<u64>()
                + count * 256;
            Some(estimate.div_ceil(count).div_ceil(4096) * 4096)
        }
    }
}

/// An upper bound on the archive a STORED write of `members` produces:
/// the payload, plus a generous allowance per member for its header and
/// the cipher's padding, plus one for the archive's own headers. The
/// PAR2 block size is chosen from this before the archive exists, so it
/// errs high: a high bound costs a slightly larger block, a low one
/// would cost the one-pass route.
fn archive_bound(members: &[PlannedMember], recovery_percent: u32) -> u64 {
    let payload: u64 = members.iter().map(|m| m.length).sum();
    let headers: u64 = members
        .iter()
        .map(|m| 512 + 2 * m.name.len() as u64)
        .sum::<u64>()
        + (64 << 10);
    let bound = payload + headers;
    bound + bound / 100 * u64::from(recovery_percent) + (1 << 20)
}

/// One member, ready to hand to the writer.
struct Opened {
    file: LazyFile,
    name: Vec<u8>,
    size: u64,
    mtime: Option<rarkit::Timestamp>,
    attributes: u32,
}

/// A member's reader that holds its descriptor only WHILE it is being
/// read: opened on the first read, closed once `size` bytes have gone.
///
/// rarkit is handed every member's reader before `finish_*` starts and
/// reads them one after another, so a `File` per member held one
/// descriptor per source for the whole write. macOS gives a GUI app a
/// soft limit of 256, so a posting set over a few hundred files failed
/// on "Too many open files" before writing a byte (9 Nov 2026 sweep,
/// A28's posting half). This holds one at a time, plus whatever rarkit's
/// bounded read-ahead has in flight.
struct LazyFile {
    path: PathBuf,
    left: u64,
    file: Option<File>,
    /// The file ended while bytes were still owed - it shrank after it
    /// was measured. Every later read answers the same error rather than
    /// reopening it and starting again from byte 0.
    short: bool,
}

impl Read for LazyFile {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.short {
            return Err(self.ended_early());
        }
        if self.left == 0 {
            self.file = None;
            return Ok(0);
        }
        if self.file.is_none() {
            let f = File::open(&self.path).map_err(|e| {
                std::io::Error::new(e.kind(), format!("{}: {e}", self.path.display()))
            })?;
            self.file = Some(f);
        }
        let want = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let n = self
            .file
            .as_mut()
            .expect("opened just above")
            .read(&mut buf[..want])?;
        if n == 0 {
            // NOT a clean end: `left` bytes are owed and the header says
            // so. Dropping the handle here and answering 0 let the next
            // read reopen the file at offset 0 and feed its first bytes
            // in as the missing tail.
            self.file = None;
            self.short = true;
            return Err(self.ended_early());
        }
        self.left -= n as u64;
        if self.left == 0 {
            self.file = None;
        }
        Ok(n)
    }
}

impl LazyFile {
    fn ended_early(&self) -> std::io::Error {
        std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            format!(
                "{}: the file got shorter while it was being archived ({} bytes missing)",
                self.path.display(),
                self.left
            ),
        )
    }
}

fn open_members(members: &[PlannedMember]) -> Result<Vec<Opened>, Refused> {
    members
        .iter()
        .map(|m| {
            // Opened and CLOSED here, so an unreadable source is still the
            // up-front refusal it always was rather than a failure half
            // way through the archive; the read itself reopens it. See
            // `LazyFile`.
            let file = File::open(&m.path).map_err(|e| {
                refuse(
                    "io",
                    format!("{} could not be opened: {e}", m.path.display()),
                )
            })?;
            let meta = file.metadata().map_err(|e| {
                refuse("io", format!("{} could not be read: {e}", m.path.display()))
            })?;
            drop(file);
            Ok(Opened {
                name: m.name.as_bytes().to_vec(),
                size: meta.len(),
                mtime: meta.modified().ok().and_then(timestamp),
                attributes: attributes_of(&meta),
                file: LazyFile {
                    path: m.path.clone(),
                    left: meta.len(),
                    file: None,
                    short: false,
                },
            })
        })
        .collect()
}

fn timestamp(t: std::time::SystemTime) -> Option<rarkit::Timestamp> {
    let d = t.duration_since(std::time::UNIX_EPOCH).ok()?;
    Some(rarkit::Timestamp {
        unix_seconds: i64::try_from(d.as_secs()).ok()?,
        nanos: d.subsec_nanos(),
    })
}

/// The attribute word rarfast stores for a file on this host: the mode
/// on unix, the DOS word on Windows.
#[cfg(unix)]
fn attributes_of(meta: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::MetadataExt;
    meta.mode()
}
#[cfg(windows)]
fn attributes_of(meta: &std::fs::Metadata) -> u32 {
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes()
}
#[cfg(not(any(unix, windows)))]
fn attributes_of(_meta: &std::fs::Metadata) -> u32 {
    0
}

fn host_os() -> rarkit::HostOs {
    if cfg!(windows) {
        rarkit::HostOs::Windows
    } else {
        rarkit::HostOs::Unix
    }
}

/// Add every member to `writer`, with its CRC32 where one is known.
fn add_members<'a>(
    writer: &mut rarkit::Writer<'a>,
    opened: &'a mut [Opened],
    crcs: Option<&[u32]>,
) -> Result<(), rarkit::Error> {
    for (i, o) in opened.iter_mut().enumerate() {
        writer.add(rarkit::MemberSpec {
            name: &o.name,
            payload: rarkit::Payload::Reader {
                reader: &mut o.file,
                size: o.size,
                crc32: crcs.map(|c| c[i]),
            },
            mtime: o.mtime,
            attributes: o.attributes,
            host_os: host_os(),
            is_directory: false,
        })?;
    }
    Ok(())
}

/// The writer's progress and the job's cancel and pause: rarkit calls
/// `output` as member bytes go in, and an error from it ends the write.
struct RarProgress<'a> {
    job: &'a Job,
    total: u64,
    band: (f64, f64),
    label: &'static str,
    last_pct: u64,
}

impl rarkit::Progress for RarProgress<'_> {
    fn output(&mut self, done: u64) -> rarkit::Result<()> {
        // A park site: the writing thread, between two pieces of output,
        // holding nothing another thread waits on (helpers that read
        // ahead fill their buffers and stop).
        if self.job.control.is_paused() && !gated(self.job) {
            return Err(rarkit::Error::caller(Cancelled));
        }
        if self.job.control.is_cancelled() {
            return Err(rarkit::Error::caller(Cancelled));
        }
        let frac = if self.total == 0 {
            1.0
        } else {
            (done as f64 / self.total as f64).min(1.0)
        };
        let pct = (frac * 100.0) as u64;
        if pct != self.last_pct {
            self.last_pct = pct;
            let (base, span) = self.band;
            let label = self.label;
            self.job.publisher.update(|s| {
                s.phase = Phase::Writing;
                s.phase_text = format!("{label} - {pct}%");
                s.progress = s.progress.max(base + span * frac);
            });
        }
        Ok(())
    }
}

/// The error a cancel is raised through rarkit's progress channel as.
#[derive(Debug)]
struct Cancelled;
impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("cancelled")
    }
}
impl std::error::Error for Cancelled {}

fn rar_failure(job: &Job, e: &rarkit::Error) -> Outcome {
    if job.control.is_cancelled() {
        return Outcome::cancelled();
    }
    Outcome::failed(
        "rar_failed",
        format!("the RAR archive could not be written: {e}"),
    )
}

// ---------------------------------------------------------------------
// The CRC pre-read (one-pass route only)
// ---------------------------------------------------------------------

/// The CRC32 of `len` bytes of `f` at `at`, read through `buf` a buffer
/// at a time and chained, so a piece needs no buffer of its own size.
fn crc_of_range(f: &File, at: u64, len: u64, buf: &mut [u8]) -> std::io::Result<u32> {
    let mut crc = 0u32;
    let mut off = 0u64;
    while off < len {
        let n = (len - off).min(buf.len() as u64) as usize;
        nzbkit::disk::read_exact_at(f, &mut buf[..n], at + off)?;
        crc = nzbkit::yenc_simd::crc32(&buf[..n], crc);
        off += n as u64;
    }
    Ok(crc)
}

/// The CRC pre-read's (workers, per-worker buffer bytes), from the CPU
/// worker count and the process memory budget (TODO 358 sweep F4).
///
/// Each worker used to hold a whole 64 MiB piece, so 16 workers held
/// 1 GiB outside `nzbkit::mem`'s budget and whatever the Memory limit
/// said. A piece is now read through a 4 MiB buffer (`crc_of_range`
/// chains the CRC across it; the pieces stay 64 MiB, so the parallel
/// split is unchanged and only the read size moved - its throughput
/// cost was NOT measured when this landed), and the
/// buffers together take at most a quarter of the budget - the RAR and
/// PAR2 halves that follow size themselves from the same budget. Never
/// fewer than one worker, and never more than there are pieces.
fn crc_plan(cpu: usize, budget: u64, pieces: usize) -> (usize, usize) {
    const CHUNK: u64 = 4 << 20;
    let share = budget / 4;
    let buf = CHUNK.min(share).max(64 << 10);
    let fit = (share / buf).max(1) as usize;
    (cpu.clamp(1, 16).min(pieces.max(1)).min(fit), buf as usize)
}

/// Each member's CRC32, read in parallel: big members in 64 MiB pieces
/// on every worker (each read through a budgeted buffer, `crc_plan`),
/// combined in order. `None` on a cancel; an error
/// names the file.
fn source_crcs(job: &Job, members: &[PlannedMember]) -> Result<Option<Vec<u32>>, Refused> {
    const PIECE: u64 = 64 << 20;
    let pieces: Vec<(usize, u64, u64)> = members
        .iter()
        .enumerate()
        .flat_map(|(i, m)| {
            let n = m.length.div_ceil(PIECE).max(1);
            (0..n).map(move |k| (i, k * PIECE, PIECE.min(m.length - k * PIECE)))
        })
        .collect();
    let total: u64 = members.iter().map(|m| m.length).sum();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let done = std::sync::atomic::AtomicU64::new(0);
    let shown = std::sync::atomic::AtomicU64::new(0);
    let results: Mutex<Vec<Option<u32>>> = Mutex::new(vec![None; pieces.len()]);
    let failed: Mutex<Option<String>> = Mutex::new(None);
    let (workers, chunk) = crc_plan(
        nzbkit::mem::cpu_workers(),
        nzbkit::mem::process_budget().total,
        pieces.len(),
    );
    std::thread::scope(|sc| {
        for _ in 0..workers {
            sc.spawn(|| {
                let mut buf = vec![0u8; chunk];
                // One descriptor per WORKER, kept while consecutive pieces
                // are the same member. Every source used to be opened up
                // front and held for the whole pre-read - the descriptor
                // limit `LazyFile` exists for, reached here first.
                let mut held: Option<(usize, File)> = None;
                loop {
                    // A park site: between two pieces, holding nothing any
                    // other worker waits on. The pre-read was the one phase
                    // of a posting set Pause did not reach - it ran to the
                    // end, and on a large set it is most of a minute.
                    if job.control.is_paused() && !gated(job) {
                        return;
                    }
                    if job.control.is_cancelled()
                        || failed.lock().map(|f| f.is_some()).unwrap_or(true)
                    {
                        return;
                    }
                    let k = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&(i, at, len)) = pieces.get(k) else {
                        return;
                    };
                    let path = &members[i].path;
                    if held.as_ref().is_none_or(|(j, _)| *j != i) {
                        held = match File::open(path) {
                            Ok(f) => Some((i, f)),
                            Err(e) => {
                                *failed.lock().unwrap_or_else(|p| p.into_inner()) =
                                    Some(format!("{} could not be read: {e}", path.display()));
                                return;
                            }
                        };
                    }
                    let (_, f) = held.as_ref().expect("opened just above");
                    let crc = match crc_of_range(f, at, len, &mut buf) {
                        Ok(c) => c,
                        Err(e) => {
                            *failed.lock().unwrap_or_else(|p| p.into_inner()) =
                                Some(format!("{} could not be read: {e}", path.display()));
                            return;
                        }
                    };
                    results.lock().unwrap_or_else(|p| p.into_inner())[k] = Some(crc);
                    let d = done.fetch_add(len, Ordering::Relaxed) + len;
                    let frac = if total == 0 {
                        1.0
                    } else {
                        d as f64 / total as f64
                    };
                    // The host is rung once per whole percent and no more:
                    // the wake contract is "at most ~20 a second", and a
                    // piece a millisecond is far past that on a warm cache.
                    let pct = (frac * 100.0) as u64;
                    if shown.fetch_max(pct, Ordering::Relaxed) < pct {
                        job.publisher.update(|s| {
                            s.phase = Phase::Scanning;
                            s.phase_text = format!("Reading the source files - {pct}%");
                            s.progress = s.progress.max(0.10 * frac);
                        });
                    }
                }
            });
        }
    });
    if let Some(msg) = failed.into_inner().unwrap_or_else(|p| p.into_inner()) {
        return Err(refuse("io", msg));
    }
    if job.control.is_cancelled() {
        return Ok(None);
    }
    let results = results.into_inner().unwrap_or_else(|p| p.into_inner());
    let mut crcs = vec![0u32; members.len()];
    let mut seen = vec![false; members.len()];
    for (k, &(i, _, len)) in pieces.iter().enumerate() {
        let c = results[k].expect("every piece was read");
        crcs[i] = if seen[i] {
            nzbkit::yenc_simd::crc32_combine(crcs[i], c, len)
        } else {
            c
        };
        seen[i] = true;
    }
    Ok(Some(crcs))
}

// ---------------------------------------------------------------------
// One pass
// ---------------------------------------------------------------------

/// The archive's bytes go to the file AND into the streamed PAR2 create.
/// A failure on either side is held and reported as an I/O error, which
/// is what ends rarkit's write.
struct Tee<'a> {
    file: BufWriter<File>,
    stream: &'a mut StreamCreate,
    stream_error: Option<nzbkit::par2gen::Par2GenError>,
}

impl Write for Tee<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.file.write_all(buf)?;
        if let Err(e) = self.stream.write(buf) {
            self.stream_error = Some(e);
            return Err(std::io::Error::other("the PAR2 half stopped"));
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

/// The PAR2 options a posting set's create runs under, over `members`
/// as the planner sees them. `members` is the finished volumes on the
/// two-pass route, and one estimated archive on the one-pass route.
fn par2_spec(ctx: &Ctx<'_>, sources: Vec<Source>) -> CreateSpec {
    par2_spec_for(ctx.job, ctx.spec, sources)
}

/// [`par2_spec`] from the job and the spec alone, for the check that runs
/// before there is a `Ctx` (`check_recovery`).
fn par2_spec_for(job: &Job, spec: &PostingSetSpec, sources: Vec<Source>) -> CreateSpec {
    let d = &job.settings.create;
    let p = &spec.par2;
    let block = p.block.or(match d.block_allocation {
        crate::settings::BlockAllocation::Count => Some(crate::job::BlockSpec::Count {
            count: d.block_count,
        }),
        // 0 is the settings DEFAULT beside `block_allocation: size`, so it
        // means no size was chosen: the size is derived, as no block spec
        // derives it. Spelt through it became `-s0`, which the two-pass
        // route's re-parse refuses AFTER the archive is written, and the
        // job then deleted the archive (Mythos sweep 18 Nov 2026, G-F4).
        crate::settings::BlockAllocation::Size if d.block_size == 0 => None,
        crate::settings::BlockAllocation::Size => {
            Some(crate::job::BlockSpec::Size { size: d.block_size })
        }
    });
    let recovery = Some(recovery_of(job, spec));
    let volumes = p.volumes.clone().unwrap_or_else(|| scheme_from(&d.scheme));
    CreateSpec {
        sources,
        path_mode: PathMode::Basename,
        base_path: None,
        block,
        recovery,
        output: spec.output_dir.join(format!("{}.par2", spec.name)),
        volumes,
        first_recovery_block: p.first_recovery_block,
        comment: p.comment.clone(),
        overwrite: spec.overwrite,
        std_naming: p.std_naming.unwrap_or(d.std_naming),
        unicode: UnicodePolicy::Auto,
        perf: spec.perf,
    }
}

/// The recovery the PAR2 half asks for: the spec's own, else the
/// Settings pane's default.
fn recovery_of(job: &Job, spec: &PostingSetSpec) -> crate::job::RecoverySpec {
    let d = &job.settings.create;
    spec.par2.recovery.unwrap_or(match d.recovery_allocation {
        crate::settings::RecoveryAllocation::Percent => crate::job::RecoverySpec::Percent {
            percent: d.recovery_percent,
        },
        crate::settings::RecoveryAllocation::Count => crate::job::RecoverySpec::Count {
            count: d.recovery_count,
        },
        crate::settings::RecoveryAllocation::Size => crate::job::RecoverySpec::Size {
            size: d.recovery_size,
        },
    })
}

/// The recovery geometry the engine refuses whatever the archive turns
/// out to be, refused here before an existing set is cleared. Only an
/// exact COUNT is knowable this early: a percentage or a size resolves
/// against the finished archive's block count, which the PAR2 half
/// still checks through the same predicates. Both predicates are the
/// engine's own, so this cannot drift from the create's refusal.
fn check_recovery(job: &Job, spec: &PostingSetSpec) -> Result<(), Refused> {
    // EVERY SWITCH OF THE PAR2 HALF, through the planner's translation and
    // so through the CLI's own parser (`planner::options_for`), over one
    // stand-in archive. The one-pass route never re-parses its argv and
    // the two-pass route parses it only after the archive is written, so
    // a switch the parser refuses (an `-f` past 32768, a block size that is
    // not a multiple of 4) failed the job after the whole RAR was written,
    // and the job then deleted it (Mythos sweep review). Refused here,
    // before anything is.
    let probe = PlannedMember {
        path: spec.output_dir.join(format!("{}.rar", spec.name)),
        name: format!("{}.rar", spec.name),
        length: 1,
        named: true,
    };
    if let Err(e) = planner::options_for(&par2_spec_for(job, spec, Vec::new()), &[probe]) {
        return Err(refuse("bad_spec", e.message));
    }
    let crate::job::RecoverySpec::Count { count } = recovery_of(job, spec) else {
        return Ok(());
    };
    if let Err(e) = nzbkit::par2gen::check_recovery_count(count) {
        return Err(refuse("bad_spec", e.to_string()));
    }
    let first = usize::try_from(spec.par2.first_recovery_block).unwrap_or(usize::MAX);
    let n = usize::try_from(count).unwrap_or(usize::MAX);
    if let Some((first, last)) = nzbkit::par2gen::spec_exponent_end(first, Some(n)) {
        return Err(refuse(
            "bad_spec",
            format!(
                "recovery exponents {first}..{last} run past the PAR2 limit of 65535; \
                 lower the recovery block count or the first recovery block"
            ),
        ));
    }
    Ok(())
}

/// The writer refusals a spec earns before [`clear_or_refuse`] (N-APP-01 /
/// F03), each the writer's own predicate so this cannot drift from it:
///
/// - `rarkit::Writer::new` over the options either route builds, with the
///   resolved volume cap (the two-pass route passes it, and the writer
///   checks it), and nothing opened;
/// - the PAR2 comment through `par2gen::check_comment`, which the stream
///   and the file create both call;
/// - the block size against `MAX_CREATE_BLOCK_SIZE`, taken from the
///   RESOLVED spec (`par2_spec_for`), so a size inherited from the
///   Settings pane is checked as well as one the spec names.
///
/// The block size is resolved over the smallest archive this job can
/// write: the payload for a stored archive, one byte for a compressed
/// one. A block size only grows with the length it is derived from, so a
/// size already past the ceiling at that floor is past it for the real
/// archive too, and a refusal here never refuses a set the writer would
/// have taken. A recovery percentage or size past the slice ceiling is
/// NOT refused here: it resolves against the real archive, which only
/// the write can measure, and the PAR2 half refuses it then.
fn check_writers(
    job: &Job,
    spec: &PostingSetSpec,
    members: &[PlannedMember],
    password: Option<&str>,
) -> Result<(), Refused> {
    let threads = knob(spec.perf.threads, job.settings.performance.threads);
    let cap = volume_cap(spec, members);
    if let Err(e) = rarkit::Writer::new(write_options(spec, password, cap, threads)) {
        return Err(refuse("bad_spec", format!("RAR options refused: {e}")));
    }
    let par = par2_spec_for(job, spec, Vec::new());
    if !par.comment.is_empty()
        && let Err(e) = nzbkit::par2gen::check_comment(&par.comment)
    {
        return Err(refuse("bad_spec", e.to_string()));
    }
    let floor = if spec.rar.compression == 0 {
        members.iter().map(|m| m.length).sum::<u64>().max(1)
    } else {
        1
    };
    let probe = PlannedMember {
        path: spec.output_dir.join(format!("{}.rar", spec.name)),
        name: format!("{}.rar", spec.name),
        length: floor,
        named: true,
    };
    let opts = match planner::options_for(&par, &[probe]) {
        Ok((o, _)) => o,
        Err(e) => return Err(refuse("bad_spec", e.message)),
    };
    let (bs, _) = parfast::create::block_size(&opts, &[floor]);
    if bs > nzbkit::par2gen::MAX_CREATE_BLOCK_SIZE {
        return Err(refuse(
            "bad_spec",
            format!(
                "a PAR2 block size of {bs} bytes is past the engine's limit of {} bytes; \
                 choose a smaller block size or more blocks",
                nzbkit::par2gen::MAX_CREATE_BLOCK_SIZE
            ),
        ));
    }
    Ok(())
}

/// The Settings pane's scheme word as a volume spec. Only the two
/// schemes a word can name without numbers; anything else is the
/// engine's default split.
fn scheme_from(word: &str) -> VolumeSpec {
    match word {
        "none" => VolumeSpec::None,
        _ => VolumeSpec::Pow2,
    }
}

fn one_pass(ctx: &Ctx<'_>, sink: &mut Sink) -> Outcome {
    let job = ctx.job;
    let spec = ctx.spec;
    let dir = &spec.output_dir;
    let archive_name = format!("{}.rar", spec.name);
    let archive_path = dir.join(&archive_name);
    let bound = archive_bound(ctx.members, spec.rar.recovery_percent);

    // The PAR2 geometry, from the bound: the block size and the most
    // recovery slices the stream may be asked for.
    let par = par2_spec(ctx, Vec::new());
    let estimated = PlannedMember {
        path: archive_path.clone(),
        name: archive_name.clone(),
        length: bound,
        named: true,
    };
    let (opts, warnings) = match planner::options_for(&par, std::slice::from_ref(&estimated)) {
        Ok(v) => v,
        Err(e) => return Outcome::failed(e.code, e.message),
    };
    for w in &warnings {
        sink.line(Level::Normal, w);
    }
    let (bs, _) = parfast::create::block_size(&opts, &[bound]);
    let rows =
        parfast::create::recovery_blocks(&opts, parfast::create::slice_total(&[bound], bs), bs)
            as usize;
    if !StreamCreate::fits(bs, rows) {
        let reason = format!(
            "{rows} recovery blocks of {bs} bytes do not fit one pass under the memory limit"
        );
        sink.line(Level::Normal, &format!("Two passes: {reason}"));
        return two_pass(ctx, reason);
    }

    let crcs = match source_crcs(job, ctx.members) {
        Ok(Some(c)) => c,
        Ok(None) => return Outcome::cancelled(),
        Err(o) => return *o,
    };

    let control =
        nzbkit::par2gen::control::CreateControl::new(None, Some(job.control.engine_gate()));
    let mut stream = match StreamCreate::new(
        dir,
        &spec.name,
        &archive_name,
        bs,
        rows,
        opts.first_block as usize,
        bound,
        control,
    ) {
        Ok(s) => s,
        // `fits` above is a reading, and this is the admission that binds:
        // a sibling create admitted since (a second queue job) leaves this
        // one less, and the stream refuses. That is a reason to make the
        // set from the finished archive, not a failed job (Gemini 4 sweep
        // PF-07). Nothing is on disk yet; only the CRC pre-read is spent.
        // What else the stream refuses is either refused before the clear
        // already (a block size past the ceiling, the comment, a recovery
        // COUNT) or depends on the archive's length, which `bound` only
        // over-estimates: a recovery percentage past the slice ceiling at
        // the bound may fit at the real length, so the two-pass route,
        // which knows it, is the right judge of those too (N-APP-01 trap 3).
        Err(e) => {
            let reason = format!("the one-pass create was refused: {e}");
            sink.line(Level::Normal, &format!("Two passes: {reason}"));
            return two_pass(ctx, reason);
        }
    };
    let file = match File::options()
        .write(true)
        .create_new(true)
        .open(&archive_path)
    {
        Ok(f) => {
            ctx.note_created(&archive_path);
            f
        }
        Err(e) => {
            return Outcome::failed(
                "exists",
                format!("{} could not be created: {e}", archive_path.display()),
            );
        }
    };
    let mut opened = match open_members(ctx.members) {
        Ok(o) => o,
        Err(o) => return *o,
    };
    let threads = knob(spec.perf.threads, job.settings.performance.threads);
    let mut writer = match rarkit::Writer::new(write_options(spec, ctx.password, None, threads)) {
        Ok(w) => w,
        Err(e) => return Outcome::failed("bad_spec", format!("RAR options refused: {e}")),
    };
    if let Err(e) = add_members(&mut writer, &mut opened, Some(&crcs)) {
        return Outcome::failed("rar_failed", e.to_string());
    }
    job.publisher.update(|s| {
        s.command = String::new();
        s.phase = Phase::Writing;
        s.phase_text = "Writing the archive and its recovery set".to_string();
    });
    let mut tee = Tee {
        file: BufWriter::with_capacity(8 << 20, file),
        stream: &mut stream,
        stream_error: None,
    };
    let mut progress = RarProgress {
        job,
        total: ctx.source_bytes,
        band: (0.10, 0.85),
        label: "Writing the archive and its recovery set",
        last_pct: u64::MAX,
    };
    let wrote = writer.finish_into_with(&mut tee, &mut progress);
    let flushed = tee.file.flush();
    let stream_error = tee.stream_error.take();
    drop(tee);
    if let Some(e) = stream_error {
        return match e {
            nzbkit::par2gen::Par2GenError::Cancelled => Outcome::cancelled(),
            e => Outcome::failed("create_failed", e.to_string()),
        };
    }
    let report = match wrote {
        Ok(r) => r,
        Err(e) => return rar_failure(job, &e),
    };
    if let Err(e) = flushed {
        return Outcome::failed("io", format!("{}: {e}", archive_path.display()));
    }
    sink.line(
        Level::Normal,
        &format!(
            "Wrote {} ({} bytes) and hashed it as it went",
            archive_name, report.bytes
        ),
    );

    // The set, from what the stream saw: the real length decides the
    // recovery count the options ask for, which the bound kept within
    // the rows the stream was sized for.
    let length = stream.len();
    // The options again, from the REAL length: they were taken from the
    // bound, and a scheme sized from a length (`Uniform`'s file size or
    // blocks per file) laid a small archive's recovery out as one volume
    // per block where the two-pass route, which knows the length, did not
    // (Gemini 4 sweep PF-17). The block size and first exponent are the
    // stream's and cannot move, so the bound's options stand if either
    // would.
    // PINNED to the stream's block size: a spec that left the block to be
    // derived would otherwise be derived again from the real length, and
    // the scheme and recovery count resolved against a block the stream
    // never used - too few volumes for a file-size scheme, and for a
    // recovery size more blocks than the rows the stream holds, which
    // threw the streamed pass away (19 Nov 2026 F58).
    let pinned = CreateSpec {
        block: Some(crate::job::BlockSpec::Size { size: bs }),
        ..par.clone()
    };
    let opts = match planner::options_for(
        &pinned,
        &[PlannedMember {
            length,
            ..estimated
        }],
    ) {
        Ok((real, _)) if real.first_block == opts.first_block => real,
        _ => opts,
    };
    let recovery =
        parfast::create::recovery_blocks(&opts, parfast::create::slice_total(&[length], bs), bs);
    let Ok(recovery_n) = usize::try_from(recovery) else {
        return Outcome::failed("create_failed", "recovery count out of range");
    };
    if recovery_n > rows {
        // The bound was wrong. The archive is finished and on disk, so
        // the set is made from it, which is always correct.
        drop(stream);
        return two_pass_par2(ctx, vec![archive_path], "the archive outgrew its estimate");
    }
    let plan = parfast::create::create_plan(&opts, recovery, length, bs);
    job.publisher.update(|s| {
        s.phase = Phase::Writing;
        s.phase_text = "Writing the recovery volumes".to_string();
        s.progress = s.progress.max(0.95);
    });
    // The volumes land under their final names: `create_plan` names them
    // the reference's way and the engine commits them into place, so there
    // is nothing to rename afterwards (`parfast::create::run`'s `Ok` arm
    // says why that rename step went, 9 Nov 2026).
    match stream.finish(recovery_n, plan, opts.comment.as_deref()) {
        Ok(_) => {}
        Err(nzbkit::par2gen::Par2GenError::Cancelled) => return Outcome::cancelled(),
        Err(e) => return Outcome::failed("create_failed", e.to_string()),
    }
    done(ctx, ONE_PASS, String::new(), vec![archive_path])
}

// ---------------------------------------------------------------------
// Two passes
// ---------------------------------------------------------------------

/// Volumes written to files that can be patched and read back, so
/// rarkit holds nothing, under `.partial` names until the count is
/// known.
struct FileVolumes<'a> {
    dir: &'a Path,
    name: &'a str,
    written: Vec<PathBuf>,
}

impl FileVolumes<'_> {
    fn partial(&self, index: u32) -> PathBuf {
        self.dir
            .join(format!("{}.part{}.rar{PARTIAL}", self.name, index + 1))
    }
}

impl rarkit::VolumeOut for FileVolumes<'_> {
    type W = File;

    fn volume(&mut self, index: u32) -> rarkit::Result<File> {
        let path = self.partial(index);
        let f = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(rarkit::Error::caller)?;
        self.written.push(path);
        Ok(f)
    }

    fn can_patch(&self) -> bool {
        true
    }

    fn patch(&mut self, volume: &mut File, at: u64, bytes: &[u8]) -> rarkit::Result<()> {
        let end = volume.stream_position().map_err(rarkit::Error::caller)?;
        volume
            .seek(SeekFrom::Start(at))
            .map_err(rarkit::Error::caller)?;
        volume.write_all(bytes).map_err(rarkit::Error::caller)?;
        volume
            .seek(SeekFrom::Start(end))
            .map_err(rarkit::Error::caller)?;
        Ok(())
    }

    fn can_read_back(&self) -> bool {
        true
    }

    fn read_back(&mut self, volume: &mut File, at: u64, buf: &mut [u8]) -> rarkit::Result<()> {
        let end = volume.stream_position().map_err(rarkit::Error::caller)?;
        volume
            .seek(SeekFrom::Start(at))
            .map_err(rarkit::Error::caller)?;
        volume.read_exact(buf).map_err(rarkit::Error::caller)?;
        volume
            .seek(SeekFrom::Start(end))
            .map_err(rarkit::Error::caller)?;
        Ok(())
    }
}

fn two_pass(ctx: &Ctx<'_>, reason: String) -> Outcome {
    let job = ctx.job;
    let spec = ctx.spec;
    let dir = &spec.output_dir;
    let mut opened = match open_members(ctx.members) {
        Ok(o) => o,
        Err(o) => return *o,
    };
    let threads = knob(spec.perf.threads, job.settings.performance.threads);
    let cap = volume_cap(spec, ctx.members);
    let mut writer = match rarkit::Writer::new(write_options(spec, ctx.password, cap, threads)) {
        Ok(w) => w,
        Err(e) => return Outcome::failed("bad_spec", format!("RAR options refused: {e}")),
    };
    if let Err(e) = add_members(&mut writer, &mut opened, None) {
        return Outcome::failed("rar_failed", e.to_string());
    }
    let mut progress = RarProgress {
        job,
        total: ctx.source_bytes,
        band: (0.0, RAR_BAND),
        label: "Writing the archive",
        last_pct: u64::MAX,
    };
    job.publisher.update(|s| {
        s.phase = Phase::Writing;
        s.phase_text = "Writing the archive".to_string();
    });
    let rar_files: Vec<PathBuf> = if cap.is_none() {
        // One archive, to a file that seeks and reads back.
        let path = dir.join(format!("{}.rar", spec.name));
        let file = match File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(f) => {
                ctx.note_created(&path);
                f
            }
            Err(e) => {
                return Outcome::failed(
                    "exists",
                    format!("{} could not be created: {e}", path.display()),
                );
            }
        };
        if let Err(e) = writer.finish_seek_read_with(file, &mut progress) {
            return rar_failure(job, &e);
        }
        vec![path]
    } else {
        let mut out = FileVolumes {
            dir,
            name: &spec.name,
            written: Vec::new(),
        };
        let wrote = writer.finish_volumes_with(&mut out, &mut progress);
        // Every partial this job opened is its own, whatever the writer
        // answered; each one renamed below is swapped for its final name.
        for p in &out.written {
            ctx.note_created(p);
        }
        if let Err(e) = wrote {
            return rar_failure(job, &e);
        }
        // The count is known now, and with it the width of every
        // volume's number: the names rarkit's own rule gives.
        let total = out.written.len() as u32;
        let mut finals = Vec::with_capacity(out.written.len());
        for (i, from) in out.written.iter().enumerate() {
            let to = dir.join(rarkit::volume_file_name(
                &spec.name,
                i as u32,
                total,
                rarkit::VolumeNaming::Numbered,
            ));
            if to.exists() {
                return Outcome::failed("exists", format!("{} already exists", to.display()));
            }
            if let Err(e) = std::fs::rename(from, &to) {
                return Outcome::failed("io", format!("{}: {e}", to.display()));
            }
            {
                let mut created = ctx.created.borrow_mut();
                created.retain(|p| p != from);
                created.push(to.clone());
            }
            finals.push(to);
        }
        finals
    };
    if job.control.is_cancelled() {
        return Outcome::cancelled();
    }
    two_pass_par2(ctx, rar_files, &reason)
}

/// The PAR2 half over finished RAR files: the Create pane's own create,
/// on the second band of the bar.
fn two_pass_par2(ctx: &Ctx<'_>, rar_files: Vec<PathBuf>, reason: &str) -> Outcome {
    let sources = rar_files
        .iter()
        .map(|p| Source {
            path: p.clone(),
            recursive: false,
        })
        .collect();
    let mut par = par2_spec(ctx, sources);
    // A BLOCK COUNT BELOW THE VOLUME COUNT is one the create refuses
    // (`block_count_below_files`: every volume needs a block of its own),
    // and the volume count is only known now, with the archive written.
    // Refusing here deleted the archive the poster had just paid for
    // (Mythos sweep review, M12 for posting), and a count is a target for
    // the set's geometry, so it is RAISED to the least the volumes allow
    // and the result says so. The default count is a goal and never
    // reaches this (`planner::options_for` leaves it off the line).
    let volumes = rar_files.len() as u64;
    let mut note = None;
    if let Some(crate::job::BlockSpec::Count { count }) = par.block
        && count < volumes
        && count != parfast::help::DEFAULT_BLOCK_COUNT
    {
        par.block = Some(crate::job::BlockSpec::Count { count: volumes });
        note = Some(format!(
            "a block count of {count} is fewer than the {volumes} RAR volumes, and every \
             volume needs a block of its own, so the PAR2 set uses {volumes}"
        ));
    }
    let created = run_create_banded(ctx.job, &par, (RAR_BAND, 1.0 - RAR_BAND));
    if created.state != JobState::Done {
        return created;
    }
    let mut out = done(ctx, TWO_PASS, reason.to_string(), rar_files);
    if let (Some(note), Some(r)) = (note, out.result.as_mut()) {
        r.warnings.push(note);
    }
    out
}

/// The finished job's outcome: every file of both halves, from disk.
fn done(ctx: &Ctx<'_>, route: &str, reason: String, rar_files: Vec<PathBuf>) -> Outcome {
    let spec = ctx.spec;
    let size = |p: &Path| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    let rar: Vec<WrittenFile> = rar_files
        .iter()
        .map(|p| WrittenFile {
            name: p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            size: size(p),
        })
        .collect();
    let mut par2: Vec<WrittenFile> = std::fs::read_dir(&spec.output_dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            super::set_member(&spec.name, &name).then(|| WrittenFile {
                size: size(&e.path()),
                name,
            })
        })
        .collect();
    // The index first, then the volumes in exponent order - which is
    // name order once the index is set aside.
    par2.sort_by_key(|f| (f.name.to_ascii_lowercase().contains(".vol"), f.name.clone()));
    let written: Vec<WrittenFile> = rar.iter().chain(par2.iter()).cloned().collect();
    Outcome {
        state: JobState::Done,
        result: Some(JobResult {
            written,
            exit_code: Some(parfast::EXIT_SUCCESS),
            posting: Some(PostingResult {
                route: route.to_string(),
                route_reason: reason,
                rar,
                par2,
                source_bytes: ctx.source_bytes,
                source_files: ctx.members.len() as u64,
            }),
            ..Default::default()
        }),
        error: None,
        survey: None,
        // Both halves are on disk and named; a late cancel does not
        // unmake them, for the create's own reason (`run_create`).
        committed: true,
    }
}

#[cfg(test)]
mod tests;
