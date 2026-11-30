//! What a SURVEYING caller is shown, and when.
//!
//! One subject per file, the way `linalg` is the fold's and `forney` is
//! the solve's: this is the half of a repair that a caller gets to SEE
//! and rule on. The verify pass is done, the packet walk is done, and
//! nothing has been written - so this is the one moment where a caller
//! can know the whole shape of the work and still decline it.
//!
//! Split out of `par2repair.rs` on 8 Sep 2026, at the ceiling, to make
//! room for the forecast below - which belongs to this subject and to no
//! other.

use super::*;

/// What the verify pass found about ONE member, before a byte is
/// repaired - the half of a repair a command-line tool has to PRINT.
///
/// Every field is the pass's own finding, not a re-derivation: `intact`
/// is the FileDesc whole-file MD5 over an exactly-sized file, and
/// `blocks_present` counts the IFSC block CRC32s that proved out. See
/// [`repair_dir_set_surveyed`] for why this exists at all.
#[derive(Clone, Debug)]
pub struct MemberSurvey {
    /// The member's name as the set declares it - the FileDesc's
    /// spelling, or on the CLI's doors a settled Unicode Filename
    /// packet's, as `Par2Set::parse` reads it (`par2repair/names.rs`) -
    /// NOT the on-disk path, which the door's name policy and collision
    /// disambiguation may both have moved.
    pub name: String,
    /// Something is at the member's destination path.
    pub exists: bool,
    /// The whole-file FileDesc MD5 matched AND the length is exact.
    /// `verify_pass1`'s verdict verbatim, so false under its EARLY STOP
    /// is the tri-state's "not proven" - see
    /// [`repair_dir_set_surveyed`] for why an observer takes it as
    /// damaged rather than deciding it.
    pub intact: bool,
    /// Blocks the pass proved present, at most `blocks_total`.
    pub blocks_present: usize,
    /// Blocks the set declares for this member.
    pub blocks_total: usize,
}

/// One extra file the adoption pass took blocks from, in the shape
/// par2cmdline's "Scanning extra files:" section announces it.
///
/// WHY THE ENGINE BUILDS THIS AND NOT THE CALLER. A par2cmdline-dialect
/// CLI has to print a per-donor result line under that header, and
/// SABnzbd PARSES those lines: they are where it learns that an
/// obfuscated file is really `movie.mkv` (`renames`) and that the
/// incomplete original a repair consumed is now junk it should delete
/// (`reconstructed`). Deciding which donor fed which target is a
/// CHECKSUM question, and the only place it is answered is
/// `adopt::adopt_blocks` - a caller that answered it again would be
/// reading every candidate a second time to reach a conclusion this
/// repair already holds. So the decision is reported, not re-derived.
///
/// Only files under the repair's OWN directory appear here. A §293
/// donor-directory file and an in-set harvest source are both adoption
/// sources and neither is an "extra file" in the reference's sense: the
/// reference has no donor directories at all, and it announces a
/// member's own bytes under `Target:`, which is a different line that a
/// caller prints from its own survey.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtraFileMatch {
    /// The donor's name relative to the repair directory - the same
    /// out-relative vocabulary [`RepairReport::adopted_from`] speaks, so
    /// a nested candidate is a path a reader (or SABnzbd) can open.
    pub donor: String,
    /// The target its blocks belong to, as the recovery set names it -
    /// the one it MOSTLY fed when it fed several, and `None` only when
    /// two targets tie for that lead. That third shape is the
    /// reference's "several target files" line and the one SABnzbd's
    /// two rename regexes deliberately do not match, here as there: the
    /// line names no single target to rename to. Why the plurality and
    /// not "fed exactly one", what it is held against and what it cost
    /// to get wrong are at `adopt::extra_file_matches`.
    pub target: Option<String>,
    /// Blocks this repair took from this donor FOR THAT TARGET - so a
    /// donor named for the target it mostly fed does not carry the
    /// blocks it also gave another one. Zero cross-target blocks is the
    /// ordinary case and then this is simply what it donated.
    pub blocks: usize,
    /// Blocks the target has in total. Zero when `target` is `None`.
    pub target_blocks: usize,
    /// The donor IS that target, whole: same length, and every one of
    /// its blocks adopted at its own aligned offset. The reference
    /// reaches this by comparing the whole-file MD5, and
    /// `adopt::adopt_blocks`'s fast path is that same comparison - a
    /// sliding-scan hit cannot reach it, because a file that hashed
    /// equal would have been claimed by the fast path first.
    ///
    /// Never true for a donor that fed a SECOND target, even when it is
    /// named for the first: this flag is what a caller prints
    /// `is a match for` off and what the engine's own rename path acts
    /// on, and those two must not part company.
    pub whole_file: bool,
}

/// One validated packet the scan found, as a surveying caller's own
/// loader needs it: enough to print par2cmdline's per-file
/// `Loaded N new packets including M recovery blocks` line and to count
/// the set's recovery blocks, and nothing a caller could decide a
/// verdict from. The packet's own MD5 proved it, so a caller that
/// prints from this list prints what the reference prints - a corrupt
/// packet is not here, exactly as the reference's loader skips it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacketSeen {
    /// The packet MD5 from its header - the identity duplicates across
    /// volumes share, and what a per-file "new packets" census dedupes on.
    pub md5: [u8; 16],
    /// The recovery set id the packet declares. Packets from a
    /// DIFFERENT set can sit in the same directory, so this is what
    /// tells a census which ones belong to the job in hand.
    pub set_id: [u8; 16],
    /// `Some` for a structurally valid recovery slice (a RecvSlic body
    /// carrying its 4-byte exponent), the rule the parser's own census
    /// applies.
    pub recovery: Option<RecoverySeen>,
}

/// The two things about a recovery slice a count needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoverySeen {
    /// The slice's RS exponent, from the first 4 bytes of the body.
    /// Duplicates across volumes are ordinary; the smallest exponents
    /// are the ones a solve reaches for.
    pub exponent: u32,
    /// The slice payload length, past the exponent - what
    /// [`crate::par2::slice_fits_block`] judges.
    pub slice_len: u32,
}

/// One packet file the scan read, and every packet it validated in it,
/// in file order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacketFileScan {
    /// The packet file as the scan found it on disk.
    pub path: PathBuf,
    /// Packets that VALIDATED in this file, in file order. A packet
    /// whose own MD5 failed is absent rather than marked, exactly as
    /// the reference loader skips it - so this list cannot be used to
    /// count corruption.
    pub packets: Vec<PacketSeen>,
}

/// Everything the packet scan validated, file by file in the catalog's
/// (sorted) order - see [`SurveyObserver::packets_scanned`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanReport {
    /// One entry per packet file read, in the catalog's sorted order.
    pub files: Vec<PacketFileScan>,
}

/// What an observer wants done once it has seen the survey.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AfterSurvey {
    /// Go on and repair, exactly as the unobserved entry points do.
    Repair,
    /// Stop here. Nothing has been written yet - the verify pass and
    /// the packet walk only READ - so the directory is untouched.
    Stop,
}

/// What a surveying caller is shown, and when.
///
/// Two moments. [`after_survey`](Self::after_survey) is the one
/// [`repair_dir_set_surveyed`] was built for: the verify pass is done,
/// nothing is written yet, and the caller may still refuse.
/// [`before_write`](Self::before_write) is the other side of that same
/// promise: it runs on the repair's own thread immediately before the
/// FIRST byte is written to any target (after the feed, fold and solve,
/// before the patch opens a destination), so a caller that started
/// work on the targets' CURRENT bytes when it said `Repair` - parfast
/// copies each damaged original aside as `<name>.1`, the reference's
/// backup - can let that work run beside the fold and only wait for it
/// here. On Windows that copy is a real copy (no page-cache clone), and
/// it was serial: 1 GiB of it sat in front of every heavy repair.
///
/// A plain `FnMut(&[MemberSurvey]) -> AfterSurvey` implements this with
/// a no-op `before_write`, so an observer that only wants the survey
/// stays a closure.
pub trait SurveyObserver {
    /// The verify pass, before anything is written. See [`AfterSurvey`].
    fn after_survey(&mut self, members: &[MemberSurvey]) -> AfterSurvey;
    /// What the repair is about to cost, before
    /// [`after_survey`](Self::after_survey) is asked. Defaulted to
    /// nothing, so an observer that only wants the member list - a
    /// closure, or every impl written before 8 Sep 2026 - is unchanged.
    fn forecast(&mut self, _forecast: &RepairForecast) {}
    /// Every packet the scan validated, once the whole directory has
    /// been read and BEFORE [`after_survey`](Self::after_survey) - so a
    /// caller that has to print the reference's per-file `Loading` /
    /// `Loaded N new packets` lines can print them from this pass
    /// instead of reading and hashing every recovery volume a second
    /// time on its own thread. Fires once per REPAIR, on the repair's
    /// thread, after any provisional pass has been settled (see
    /// [`repair_dir_set_surveyed_as`]); the NTT fold retry does not fire
    /// it again (`AttemptRelay` carries why). Defaulted to nothing, like
    /// `forecast`.
    ///
    /// `parfast` measured why: on a 2 GiB set with 100% parity its own
    /// load read and MD5'd the same 2 GiB the catalog was hashing on
    /// the worker, and once the catalog overlapped the verify pass that
    /// duplicate was the whole of the critical path
    /// (TODO 334).
    fn packets_scanned(&mut self, _report: &ScanReport) {}
    /// The extra files the adoption pass took blocks from, once that
    /// decision is final and BEFORE the fold - so a caller that prints
    /// the reference's "Scanning extra files:" results can print them
    /// where the reference does, ahead of "Repair is required.".
    ///
    /// THAT POSITION IS THE WHOLE POINT, and it is why this is a second
    /// handshake rather than a field on the final report. SABnzbd stops
    /// reading rename announcements the moment it sees "Repair is
    /// required." (`newsunpack.py`'s `verified` flag), so a donor named
    /// after the fold is a donor SAB never hears about. A caller that
    /// prints from here must therefore hold back the lines that follow
    /// the section until this fires - and an implementation that prints
    /// on another thread should make this call BLOCK until it has,
    /// which is what `crates/parfast` does.
    ///
    /// Fires ONCE per repair (the NTT fold retry does not fire it a
    /// second time), on the repair's thread, only on the path
    /// that goes on to repair something: a set that turns out clean, a
    /// caller that stopped at [`after_survey`](Self::after_survey) and
    /// a cancel all return before it. An empty slice is a real answer -
    /// the scan found nothing to adopt - and is the usual one.
    /// Defaulted to nothing, like `forecast`.
    fn extra_files_scanned(&mut self, _matches: &[ExtraFileMatch]) {}
    /// The repair's block arithmetic once adoption and the donor-parity
    /// harvest are final: `needed` data blocks still missing, `available`
    /// recovery blocks to rebuild them from. Fired once, immediately
    /// before [`extra_files_scanned`](Self::extra_files_scanned) and on
    /// the same path, so a caller printing the reference's verdict from
    /// that handshake knows whether the engine is about to report a
    /// shortfall (`available < needed`) and can say "Repair is possible."
    /// only when it is true. Before this existed `parfast` printed it on
    /// the strength of "there is a file to scan" and then printed "Repair
    /// is not possible." after the fold (parfast sweep finding 09,
    /// 18 Nov 2026). Defaulted to nothing.
    fn repair_outlook(&mut self, _needed: usize, _available: usize) {}
    /// About to write the first target byte. Only reached after
    /// [`after_survey`](Self::after_survey) returned
    /// [`AfterSurvey::Repair`]; never reached when the repair has
    /// nothing to write or fails before the patch.
    fn before_write(&mut self) {}
    /// New output copies made by this observer from current targets. These
    /// duplicate existing target bytes and must not become external donors.
    /// Pre-existing backup files must never be included here. This is
    /// asked on EVERY attempt, and the NTT fold retry runs AFTER
    /// [`before_write`](Self::before_write) has fired - so an
    /// implementation must keep answering with the copies it made once
    /// that call has consumed whatever it used to make them, or the
    /// retry scans them as donors (`AttemptRelay`, A25).
    fn adoption_exclusions(&self) -> &[PathBuf] {
        &[]
    }
    /// Progress out, cancel in, pause parked - for the half of the
    /// repair that happens AFTER [`after_survey`](Self::after_survey)
    /// answered [`AfterSurvey::Repair`]. See
    /// [`control`](crate::par2repair::control), which carries the whole
    /// design.
    ///
    /// Asked once per ATTEMPT, on the repair's own thread, before the
    /// verify pass - the NTT fold retry asks again, and must get the
    /// same gate the first attempt did - so an implementation must
    /// return the same control every time and must not build it lazily
    /// per phase. Defaulted to an inert one,
    /// which is what makes this widening rather than a second channel:
    /// `crates/parfast`, the daemon and every impl written before
    /// 12 Sep 2026 are unchanged and opt in when they want it.
    fn control(&self) -> RepairControl {
        RepairControl::default()
    }
}

impl<F: FnMut(&[MemberSurvey]) -> AfterSurvey> SurveyObserver for F {
    fn after_survey(&mut self, members: &[MemberSurvey]) -> AfterSurvey {
        self(members)
    }
}

/// The caller's observer as EVERY attempt of one repair sees it - the
/// first and the NTT verify-failure fold retry alike (parfast sweep A25,
/// 9 Nov 2026).
///
/// The retry used to run with NO observer (`observe.take()`), on the
/// ground that "an observer that prints would print twice". True, and it
/// threw away the half that has to persist with it: [`control`] (so the
/// retry - a full second fold, the longest stretch of the whole repair -
/// could not be cancelled, paused or watched) and
/// [`adoption_exclusions`] (so the backups the caller made of damaged
/// originals came back as adoption DONORS on attempt two, and a spent
/// donor is something a caller may delete). Forwarding is half of that
/// fix: the retry follows `before_write`, so the observer has to still
/// be answering then - see that method's note.
///
/// So the two that are a STANDING property of the caller are forwarded
/// on every attempt, and the five that are ONE-SHOT HANDSHAKES fire at
/// most once per repair, whichever attempt reaches them first. Once is
/// not a nicety: `crates/parfast` BLOCKS on an acknowledgement inside
/// `extra_files_scanned` and `before_write`, from a main thread that
/// waits for each exactly once, so a second call would wait for an ack
/// nobody sends. `after_survey` replays the caller's first answer rather
/// than asking again, which is the answer the retry is the rest of.
///
/// [`control`]: SurveyObserver::control
/// [`adoption_exclusions`]: SurveyObserver::adoption_exclusions
pub(super) struct AttemptRelay<'r, 'o> {
    inner: &'r mut (dyn SurveyObserver + 'o),
    answer: Option<AfterSurvey>,
    fired: u8,
}

impl<'r, 'o> AttemptRelay<'r, 'o> {
    const PACKETS: u8 = 1;
    const FORECAST: u8 = 2;
    const EXTRA: u8 = 4;
    const WRITE: u8 = 8;
    const OUTLOOK: u8 = 16;

    pub(super) fn new(inner: &'r mut (dyn SurveyObserver + 'o)) -> Self {
        AttemptRelay {
            inner,
            answer: None,
            fired: 0,
        }
    }

    /// True the first time `bit` is asked for, false every time after.
    fn first(&mut self, bit: u8) -> bool {
        let first = self.fired & bit == 0;
        self.fired |= bit;
        first
    }
}

impl SurveyObserver for AttemptRelay<'_, '_> {
    fn after_survey(&mut self, members: &[MemberSurvey]) -> AfterSurvey {
        if let Some(a) = self.answer {
            return a;
        }
        let a = self.inner.after_survey(members);
        self.answer = Some(a);
        a
    }
    fn forecast(&mut self, f: &RepairForecast) {
        if self.first(Self::FORECAST) {
            self.inner.forecast(f);
        }
    }
    fn packets_scanned(&mut self, r: &ScanReport) {
        if self.first(Self::PACKETS) {
            self.inner.packets_scanned(r);
        }
    }
    fn repair_outlook(&mut self, needed: usize, available: usize) {
        if self.first(Self::OUTLOOK) {
            self.inner.repair_outlook(needed, available);
        }
    }
    fn extra_files_scanned(&mut self, matches: &[ExtraFileMatch]) {
        if self.first(Self::EXTRA) {
            self.inner.extra_files_scanned(matches);
        }
    }
    fn before_write(&mut self) {
        if self.first(Self::WRITE) {
            self.inner.before_write();
        }
    }
    fn adoption_exclusions(&self) -> &[PathBuf] {
        self.inner.adoption_exclusions()
    }
    fn control(&self) -> RepairControl {
        self.inner.control()
    }
}

/// [`repair_dir_set_with_donors`] that shows its caller the verify pass
/// and lets the caller call the repair off.
///
/// THE PROBLEM THIS SOLVES, because it is not obvious from the
/// signature. A par2cmdline-compatible CLI has to print an `Opening:`
/// and a `Target:` line for every member BEFORE it decides anything,
/// and those lines are a per-member verify verdict. Getting them out of
/// [`repair_dir_set_with_donors`] was impossible, so `parfast` surveyed
/// the whole set itself and then called that entry, which surveys the
/// whole set AGAIN: two complete passes over every payload byte on
/// every damaged repair. Measured on the 1 GiB / 21-member rig corpus,
/// retired instructions, 4 Sep 2026: the duplicate pass was 26.0G of
/// the 3-block leg's 40.4G and 29.2G of the 101-block leg's 106.3G,
/// against the engine harness's 14.4G and 77.0G for the same work.
///
/// The observer runs after the verify pass and before the fold, so it
/// sees what the repair is about to act on and may still refuse it
/// ([`AfterSurvey::Stop`] - the answer for "the reference prints
/// `Repair is not possible.` here", and for a rename-only run).
/// `Ok(None)` is that refusal; `Ok(Some(_))` is an ordinary verdict.
///
/// It fires ONCE. The NTT verify-failure retry re-runs the whole
/// attempt, verify pass included, and a caller that PRINTS would print
/// its table twice.
///
/// `intact` in the report is `verify_pass1`'s, EARLY STOP included, so
/// it is the tri-state's withheld-positive and not a decided verdict -
/// see `Pass1Out::md5_unfinished`. That is deliberate and it is the
/// same reading `parfast`'s own `verify::survey` settled on in
/// `89b2f4c0a`: on the M4-69 shape (a byte-exact member whose IFSC
/// contradicts its own FileDesc MD5) both call it damaged, the repair
/// rebuilds the disputed block to the bytes it already had, and the
/// file comes out identical. An observer that decided it here instead
/// would make one tool print two answers for one set.
///
/// Unlabelled: the retention admission census files it under `unknown`.
/// See [`repair_dir_set_surveyed_as`].
pub fn repair_dir_set_surveyed(
    dir: &Path,
    set_id: &[u8; 16],
    donors: &[PathBuf],
    observe: &mut dyn SurveyObserver,
) -> Result<Option<RepairStatus>, RepairError> {
    repair_dir_set_surveyed_as(dir, set_id, donors, observe, RetentionCaller::default())
}

/// [`repair_dir_set_surveyed`] with the calling site NAMED for the
/// retention admission census (TODO 331 item 1). The observer's STOP is
/// the reason this entry needs it: the engine spells a stop `NoDamage`,
/// so an observer-stopped DAMAGED survey looks exactly like a clean set
/// from outside - and it paid for the retained corpus either way.
///
/// No named file: the critical packets settle from the first `.par2` in
/// sorted order. A caller that has one passes it to
/// [`repair_dir_set_surveyed_named_as`], as `parfast` does.
///
/// THIS IS A CLI DOOR, and every door in this file is: it applies ALL of
/// the CLI's rules (declared member names, contested names narrowed to
/// `set_id`, the named-set replay, twin serving - `DirContext::cli`)
/// whatever `caller` says, because `caller` is only the retention
/// census's label. A downloader-shaped caller wants the
/// `repair_dir_set_with_donors*` doors, which apply none of them. On
/// 18 Nov 2026 only `parfast` and this crate's tests call these.
pub fn repair_dir_set_surveyed_as(
    dir: &Path,
    set_id: &[u8; 16],
    donors: &[PathBuf],
    observe: &mut dyn SurveyObserver,
    caller: RetentionCaller,
) -> Result<Option<RepairStatus>, RepairError> {
    repair_dir_set_surveyed_named_as(dir, set_id, None, donors, observe, caller)
}

/// The CLI doors' context, from ONE place: every CLI-only rule keys on
/// `DirContext::cli` (the named-set replay and its seed, twin serving)
/// and the name policy is set beside it, so no door can grant half of
/// them. The caller site is a census label and decides nothing.
fn cli_door_ctx(named: Option<&Path>, donors: &[PathBuf], caller: RetentionCaller) -> DirContext {
    DirContext {
        donors: donors.to_vec(),
        caller,
        names: crate::disk::NamePolicy::Declared,
        cli: Some(CliDoor {
            named: named.map(Path::to_path_buf),
        }),
        ..DirContext::default()
    }
}

/// What a CLI door knows that the daemon's do not (`DirContext::cli`).
#[derive(Default, Clone)]
pub(super) struct CliDoor {
    /// The `.par2` file the user NAMED. The critical packets settle from
    /// it FIRST, as `par2::Par2Set::parse_for` (what `v` reads) settles
    /// them, rather than from whichever `.par2` sorts first in the
    /// directory - see `SetReplay::for_door`. `None` when not given.
    pub(super) named: Option<PathBuf>,
}

/// [`repair_dir_set_surveyed_as`] with the `.par2` file the user NAMED,
/// which the replay settles the critical packets from first, so `r`
/// decides the set the way `v` does (`SetReplay::for_door`).
pub fn repair_dir_set_surveyed_named_as(
    dir: &Path,
    set_id: &[u8; 16],
    named: Option<&Path>,
    donors: &[PathBuf],
    observe: &mut dyn SurveyObserver,
    caller: RetentionCaller,
) -> Result<Option<RepairStatus>, RepairError> {
    // LAZY, and the two name protections `DirContext` carries are
    // settled AFTER the scan rather than before the repair clock starts.
    //
    // Until 10 Sep 2026 this entry point built the catalog COMPLETE here,
    // because `declared_and_contested` needs every FileDesc in the
    // directory and `contested` is read by the collision disambiguation
    // BEFORE the verify pass. Measured 9 Sep 2026 on an M1 Ultra, 2 GiB
    // set, 64 KiB blocks: 583 ms of complete build against 1 ms on the
    // lazy entry the bench driver takes, net ~304 ms once the verify
    // pass's own reads were credited - the largest single component of
    // a 13-17% CLI-versus-driver gap
    // (`research/parfast-cli-gap-2026-09-09/REPORT.md`).
    //
    // Now `settle_names_after_scan` tells the inner pass to run its
    // verify PROVISIONALLY, with the recovery-volume scan overlapped
    // under it exactly as `repair_dir` does, derive the two name sets
    // once the catalog is complete, and - only if a name really is
    // contested - throw the provisional pass away and run the
    // complete-catalog path before the observer is shown anything or a
    // byte is written. `declared` is consumed after the scan anyway
    // (the spent-donor sweep); only `contested` was ever needed early.
    //
    // AND SINCE 18 NOV 2026 THAT RESTART CANNOT FIRE FROM HERE, because
    // `contested` is settled against THIS set alone (M02, sweep `C-F1`).
    // A neighbour set in the folder that declared the same name for
    // other content - a stale `.par2` of a file that has since changed
    // is enough - diverted this repair to `<name>.dup-<fid>`: the real
    // file was never verified, "Repair complete." was printed over it
    // still damaged, and `-p` then deleted the set. The diversion exists
    // for the daemon, which applies several sets to one folder in turn
    // (`get::latesets`, on `repair_dir_set_with_donors_scoped_as`, which
    // keeps it); a CLI repairs the one set its user named, as the
    // reference does. `declared` stays directory-wide, the safe side.
    //
    // DECLARED NAMES (M01, M06): this is a CLI door, so members resolve
    // by their literal declared name where this platform can hold it
    // (`disk/membername.rs`) and under the parser's UniFileN spelling.
    let mut cat = PacketCatalog::build_lazy_scoped(dir, PacketScope::Flat)?;
    let ctx = DirContext {
        settle_names_after_scan: true,
        patch_existing: false,
        ..cli_door_ctx(named, donors, caller)
    };
    // The caller's answer, remembered here rather than smuggled through
    // `RepairStatus`: a new variant would have to be handled by every
    // match on it in the workspace, to describe a state only this entry
    // point can reach.
    let mut stopped = false;
    // Scoped so `watch`'s borrow of `stopped` ends before it is read -
    // the block IS the drop, and an explicit `drop` of a closure is a
    // clippy error.
    let status = {
        struct Watch<'a> {
            inner: &'a mut dyn SurveyObserver,
            stopped: &'a mut bool,
        }
        impl SurveyObserver for Watch<'_> {
            fn after_survey(&mut self, members: &[MemberSurvey]) -> AfterSurvey {
                let action = self.inner.after_survey(members);
                *self.stopped = action == AfterSurvey::Stop;
                action
            }
            fn forecast(&mut self, f: &RepairForecast) {
                self.inner.forecast(f);
            }
            fn packets_scanned(&mut self, r: &ScanReport) {
                self.inner.packets_scanned(r);
            }
            // EVERY defaulted method needs a line here. This wrapper
            // exists to remember the caller's `after_survey` answer and
            // forwards the rest verbatim - but a default it does NOT
            // name is a default it SILENTLY APPLIES, so an observer
            // method added to the trait and not to this list is dead on
            // this entry point, which is the only entry point a
            // par2cmdline-dialect CLI uses. Cost an hour on 17 Sep 2026.
            fn repair_outlook(&mut self, needed: usize, available: usize) {
                self.inner.repair_outlook(needed, available);
            }
            fn extra_files_scanned(&mut self, matches: &[ExtraFileMatch]) {
                self.inner.extra_files_scanned(matches);
            }
            fn before_write(&mut self) {
                self.inner.before_write();
            }
            fn adoption_exclusions(&self) -> &[PathBuf] {
                self.inner.adoption_exclusions()
            }
            fn control(&self) -> RepairControl {
                self.inner.control()
            }
        }
        let mut watch = Watch {
            inner: observe,
            stopped: &mut stopped,
        };
        repair_dir_set(&mut cat, Some(*set_id), &ctx, true, Some(&mut watch))?
    };
    Ok((!stopped).then_some(status))
}

/// The CLI's OTHER door: [`repair_dir_set_surveyed_as`]'s name rules
/// with no observer, over a COMPLETE catalog - what `parfast`'s
/// resurveying route (`run_resurveying`, taken when the engine's survey
/// cannot be matched member for member with the CLI's own load) calls.
///
/// It is `repair_dir_set_with_donors_scoped_as` at Flat scope with no
/// patching, narrowed exactly as the surveying door is: only `set_id`
/// may contest a name (M02), and names resolve under
/// [`NamePolicy::Declared`](crate::disk::NamePolicy::Declared) with the
/// parser's UniFileN spelling (M01, M06). Before 18 Nov 2026 that route
/// reached the daemon's door, `repair_dir_set_with_donors_as`, and so
/// inherited both of the daemon's rules: a neighbour set's claim moved
/// the repair to `.dup-`, and `.env` was repaired as `_env`.
pub fn repair_dir_set_declared_as(
    dir: &Path,
    set_id: &[u8; 16],
    donors: &[PathBuf],
    caller: RetentionCaller,
) -> Result<RepairStatus, RepairError> {
    repair_dir_set_declared_named_as(dir, set_id, None, donors, caller)
}

/// [`repair_dir_set_declared_as`] with the `.par2` file the user NAMED
/// (see [`repair_dir_set_surveyed_named_as`]).
pub fn repair_dir_set_declared_named_as(
    dir: &Path,
    set_id: &[u8; 16],
    named: Option<&Path>,
    donors: &[PathBuf],
    caller: RetentionCaller,
) -> Result<RepairStatus, RepairError> {
    let mut cat = PacketCatalog::build_scoped(dir, PacketScope::Flat)?;
    let only = HashSet::from([*set_id]);
    let (declared, contested) =
        cat.declared_and_contested(crate::disk::case_insensitive_dir(dir), Some(&only));
    let ctx = DirContext {
        contested,
        declared,
        ..cli_door_ctx(named, donors, caller)
    };
    repair_dir_set(&mut cat, Some(*set_id), &ctx, true, None)
}

/// Which solve a repair is about to run, which is the whole of what
/// separates a repair measured in SECONDS from one measured in TENS OF
/// MINUTES.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SolveKind {
    /// A consecutive run of recovery exponents survives, so the matrix
    /// factors: `invert_vandermonde` or the Forney transform. Roughly
    /// LINEAR in the missing count - 8.9 s with every block of a
    /// 32,768-block set missing, on a 20-core arm64 desktop.
    Structured,
    /// Recovery packets were themselves lost, so no consecutive run of
    /// the needed length survives, the matrix is a generalized
    /// Vandermonde with no factorization, and the repair falls back to
    /// Gauss-Jordan on an explicit `m x m`. Grows much faster than
    /// linear: 67.8 s at m = 10,000 and 224 s at m = 16,384 on that same
    /// box, and about half an hour near the largest m that can be
    /// unstructured at all.
    Unstructured,
    /// FEWER usable recovery blocks than missing ones, as the survey
    /// point counts them, and either no more of them than `MAX_REPAIR_DIM`
    /// or all of them one consecutive run (F56): no solve can run on what
    /// is in hand, and none that runs after adoption can be long, since it
    /// solves at most one block per row (or factors over that run).
    /// Not a slow repair, and never [`RepairForecast::is_long`] -
    /// the count is taken BEFORE adoption, the in-set harvest and donor
    /// parity, which on a wholly renamed set turn "every block missing"
    /// into a rename that takes seconds, and on a genuinely short set the
    /// repair ends `Unrepairable` without solving anything. Calling it
    /// the half-hour unstructured solve printed "large repair ahead ...
    /// expect roughly 363 minute(s)" for both, and with the opt-in
    /// long-repair deferral on, spent the job's one deferral on a repair
    /// that would not have run long (18 Nov 2026 Mythos sweep B031).
    Short,
}

/// What the repair is about to cost, offered to the caller at the survey
/// point - the last moment before any byte is written.
///
/// This exists because "Repairing" on its own is not information: the
/// same word covers a second and half an hour, and a caller that cannot
/// tell them apart cannot decide anything. Everything here is known by
/// the time the verify pass ends.
#[derive(Clone, Copy, Debug)]
pub struct RepairForecast {
    /// Blocks that must be reconstructed - the `m` every cost below is
    /// a function of.
    pub missing_blocks: usize,
    /// The set's block size, so a caller can turn `m` into bytes.
    pub block_size: usize,
    /// Which solve will run. See [`SolveKind`].
    pub solve: SolveKind,
    /// An ORDER OF MAGNITUDE, not a countdown, and `None` when the shape
    /// is one nobody has measured.
    ///
    /// Fitted to two measured points on a 20-core arm64 desktop
    /// (67.8 s at m = 10,000, 224 s at m = 16,384), which put the
    /// unstructured arm at about `m^2.4` - between the quadratic fold
    /// and the cubic inverse, because the inverse is threaded. A
    /// different part will be a different constant, so a caller should
    /// present this as "minutes" or "well over an hour" and never as a
    /// time remaining. A structured repair is not estimated at all: it
    /// is seconds at every size the format allows, and a number would
    /// only invite the reader to watch it.
    pub est_secs: Option<u64>,
}

impl RepairForecast {
    /// Whether this is the shape worth warning a user about: the solve
    /// that is not linear, at a size where that stops being academic.
    /// The threshold is `MAX_REPAIR_DIM`, which is what the engine
    /// refused past until 8 Sep 2026 and is still the scale at which the
    /// explicit matrix reaches a quarter of a gigabyte.
    pub fn is_long(&self) -> bool {
        self.solve == SolveKind::Unstructured && self.missing_blocks > MAX_REPAIR_DIM
    }
}

/// The forecast, from what the survey point already holds.
///
/// ADVISORY, and deliberately so: it re-walks the recovery locations
/// rather than waiting for the real selection, because the selection
/// happens after the point a caller can still refuse. It shares the two
/// things that decide the selection - `slices::slice_fits_block`, the
/// rule for whether a packet can serve as a block, and
/// `catalog::select_consecutive_run`, the selector itself - so it picks
/// the exponents the repair would pick from what is in hand.
///
/// IT CAN STILL DISAGREE WITH THE REPAIR, in two known ways, and both
/// err towards "slower than it is": `missing_blocks` is the count BEFORE
/// adoption, harvest and donor parity (which can only shrink it), and a
/// gapped selection that `reconstruct::selection_structured` accepts as
/// a PROGRESSION still forecasts as [`SolveKind::Unstructured`]. A
/// selection that is short outright, with no more rows than could ever
/// make a long solve, is [`SolveKind::Short`], which is never long
/// (B031); a shortfall with more rows than that keeps the unstructured
/// forecast, because adoption may yet leave a long solve to run. This comment used to say the forecast "cannot
/// disagree with the repair about WHICH arm will run"; the progression
/// arm made that false from the day it was written.
pub(super) fn forecast(
    rec_locs: &[RecLoc],
    missing_blocks: usize,
    block_size: usize,
) -> RepairForecast {
    let mut exps: Vec<u32> = rec_locs
        .iter()
        .filter(|loc| slices::slice_fits_block(loc.len as usize, block_size))
        .map(|loc| crate::par2::recovery_row(loc.exp))
        .collect();
    exps.sort_unstable();
    exps.dedup();
    // SHORT ONLY WHERE NO LONG SOLVE IS LEFT: whatever adoption, the
    // harvest and donors later recover, a solve that runs at all solves
    // at most one block per usable row, so with no more rows than
    // `MAX_REPAIR_DIM` none can be long. Past that, a shortfall here can
    // still become a long unstructured solve once adoption shrinks the
    // missing count (20,000 missing against 15,000 gapped rows, 6,000
    // adopted: a 14,000-block solve), and it keeps the old forecast.
    //
    // AND SHORT WHERE EVERY ROW IS ONE CONSECUTIVE RUN, at any size (F56,
    // 19 Nov 2026 parfast sweep): whatever adoption leaves, a solve of m
    // blocks takes m rows of that run, which factors - it cannot become
    // the long unstructured arm. 10,000 consecutive rows against a
    // 12,000-block set renamed wholesale tripped the `DeferGate` and
    // refused an instant rename-only repair.
    let one_run = exps
        .first()
        .zip(exps.last())
        .is_some_and(|(lo, hi)| (hi - lo) as usize + 1 == exps.len());
    if exps.len() < missing_blocks && (exps.len() <= MAX_REPAIR_DIM || one_run) {
        return RepairForecast {
            missing_blocks,
            block_size,
            solve: SolveKind::Short,
            est_secs: None,
        };
    }
    let picked = catalog::select_consecutive_run(&exps, missing_blocks);
    // Consecutive exactly when the span matches the count, the same test
    // `Reconstructor::new` applies to the loaded slices.
    let consecutive = picked.len() == missing_blocks
        && missing_blocks > 0
        && picked
            .last()
            .zip(picked.first())
            .is_some_and(|(hi, lo)| hi.saturating_sub(*lo) as usize == missing_blocks - 1);
    let solve = if consecutive {
        SolveKind::Structured
    } else {
        SolveKind::Unstructured
    };
    let est_secs = match solve {
        SolveKind::Structured | SolveKind::Short => None,
        SolveKind::Unstructured => {
            let m = missing_blocks as f64;
            Some((67.8 * (m / 10_000.0).powf(2.42)).round().max(1.0) as u64)
        }
    };
    RepairForecast {
        missing_blocks,
        block_size,
        solve,
        est_secs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::par2repair::catalog::{RecLoc, SliceSrc};

    /// One usable recovery slice at `exp`, sized to serve as a block.
    fn loc(exp: u32, bs: usize) -> RecLoc {
        RecLoc {
            file: 0,
            exp,
            off: 0,
            len: bs as u32,
            md5: [0u8; 16],
            src: SliceSrc::Own,
        }
    }

    /// An intact recovery set has consecutive exponents, so the matrix
    /// factors and the repair is seconds however large it is. No estimate
    /// is offered for that, on purpose: a number would only invite the
    /// reader to sit and watch a repair that is already over.
    #[test]
    fn an_intact_recovery_set_forecasts_the_structured_solve() {
        let bs = 65536;
        let locs: Vec<RecLoc> = (0..500u32).map(|e| loc(e, bs)).collect();
        let f = forecast(&locs, 400, bs);
        assert_eq!(f.solve, SolveKind::Structured);
        assert_eq!(f.missing_blocks, 400);
        assert_eq!(f.est_secs, None, "a structured solve is not estimated");
        assert!(!f.is_long(), "a structured repair is never the long shape");
    }

    /// Recovery packets themselves lost: no consecutive run of the needed
    /// length survives, so there is no factorization and the repair falls
    /// to Gauss-Jordan. THIS is the shape worth telling a user about.
    #[test]
    fn a_gapped_recovery_set_forecasts_the_unstructured_solve_and_estimates_it() {
        let bs = 65536;
        // Runs of 100, split by single gaps, so no run of 400 exists
        // while far more than 400 slices survive.
        let locs: Vec<RecLoc> = (0..2000u32)
            .filter(|e| !e.is_multiple_of(100))
            .map(|e| loc(e, bs))
            .collect();
        let f = forecast(&locs, 400, bs);
        assert_eq!(f.solve, SolveKind::Unstructured);
        let est = f.est_secs.expect("the unstructured solve is estimated");
        assert!(est >= 1, "an estimate is at least a second: {est}");
    }

    /// The estimate has to GROW with the missing count, or it says
    /// nothing - the whole reason to warn is that this arm is not linear.
    #[test]
    fn the_unstructured_estimate_grows_faster_than_the_missing_count() {
        let bs = 65536;
        let locs: Vec<RecLoc> = (0..40_000u32)
            .filter(|e| !e.is_multiple_of(1000))
            .map(|e| loc(e, bs))
            .collect();
        let small = forecast(&locs, 5_000, bs).est_secs.unwrap();
        let big = forecast(&locs, 10_000, bs).est_secs.unwrap();
        assert!(
            big > small * 3,
            "doubling m must more than triple the estimate ({small} -> {big}); the arm is \
             about m^2.4 and an estimate that grows linearly would understate it"
        );
    }

    /// A slice too short to serve as a block is not a slice. The rule is
    /// `slices::slice_fits_block`, shared with the real selection, and a
    /// forecast that ignored it would promise a fast solve over exponents
    /// the repair cannot use.
    #[test]
    fn short_slices_do_not_count_toward_a_consecutive_run() {
        let bs = 65536;
        // 400, so the 300 left usable still cover the 250 needed: a set
        // short outright is `Short` (B031), and this row is about a GAP.
        let mut locs: Vec<RecLoc> = (0..400u32).map(|e| loc(e, bs)).collect();
        // Cut the middle of the run down to an unusable length.
        for e in 100..200usize {
            locs[e].len = (bs / 2) as u32;
        }
        let f = forecast(&locs, 250, bs);
        assert_eq!(
            f.solve,
            SolveKind::Unstructured,
            "a run broken by unusable slices is not a run"
        );
    }

    /// F56. A shortfall over ONE consecutive run of rows is never long,
    /// however many rows there are: any later solve takes rows of that
    /// run and factors. The control keeps the old forecast for a gapped
    /// shortfall of the same size, which adoption may yet leave long.
    #[test]
    fn a_shortfall_over_one_consecutive_run_is_short_at_any_size() {
        let bs = 64;
        let run: Vec<RecLoc> = (0..10_000u32).map(|e| loc(e, bs)).collect();
        let f = forecast(&run, 12_000, bs);
        assert_eq!(f.solve, SolveKind::Short);
        assert!(!f.is_long());
        let gapped: Vec<RecLoc> = (0..10_010u32)
            .filter(|e| !e.is_multiple_of(1000))
            .map(|e| loc(e, bs))
            .collect();
        let f = forecast(&gapped, 12_000, bs);
        assert_eq!(f.solve, SolveKind::Unstructured, "control");
    }

    /// `is_long` is the warn/inform switch and must turn on BOTH
    /// conditions: the non-linear arm, at a size where that matters.
    #[test]
    fn is_long_needs_the_unstructured_arm_and_the_size() {
        let bs = 65536;
        let gapped: Vec<RecLoc> = (0..40_000u32)
            .filter(|e| !e.is_multiple_of(1000))
            .map(|e| loc(e, bs))
            .collect();
        assert!(!forecast(&gapped, 100, bs).is_long(), "small is not long");
        assert!(
            forecast(&gapped, MAX_REPAIR_DIM + 1, bs).is_long(),
            "unstructured past the matrix scale is the long shape"
        );
        let intact: Vec<RecLoc> = (0..40_000u32).map(|e| loc(e, bs)).collect();
        assert!(
            !forecast(&intact, MAX_REPAIR_DIM + 1, bs).is_long(),
            "a structured solve at the same m is seconds, not minutes"
        );
    }

    /// FEWER usable recovery blocks than missing ones is no solve at all,
    /// never the half-hour one (18 Nov 2026 Mythos sweep B031): a wholly
    /// renamed set counts every block missing at the survey point and is
    /// then renamed in seconds, and a genuinely short set ends
    /// `Unrepairable` before any solve. Consecutive or gapped, the same.
    #[test]
    fn a_shortfall_is_short_and_never_long() {
        let bs = 65536;
        let run: Vec<RecLoc> = (0..2_000u32).map(|e| loc(e, bs)).collect();
        let f = forecast(&run, MAX_REPAIR_DIM + 1_000, bs);
        assert_eq!(f.solve, SolveKind::Short);
        assert!(
            !f.is_long(),
            "2,000 rows for 9,192 missing is short, not long"
        );
        assert_eq!(f.est_secs, None);
        let gapped: Vec<RecLoc> = (0..4_000u32)
            .filter(|e| e % 2 == 0)
            .map(|e| loc(e, bs))
            .collect();
        assert!(!forecast(&gapped, 20_000, bs).is_long());
        // The boundary: exactly enough rows is a solve again.
        let enough: Vec<RecLoc> = (0..20_000u32)
            .filter(|e| !e.is_multiple_of(1000))
            .chain(20_000..20_020)
            .map(|e| loc(e, bs))
            .collect();
        assert_eq!(enough.len(), 20_000);
        let f = forecast(&enough, 20_000, bs);
        assert_eq!(
            f.solve,
            SolveKind::Unstructured,
            "a full but gapped selection"
        );
        assert!(f.is_long());
        // A shortfall with MORE rows than a long solve needs is not
        // `Short`: adoption may shrink the missing count below the rows
        // and leave that long solve to run, so the warning stays.
        let many: Vec<RecLoc> = (0..15_000u32)
            .filter(|e| !e.is_multiple_of(1000))
            .map(|e| loc(e, bs))
            .collect();
        let f = forecast(&many, 20_000, bs);
        assert_eq!(f.solve, SolveKind::Unstructured);
        assert!(f.is_long(), "14,985 rows could still drive a long solve");
    }
}
