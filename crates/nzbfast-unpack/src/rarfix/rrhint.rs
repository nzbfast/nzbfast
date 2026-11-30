//! Damaged-volume hint for the recovery-record rung (TODO §11 (b)).
//!
//! [`try_rar_rr_repair`](super::try_rar_rr_repair) used to run the RR
//! stream-copy over EVERY volume blind: each one read end to end, shard
//! CRCs checked, a repaired copy built in a temp and renamed over the
//! original - for intact volumes too, which on a 60 x 1 GB set is 59 GB
//! of reading to fix one volume. By the time the rung runs, the PAR2
//! verifier has already proved most of those volumes block by block
//! ([`nzbkit::live::SlotReport`]: every block of a claimed slot ends
//! `Ok` or `Bad`, pending ones read back at settle). A [`DamageHint`]
//! carries that verdict, keyed by on-disk file name, and the hinted pass
//! skips what PAR2 proved intact.
//!
//! The hint is an OPTIMISATION, never a proof:
//!
//! - a volume the hint does not name (no PAR2 set, an obfuscated set that
//!   never activated, a file whose published name differs from its PAR2
//!   name) is [`Verdict::Unknown`] and gets the full pass exactly as
//!   before;
//! - a named volume whose on-disk length differs from the PAR2 length is
//!   `Unknown` too - the proof was taken over different bytes;
//! - the post-repair extraction is the real verification, and if it
//!   fails after a pass that skipped anything, the skipped volumes get
//!   the full pass once and extraction is retried. So a wrong hint costs
//!   time, never a repair.
//!
//! Bad BYTE ranges ride along (block index x block size, clipped to the
//! file) and are logged, but the skip is per volume: the RS rebuild has
//! to read every intact shard of a damaged volume anyway, so a range
//! cannot shrink that read - it can only say which volumes to open.

use super::{RrRepair, UnpackOutcome, collect_rar_volumes, rr_repair_volume_in};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use tracing::{info, warn};

/// PAR2's verdict on one file: its length per the set, and the byte
/// ranges (half-open) whose blocks failed. Empty = proven intact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VolumeVerdict {
    pub length: u64,
    pub bad_ranges: Vec<(u64, u64)>,
}

/// PAR2's per-file verdicts, keyed by file name as the set names it -
/// which is the on-disk name once settle has published the PAR2 names.
#[derive(Debug, Clone, Default)]
pub struct DamageHint {
    files: HashMap<String, VolumeVerdict>,
}

/// What the hint says about one volume on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Every PAR2 block verified and the on-disk length matches.
    Intact,
    /// PAR2 found these byte ranges bad.
    Damaged(Vec<(u64, u64)>),
    /// PAR2 never spoke for this file (or spoke about a different length).
    Unknown,
}

impl DamageHint {
    /// Build from the verifier's settled reports. `block_size` is the
    /// set's; a no-IFSC file (`total_blocks == 0`) that failed its
    /// whole-file MD5 is damaged over its whole length.
    pub fn from_reports(reports: &[(usize, nzbkit::live::SlotReport)], block_size: u64) -> Self {
        let mut hint = DamageHint::default();
        for (_, r) in reports {
            let Some(name) = &r.par2_name else { continue };
            let bad_ranges = if r.total_blocks == 0 {
                if r.bad_blocks.is_empty() {
                    Vec::new()
                } else {
                    vec![(0, r.length)]
                }
            } else {
                r.bad_blocks
                    .iter()
                    .map(|&bi| {
                        let start = (bi as u64).saturating_mul(block_size).min(r.length);
                        let end = start.saturating_add(block_size).min(r.length);
                        (start, end)
                    })
                    .collect()
            };
            hint.insert(name, r.length, bad_ranges);
        }
        hint
    }

    pub(crate) fn insert(&mut self, name: &str, length: u64, bad_ranges: Vec<(u64, u64)>) {
        self.files
            .insert(name.to_string(), VolumeVerdict { length, bad_ranges });
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// The files the PAR2 set covers, in the sanitized lowercase form
    /// [`super::vouch::judge`] compares volume names in - the same set
    /// the engine's re-extract arm vouches leftovers with.
    pub(crate) fn covered_names(&self) -> std::collections::HashSet<String> {
        self.files
            .keys()
            .map(|n| nzbkit::disk::sanitize_filename(n).to_lowercase())
            .collect()
    }

    /// The verdict for a volume on disk. Name match is exact; a length
    /// mismatch downgrades a named file to `Unknown`.
    pub(crate) fn verdict(&self, path: &Path) -> Verdict {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return Verdict::Unknown;
        };
        let Some(v) = self.files.get(name) else {
            return Verdict::Unknown;
        };
        let Ok(meta) = std::fs::metadata(path) else {
            return Verdict::Unknown;
        };
        if meta.len() != v.length {
            return Verdict::Unknown;
        }
        if v.bad_ranges.is_empty() {
            Verdict::Intact
        } else {
            Verdict::Damaged(v.bad_ranges.clone())
        }
    }
}

/// What one RR pass over a volume list did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct RrPassStats {
    /// Volumes the RR pass opened and rewrote from their record.
    pub rewritten: usize,
    /// Volumes opened whose record proved the protected prefix already
    /// intact - the original file was kept, nothing was rewritten.
    pub intact: usize,
    /// Volumes opened that carried no record (clean skip).
    pub no_record: usize,
    /// Volumes with a record whose repair failed.
    pub hard_failures: usize,
    /// Volumes the hint proved intact - never opened.
    pub skipped: Vec<PathBuf>,
    /// On-disk bytes of every volume handed to the RR pass.
    pub bytes_scanned: u64,
    /// On-disk bytes of every volume the hint let us skip.
    pub bytes_skipped: u64,
    /// Why the pass ended before its last volume, if it did.
    pub stopped: Option<RrStopped>,
    /// Sets (groups) the pass started on.
    pub groups_opened: usize,
    /// Sets whose pass ended at a volume it could not repair. A failed
    /// set ends ITS walk only: a broken `aaa-proof.rar` sorting before the
    /// release must not leave the release's volumes unread, and the
    /// extraction's own leftover judgement decides whether a set that
    /// stayed packed was a decoy or the payload (sweep 18 Nov 2026 B121).
    pub failed_groups: usize,
}

impl RrPassStats {
    /// Is there nothing left that an extraction after this pass could
    /// save? True when the pass walked away from a wedged volume (issue
    /// 115's clock bound ends the whole pass, so later sets were never
    /// read), or when every set it opened failed. One failed set beside
    /// one that repaired is NOT this - that is the decoy shape, and
    /// vetoing the rung on it failed a fully repairable release.
    pub(crate) fn no_set_saved(&self) -> bool {
        self.hard_failures > 0
            && (self.stopped == Some(RrStopped::Wedged) || self.failed_groups >= self.groups_opened)
    }
}

/// Why an RR pass ended early - issue 115.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RrStopped {
    /// A volume carried a record that could not repair it. That SET's
    /// verdict is already "could not save the set" whatever its volumes
    /// after it do, so reading them only spends the time; other sets in
    /// the directory still get their pass (B121).
    Unrepairable,
    /// The owner cancelled (the job was deleted).
    Cancelled,
    /// One volume ran past [`volume_deadline`] and the pass walked away
    /// from it.
    Wedged,
}

/// The owner's "stop now" for the RR pass: the job's
/// [`SideCancel`](crate::streamhub::SideCancel) in the daemon, never set on
/// the CLI and in tests.
pub(crate) type RrCancel<'a> = Option<&'a crate::streamhub::SideCancel>;

/// How long one volume's RR repair may run before the pass stops waiting
/// for it: five minutes plus a second per MiB, so a 117 MB volume gets
/// about seven minutes and a 4 GiB one a little over an hour.
///
/// The repair reads the volume about twice and writes it once, which on
/// the slowest storage this runs on (a NAS share, a USB disk) is well under
/// a second per MiB - the bound is there for a repair that has STOPPED,
/// not one that is slow. Issue 115 is the case it exists for: a volume's
/// repair that never returned held the job in Repairing for 14 hours, and
/// with it the heavy-CPU permit every other job's repair and unpack tail
/// waits on.
pub(crate) fn volume_deadline(len: u64) -> std::time::Duration {
    std::time::Duration::from_secs(300 + len / (1 << 20))
}

/// How often a wait on the volume worker looks up to check the cancel and
/// the deadline. Well inside a user's patience after a delete; one wakeup
/// a quarter-second for the length of a repair costs nothing.
const RR_POLL: std::time::Duration = std::time::Duration::from_millis(250);

/// The thread one group's volumes are repaired on, so the pass can WALK
/// AWAY from a volume that does not come back (issue 115).
///
/// The repair is synchronous library code with no cancel of its own, and a
/// thread blocked inside it cannot be interrupted - so the only way to stop
/// waiting is not to be the thread doing the work. The pass hands volumes
/// over one at a time and waits with a timeout; on a cancel or a deadline
/// it walks away through the shared [`crate::rarfix::RrGate`] and leaves.
/// The worker is then detached: if the repair ever returns, its publish
/// claim loses to the walk-away, so it deletes its temp instead of
/// renaming, and the next send fails so the thread exits. A walk-away that
/// finds the publish already claimed waits for that one rename instead. If it never returns it stays parked until the process
/// does, which is what the alternative already cost - a job, a permit and
/// a queue behind it - minus the job, the permit and the queue.
///
/// ONE thread per group rather than per volume because the group shares one
/// parse session (one RAR 5 key derivation per set, see
/// `rr_repair_volume_in`), and the session borrows the password, so both
/// have to live on the thread that uses them. The group's password is
/// RESOLVED there too, because resolving opens the volumes - and an open
/// that never returns is exactly what the pass must be able to leave. The
/// caller's log subscriber and span go with it, so the worker's lines land
/// where the pass's do.
pub(crate) struct VolumeWorker {
    jobs: std::sync::mpsc::Sender<PathBuf>,
    done: std::sync::mpsc::Receiver<std::result::Result<RrRepair, String>>,
    gate: std::sync::Arc<crate::rarfix::RrGate>,
}

pub(crate) enum VolumeWait {
    Done(std::result::Result<RrRepair, String>),
    Cancelled,
    Wedged,
}

impl VolumeWorker {
    pub(crate) fn start(
        dir: PathBuf,
        group: Vec<PathBuf>,
        password: Option<String>,
    ) -> std::io::Result<Self> {
        let (jobs, job_rx) = std::sync::mpsc::channel::<PathBuf>();
        let (done_tx, done) = std::sync::mpsc::channel();
        let gate = std::sync::Arc::new(crate::rarfix::RrGate::new());
        let worker_gate = gate.clone();
        let dispatch = tracing::dispatcher::get_default(|d| d.clone());
        let span = tracing::Span::current();
        std::thread::Builder::new()
            .name("rr-repair".into())
            .spawn(move || {
                tracing::dispatcher::with_default(&dispatch, || {
                    let _entered = span.enter();
                    let group_pw = crate::rarfix::passwords::resolve_rar_group_password(
                        &dir,
                        &group,
                        password.as_deref(),
                    );
                    let pw = group_pw.as_deref().or(password.as_deref());
                    let mut session = rars::ReadSession::new(
                        rars::ArchiveReadOptions::with_optional_password(pw.map(str::as_bytes)),
                    );
                    for path in job_rx {
                        let out = rr_repair_volume_in(&mut session, &path, pw, Some(&worker_gate))
                            .map_err(|e| e.to_string());
                        if done_tx.send(out).is_err() {
                            return;
                        }
                    }
                })
            })?;
        Ok(VolumeWorker { jobs, done, gate })
    }

    /// Repair `path` on the worker and wait for it - or for `cancel`, or
    /// for `deadline`, whichever comes first.
    pub(crate) fn repair(
        &self,
        path: &Path,
        cancel: RrCancel<'_>,
        deadline: std::time::Duration,
    ) -> VolumeWait {
        use std::sync::mpsc::RecvTimeoutError;
        if self.jobs.send(path.to_path_buf()).is_err() {
            return VolumeWait::Done(Err("the repair worker is gone".into()));
        }
        let started = std::time::Instant::now();
        loop {
            match self.done.recv_timeout(RR_POLL) {
                Ok(out) => return VolumeWait::Done(out),
                // The worker died (a panic inside the repair): report it as
                // this volume's failure, not as a hang.
                Err(RecvTimeoutError::Disconnected) => {
                    return VolumeWait::Done(Err("the repair worker stopped".into()));
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
            let stop = if cancel.is_some_and(|c| c.is_cancelled()) {
                VolumeWait::Cancelled
            } else if started.elapsed() >= deadline {
                VolumeWait::Wedged
            } else {
                continue;
            };
            if self.gate.walk_away() {
                return stop;
            }
            // The worker had already claimed the publish: its rename is
            // flushed and under way, so the honest answer is the one it
            // is about to give, and leaving now would let that rename land
            // after this pass had reported it stopped (6 Nov 2026 sweep
            // F1). One rename, so this waits for a syscall, not a repair.
            return match self.done.recv() {
                Ok(out) => VolumeWait::Done(out),
                Err(_) => VolumeWait::Done(Err("the repair worker stopped".into())),
            };
        }
    }
}

/// `volumes` grouped into sets, one entry per set, for the RR pass.
///
/// Keyed by release stem, EXCEPT a bare-numeric RAR volume
/// (`movie.001`, `movie.002`, ...), which `release_stem` leaves whole -
/// it only strips a digit tail after `.7z`/`.zip` - so each volume of
/// such a set used to land in a group of its own (Gemini 14 Oct sweep
/// M10). The group is the unit the password resolves over, so a damaged
/// volume whose own crypt record no longer parses lost the password its
/// intact siblings would have resolved, and every volume paid its own
/// candidate harvest and key derivation. Those fold by
/// [`super::numeric_vol_base`] behind the `Rar!` magic, in a namespace
/// no release stem can collide with - the same key `packed_groups` and
/// `stem_volume_set` use.
pub(crate) fn rr_groups(volumes: &[PathBuf]) -> std::collections::BTreeMap<String, Vec<&PathBuf>> {
    use nzbkit::extract::release_stem;
    let mut by_stem: std::collections::BTreeMap<String, Vec<&PathBuf>> = Default::default();
    for p in volumes {
        let name = p
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_lowercase();
        let key = match super::numeric_vol_base(&name) {
            Some(base) if super::rar_magic(p) => format!("\u{0}num:{base}"),
            _ => release_stem(&name).to_string(),
        };
        by_stem.entry(key).or_default().push(p);
    }
    by_stem
}

/// Run the RR pass over `volumes`, grouped by release stem with the
/// password resolved per group (the per-group resolve is what the nested
/// password-chain shape needs - see the 14 Aug note on
/// [`try_rar_rr_repair`](super::try_rar_rr_repair)). With a hint,
/// volumes it proves intact are skipped and counted in `skipped`.
///
/// A SET'S walk ends early on the first volume whose record could not
/// repair it (issue 115): that set cannot be saved, so every volume after
/// it was read for nothing, on a set that by this rung is usually far
/// past saving. The pass then moves on to the next set (B121), and
/// `stopped` says a set was abandoned. The WHOLE pass ends early on a
/// `cancel` and on a volume that outlives [`volume_deadline`]. Each
/// volume is repaired on a [`VolumeWorker`], so those two hold even when
/// the repair itself never returns. [`RrPassStats::no_set_saved`] is how
/// a caller reads the result.
pub(crate) fn rr_repair_volumes(
    dir: &Path,
    volumes: &[PathBuf],
    password: Option<&str>,
    hint: Option<&DamageHint>,
    cancel: RrCancel<'_>,
) -> RrPassStats {
    let by_stem = rr_groups(volumes);
    let mut stats = RrPassStats::default();
    'groups: for group in by_stem.values() {
        if cancel.is_some_and(|c| c.is_cancelled()) {
            stats.stopped = Some(RrStopped::Cancelled);
            break;
        }
        let owned: Vec<PathBuf> = group.iter().map(|p| (*p).clone()).collect();
        // One worker, and so one password resolve and one parse session,
        // per GROUP: the group is one set under one password, so its RAR 5
        // key derives once there rather than once per volume (see
        // `rr_repair_volume_in`).
        stats.groups_opened += 1;
        let worker = match VolumeWorker::start(
            dir.to_path_buf(),
            owned,
            password.map(str::to_owned),
        ) {
            Ok(worker) => worker,
            Err(e) => {
                warn!(target: "repair", "✘ recovery-record repair could not start a worker: {e}");
                stats.hard_failures += 1;
                stats.failed_groups += 1;
                stats.stopped = Some(RrStopped::Unrepairable);
                continue 'groups;
            }
        };
        for path in group {
            let name = path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string();
            let len = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            match hint.map(|h| h.verdict(path)) {
                Some(Verdict::Intact) => {
                    info!(target: "repair", "{name} - PAR2 proved it intact, skipped");
                    stats.skipped.push((*path).clone());
                    stats.bytes_skipped += len;
                    continue;
                }
                Some(Verdict::Damaged(ranges)) => {
                    info!(
                        target: "repair",
                        "{name} - PAR2 found {} bad byte range(s) ({} bytes)",
                        ranges.len(),
                        ranges.iter().map(|(a, b)| b - a).sum::<u64>()
                    );
                }
                Some(Verdict::Unknown) | None => {}
            }
            stats.bytes_scanned += len;
            let deadline = volume_deadline(len);
            match worker.repair(path, cancel, deadline) {
                VolumeWait::Done(Ok(RrRepair::Rebuilt)) => {
                    info!(target: "repair", "✔ {name} - rewritten from recovery record");
                    stats.rewritten += 1;
                }
                VolumeWait::Done(Ok(RrRepair::PrefixIntact)) => {
                    // Not counted as rewritten: the record proved the
                    // prefix intact, the original was kept untouched.
                    info!(target: "repair", "{name} - recovery record shows the protected prefix intact");
                    stats.intact += 1;
                }
                VolumeWait::Done(Ok(RrRepair::NoRecord)) => {
                    info!(target: "repair", "{name} - no recovery record");
                    stats.no_record += 1;
                }
                VolumeWait::Done(Err(e)) => {
                    warn!(target: "repair", "✘ {name} - {e}");
                    stats.hard_failures += 1;
                    stats.failed_groups += 1;
                    stats.stopped = Some(RrStopped::Unrepairable);
                    // This set only; the next one still gets its pass.
                    continue 'groups;
                }
                VolumeWait::Cancelled => {
                    info!(target: "repair", "{name} - recovery-record repair cancelled");
                    stats.stopped = Some(RrStopped::Cancelled);
                    break 'groups;
                }
                VolumeWait::Wedged => {
                    warn!(
                        target: "repair",
                        "✘ {name} - recovery-record repair made no answer in {} s; giving up on it",
                        deadline.as_secs()
                    );
                    stats.hard_failures += 1;
                    stats.stopped = Some(RrStopped::Wedged);
                    break 'groups;
                }
            }
        }
    }
    if stats.stopped == Some(RrStopped::Unrepairable) {
        info!(
            target: "repair",
            "stopped the recovery-record pass of {} set(s) at the first volume each could not repair",
            stats.failed_groups
        );
    }
    stats
}

/// [`try_rar_rr_repair`](super::try_rar_rr_repair) with PAR2's verdict in
/// hand: volumes the hint proves intact are not opened. If extraction
/// still fails after a pass that skipped anything, the skipped volumes
/// get the full pass and extraction is retried once - the hint is an
/// optimisation, and the extraction is the only proof.
///
/// Returns true only when extraction afterwards succeeds. The bool form,
/// kept for the tests; everything that composes a job message takes
/// [`try_rar_rr_repair_hinted_why`] and keeps the reason, which since
/// TODO §249 item 1 is every production caller - hence `cfg(test)`, the
/// same shape [`crate::repair::reextract_dir`] settled into.
#[cfg(test)]
pub(crate) fn try_rar_rr_repair_hinted(
    dir: &Path,
    password: Option<&str>,
    hint: Option<&DamageHint>,
) -> bool {
    try_rar_rr_repair_hinted_why(dir, password, hint, None).is_ok()
}

/// `try_rar_rr_repair_hinted` that also carries OUT the ladder's own
/// reason for refusing, on the one class of refusal that has one - a
/// bomb verdict, which is about the DISK and not the archive.
///
/// Same contract as `try_unrar_spent_why`, which this rung's two
/// extraction attempts delegate to: `Err(None)` is the ordinary failure
/// the caller words itself (the records could not save the set, or the
/// repaired set still does not open), `Err(Some(why))` is a verdict that
/// must be quoted rather than paraphrased.
///
/// This was the third and last rung of the named-RAR arm still answering
/// a bare bool (TODO §249 item 1). It is a NARROW rung - reached only
/// when both attempts above it failed for a reason that was not the
/// disk, so a verdict here means the repaired set bombs where the
/// damaged one never got far enough to - but the blame it dropped was
/// the same wrong blame the 22 Aug 2026 incident was reported as: the
/// job named the archive for what was a full disk.
///
/// The rung has TWO extraction attempts and the reason that comes out is
/// the LAST one's, which is the control flow this rung always had - §249
/// item 1 changed what it carries, not when it stops. A first-pass
/// verdict is therefore dropped when a second pass follows, on purpose:
/// the hint can be wrong, and a volume it wrongly vouched for is exactly
/// what that pass repairs, so its answer is the later and
/// better-informed one.
///
/// `cancel` is the owning job's handle where there is one (the daemon's
/// settle repair); a cancelled pass refuses here, before any extraction.
pub fn try_rar_rr_repair_hinted_why(
    dir: &Path,
    password: Option<&str>,
    hint: Option<&DamageHint>,
    cancel: Option<&crate::streamhub::SideCancel>,
) -> std::result::Result<(), Option<String>> {
    let outcome = try_rar_rr_repair_hinted_outcome(dir, password, hint, cancel, None)?;
    // With a PAR2 verdict in hand its names are the vouched set, exactly
    // as the engine's re-extract arm judges the same directory: an
    // uncovered leftover is then a decoy unless it outweighs the release.
    // Without one only the size rule applies (review of B118).
    let covered = hint
        .filter(|h| !h.is_empty())
        .map(DamageHint::covered_names);
    // The ladder answers `Ok` as soon as ANY group produced, so `Ok` here
    // used to mean "a sample unpacked" as readily as "the release did":
    // the two engine callers read it as the RAR volumes proven, and a job
    // whose main set was still packed beside a repaired sample settled
    // Completed, with any bomb verdict on that set dropped (sweep 18 Nov
    // 2026 B118). Judged here, by the size rule `unpack_named_rar` holds
    // the same outcome to, so every caller of this form inherits it. No
    // PAR2 set is in scope, so nothing is vouched: a smaller leftover
    // keeps the decoy tolerance it always had. `Locked` passes, as it
    // does on the engine's own re-extract arm.
    use super::vouch::{VouchVerdict, failure_sentence, judge, main_payload_sentence};
    match judge(&outcome.packed, covered.as_ref(), outcome.largest_produced) {
        VouchVerdict::Tolerated(_) | VouchVerdict::Locked(_) => Ok(()),
        VouchVerdict::MainPayload { names, reason } => {
            warn!(
                target: "repair",
                "the recovery-record pass let a smaller set unpack, but the main payload is \
                 still packed: {}",
                names.join(", ")
            );
            Err(Some(
                reason.unwrap_or_else(|| main_payload_sentence(&names)),
            ))
        }
        VouchVerdict::Failed { names, reason } => {
            Err(Some(reason.unwrap_or_else(|| failure_sentence(&names))))
        }
    }
}

/// [`try_rar_rr_repair_hinted_why`] that keeps the extraction's
/// [`UnpackOutcome`] rather than reducing it to `()`, for the one caller
/// that judges what a successful run left packed:
/// `unpack::unpack_named_rar`. A repair that lets one group of a
/// multi-set directory open is an `Ok` from the ladder with the groups
/// that still failed in `packed`, and `()` threw that list away - so a
/// repaired sample beside a still-broken release read as the level
/// unpacked (bug sweep 9 Nov 2026, A13).
///
/// `only` scopes BOTH halves - the volumes the pass opens and the groups
/// the extraction retries - to the groups holding those volumes (every
/// group when `None`), for the leftovers of a run that already produced
/// something: re-running the whole directory would unpack the groups
/// that produced a second time, colliding with their own output. See
/// [`crate::rarfix::try_unrar_outcome_scoped`] and
/// `unpack::retry_leftovers_after_rr`.
pub(crate) fn try_rar_rr_repair_hinted_outcome(
    dir: &Path,
    password: Option<&str>,
    hint: Option<&DamageHint>,
    cancel: Option<&crate::streamhub::SideCancel>,
    only: Option<&std::collections::HashSet<PathBuf>>,
) -> std::result::Result<UnpackOutcome, Option<String>> {
    let volumes = match collect_rar_volumes(dir) {
        Ok(volumes) => volumes
            .into_iter()
            .filter(|v| only.is_none_or(|o| o.contains(v)))
            .collect::<Vec<_>>(),
        _ => return Err(None),
    };
    if volumes.is_empty() {
        return Err(None);
    }
    let extract = || super::try_unrar_outcome_scoped(dir, password, only);
    let hint = hint.filter(|h| !h.is_empty());
    info!(
        target: "repair",
        "PAR2 exhausted - trying embedded RAR recovery records on {} volume(s){}…",
        volumes.len(),
        if hint.is_some() {
            " (PAR2 verdict in hand)"
        } else {
            ""
        }
    );
    let stats = rr_repair_volumes(dir, &volumes, password, hint, cancel);
    if stats.stopped == Some(RrStopped::Cancelled) {
        // Not "could not save the set": nobody asked it to any more.
        return Err(None);
    }
    if !stats.skipped.is_empty() {
        info!(
            target: "repair",
            "skipped {} volume(s) PAR2 proved intact ({:.1} MB not read), scanned {:.1} MB",
            stats.skipped.len(),
            stats.bytes_skipped as f64 / 1e6,
            stats.bytes_scanned as f64 / 1e6
        );
    }
    // With nothing skipped this is the old test exactly: some volume must
    // have carried a record and none may have failed. With skips and
    // nothing rewritten, the rung goes on to extract only when every
    // volume it OPENED was rewritten too - i.e. nothing was opened. A
    // damaged volume that turned out to carry no record is exactly the
    // old "could not save the set", and skipping its intact neighbours
    // must not turn that into an extraction attempt over the damage
    // (pinned by e2e `a_missing_external_par2_still_reaches_the_native_escalation`,
    // whose fixture volumes carry neither a record nor a CRC).
    // `intact` counts with `rewritten` here: a record that PROVED the
    // prefix intact is a record that answered, and the old accounting
    // (which called those rewritten) went on to extract.
    let nothing_done = stats.rewritten == 0
        && stats.intact == 0
        && (stats.skipped.is_empty() || stats.no_record > 0);
    if nothing_done || stats.no_set_saved() {
        warn!(target: "repair", "recovery-record repair could not save the set");
        return Err(None);
    }
    let first = extract();
    // An `Ok` that left a group packed is not the end of the rung when
    // the hint skipped volumes: the ladder answers `Ok` as soon as ANY
    // group produced, so a sample unpacking used to return here before
    // the second pass could repair the main set's volume the hint wrongly
    // vouched for (B118). Only a clean `Ok` - nothing left packed - ends
    // the rung early.
    if first.as_ref().is_ok_and(|o| o.packed.is_empty()) {
        return first;
    }
    // Nothing was skipped, so there is no second pass to run and no
    // better-informed answer coming: this attempt's reason IS the rung's
    // reason. It used to be dropped for a bare `Err(None)` here, which
    // made §249 item 1's plumbing unreachable on the blind form - and the
    // blind form is the ONLY one `unpack::unpack_named_rar` calls, so a
    // bomb verdict raised by the named-RAR arm's third rung never once
    // reached a job message. Measured 24 Aug 2026 by
    // `daemon_bomb::a_bomb_on_the_recovery_record_rung_reaches_the_job_message`,
    // which is red against this line restored: the job read "an archive
    // in the output directory could not be unpacked" while the console
    // three lines up named the disk. That is the same wrong blame §249
    // and the 22 Aug 2026 incident are about, one rung further down.
    //
    // The HINTED form keeps the old behaviour below, and deliberately.
    if stats.skipped.is_empty() {
        return first;
    }
    // A first attempt that produced SOMETHING keeps it: the second pass
    // retries only what it left packed, so the groups that produced are
    // neither unpacked twice nor forgotten.
    let banked = first.ok();
    // Deliberately NOT `return first` here, even on a named
    // reason. This rung has a SECOND attempt below and the control flow
    // is unchanged by §249 item 1 - only the reason it carries out is
    // new. Ending the rung on a first-pass verdict was written and
    // backed out: it is defensible (the pass below rewrites volumes and
    // hands them to an engine that just refused for want of space, which
    // is the rule `unpack::unpack_named_rar` states for the rungs below
    // IT), but it is a behaviour change that would fail a job the second
    // pass can still save. The narrow case is real: the hint can be
    // wrong, and a volume it wrongly vouched for is exactly what the
    // second pass repairs. So the second attempt's answer is the one
    // that goes out, as it always was, and the disk-fill question is
    // registered in §249 rather than settled in passing.
    // The hint was wrong somewhere (or the damage sits in a volume it
    // vouched for - a write that never landed reads differently from
    // the bytes the verifier saw). Full pass over what was skipped.
    warn!(
        target: "repair",
        "extraction failed after the hinted pass - running the recovery records over the {} \
         skipped volume(s) too",
        stats.skipped.len()
    );
    // Only the skipped volumes of what is still PACKED: a release that
    // already unpacked beside a tolerated sample gains nothing from
    // re-reading its own vouched volumes, and that is minutes a set.
    let rescan: Vec<PathBuf> = match &banked {
        Some(b) => {
            let left: std::collections::HashSet<&PathBuf> =
                b.packed.iter().flat_map(|g| g.volumes.iter()).collect();
            stats
                .skipped
                .iter()
                .filter(|p| left.contains(p))
                .cloned()
                .collect()
        }
        None => stats.skipped.clone(),
    };
    if rescan.is_empty() {
        return banked.ok_or(None);
    }
    let second = rr_repair_volumes(dir, &rescan, password, None, cancel);
    if (second.rewritten == 0 && second.intact == 0)
        || second.no_set_saved()
        || second.stopped == Some(RrStopped::Cancelled)
    {
        warn!(target: "repair", "recovery-record repair could not save the set");
        // What the first attempt DID unpack is still on disk and still
        // judged by the caller; refusing it outright would read a
        // produced sample as nothing at all.
        return banked.ok_or(None);
    }
    let Some(banked) = banked else {
        return extract();
    };
    let leftovers: std::collections::HashSet<PathBuf> = banked
        .packed
        .iter()
        .flat_map(|g| g.volumes.iter().cloned())
        .collect();
    match super::try_unrar_outcome_scoped(dir, password, Some(&leftovers)) {
        Ok(retry) => Ok(UnpackOutcome {
            spent: banked.spent.into_iter().chain(retry.spent).collect(),
            packed: retry.packed,
            largest_produced: banked.largest_produced.max(retry.largest_produced),
        }),
        // A leftover's own refusal (a bomb verdict) does not undo what
        // the first attempt delivered: the banked outcome still names the
        // leftover, and the caller's judgement decides what it means.
        Err(Some(w)) => {
            warn!(target: "repair", "retrying the still-packed set(s) refused: {w}");
            Ok(banked)
        }
        Err(None) => Ok(banked),
    }
}
