//! The no-set path: what settle does when the NZB itself carried no
//! recovery set to verify against. The disk-side PAR2 fallback (a set
//! that arrived as PAYLOAD rather than as a declared recovery file),
//! the no-set settle arm itself, and the two tail-side reclaim doors
//! that ask the same question after the download slot has gone.
//! Lifted out of settle.rs whole and in file order (TODO 106,
//! 31 Aug 2026), bodies verbatim.
//!
//! Three call edges in, and they are why this is the cheapest seam
//! left in the file: [`settle_without_set`] from the parent's
//! `settle_verify_repair`, and [`reclaim_par2_named_payload`] and
//! [`fetch_matched_deferred`] from `get::tail`. `disk_par2_fallback`
//! and `feed_slot_from_disk` are called from nowhere else and stay
//! private here.
//!
//! `conflicting_unvouched` deliberately did NOT come with it: both
//! settle arms ask it, so it stays with the parent and is reached
//! through the glob below. That is the same rule the set-repair
//! ladder next door follows - a helper moves only where it belongs to
//! one path.

use super::*;
// Imported from `crate::get` by their full path rather than through
// `super::`: inside the parent those three names are private `use`
// bindings of settle.rs's own, so a `super::latesets` down here would
// be resolving through a binding the parent keeps for ITSELF and would
// break the day settle.rs stops needing it.
use crate::get::{latesets, sfvname, yencname};

/// The disk-side PAR2 fallback: no set came from the NZB, but the downloaded
/// files include one, so every set whose data files are on disk is repaired in
/// place and the slots it does not cover are collected for the caller's guard.
///
/// A no-op when the output directory holds no PAR2 at all - the guard the
/// caller used to spell out - so the three pieces of state it owns come in and
/// go back out unchanged in that case. Split out of `settle_without_set`
/// (TODO 106), body verbatim.
///
/// The FIFTH return is the names a set here VERIFIED or REBUILT on disk
/// (`healed`, the same list the uncovered-hole scan's `covered` is built
/// from), carried out to [`SettleVerdict::repaired_names`] because one
/// caller further up needs it: the census spared its metadata names
/// BEFORE this pass ran, on the premise that nothing could rebuild them,
/// and this is the pass that falsifies it. See the prune in
/// `super::super::tail` and sweep item 34 (16 Sep 2026).
///
/// Empty when no set verified, and that is the right answer rather than a
/// missing one: `healed` is evidence a set REPORTED, and an
/// `Unrepairable` set deliberately contributes none - crediting it would
/// let a member it could not rebuild read as proven whole.
#[expect(clippy::too_many_arguments)]
async fn disk_par2_fallback(
    out_dir: &Path,
    slots: &[Arc<FileSlot>],
    extractor: &Arc<nzbkit::extract::Extractor>,
    sparse_slots: &[String],
    note_activity: &(dyn Fn(&'static str) + Sync),
    par_cleanup: bool,
    mut all_good: bool,
    mut repaired: bool,
    mut uncovered_after_par2: Vec<String>,
    mut repair_shortfall: Option<crate::repair::RepairShortfall>,
    // The owner's recovery-work handle, or None on a CLI run. Both
    // halves of every set's control come off it: the progress the queue
    // row draws, and the cancel the fold polls - see
    // [`nzbkit::par2repair::control`] and
    // [`crate::repair::SideCancel::repair_control`]. `None` builds an
    // INERT control, which is the call this function made before
    // 16 Sep 2026, branch for branch.
    cancel: Option<&crate::repair::SideCancel>,
) -> (
    bool,
    bool,
    Vec<String>,
    Option<crate::repair::RepairShortfall>,
    Vec<String>,
) {
    if !dir_has_par2(out_dir).unwrap_or(false) {
        return (
            all_good,
            repaired,
            uncovered_after_par2,
            repair_shortfall,
            Vec::new(),
        );
    }
    use nzbkit::par2repair::{PacketCatalog, RepairStatus};
    let t0 = Instant::now();
    // Everything below this line may rewrite a data file in
    // place, and none of it goes through the extractor.
    repaired = true;
    note_activity("repairing");
    // §129: same one-repair-at-a-time permit as the set-repair
    // path; released when this directory pass ends. Taken AFTER
    // the deferred-volume fetch above on purpose - everything
    // from here down is CPU and local disk, so this pass needs
    // no `without_permit` seam of its own (§137.2).
    let _cpu = crate::lanegate::HeavyCpu::acquire().await;
    info!(
        target: "par2",
        "no PAR2 set came from the NZB, but the downloaded files \
         include one - repairing from disk…"
    );
    // Every set whose data files are on disk, not just the
    // first in packet-sorted order (`repair_dir`'s rule).
    // A season pack posted with a set per episode had one
    // arbitrary set decide the whole job: that set
    // verifying clean reported success while the damaged
    // episode's set was never looked at.
    // The `or_renamed` entry point: on a wholly renamed
    // post no FileDesc name is on disk, and the plain
    // presence gate would skip a complete recovery set
    // sitting right there. Safe HERE because this arm
    // owns a directory where every downloaded byte has
    // already landed; the nested post-pass keeps the
    // name-only gate for the opposite reason.
    // One validated packet catalog for the whole pass: the
    // repairs, `covered_names` and the sniffed-volume sweep
    // below all consult it instead of rescanning the corpus
    // (B2, 20 Aug perf audit).
    let mut cat = match PacketCatalog::build(out_dir) {
        Ok(c) => Some(c),
        Err(e) => {
            warn!(target: "par2", "repair error - {e}");
            None
        }
    };
    // THE CONTROLLED DOOR, since 16 Sep 2026 (claim
    // `repair-control-two-censused-sites-16sep`). Same catalog
    // semantics as the uncontrolled
    // `PacketCatalog::repair_present_or_renamed_sets` this replaced -
    // the renamed fallback, the same caller label, the same walk - plus
    // a channel: the engine's verify/fold/solve/write phases report
    // into the queue row, and their loops poll this job's cancel. It
    // also makes each of these repairs ATTENDED, which is what lifted
    // the unattended unstructured ceiling `serve/mod.rs` used to set.
    //
    // `_run` is the DIRECTORY's reporting window, and `per_set` the
    // per-SET one the engine opens at each set's start: this arm
    // repairs every qualifying set in the directory in turn, and a
    // monotone bar left running across the boundary would read 100%
    // for every set after the first - the "Repairing, 100%" stall this
    // whole mechanism exists to remove, on a repair that is genuinely
    // running. Same shape as `unpack::nested_par2_repair`'s.
    let _run = cancel.map(|c| c.repair_progress().enter());
    let per_set = || match cancel {
        Some(c) => {
            c.repair_progress().restart();
            c.repair_control()
        }
        None => nzbkit::par2repair::RepairControl::default(),
    };
    let results = match cat
        .as_mut()
        .map(|c| c.repair_present_or_renamed_sets_controlled(&per_set))
    {
        Some(Ok(r)) => r,
        Some(Err(e)) => {
            warn!(target: "par2", "repair error - {e}");
            Vec::new()
        }
        None => Vec::new(),
    };
    // Vacuous truth is not success: no set qualifying (no
    // packets, or no set whose files are here) means no
    // repair happened at all.
    let (mut every_set_ok, multi) = (!results.is_empty(), results.len() > 1);
    // A set that RAN and said it cannot heal its own files, as distinct
    // from `every_set_ok`'s other meaning - the vacuous-truth guard on
    // the line above, which is false whenever NO set qualified. The two
    // are separated because only one of them may fail a job that is
    // otherwise complete: see the `all_good` write at the end of this
    // function.
    let mut any_set_failed = false;
    // Obfuscated copies the adoption scan read the payload
    // out of, gathered across every set and acted on only
    // once ALL of them have verified: with a set per
    // episode, one repaired set is no licence to delete
    // anything another set may still need.
    let mut consumed: Vec<PathBuf> = Vec::new();
    // Names a set actually VERIFIED. A set with no data
    // file on disk is skipped and reports nothing, so
    // its declared names are not evidence about
    // anything - see the hole scan below.
    let mut healed: Vec<String> = Vec::new();
    for r in results {
        match r.status {
            Ok(RepairStatus::NoDamage) => {
                info!(target: "par2", "no damage, set verifies on disk ✔");
                healed.extend(r.names);
            }
            Ok(RepairStatus::Repaired(rep)) => {
                // THE ADOPTION CLAUSE IS NOT DECORATION, and this line
                // went without one until 31 Aug 2026: the disk fallback
                // runs the adoption scan (`consumed` below is what it
                // read the payload out of), and a report naming only
                // the rebuilt count reads to
                // `adoptguard::refuse_a_solve_that_solved_nothing` as a
                // repair that adopted nothing - the silent shape that
                // guard exists to refuse. Shared spelling, see there.
                info!(
                    target: "par2",
                    "repaired ✔ ({} block(s) rebuilt across {} file(s){})",
                    rep.blocks_rebuilt,
                    rep.files_patched.len(),
                    nzbkit::par2repair::adopted_from_clause(rep.blocks_adopted, &rep.adopted_from),
                );
                consumed.extend(rep.consumed_sources);
                healed.extend(r.names);
            }
            Ok(RepairStatus::Unrepairable {
                needed,
                have,
                adopted,
                partial,
            }) => {
                // The set FAILED and every flag below says so, exactly as
                // before. What changed on 31 Aug 2026 is that the engine
                // no longer returns before writing: a member whose own
                // blocks were all present or adopted is published under
                // its FileDesc name and whole-file-MD5 verified anyway.
                //
                // `healed` deliberately does NOT gain those names. It
                // feeds the hole scan below, whose question is which
                // names a set VERIFIED as a whole, and a set that could
                // not repair itself has not answered it - crediting it
                // with a member would let the rest of the set read as
                // covered. And `consumed` gains nothing because
                // `consumed_sources` is always empty on this verdict:
                // see the field's note on
                // `nzbkit::par2repair::RepairStatus::Unrepairable`.
                warn!(
                    target: "par2",
                    "UNREPAIRABLE - need {needed} recovery block(s), have {have}{}{}",
                    crate::diag::adopted_clause(adopted),
                    nzbkit::par2repair::published_clause(&partial)
                );
                repair_shortfall = crate::repair::blocks_over_set(needed, have, r.set_id, multi);
                every_set_ok = false;
                any_set_failed = true;
            }
            // THE USER'S CANCEL IS NOT AN UNREADABLE SET, and this arm
            // sits ahead of the one below for the same reason
            // `unpack::nested_par2_repair`'s does and `latesets` breaks
            // on its set edge: the arm below would report a set that is
            // perfectly fine as a repair error, over a job that is
            // being deleted. `every_set_ok` still goes false - nothing
            // here is PROVEN, and a cancelled job must not settle as
            // complete - but `any_set_failed` does not, because that
            // flag is what fails an otherwise-finished job and this is
            // not a failure of the post. The engine stops the walk on
            // this edge, so it is the last outcome in the vec.
            Err(nzbkit::par2repair::RepairError::Cancelled) => {
                info!(
                    target: "par2",
                    "repair stopped - the job was cancelled (nothing was renamed in, and \
                     any block already patched is one that was missing)"
                );
                every_set_ok = false;
            }
            Err(e) => {
                warn!(target: "par2", "repair error - {e}");
                every_set_ok = false;
                any_set_failed = true;
            }
        }
    }
    if every_set_ok {
        // A repair proves the files in its own recovery
        // set and says nothing whatever about the rest -
        // the invariant the in-stream arm above spells out
        // and tests for. NoDamage is the sharper case: it
        // means the fallback healed NOTHING, on a path only
        // reached because something was already bad.
        // Two different questions, two different sets.
        //
        // `named` is every name ANY set in the directory
        // speaks for - the right answer to "is this file
        // somebody's payload", which is what the
        // recovery-volume sweep below asks before it
        // deletes anything.
        //
        // `covered` is only what a set that actually
        // REPORTED verified. A set whose data files are
        // all absent is skipped and never runs, so
        // counting its declared names as healed let a
        // wholly missing file - one file of a season
        // pack taken down, every article 430 - read as
        // covered in the hole scan. The job reached
        // Completed, and deleted the journal that was
        // the only record of what was still missing.
        let named: std::collections::HashSet<String> = cat
            .as_mut()
            .and_then(|c| c.covered_names().ok())
            .unwrap_or_default()
            .iter()
            .map(|n| nzbkit::disk::sanitize_out_name(n).to_lowercase())
            .collect();
        let covered: std::collections::HashSet<String> = healed
            .iter()
            .map(|n| nzbkit::disk::sanitize_out_name(n).to_lowercase())
            .collect();
        // Issue #9, second half. The payload now exists
        // under the name the PAR2 set gives it, so the
        // obfuscated file its bytes were read out of is a
        // byte-for-byte duplicate - 8.2 GB of one on the
        // report that raised this, beside the 8.2 GB that
        // was wanted. The engine will not remove a source
        // (it does not own this directory) and the job
        // tail's sweep goes by extension, which a hash
        // name has none of, so the duplicate outlived
        // every existing cleanup.
        //
        // BEFORE the uncovered-hole scan below, and that
        // ordering is load-bearing in both directions.
        // `covered` is already computed, so the packets
        // have been read. And the scan asks whether each
        // damaged slot's file is a hole: a consumed source
        // still sitting there under a hash name matches no
        // covered name and is not par2 magic, so it reads
        // as an uncovered hole and fails the whole job.
        // Deleted, it takes the `!had_writer` branch -
        // "the extractor opened a file and it is gone,
        // adopted or renamed under its FileDesc name" -
        // which is exactly what happened.
        //
        // Only files that provably served as adoption
        // sources, and only once every set verified. Never
        // a sweep by shape: "extensionless in a finished
        // directory" describes real payload too.
        let mut freed: u64 = 0;
        let mut gone: usize = 0;
        // Trash-aware: a consumed adoption source is the
        // obfuscated post's own downloaded volume - the
        // set a user might want to keep or re-share -
        // and the sniffed recovery files go "under the
        // setting that governs named .par2", which since
        // §64 has meant a recoverable delete. Parked for
        // the deferred worker like every other sweep in
        // a job's tail, and the flag read once here at
        // the sweep's entry (remove_user_file's
        // contract).
        let recoverable = crate::smart::cleanup_recoverable();
        let staging = crate::smart::trash_staging_dir(out_dir);
        let mut remove = |p: &std::path::Path| {
            let len = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
            match crate::smart::remove_swept_file(p, recoverable, staging.as_deref()) {
                Ok(_) => {
                    freed += len;
                    gone += 1;
                }
                Err(e) => {
                    // warn!, not println: the log ring is
                    // where "why is this file still
                    // here" gets answered.
                    warn!(
                        target: "cleanup",
                        "could not remove {} - {e}",
                        p.display()
                    )
                }
            }
        };
        consumed.sort();
        consumed.dedup();
        for p in &consumed {
            remove(p);
        }
        // The spent recovery volumes go the same way, under
        // the setting that governs named `.par2` - these are
        // simply the ones no extension rule can match. The
        // sniff is directory-wide and says nothing about
        // which set a volume served, which is the other
        // reason this waits for every set to have verified.
        //
        // A sniffed file that is ITSELF recovery-set payload
        // (a post whose content is par2 files) is excluded
        // by name: `named` is exactly the set of names the
        // packets speak for, skipped sets included - a
        // set that never ran still owns its files.
        if par_cleanup {
            let sniffed = cat
                .as_mut()
                .and_then(|c| c.sniffed_packet_files().ok())
                .unwrap_or_default();
            for p in sniffed {
                let is_payload = p
                    .file_name()
                    .map(|n| n.to_string_lossy().to_lowercase())
                    .is_some_and(|n| named.contains(&n));
                // Wave-4 row M4-53, the same guard the job tail's copy
                // of this sweep carries and for the same reason: the
                // name test alone let eight sniffed bytes authorise a
                // deletion. A file carrying DELIVERED bytes past its
                // packet chain - where a spent or deferred volume
                // carries a hole - is somebody's payload whatever its
                // head looks like.
                if !is_payload && nzbkit::par2repair::is_recovery_volume_shape(&p) {
                    remove(&p);
                }
            }
        }
        if gone > 0 {
            // "freed" only when the bytes actually left
            // the disk - a recoverable delete parks them
            // in the Trash on the same volume.
            info!(
                target: "cleanup",
                "cleaned up {gone} obfuscated leftover(s), {:.1} MB {}",
                freed as f64 / 1e6,
                if recoverable { "to the Trash" } else { "freed" }
            );
        }
        let spare_rule = crate::get::census::SpareRule::of(slots);
        uncovered_after_par2 = slots
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                // is_par2(): a sniffed volume's deferred
                // (or 430'd) articles are not payload holes.
                !s.is_par2()
                    && (s.missing.load(Ordering::Relaxed) > 0
                        || s.remaining.load(Ordering::Relaxed) > 0
                        || s.errors.load(Ordering::Relaxed) > 0
                        || s.abandoned.load(Ordering::Relaxed) > 0)
            })
            // A mapped or chased slot has no standalone
            // file by design (its bytes went straight
            // into extracted output), so the name test
            // below cannot speak for it either way.
            .filter(|(i, _)| {
                !extractor.is_mapped(*i) && !extractor.is_chased(*i) && !extractor.is_rar_chased(*i)
            })
            .filter(|(i, s)| {
                slot_is_uncovered_hole(out_dir, extractor.slot_path(*i), &s.hint, &covered)
            })
            // Issue #23's spare rule again - `slot_is_uncovered_hole`
            // has already established the set does not cover this
            // file, which is exactly when furniture cannot be
            // healed and must not fail the job. Asked of the on-disk
            // name too, the census's own test (EE-01).
            .filter(|(i, s)| {
                let on_disk = crate::get::census::slot_known_name(extractor, *i);
                !spare_rule.spares_slot(&s.hint, on_disk.as_deref())
            })
            .map(|(_, s)| s.hint.clone())
            .collect();
        // The census's own out-of-set findings belong
        // here too (review sweep 2, 3 Aug M2). A slot
        // whose articles ALL arrived and still does not
        // cover its declared range has every counter at
        // zero, so the scan above cannot see it - and
        // it was exempted from the set by construction,
        // so the repair that just succeeded says
        // nothing about it.
        //
        // No skip here for a slot the verifier has since claimed, which
        // `repair::merge_sparse_slots` does carry: on this arm nothing can
        // have claimed one. The whole-file tier, the twin tier's IFSC
        // evidence and the finish-time name tier all bind out of the
        // ACTIVE set's descriptors, and this path runs only where every
        // adopted set names none - and none of the three even runs here,
        // `finish_slot` having no caller outside `settle_with_set`. The
        // late set this function repairs from is a disk `PacketCatalog`
        // and never touches verifier slot state. Held mechanically by the
        // `debug_assert` in `settle_verify_repair`'s set-less branch,
        // which carries the full argument (sweep item 13b, 30 Aug 2026).
        for hint in sparse_slots {
            if !uncovered_after_par2.contains(hint) {
                uncovered_after_par2.push(hint.clone());
            }
        }
        if uncovered_after_par2.is_empty() {
            info!(target: "repair", "repair complete in {:.2?} ✔", t0.elapsed());
        } else {
            warn!(
                target: "repair",
                "✘ repair succeeded, but {} file(s) outside the PAR2 set \
                 are still incomplete: {}",
                uncovered_after_par2.len(),
                uncovered_after_par2.join(", ")
            );
        }
    }
    all_good = disk_fallback_verdict(
        all_good,
        any_set_failed,
        every_set_ok,
        uncovered_after_par2.is_empty(),
    );
    (
        all_good,
        repaired,
        uncovered_after_par2,
        repair_shortfall,
        healed,
    )
}

/// 18 Nov 2026 sweep, B081 (the 9 Nov sweep's deferred lead, now
/// reproduced by the e2e
/// `corrupt_par2_index_and_a_mid_volume_hole_never_greens_a_holed_payload`):
/// put [`settle_without_set`]'s holed in-stream volumes on disk before
/// [`disk_par2_fallback`] runs.
///
/// A holed slot that was being extracted IN-STREAM has no volume file on
/// disk, so the disk pass cannot repair it in place. It rebuilt the
/// volume FILES instead, by adoption out of the holed output plus parity,
/// reported Repaired, and its uncovered scan exempts mapped and chased
/// slots - so the job went green with the zero-filled hole still in the
/// extracted file, and the rebuilt volumes were then swept as orphans.
/// Materializing those slots first is the step the with-set ladder takes
/// before its own repair (repair.rs, the `extractor.materialize(*sidx)`
/// loop) and the set-less recovery-record rung takes for its set: the
/// group demotes, its holed volumes land on disk under their names, and
/// the set repairs them in place. Once demoted the slot is no longer
/// mapped, so the uncovered scan judges it by name like any file.
///
/// Only where a PAR2 set is actually on disk to repair them: with none,
/// the disk pass is a no-op and the in-stream output is the best thing
/// there is (the RR rung's note on
/// `stream_zero_fills_after_the_run_detaches` is why that matters).
/// `materialize` is a no-op on a plain slot; a dropping chase comes back
/// with its consumed prefix missing, which the refetch brings back off
/// the wire, as both of the other two sites do.
///
/// The caller then re-extracts ([`reextract_after_disk_repair`]): a
/// "materialized for repair" demote is the one the tail's demoted-volume
/// ladder deliberately leaves to the repair that made it
/// (`fallback_needs_disk_unpack`), so the first cut of this fix, which
/// only materialized, completed the job with NO `movie.mkv` at all - the
/// in-stream copy abandoned and nothing unpacking the repaired volumes.
///
/// Returns how many slots it materialized and the names of any it could
/// not: such a slot stays mapped, so the uncovered scan would exempt it
/// again and the disk pass could raise the job green by adoption - the
/// original B081 outcome - and the caller fails the job by name instead.
async fn materialize_holed_in_stream(
    extractor: &Arc<nzbkit::extract::Extractor>,
    slots: &[Arc<FileSlot>],
    slot_file: &[usize],
    servers: &[(ServerConfig, nzbkit::pool::PoolConfig)],
    nzb: &Arc<Nzb>,
    out_dir: &Path,
    buf_pool: &Arc<nzbkit::pool::BufPool>,
    cancel: Option<&crate::repair::SideCancel>,
) -> (usize, Vec<String>) {
    let mut holed = 0usize;
    let mut unmaterialized: Vec<String> = Vec::new();
    if !dir_has_par2(out_dir).unwrap_or(false) {
        return (holed, unmaterialized);
    }
    for (i, slot) in slots.iter().enumerate() {
        if slot.is_par2() || !rr_slot_has_hole(slot) {
            continue;
        }
        if !(extractor.is_mapped(i) || extractor.is_chased(i) || extractor.is_rar_chased(i)) {
            continue;
        }
        match extractor.materialize(i) {
            Ok(()) => holed += 1,
            Err(e) => {
                warn!(target: "repair", "materialize slot {i} for disk PAR2 repair: {e}");
                unmaterialized.push(slot.hint.clone());
            }
        }
    }
    if holed > 0 {
        info!(
            target: "repair",
            "materialized {holed} holed in-stream volume(s) so the disk PAR2 \
             set can repair them in place"
        );
        if let Err(e) = crate::get::dropped::refetch_dropped_volumes(
            extractor, slot_file, servers, nzb, out_dir, buf_pool, cancel,
        )
        .await
        {
            warn!(target: "repair", "refetch of dropped volume spans failed: {e}");
        }
    }
    (holed, unmaterialized)
}

/// B081's second half: unpack the volumes [`materialize_holed_in_stream`]
/// put on disk, now that the disk set repaired them, the way the with-set
/// ladder does after its own repair (repair.rs, the
/// `repaired && (damage_in_mapped || recreated_set)` arm), and judge what
/// stays packed against the names the disk sets proved. `None` is a
/// green re-extract; `Some` is the job's failure reason.
async fn reextract_after_disk_repair(
    out_dir: &Path,
    password: Option<&str>,
    repaired_names: &[String],
) -> Option<String> {
    // Spelled as `vouched_by` compares: sanitized and lowercased, exactly
    // as the with-set arm's `union_set_names` builds its set.
    // `repaired_names` is the sets' raw FileDesc spelling.
    let covered: std::collections::HashSet<String> = repaired_names
        .iter()
        .map(|n| nzbkit::disk::sanitize_out_name(n).to_lowercase())
        .collect();
    // The same heavy-CPU permit the with-set arm holds across its
    // re-extract; `disk_par2_fallback` released its own on return.
    let _cpu = crate::lanegate::HeavyCpu::acquire().await;
    // An I/O failure here is this job's failure, not the settle's: the
    // other steps this arm gained warn and carry on, and an ENOSPC
    // mid-unpack must reach the user as a reason.
    // Off the scheduler core (N-ENG-05 sibling): minutes of synchronous
    // extraction must not run on a runtime worker.
    let outcome = match crate::lanegate::off_worker(|| reextract_dir_outcome(out_dir, password)) {
        Ok(o) => o,
        Err(e) => Err(Some(format!(
            "re-extracting the repaired volumes failed: {e}"
        ))),
    };
    use crate::rarfix::vouch::{VouchVerdict, failure_sentence, judge, main_payload_sentence};
    match outcome {
        Ok(outcome) => match judge(&outcome.packed, Some(&covered), outcome.largest_produced) {
            VouchVerdict::Failed { names, reason } => {
                Some(unpack_failure(reason, &failure_sentence(&names)))
            }
            VouchVerdict::MainPayload { names, reason } => {
                Some(unpack_failure(reason, &main_payload_sentence(&names)))
            }
            VouchVerdict::Tolerated(_) | VouchVerdict::Locked(_) => None,
        },
        Err(why) => Some(unpack_failure(
            why,
            "PAR2 repair succeeded but re-extraction failed",
        )),
    }
}

/// Does the set-less disk PAR2 fallback leave the job green?
///
/// A pure rule rather than four assignments inside
/// [`disk_par2_fallback`], because until 31 Aug 2026 (read-only sweep
/// finding 1) two of its four answers were simply MISSING: the only
/// write of `all_good` in that function was `true`, so a fallback that
/// found holes, or a set that reported it could not repair, left the
/// incoming value standing. That is invisible while the caller only
/// enters on `!all_good` - and it stopped being only that when issue
/// #14's `deferred_recovery` arm started entering with a GREEN
/// download. The caller's entire fail ladder sits inside `if !all_good`,
/// so the job Completed and `tail::finish` deleted the journal that was
/// the only record of what was still missing.
///
/// `entered` is what the caller handed in. The three verdict inputs:
///
///  * `any_set_failed` - a set that RAN and reported Unrepairable, or
///    errored. Deliberately NOT `!every_set_ok`, which is also false
///    when NO set qualified at all (the vacuous-truth guard at the top
///    of the pass): on this path that is the ORDINARY state of a
///    healthy post whose volumes were consumed by in-stream extraction
///    and are not on disk to be repaired, and failing on it would
///    redden every such job. Absence of evidence is not a verdict.
///  * `every_set_ok` - the pass got far enough to run the uncovered
///    hole scan at all. `uncovered_clear` means nothing without it,
///    because the scan does not run otherwise.
///  * `uncovered_clear` - no file this job's own census says is short
///    survived the repair. Its false arm is the exact mirror of the
///    set-path sibling in [`super::repair`], warning sentence included;
///    only this copy failed to clear `all_good` with it.
///
/// A green pass (`every_set_ok && uncovered_clear`) can RAISE a job
/// that came in red: that is the fallback doing its job and is why
/// this returns a verdict rather than only ever subtracting.
fn disk_fallback_verdict(
    entered: bool,
    any_set_failed: bool,
    every_set_ok: bool,
    uncovered_clear: bool,
) -> bool {
    if every_set_ok {
        return uncovered_clear;
    }
    !any_set_failed && entered
}

/// Read-only sweep A2 (9 Nov 2026): the short slots the set-less RAR
/// recovery-record rung's `Ok` does not speak for.
///
/// The rung answers for the volumes it walked (`rar_volumes`, taken
/// before it ran) and for nothing else, so every other slot still short
/// an article, decode or write is a hole - unless the disk-side PAR2
/// pass verified a set naming it (`repaired_names`, which carries only
/// what a set REPORTED, so an Unrepairable set's members are not in it).
/// The same population `disk_par2_fallback`'s own uncovered scan selects,
/// and with the same three exemptions, for the same reasons:
///
/// * a recovery slot (`is_par2`) carries no payload to be short of;
/// * issue #23's spare rule: optional furniture the census already
///   spared is dropped at finish, not failed here. Asked of the slot's
///   KNOWN name (`known_name`, the writer's or the latched one) as well
///   as its subject, so a `02.nfo` subject written as `bonus.rar` is
///   payload whatever mode its slot is in (N-ENG-02).
///
/// A mapped or chased slot (`in_stream`) that is still short is a hole
/// OUTRIGHT, and is never handed to the name test (19 Nov 2026 sweep
/// N-ENG-01). It has no standalone file, so `slot_path` is `None` and no
/// name in `covered` can speak for it: its bytes went straight into an
/// extracted output with the gap zero-filled, and nzbkit's final-output
/// CRC gate skips an entry whose bytes never fully arrived ("missing
/// articles are the outer repair ladder's problem", `extract/settle.rs`).
/// The holed slots that declare a recovery record were materialized
/// before the rung and are no longer in-stream, so what reaches here is
/// a slot nothing walked - a stored RAR without a record, a mapped ZIP,
/// 7z or tar, a `.001` split, or a materialize that failed. Exempting
/// them let any companion RAR's record answer `Ok` for them, and the job
/// completed at rc=0 with a zero-filled payload file.
///
/// What is left is asked through `slot_is_uncovered_hole`, the predicate
/// that scan uses, so a volume the extraction consumed (its writer's file
/// is gone) and a recovery volume by name or magic both stay out.
fn rr_unspoken_holes(
    out_dir: &Path,
    slots: &[Arc<FileSlot>],
    rar_volumes: &std::collections::HashSet<String>,
    repaired_names: &[String],
    in_stream: impl Fn(usize) -> bool,
    slot_path: impl Fn(usize) -> Option<PathBuf>,
    known_name: impl Fn(usize) -> Option<String>,
) -> Vec<String> {
    let mut covered = rar_volumes.clone();
    covered.extend(
        repaired_names
            .iter()
            .map(|n| nzbkit::disk::sanitize_out_name(n).to_lowercase()),
    );
    let spare_rule = crate::get::census::SpareRule::of(slots);
    slots
        .iter()
        .enumerate()
        .filter(|(_, s)| {
            !s.is_par2()
                && (s.missing.load(Ordering::Relaxed) > 0
                    || s.remaining.load(Ordering::Relaxed) > 0
                    || s.errors.load(Ordering::Relaxed) > 0
                    || s.abandoned.load(Ordering::Relaxed) > 0)
        })
        // The on-disk name as well as the subject (EE-01): a `02.nfo`
        // subject written as `bonus.mkv` is payload, never spared.
        .filter(|(i, s)| {
            let on_disk = slot_path(*i)
                .map(|p| nzbkit::disk::out_name_of(out_dir, &p))
                .or_else(|| known_name(*i));
            !spare_rule.spares_slot(&s.hint, on_disk.as_deref())
        })
        .filter(|(i, s)| {
            in_stream(*i) || slot_is_uncovered_hole(out_dir, slot_path(*i), &s.hint, &covered)
        })
        .map(|(_, s)| s.hint.clone())
        .collect()
}

/// The set-less RAR recovery-record rung, under the heavy-CPU permit, off
/// the scheduler core and under the job's cancel (19 Nov 2026 sweep
/// N-ENG-05), exactly as the with-set twin in `settle::repair` has run
/// since issue 115. The rung is minutes of synchronous volume reads,
/// Reed-Solomon recovery and extraction: on a runtime worker it starved
/// the HTTP and pool tasks, without the permit it ran beside another
/// job's repair or unpack, and with no cancel a delete could not reach
/// it. The permit is taken BEFORE `off_worker`, never inside it, and
/// `off_worker` (not `spawn_blocking`) keeps the work on this OS thread,
/// which the disk-guard hooks rely on.
async fn setless_rr_rung(
    out_dir: &Path,
    password: Option<&str>,
    cancel: Option<&crate::repair::SideCancel>,
) -> std::result::Result<(), Option<String>> {
    let _cpu = crate::lanegate::HeavyCpu::acquire().await;
    crate::lanegate::off_worker(|| {
        crate::rarfix::try_rar_rr_repair_hinted_why(out_dir, password, None, cancel)
    })
}

#[expect(clippy::too_many_arguments)]
pub(super) async fn settle_without_set(
    extractor: &Arc<nzbkit::extract::Extractor>,
    slots: &[Arc<FileSlot>],
    slot_file: &[usize],
    servers: &[(ServerConfig, nzbkit::pool::PoolConfig)],
    nzb: &Arc<Nzb>,
    out_dir: &Path,
    buf_pool: &Arc<nzbkit::pool::BufPool>,
    sniff: &Arc<SniffCtl>,
    par_cleanup: bool,
    password: Option<&str>,
    incomplete: usize,
    derrs: u64,
    sparse_slots: &[String],
    recovery_errs: u64,
    recovery_missing: u64,
    note_activity: &(dyn Fn(&'static str) + Sync),
    // §129: the owner's recovery-fetch cancel handle, threaded the
    // same way `note_activity` is and for a sibling reason - the
    // repair paths below reach the network, and the tail they run in
    // now outlives the download slot, so a deleted job must be able
    // to stop them. `crate::repair::SideCancel`; None on the CLI.
    cancel: Option<&crate::repair::SideCancel>,
) -> Result<SettleVerdict> {
    let mut all_good;
    // The ladder's reason where a rung named one; see the recovery-record
    // rung at the end of this function. `None` on every other path, which
    // is what this arm returned unconditionally before §249 item 1.
    let mut reextract_failed: Option<String> = None;
    let mut repair_shortfall: Option<crate::repair::RepairShortfall> = None;
    // See [`SettleVerdict::repaired`]. Raised at each of this path's two
    // in-place rewriters, rather than set unconditionally: this is the
    // arm a post with NO recovery data at all takes, and on that post
    // nothing here writes a byte, so there is nothing to declare.
    let mut repaired = false;
    // No PAR2 set in the NZB (or activation failed): best-effort
    // post-download verify against whatever par2 files landed.
    // Only a proved-clean pass counts here (TODO 310): `verify_dir` used
    // to answer one bool for "clean" and "there was nothing to verify",
    // and this call site wanted the first meaning while silently taking
    // the second as well. `proved_clean` is the first meaning alone.
    let dir_verdict = verify_dir(out_dir)?;
    let disk_verified = dir_verdict.proved_clean();
    // P10, the `.par2`-named decoy (catalog row
    // `n2-p2-p10-par2-named-decoy`, whose `note` carries the three
    // measured arms and what each of them did). A post
    // names ONE file `.par2` and its bytes are not a recovery set. That
    // file becomes the job's only par2-main slot, so it is the only
    // input in-stream activation ever sees, while the real set rides
    // under tokens and is sniff-deferred as recovery data. Activation
    // then either fails outright or goes live on a set naming zero
    // files, and both land here with the payload already published
    // under its wire token.
    //
    // The naming pass that would rescue it is `disk_par2_fallback`
    // below - it magic-sniffs the deferred volumes on disk and adopts
    // the token file back under its FileDesc name - and it was
    // unreachable, because the gate below asks only whether the
    // DOWNLOAD went wrong. It did not: every article arrived and
    // decoded, so `all_good` is true and the job reported success with
    // an obfuscated filename and no error.
    //
    // So the gate gains the question it was missing: did the directory
    // pass just above read a recovery set off disk whose member is NOT
    // there under the name it gives? `verify_dir` already had that
    // answer and only `proved_clean` was being read out of it - on the
    // decoy row it logs `set: 1 file(s)` and then
    // `✘ <name> - file missing` while the bytes sit beside it under a
    // token.
    //
    // AND `any_sniffed`, which is what keeps this narrow. It means
    // recovery volumes were identified in-stream by packet magic and
    // their set never went live - the F11 shape and the decoy's - so a
    // job whose only disk-side `Damaged` verdict comes from a stray
    // NZB-CLASSIFIED set (a leftover release in the same NZB, a foreign
    // set over a phantom member) is untouched: nothing sniffed it, and
    // it keeps today's behaviour of not dragging a complete job into a
    // repair pass. The volume FETCH inside the arm keeps the old
    // condition for the same reason - this door is opened for NAMING,
    // and issue #14's bandwidth choice is not up for renegotiation on a
    // job whose every payload article already arrived.
    let disk_set_unnamed =
        matches!(dir_verdict, crate::unpack::DirVerify::Damaged) && sniff.any_sniffed();
    // Sweep 8, L5: no set means every payload slot is out-of-set, so
    // the spare rule covers all of the optional furniture here. Same
    // contract as the clean and repaired branches.
    let spared = spared_known_errors(slots, &Default::default(), |_| false, extractor);
    if spared > 0 {
        warn!(
            target: "verify",
            "{spared} decode/write error(s) on optional file(s) no recovery set \
             covers - dropped, not repaired"
        );
    }
    all_good = incomplete == 0 && derrs.saturating_sub(spared) == 0;
    // Nothing on this path can adjudicate a post whose own articles
    // disagree about a byte range.
    if let Some(why) = conflicting_unvouched(slots, extractor, None) {
        reextract_failed = Some(why);
        all_good = false;
    }
    // Succeeding here with the post's recovery data damaged means
    // shipping output nothing ever checked. The payload is whole -
    // every article arrived and decoded, which is why this is not a
    // failure - but "complete" and "verified" are different claims
    // and only the first one is true. Say which, in as many words:
    // the alternative is a silent success that reads exactly like a
    // verified one. Skipped when `verify_dir` proved the files off
    // disk anyway (an obfuscated post's sniffed volumes land there),
    // and when the post simply carried no recovery data at all -
    // that has always succeeded quietly and is not news.
    if all_good && !disk_verified && recovery_errs + recovery_missing > 0 {
        let mut how = Vec::new();
        if recovery_errs > 0 {
            how.push(format!("{recovery_errs} article(s) arrived corrupt"));
        }
        if recovery_missing > 0 {
            // The noun rides on the first clause only, so both the
            // one-cause and two-cause forms read as English.
            how.push(if how.is_empty() {
                format!("{recovery_missing} article(s) never arrived")
            } else {
                format!("{recovery_missing} never arrived")
            });
        }
        warn!(
            target: "par2",
            "the PAR2 recovery data this post carries did not survive ({})",
            how.join(", ")
        );
        info!(
            target: "par2",
            "the download itself is complete: every payload article arrived and \
             decoded, and the files are in place. There was just no usable recovery \
             set left to check them against, so this download is unverified."
        );
    }
    // Slots still short articles that the disk-side PAR2 fallback
    // below turns out not to cover. Held across the RR fallback
    // too: neither repair can certify a file no recovery set ever
    // named.
    let mut uncovered_after_par2: Vec<String> = Vec::new();
    // Sweep item 34 (16 Sep 2026): the names the disk-side pass below
    // proves whole on disk. See [`SettleVerdict::repaired_names`] - this
    // is the only settle path that can produce any, because it is the
    // only one whose repair runs off a set the census never saw.
    let mut repaired_names: Vec<String> = Vec::new();
    // Finding F11's second half: "every article arrived" is not "the
    // post is done" when NZB-classified volumes sit unread - they never
    // get a slot at all, are normally fetched on demand by repair
    // (which a clean-looking job never runs), and may carry the post's
    // whole naming story ([`crate::get::latesets::unfetched_recovery_files`]).
    // SNIFF- and resume-DEFERRED slots are deliberately NOT in this
    // gate: deferral of an undamaged obfuscated post's recovery set is
    // a bandwidth choice issue #14 made on purpose, and the kill9
    // resume test pins that a clean resume fetches no volume body. The
    // !all_good arm below handles those exactly as it always has.
    let unfetched_recovery = latesets::unfetched_recovery_files(nzb, slot_file);
    let deferred_recovery = !unfetched_recovery.is_empty();
    if all_good && deferred_recovery {
        info!(
            target: "par2",
            "download is complete but recovery volumes were deferred unread - \
             fetching them for the disk-side naming and verify pass"
        );
    }
    if !all_good || deferred_recovery || disk_set_unnamed {
        // Public issue #9. Getting here with a damaged download
        // does NOT mean the post shipped no recovery data - on a
        // fully obfuscated post it usually means we could not SEE
        // it. Classification runs off the NZB's subject lines, and
        // when the index and every recovery volume is a hash with
        // no extension there is nothing in a subject to read, so
        // all of it arrives classified as payload and the whole
        // repair ladder above is unreachable. That is why SABnzbd
        // repaired posts we failed: it identifies par2 from the
        // file contents instead.
        //
        // The bytes are on disk either way, so ask the directory
        // rather than the NZB. `dir_has_par2` sniffs the
        // `PAR2\0PKT` packet magic, and `repair_dir` is already
        // obfuscation-complete underneath it: it magic-sniffs
        // packets and hash-matches obfuscated data files during
        // its adoption scan, restoring them under their true
        // FileDesc names. `extract_local` has always driven it
        // this way; this path simply never asked.
        //
        // Strictly a last resort, and it can only ever ADD an
        // outcome: it runs exclusively where no set was activated,
        // which is exactly the case that had no repair at all.
        //
        // Issue #14: volumes identified in-stream were DEFERRED,
        // and reaching this arm means their set never activated
        // (a damaged bootstrap, or unparseable packets) - so the
        // recovery data the disk repair below needs is not on
        // disk yet. Fetch all of it: without a set there is no
        // block arithmetic to fit exactly, and this is the rare
        // fallback where correctness outranks bandwidth.
        // NOT under `disk_set_unnamed`: see the note at its
        // declaration. That arm is reached by a job whose every payload
        // article arrived, so the bytes the naming pass adopts from are
        // already on disk and there is nothing here to buy with wire.
        if !all_good || deferred_recovery {
            // Only slots that actually HAVE deferred articles: a
            // sniffed volume that nonetheless landed in full (a
            // cancel that caught nothing, or a fully-restored
            // resume volume) is already on disk and refetching it
            // buys nothing.
            let mut deferred_vols: Vec<usize> = sniff
                .deferred_slots()
                .into_iter()
                .filter(|&s| slots[s].deferred.load(Ordering::Relaxed) > 0)
                .map(|s| slot_file[s])
                .collect();
            // F11: no slot means never fetched, and nothing else on
            // this path ever will.
            deferred_vols.extend(unfetched_recovery.iter().copied());
            deferred_vols.sort_unstable();
            deferred_vols.dedup();
            if let Some((payload, parity)) = parity_cannot_cover_nothing(slots, nzb, &deferred_vols)
            {
                // Nothing to repair FROM, and not enough parity to
                // rebuild it all from scratch, so this fetch cannot
                // change the verdict. See the helper for the 12 Oct 2026
                // dead-post legs that spent up to 30 minutes here.
                info!(
                    target: "repair",
                    "not fetching {} deferred recovery volume(s): no payload article \
                     landed, and {:.1} MB of recovery data cannot rebuild {:.1} MB of \
                     payload from nothing",
                    deferred_vols.len(),
                    parity as f64 / 1e6,
                    payload as f64 / 1e6
                );
                deferred_vols.clear();
            }
            if !deferred_vols.is_empty() {
                info!(
                    target: "repair",
                    "fetching {} deferred recovery volume(s) for disk repair…",
                    deferred_vols.len()
                );
                if let Err(e) =
                    fetch_volumes(servers, nzb, out_dir, buf_pool, &deferred_vols, cancel).await
                {
                    warn!(target: "repair", "deferred volume fetch failed: {e}");
                }
            }
        }
        // B081: put the holed in-stream volumes on disk for the set below;
        // see [`materialize_holed_in_stream`].
        let (holed, unmaterialized) = materialize_holed_in_stream(
            extractor, slots, slot_file, servers, nzb, out_dir, buf_pool, cancel,
        )
        .await;
        (
            all_good,
            repaired,
            uncovered_after_par2,
            repair_shortfall,
            repaired_names,
        ) = disk_par2_fallback(
            out_dir,
            slots,
            extractor,
            sparse_slots,
            note_activity,
            par_cleanup,
            all_good,
            repaired,
            uncovered_after_par2,
            repair_shortfall,
            cancel,
        )
        .await;
        // A holed in-stream slot the step above could not put on disk is
        // one no recovery set can speak for: it fails the job by name.
        if !unmaterialized.is_empty() {
            all_good = false;
            warn!(
                target: "repair",
                "✘ {} holed file(s) could not be put on disk for repair, so no \
                 recovery set can speak for them: {}",
                unmaterialized.len(),
                unmaterialized.join(", ")
            );
            for hint in unmaterialized {
                if !uncovered_after_par2.contains(&hint) {
                    uncovered_after_par2.push(hint);
                }
            }
        }
        // The materialized volumes are whole on disk now; unpack them (see
        // [`reextract_after_disk_repair`]). A failed repair leaves
        // `all_good` false for the ladder below.
        if holed > 0
            && all_good
            && let Some(why) = reextract_after_disk_repair(out_dir, password, &repaired_names).await
        {
            reextract_failed = Some(why);
            all_good = false;
        }
    }
    if !all_good {
        // The census's findings have to reach THIS arm too, and
        // by their own route. The merge above sits inside
        // `dir_has_par2` AND `every_set_ok`, so a post carrying
        // no PAR2 at all - a named RAR set with embedded
        // recovery records, plus a sidecar whose `=ybegin size`
        // over-declares - left `uncovered_after_par2` empty, the
        // recovery records healed the RAR, and the guard below
        // had nothing to refuse with. The job went green with a
        // hole in the sidecar and deleted the journal, which is
        // the same class the per-slot census exists to close,
        // one arm further down.
        //
        // And no skip here either for a slot the verifier has since
        // claimed, on the same grounds as the merge in
        // `disk_par2_fallback` above: this arm is reached only where no
        // adopted set names a file, so no tier - the three that only
        // decide inside `finish_slot` included - has a descriptor to bind,
        // and `finish_slot` is never called on this path at all. Held by
        // the `debug_assert` in `settle_verify_repair`'s set-less branch
        // (sweep item 13b, 30 Aug 2026).
        for hint in sparse_slots {
            if !uncovered_after_par2.contains(hint) {
                uncovered_after_par2.push(hint.clone());
            }
        }
        // Missing articles left zero-filled holes and no PAR2
        // filled them - embedded RAR recovery records can.
        //
        // But only over volumes that EXIST. A set the one-pass chase was
        // extracting in-stream has no volume file on disk until
        // `finish()` demotes it, and `finish()` runs in the tail's
        // extract-finish phase, AFTER this rung. So on the shape the
        // 6 Sep 2026 recovery-record census found in the wild - a
        // top-level RAR set with a record, no PAR2, one article gone
        // from the wire - this rung looked at a directory holding only
        // the journal, `collect_rar_volumes` found nothing, and the job
        // failed "nothing can rebuild them" with the parity that could
        // have rebuilt it sitting in memory. Measured by the e2e
        // `recovery_record_only_post_heals_a_wire_missing_article`
        // before this block existed: the rung's directory listing was
        // `[".nzbfast.journal"]`. The with-set arm never saw it because
        // its repair materializes the set's slots first (repair.rs, the
        // `extractor.materialize(*sidx)` loop); this is that step for
        // the set-less arm, restricted to the slots that actually carry
        // a hole AND whose volume head declared a record. Both halves
        // are load-bearing: a whole chase must not be forfeited for a
        // missing sidecar, and a holed chase with NO record must not be
        // forfeited either - the daemon's `stream_zero_fills_after_the_run_detaches`
        // is a player reading a holed set through the in-stream output,
        // and materializing it abandoned that output, so the response
        // ended truncated where the reader would have zero-filled the
        // hole and played on (measured: the first cut of this block
        // reddened exactly that test). The head flag is known before the
        // tail is, which is what makes the decision possible here.
        // `materialize` is a no-op on a plain slot and demotes an
        // archive slot's whole group, and a dropping chase materializes
        // with its consumed prefix missing, which the refetch below
        // brings back off the wire, exactly as the with-set arm does
        // after its own loop.
        let mut holed = 0usize;
        for (i, slot) in slots.iter().enumerate() {
            if !rr_slot_has_hole(slot) {
                continue;
            }
            if !extractor.slot_declares_recovery_record(i) {
                continue;
            }
            holed += 1;
            if let Err(e) = extractor.materialize(i) {
                warn!(target: "repair", "materialize slot {i} for recovery-record repair: {e}");
            }
        }
        if holed > 0
            && let Err(e) = crate::get::dropped::refetch_dropped_volumes(
                extractor, slot_file, servers, nzb, out_dir, buf_pool, cancel,
            )
            .await
        {
            warn!(target: "repair", "refetch of dropped volume spans failed: {e}");
        }
        repaired = true;
        // And the rung's own reason where it has one. This arm composed
        // its whole failure from a bare bool, so a bomb verdict raised
        // by the post-repair extraction was dropped and the job blamed
        // the archive for a full disk (TODO §249 item 1). Only a NAMED
        // reason is taken: the ordinary failure is worded by the arms
        // below exactly as before.
        //
        // Read-only sweep A2 (9 Nov 2026), the set-less twin of the arm in
        // `settle::repair`: the volume list is taken BEFORE the rung, so
        // it is the population the rung walked - see `rr_volume_names`.
        let rar_volumes = rr_volume_names(out_dir);
        all_good = match setless_rr_rung(out_dir, password, cancel).await {
            // ...and an `Ok` from it never outvotes a refusal already
            // recorded on the way in. The only one that reaches here is
            // `conflicting_unvouched`'s above, which set `all_good = false`
            // with it, and that is how it got into this arm at all; a RAR
            // set extracting says nothing about a file whose own articles
            // disagree. The with-set path holds the same line at its late
            // pass (`all_good = late_good && reextract_failed.is_none()`).
            Ok(()) => reextract_failed.is_none(),
            Err(why) => {
                if let Some(why) = why {
                    reextract_failed = Some(why);
                }
                false
            }
        };
        // Recovery records heal the RAR set they live in, and the rung's
        // `Ok` means only that its volumes extract. So every short slot
        // the rung did not walk is still a hole unless the disk-side PAR2
        // pass above proved its name - see [`rr_unspoken_holes`]. Until
        // A2 this list held only what that pass had filled, which it does
        // on one arm alone (every set verified) plus the census's sparse
        // slots: a plain file short an article beside an intact RAR set
        // with a record, or beside a set the pass found Unrepairable,
        // finished green with its hole.
        if all_good {
            for hint in rr_unspoken_holes(
                out_dir,
                slots,
                &rar_volumes,
                &repaired_names,
                |i| extractor.is_mapped(i) || extractor.is_chased(i) || extractor.is_rar_chased(i),
                |i| extractor.slot_path(i),
                |i| crate::get::census::slot_known_name(extractor, i),
            ) {
                if !uncovered_after_par2.contains(&hint) {
                    uncovered_after_par2.push(hint);
                }
            }
        }
        if all_good && !uncovered_after_par2.is_empty() {
            all_good = false;
            warn!(
                target: "repair",
                "✘ RAR recovery records cannot speak for {} short file(s) that \
                 are not RAR volumes and that no recovery set proved: {}",
                uncovered_after_par2.len(),
                uncovered_after_par2.join(", ")
            );
        }
    }
    // Finding F6 (no-RAR matrix case 22): with no recovery set named
    // anywhere, an SFV sidecar may be the post's only name source. The
    // weakest tier runs LAST, over whatever nothing else claimed.
    // SEEDED, and RETURNED, for two independent reasons that landed
    // within the hour of each other and both belong here.
    //
    // W4-03: this path used to hand the tier a FRESH registry, which
    // knows no name, so every target looked free and `fs::rename`
    // replaced whatever was at it - a landed same-job payload included.
    // Seeding it from the live slot paths is what makes "never rename
    // over a file this job already landed" true rather than hoped for.
    //
    // X5-09: the set is RETURNED rather than dropped on the floor, so
    // the tail's one publish-failure fold sees the SFV tier's failures
    // too. Nothing else claims out of it on this path (the deferred
    // renames below are empty here), so carrying it forward costs
    // nothing and closes the "which of the four call sites did anyone
    // remember to account for" question at the seam instead of at each
    // site.
    let mut published_names = sfvname::seeded_names(slots, extractor, out_dir);
    // No sets: this path is reached only where nothing activated, so
    // there is no Main packet to have listed a verify-only member (M4-21).
    sfvname::land_sfv_names(slots, extractor, out_dir, &mut published_names, &[], &[]);
    // M4-70, and this is the path where it does the work: no set
    // activated, so nothing stronger than the articles themselves has
    // named these files. See [`crate::get::yencname`].
    yencname::land_contested_yenc_names(slots, extractor, out_dir, &mut published_names, &[]);
    Ok(SettleVerdict {
        all_good,
        reextract_failed,
        repair_shortfall,
        deferred_renames: Vec::new(),
        published_names,
        sniff_covered: None,
        // No per-file claim from the disk-side fallback. It is reached
        // only where no set activated, and its repair works on volume
        // FILES - so any HOLED group that was direct-extracting has been
        // materialized above (B081; until 18 Nov 2026 this comment said
        // so and it was not true, which is how a holed in-stream output
        // went green) and abandoned its output names, leaving the
        // quarantine nothing to discriminate between; a group that
        // extracted whole in-stream needed no repair. Whole-job stays
        // right here, and it stays honest.
        unhealed_slots: None,
        // The payload-posted-as-a-volume rescue is a SET's last resort
        // and this path has no set, so it never ran and nothing was
        // bought - see `repair/volpayload.rs`.
        rescue_left: Vec::new(),
        repaired,
        repaired_names,
    })
}

/// M4-28 (30 Aug 2026): a slot the NZB called recovery data BY NAME,
/// whose bytes an active recovery set names as one of its own PAYLOAD
/// files.
///
/// `Nzb::kind` reads the extension and nothing else, so a poster who
/// posts the movie as `set.par2` hands the planner a par2 slot: it is
/// captured for activation, excluded from the payload census, never
/// offered to `settle_slots`, never claimed by the FileDesc that
/// describes it and never published. The file then prices as WHOLLY
/// MISSING and repair is asked to rebuild from parity bytes that
/// arrived intact on the wire - measured on the fixture below at 1974
/// blocks needed against 395 posted, i.e. an unrepairable job over a
/// complete download.
///
/// The SNIFFED half of this has been rescued since issue #14
/// (`fetch_matched_deferred` below, "is payload the recovery set
/// covers"); the NAMED half had nothing, and the two are the same
/// mistake reached by two routes.
///
/// Same evidence as `SniffCtl::matched_deferred`, deliberately: the
/// FileDesc's md5-16k over the first 16 KiB plus an EXACT length match.
/// Nothing here matches by length alone and nothing guesses. That is
/// what keeps the rule conservative in the direction that matters - a
/// `.par2` that is merely damaged, or truncated, or a volume for some
/// other set, matches no FileDesc and stays exactly the par2 slot it
/// was. This can only ever move a file a set has positively identified,
/// which is the "content proof beats a `.par2` filename" the row asks
/// for.
///
/// Sets it `par2_name_demoted` rather than fetching: unlike a deferred
/// volume these bytes are already on disk, because a `Par2Main` slot is
/// queued eagerly so its packets are in hand for activation.
pub(in crate::get) fn reclaim_par2_named_payload(
    verifier: &Arc<nzbkit::live::LiveVerifier>,
    slots: &[Arc<FileSlot>],
    extractor: &Arc<nzbkit::extract::Extractor>,
    out_dir: &Path,
) {
    let sets = verifier.sets();
    if sets.is_empty() {
        return;
    }
    for (sidx, slot) in slots.iter().enumerate() {
        if !slot.is_par2_main || slot.par2_name_demoted.load(Ordering::Relaxed) {
            continue;
        }
        let Some(path) = extractor.slot_path(sidx) else {
            continue;
        };
        let Ok(len) = std::fs::metadata(&path).map(|m| m.len()) else {
            continue;
        };
        // 16384 spelled out, as `promote_pending_head16` does for the
        // sniffed twin: `HASH16K_LEN` is `pub(crate)` to nzbkit.
        let want = len.min(16384) as usize;
        if want == 0 {
            continue;
        }
        let mut head = vec![0u8; want];
        if std::fs::File::open(&path)
            .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut head))
            .is_err()
        {
            continue;
        }
        let Some(h) = nzbkit::par2::md5_16k_of_head(&head, len) else {
            continue;
        };
        let Some(named) = sets.iter().find_map(|set| {
            set.files
                .iter()
                .find(|f| f.length == len && f.md5_16k == h)
                .map(|f| f.name.clone())
        }) else {
            continue;
        };
        info!(
            target: "par2",
            "{} is named like a recovery file but its bytes are payload the \
             recovery set covers ({named}) - publishing it as payload",
            slot.hint
        );
        slot.par2_name_demoted.store(true, Ordering::Release);
        // Demotion alone only lets the slot into the census; the
        // verifier still has no descriptor bound to it, so `finish_slot`
        // would report nothing and the file would price as wholly
        // missing exactly as before. The head this pass just read is
        // what claims it.
        feed_slot_from_disk(verifier, extractor, out_dir, slot, sidx, len);
    }
}

// Issue #14 drain fallback: a deferred slot the ACTIVE set covers is
// payload the sniff got wrong (a posted par2 file the set includes).
// The live reconcile at activation requeues such slots while the pool
// still runs; on a short post the pool is gone by activation time, so
// whatever is still deferred-and-matched is fetched here on the side
// machinery and fed to the verifier off disk - delivered and
// verified, never recreated from recovery blocks.
#[expect(clippy::too_many_arguments)]
pub(in crate::get) async fn fetch_matched_deferred(
    verifier: &Arc<nzbkit::live::LiveVerifier>,
    sniff: &Arc<SniffCtl>,
    slots: &[Arc<FileSlot>],
    slot_file: &[usize],
    servers: &[(ServerConfig, nzbkit::pool::PoolConfig)],
    nzb: &Arc<Nzb>,
    out_dir: &Path,
    buf_pool: &Arc<nzbkit::pool::BufPool>,
    extractor: &Arc<nzbkit::extract::Extractor>,
    cancel: Option<&crate::repair::SideCancel>,
) {
    // Every adopted set (TODO 311): a deferred slot is payload if ANY
    // of them names it. `matched_deferred` marks what it matched, so a
    // slot cannot be reconciled twice across the loop.
    sniff.promote_pending_head16(extractor);
    for set in verifier.sets() {
        for (sidx, file_size) in sniff.matched_deferred(&set) {
            info!(
                target: "par2",
                "{} is payload the recovery set covers - fetching it now",
                slots[sidx].hint
            );
            let fi = slot_file[sidx];
            if let Err(e) = fetch_volumes(servers, nzb, out_dir, buf_pool, &[fi], cancel).await {
                warn!(target: "par2", "fetching it failed ({e}) - leaving it to the repair pass");
                continue;
            }
            // Deferral ledger: these bytes were downloaded after all.
            let undeferred_bytes = sniff
                .state
                .lock_ok()
                .cancelled_ids
                .get(&sidx)
                .map(|(_, b)| *b)
                .unwrap_or(0);
            sniff.mark_reconciled(sidx);
            // Deliberately NOT undoing the deferral's fetch_done credit
            // the way the pool-side reconcile does: these bytes came in
            // through `fetch_volumes` on the side machinery, so no
            // terminal outcome will ever credit them again and dropping
            // the credit would leave the bar short (review sweep 2,
            // 3 Aug ML2).
            slots[sidx].par2_sniffed.store(false, Ordering::Release);
            // The side fetch re-attempted every article of the file, so
            // the sniff-era counters are stale; the verification feed
            // below is the authority on what is actually good.
            let undeferred = slots[sidx].deferred.swap(0, Ordering::Relaxed);
            slots[sidx].missing.store(0, Ordering::Relaxed);
            sniff
                .deferred_articles
                .fetch_sub(undeferred, Ordering::Relaxed);
            sniff
                .deferred_bytes
                .fetch_sub(undeferred_bytes, Ordering::Relaxed);
            feed_slot_from_disk(verifier, extractor, out_dir, &slots[sidx], sidx, file_size);
        }
    }
}

/// Feed a slot's finished bytes back through the live verifier off disk.
///
/// The first chunk carries the 16k head, so the verifier claims the slot
/// by md5-16k, and every block then gets a full-MD5 disk-provenance
/// check before settle reads the result. Without this the slot has no
/// claimed descriptor at all, so `finish_slot` reports nothing and the
/// file it holds prices as wholly missing however sound its bytes are.
///
/// Shared by the two "this was not recovery data after all" rescues -
/// the deferred SNIFF (issue #14) and the NAME-classified slot (M4-28,
/// [`reclaim_par2_named_payload`]) - because both end in the same place:
/// a file an active set covers whose bytes never went past the verifier.
fn feed_slot_from_disk(
    verifier: &Arc<nzbkit::live::LiveVerifier>,
    extractor: &Arc<nzbkit::extract::Extractor>,
    out_dir: &Path,
    slot: &FileSlot,
    sidx: usize,
    file_size: u64,
) {
    let path = extractor.slot_path(sidx).unwrap_or_else(|| {
        nzbkit::disk::join_out_name(out_dir, &nzbkit::disk::sanitize_out_name(&slot.hint))
    });
    match std::fs::File::open(&path) {
        Ok(mut f) => {
            use std::io::Read;
            let mut off = 0u64;
            let mut buf = vec![0u8; 4 << 20];
            loop {
                match f.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        verifier.on_data_from_disk(sidx, "", file_size, off, &buf[..n]);
                        off += n as u64;
                    }
                    Err(e) => {
                        warn!(target: "par2", "reading {} back failed: {e}", path.display());
                        break;
                    }
                }
            }
        }
        Err(e) => warn!(target: "par2", "{} not readable after fetch: {e}", path.display()),
    }
}

/// Does this slot carry a hole the recovery-record rung must see on
/// disk? Every way an article can end without its bytes in the file
/// counts, not only the two the rung once asked (Gemini 4 sweep EE-15,
/// 10 Nov 2026): a body that failed its yEnc CRC on every server is
/// booked as an ERROR with `missing` and `remaining` both at zero, and an
/// in-stream RAR5 chase holed that way was never materialized, so the
/// embedded record that could heal it found no volume on disk. The same
/// four counters `parity_cannot_cover_nothing` reads.
fn rr_slot_has_hole(slot: &FileSlot) -> bool {
    use std::sync::atomic::Ordering::Relaxed;
    slot.missing.load(Relaxed) > 0
        || slot.remaining.load(Relaxed) > 0
        || slot.errors.load(Relaxed) > 0
        || slot.abandoned.load(Relaxed) > 0
}

/// Would fetching `deferred_vols` be wasted because there is nothing for
/// their parity to repair FROM? `Some((payload, parity))` - the declared
/// payload bytes and the declared bytes of those volumes - when it would.
///
/// Two facts, both read off the run rather than guessed. Not one payload
/// article landed (every one is missing, unresolved, or failed to decode),
/// so a repair would have to rebuild the WHOLE payload out of recovery
/// blocks. And the volumes declare fewer bytes than the payload does, so
/// they cannot hold that many blocks - their packet headers only make the
/// real block capacity smaller than the figure compared here, which is
/// the safe direction: a set big enough to rebuild everything is still
/// fetched.
///
/// Measured live on 12 Oct 2026 against synthetic dead posts (every
/// message-id rewritten to one that never existed), five real providers:
/// after the stall watchdog cut the download, this fetch walked the dead
/// recovery articles at the providers' slow-refusal rate for 244-315 s,
/// and 1,805 s on an 87 GB post at 100 sockets, which was 90% of that
/// leg's wall. The fetch could only ever have ended where it started.
///
/// `None` when any payload article landed (a partial repair is real
/// work), when the payload declares no size (no arithmetic to make), or
/// when there is nothing deferred to skip.
fn parity_cannot_cover_nothing(
    slots: &[Arc<FileSlot>],
    nzb: &Nzb,
    deferred_vols: &[usize],
) -> Option<(u64, u64)> {
    use std::sync::atomic::Ordering::Relaxed;
    if deferred_vols.is_empty() {
        return None;
    }
    let mut payload = 0u64;
    for slot in slots.iter().filter(|s| !s.is_par2() && !s.sample_skipped) {
        let gone = slot.remaining.load(Relaxed)
            + slot.missing.load(Relaxed)
            + slot.errors.load(Relaxed)
            + slot.deferred.load(Relaxed)
            + slot.abandoned.load(Relaxed);
        if slot.total_segments > gone {
            return None;
        }
        payload += slot.posted_bytes;
    }
    let parity: u64 = deferred_vols
        .iter()
        .filter_map(|&f| nzb.files.get(f))
        .map(|f| f.bytes())
        .sum();
    (payload > 0 && parity < payload).then_some((payload, parity))
}

#[cfg(test)]
mod cover_nothing_tests {
    use super::*;

    fn slot(
        par2: bool,
        total: usize,
        missing: usize,
        unresolved: usize,
        bytes: u64,
    ) -> Arc<FileSlot> {
        Arc::new(FileSlot {
            hint: "f".to_string(),
            hint_is_posted_name: true,
            yenc_votes: Default::default(),
            name_choice: Default::default(),
            is_par2_main: par2,
            par2_name_demoted: Default::default(),
            par2_sniffed: Default::default(),
            total_segments: total,
            posted_bytes: bytes,
            remaining: unresolved.into(),
            missing: missing.into(),
            errors: Default::default(),
            deferred: Default::default(),
            abandoned: Default::default(),
            sample_skipped: false,
            capture: std::sync::Mutex::new(None),
        })
    }

    /// EE-15: a CRC-failed article leaves `missing` and `remaining` at zero
    /// and still holes the file, so the recovery-record rung must see it.
    #[test]
    fn a_crc_failed_article_is_a_hole_for_the_recovery_record_rung() {
        let clean = slot(false, 2, 0, 0, 1000);
        assert!(!rr_slot_has_hole(&clean));
        assert!(rr_slot_has_hole(&slot(false, 2, 1, 0, 1000)));
        assert!(rr_slot_has_hole(&slot(false, 2, 0, 1, 1000)));
        let crc = slot(false, 2, 0, 0, 1000);
        crc.errors.store(1, std::sync::atomic::Ordering::Relaxed);
        assert!(rr_slot_has_hole(&crc), "a CRC-failed body is a hole");
        let raced = slot(false, 2, 0, 0, 1000);
        raced
            .abandoned
            .store(1, std::sync::atomic::Ordering::Relaxed);
        assert!(rr_slot_has_hole(&raced), "an abandoned article is a hole");
    }

    /// A payload of two 1,000-byte files and two recovery volumes of the
    /// given sizes, as an NZB.
    fn nzb(vol_bytes: [u64; 2]) -> Nzb {
        let seg =
            |n: u32, b: u64| format!(r#"<segment bytes="{b}" number="{n}">id{n}.{b}@x</segment>"#);
        let file = |subj: &str, b: u64| {
            format!(
                r#"<file poster="p" date="1700000000" subject="{subj}"><groups><group>a.b</group></groups><segments>{}</segments></file>"#,
                seg(1, b)
            )
        };
        let xml = format!(
            r#"<?xml version="1.0"?><nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">{}{}{}{}</nzb>"#,
            file("&quot;a.bin&quot; yEnc (1/1)", 1000),
            file("&quot;b.bin&quot; yEnc (1/1)", 1000),
            file("&quot;a.vol0+1.par2&quot; yEnc (1/1)", vol_bytes[0]),
            file("&quot;a.vol1+2.par2&quot; yEnc (1/1)", vol_bytes[1]),
        );
        Nzb::parse(xml.as_bytes()).expect("fixture parses")
    }

    /// The dead post: nothing landed (some articles refused, the rest cut
    /// off by the stall), and ten percent parity. The fetch is skipped.
    #[test]
    fn a_dead_payload_with_ordinary_parity_skips_the_fetch() {
        let slots = [slot(false, 4, 1, 3, 1000), slot(false, 4, 4, 0, 1000)];
        assert_eq!(
            parity_cannot_cover_nothing(&slots, &nzb([100, 100]), &[2, 3]),
            Some((2000, 200))
        );
    }

    /// One payload article landed: a repair has something to work from,
    /// so the fetch is real work and goes ahead whatever the sizes say.
    #[test]
    fn one_landed_article_keeps_the_fetch() {
        let slots = [slot(false, 4, 1, 2, 1000), slot(false, 4, 4, 0, 1000)];
        assert_eq!(
            parity_cannot_cover_nothing(&slots, &nzb([100, 100]), &[2, 3]),
            None
        );
    }

    /// Parity at least as large as the payload could in principle rebuild
    /// it from nothing, so it is fetched.
    #[test]
    fn parity_big_enough_to_rebuild_everything_is_still_fetched() {
        let slots = [slot(false, 4, 4, 0, 1000), slot(false, 4, 4, 0, 1000)];
        assert_eq!(
            parity_cannot_cover_nothing(&slots, &nzb([1000, 1000]), &[2, 3]),
            None
        );
    }

    /// Recovery slots never count as payload, and a payload with no
    /// declared size gives no arithmetic to make.
    #[test]
    fn recovery_slots_and_sizeless_payloads_decide_nothing() {
        let landed_par2 = [slot(false, 4, 4, 0, 1000), slot(true, 4, 0, 0, 50)];
        assert_eq!(
            parity_cannot_cover_nothing(&landed_par2, &nzb([100, 100]), &[2, 3]),
            Some((1000, 200))
        );
        let sizeless = [slot(false, 4, 4, 0, 0)];
        assert_eq!(
            parity_cannot_cover_nothing(&sizeless, &nzb([100, 100]), &[2, 3]),
            None
        );
        assert_eq!(
            parity_cannot_cover_nothing(&landed_par2, &nzb([100, 100]), &[]),
            None
        );
    }
}

#[cfg(test)]
mod verdict_tests {
    use super::disk_fallback_verdict;

    /// The ordinary green pass: every set verified, nothing left short.
    /// It RAISES a job that came in red, which is the whole point of the
    /// fallback.
    #[test]
    fn a_clean_pass_greens_the_job_it_was_called_for() {
        assert!(disk_fallback_verdict(false, false, true, true));
        assert!(disk_fallback_verdict(true, false, true, true));
    }

    /// Read-only sweep finding 1, first half. A repair that succeeded
    /// and left a file outside the set still short must not report the
    /// job green - and this is the arm that only ever WARNED, so it is
    /// pinned from the side that was broken: entering GREEN, which is
    /// what issue #14's `deferred_recovery` arm does.
    #[test]
    fn a_leftover_hole_fails_a_job_that_entered_green() {
        assert!(!disk_fallback_verdict(true, false, true, false));
        assert!(!disk_fallback_verdict(false, false, true, false));
    }

    /// Finding 1, second half. A set that RAN and said it cannot heal
    /// its own files fails the job however it came in. Before issue #14
    /// the same post activated its set and went down the SET path, where
    /// an Unrepairable set fails; a bandwidth optimisation must not turn
    /// a Failed job into a Completed one.
    #[test]
    fn a_set_that_reported_it_cannot_repair_fails_a_green_job() {
        assert!(!disk_fallback_verdict(true, true, false, true));
        assert!(!disk_fallback_verdict(true, true, false, false));
    }

    /// The hold-out, and it is the reason `any_set_failed` exists at all
    /// rather than the pass reading `!every_set_ok`. NO set qualified -
    /// nothing on disk for one to repair - which on the set-less path is
    /// the ordinary state of a healthy post whose volumes were consumed
    /// by in-stream extraction. The verdict is whatever the caller
    /// already knew, never a new failure.
    #[test]
    fn no_set_qualifying_is_not_a_verdict_either_way() {
        assert!(disk_fallback_verdict(true, false, false, true));
        assert!(!disk_fallback_verdict(false, false, false, true));
    }
}

/// THE WIRE, pinned by reading the source (16 Sep 2026, claim
/// `repair-control-two-censused-sites-16sep`).
///
/// Source-scanning because the alternative is not available here.
/// [`disk_par2_fallback`] is private, async, eleven arguments wide, and
/// reached only through [`settle_without_set`] with a live extractor,
/// a slot table and a server list behind it - so there is no unit seam
/// that drives this arm to an actual solve, and every existing rig in
/// this crate stops at a gate before one. What a behavioural test CAN
/// reach is the door itself, and that is pinned where it lives
/// (`nzbkit_base::par2repair::unit_tests::control_tests::
/// the_present_or_renamed_sets_door_asks_for_a_control_once_per_set`
/// and `a_cancelled_no_set_walk_stops_on_its_set_and_is_not_a_run_of_
/// broken_ones`, which drive the real engine over a real damaged set).
///
/// What is left is the half those cannot see: that THIS arm reaches
/// that door, with the job's own handle. Both halves matter separately
/// and each fails silently on its own - reverting to the uncontrolled
/// entry compiles and repairs exactly as well, and a
/// `RepairControl::default()` supplier satisfies the signature while
/// honouring nothing. The house precedent for this shape is
/// `latesets::shape_tests`, and the reason is the same: a second,
/// silent, uncontrolled call is invisible to every byte comparison a
/// fixture could make.
#[cfg(test)]
mod control_wire_tests {
    const NOSET: &str = include_str!("noset.rs");

    /// The arm reaches the CONTROLLED door and no longer names the
    /// uncontrolled one.
    #[test]
    fn the_no_set_arm_repairs_through_the_controlled_door() {
        assert!(
            NOSET.contains("repair_present_or_renamed_sets_controlled(&per_set)"),
            "the no-set arm must call the controlled door with a per-set supplier - the \
             uncontrolled entry compiles, repairs identically and reports nothing, which \
             is the state this arm was in until 16 Sep 2026"
        );
        // The uncontrolled name must not survive as a CALL. Two things
        // force the needle to be assembled at runtime rather than
        // written out: the name appears in the prose of this file (and
        // in this very test's own message), and a literal spelling of
        // it here would be a hit on itself - which is the trap the
        // first cut of this test fell into. Same device, and the same
        // reason, as the lock-gate note in `par2repair::unit_tests::
        // control_tests`.
        let uncontrolled = format!("PacketCatalog::repair_present{}", "_or_renamed_sets)");
        assert!(
            !NOSET.contains(&uncontrolled),
            "the method-reference form of the uncontrolled door is back - that is the \
             exact spelling this arm used, and it hands the engine a default control"
        );
    }

    /// The supplier is built from the JOB'S OWN handle, and it opens
    /// the per-set window. A supplier returning a default control is
    /// the uncontrolled call exactly, branch for branch, so this is
    /// not a restatement of the test above.
    #[test]
    fn the_supplier_is_built_from_the_jobs_own_side_cancel() {
        assert!(
            NOSET.contains("c.repair_control()"),
            "the control must come off the job's `SideCancel` - that handle is the one \
             wire between the delete path and the fold"
        );
        assert!(
            NOSET.contains("c.repair_progress().restart()"),
            "each SET must put the bar back: this arm walks every qualifying set in the \
             directory, and a monotone bar left running reads 100% for every set after \
             the first"
        );
        assert!(
            NOSET.contains("c.repair_progress().enter()"),
            "the directory's reporting window must be opened, or the row goes on naming \
             a phase after the pass returns"
        );
    }

    /// A cancelled set is matched as a CANCEL. Without the arm it falls
    /// into the error arm below it, which warns that a set nobody could
    /// read was found - over a job the user simply deleted - and sets
    /// the flag that FAILS an otherwise-finished job.
    /// 19 Nov 2026 sweep N-ENG-05: the set-less recovery-record rung runs
    /// under the heavy-CPU permit, off the scheduler core, and under the
    /// job's cancel - the with-set twin's issue 115 shape. Pinned in
    /// source because the defect was the rung's CALL, not its body: the
    /// cancel-free wrapper on a runtime worker with no permit.
    #[test]
    fn the_setless_rr_rung_is_permitted_off_worker_and_cancellable() {
        // Production source only, so this test's own text cannot match.
        let prod = &NOSET[..NOSET.find("#[cfg(test)]").expect("test modules")];
        let call = prod
            .find("try_rar_rr_repair_hinted_why(out_dir, password, None, cancel)")
            .expect("the set-less rung must hand the job's cancel to the repair");
        let before = &prod[..call];
        let permit = before.rfind("HeavyCpu::acquire().await").expect("permit");
        let off = before.rfind("off_worker(").expect("off_worker");
        assert!(
            permit < off,
            "the permit is taken before off_worker, never inside it"
        );
        assert!(
            call - permit < 400,
            "the permit is the rung's own, not an unrelated one further up"
        );
        let bare = ["try_rar_rr_repair_why", "(out_dir, password)"].concat();
        assert!(!prod.contains(&bare), "the cancel-free wrapper is back");
    }

    #[test]
    fn a_cancelled_set_is_not_reported_as_a_broken_one() {
        assert!(
            NOSET.contains("Err(nzbkit::par2repair::RepairError::Cancelled) => {"),
            "the cancel arm is gone: a user's Cancel would be logged as a repair error"
        );
    }
}

/// Read-only sweep A2's set-less twin: what the RAR recovery-record rung's
/// `Ok` leaves for [`rr_unspoken_holes`] to fail on.
#[cfg(test)]
mod rr_hole_tests {
    use super::*;

    fn slot(hint: &str, par2: bool, missing: usize) -> Arc<FileSlot> {
        Arc::new(FileSlot {
            hint: hint.to_string(),
            hint_is_posted_name: true,
            yenc_votes: Default::default(),
            name_choice: Default::default(),
            is_par2_main: par2,
            par2_name_demoted: Default::default(),
            par2_sniffed: Default::default(),
            total_segments: 4,
            posted_bytes: 0,
            remaining: Default::default(),
            missing: missing.into(),
            errors: Default::default(),
            deferred: Default::default(),
            abandoned: Default::default(),
            sample_skipped: false,
            capture: std::sync::Mutex::new(None),
        })
    }

    fn scratch(tag: &str) -> crate::testscratch::ScratchDir {
        let d = std::env::temp_dir().join(format!("nzbfast-rrhole-{tag}-{}", std::process::id()));
        crate::testscratch::ScratchDir::attach(&d)
    }

    fn vols(v: &[&str]) -> std::collections::HashSet<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    /// The defect: a RAR set the rung extracted, beside a plain file that
    /// lost an article. Before A2 the arm's only test after the rung was
    /// a list nothing had filled on this path, and the job went green
    /// with the hole in the plain file.
    #[test]
    fn a_short_plain_file_beside_the_rar_set_is_still_a_hole() {
        let d = scratch("plain");
        std::fs::write(d.join("movie.rar"), b"Rar!").unwrap();
        std::fs::write(d.join("extras.mkv"), b"holed").unwrap();
        let slots = [slot("movie.rar", false, 1), slot("extras.mkv", false, 1)];
        let paths = [d.join("movie.rar"), d.join("extras.mkv")];
        let got = rr_unspoken_holes(
            &d,
            &slots,
            &vols(&["movie.rar"]),
            &[],
            |_| false,
            |i| Some(paths[i].clone()),
            |_| None,
        );
        assert_eq!(got, vec!["extras.mkv".to_string()]);
    }

    /// The guards against a false RED: a name a disk-side set verified, a
    /// recovery slot and spared furniture are none of them a hole the
    /// rung left behind - and a volume the rung walked is its own to
    /// vouch for, short or not.
    #[test]
    fn proved_recovery_and_spared_slots_are_not_holes() {
        let d = scratch("guards");
        for n in ["movie.rar", "extras.mkv", "set.par2", "movie.nfo"] {
            std::fs::write(d.join(n), b"x").unwrap();
        }
        let slots = [
            slot("movie.rar", false, 1),
            slot("extras.mkv", false, 1),
            slot("set.par2", true, 1),
            slot("movie.nfo", false, 1),
        ];
        let names = ["movie.rar", "extras.mkv", "set.par2", "movie.nfo"];
        let got = rr_unspoken_holes(
            &d,
            &slots,
            &vols(&["movie.rar"]),
            &["extras.mkv".to_string()],
            |_| false,
            |i| Some(d.join(names[i])),
            |_| None,
        );
        assert!(got.is_empty(), "{got:?}");
    }

    /// 19 Nov 2026 sweep N-ENG-01: a short slot whose bytes went
    /// in-stream (a stored RAR with no record, a mapped ZIP, a `.001`
    /// split) has no file for a name to vouch for and was walked by no
    /// rung, so the companion set's `Ok` cannot speak for it. It used to
    /// be exempted outright and the job completed with a zero-filled
    /// payload. Even a stray file at its subject's name, or a covered
    /// name equal to it, must not excuse it. Spared furniture still is,
    /// asked of the latched name: a `02.nfo` subject latched as
    /// `bonus.zip` is payload.
    #[test]
    fn a_short_in_stream_slot_is_a_hole_whatever_the_names_say() {
        let d = scratch("instream");
        std::fs::write(d.join("extras.rar"), b"Rar!").unwrap();
        std::fs::write(d.join("movie.part01.rar"), b"Rar!").unwrap();
        let slots = [
            slot("extras.rar", false, 0),
            slot("movie.part01.rar", false, 1),
            slot("02.nfo", false, 1),
            slot("03.nfo", false, 1),
        ];
        let got = rr_unspoken_holes(
            &d,
            &slots,
            &vols(&["extras.rar", "movie.part01.rar"]),
            &["movie.part01.rar".to_string()],
            |i| i >= 1,
            |_| None,
            |i| match i {
                2 => Some("bonus.zip".to_string()),
                3 => Some("03.nfo".to_string()),
                _ => None,
            },
        );
        assert_eq!(
            got,
            vec!["movie.part01.rar".to_string(), "02.nfo".to_string()],
            "both payload in-stream holes fail; the genuine .nfo is spared"
        );
    }
}
