//! `Daemon`'s retry paths - every way a job is sent round again (TODO 106
//! code motion out of daemon.rs).
//!
//! Three ladders that only ever get read together: the M32 auto-retry
//! cooldown that re-queues a Failed history job on its own, the manual
//! `retry` a client asks for, and the move-retry ladder underneath them
//! (`settle_move_attempt` records an attempt and prices the next one,
//! `redrive_move` and `retry_move_now` fire it).
//!
//! A second `impl Daemon` in a child module of `daemon`, on the
//! daemon_index shape, so `Daemon`'s private fields and daemon.rs's
//! private types stay in scope exactly as they were inline. `pub(super)`
//! became `pub(crate)` for exactly that reason: `super` is
//! `daemon` here, and every call site is one level up.

use super::*;

impl Daemon {
    /// M32: re-queue any Failed history job whose auto-retry cooldown has
    /// elapsed. Called from the scheduler loop; one lock + linear scan.
    pub fn run_due_auto_retries(self: &Arc<Self>) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let due: Vec<(String, String)> = self
            .history
            .lock_ok()
            .iter()
            .filter_map(|j| {
                let g = j.lock_ok();
                // `alt_to_name` is the belt: item 14 stamps it on a row
                // something has replaced, and a replaced record must not
                // come back through the queue and download the same
                // release beside its replacement. The doors that stamp it
                // disarm the row themselves; this is what keeps a future
                // one from having to remember.
                (g.state == JobState::Failed
                    && g.alt_to_name.is_empty()
                    && g.auto_retry_at.is_some_and(|t| t <= now))
                .then(|| (g.nzo_id.clone(), g.name.clone()))
            })
            .collect();
        for (id, name) in due {
            if self.retry(&id) {
                info!(
                    target: "retry",
                    "{id}: automatic retry (cooldown elapsed - refetching only what's missing)"
                );
                // The row the user was shown as FAILED has just left
                // History and joined the queue. Announce the move: without
                // it the record appears to have been lost and a download
                // nobody asked for appears to have started.
                //
                // §129 1b(b): on the sequence-cursored lifecycle ring,
                // where it replaces a bounded `auto_retried` array on the
                // queue payload that the dashboard diffed against a
                // seen-set of its own. Emitted AFTER `retry` has moved
                // the record, so anything acting on the event finds the
                // job in the queue and not in history.
                self.life_emit("job.retried", json!({"nzo_id": id, "name": name}));
            }
        }
        // The other half of the cooldown: a COMPLETED job whose move to
        // the completed folder failed retries the MOVE, never the
        // download. Separate arm on purpose - `retry` above would pull
        // the record out of history and re-fetch a payload that is
        // already whole on disk.
        let due_moves: Vec<String> = self
            .history
            .lock_ok()
            .iter()
            .filter_map(|j| {
                let g = j.lock_ok();
                (g.state == JobState::Completed
                    && !g.move_failed.is_empty()
                    && g.auto_retry_at.is_some_and(|t| t <= now))
                .then(|| g.nzo_id.clone())
            })
            .collect();
        for id in due_moves {
            self.redrive_move(&id);
        }
    }

    /// Record what one move attempt did to the job and arm - or refuse
    /// to arm - the next automatic try. Call with the job lock held,
    /// once `move_failed` carries the attempt's outcome.
    ///
    /// The one place the ladder lives. Both movers (the finalize-side
    /// worker and the scheduler's redrive) used to carry their own copy
    /// of "re-arm the flat cooldown", which is how the retry stayed
    /// unbounded in two places at once: nothing counted the attempts,
    /// so nothing could grow the delay or ever stop. An unreachable
    /// destination is not a transient the way a missing article is -
    /// an unmounted destination volume logged 45 identical EACCES
    /// failures over 15 hours on 8 Aug 2026, and the 45th was as
    /// uninformative as the first.
    ///
    /// Giving up is not giving up on the payload: every byte is whole
    /// at `out_dir`, the row stays amber, the drawer still names the
    /// destination and the error, and `Try the move now` restarts the
    /// ladder the moment the user has fixed what was wrong.
    pub fn settle_move_attempt(&self, j: &mut Job) {
        if j.move_failed.is_empty() {
            j.move_attempts = 0;
            // Only ever disarm OUR reason: a stamp left by anything
            // else is not this function's to clear.
            if j.auto_retry_why.as_deref() == Some("move") {
                j.auto_retry_at = None;
                j.auto_retry_why = None;
            }
            return;
        }
        j.move_attempts = j.move_attempts.saturating_add(1);
        let base = self.auto_retry_secs.load(Ordering::Relaxed);
        // Zero is the user turning automatic retries off outright, and
        // it is not a give-up worth logging - they asked for this.
        if base == 0 {
            return;
        }
        if j.move_attempts >= MOVE_RETRY_GIVE_UP {
            // Disarm rather than merely declining to re-arm. The
            // redrive clears the stamp before it tries, so this is
            // usually already None - but the finalize-side mover does
            // not, and a stamp left behind here is the scheduler's cue
            // to run the whole ladder again, which is the unbounded
            // loop this function exists to end.
            j.auto_retry_at = None;
            j.auto_retry_why = None;
            warn!(
                target: "move",
                "{}: giving up on the move after {} failed attempts - {}. \
                 The download is safe at {}; \"Try the move now\" in its \
                 history drawer starts a fresh ladder.",
                j.nzo_id,
                j.move_attempts,
                j.move_failed,
                j.out_dir.display()
            );
            return;
        }
        let secs = move_retry_delay(base, j.move_attempts);
        j.auto_retry_at = Some(super::daemon_park::retry_deadline(unix_now() as u64, secs));
        j.auto_retry_why = Some("move".to_string());
    }

    /// Re-attempt the move-completed relocation for a parked Completed
    /// job whose first attempt failed (Job::move_failed). Files only -
    /// the download is done and stays done. Returns false when the job
    /// is missing, unfenced state forbids it, or no failure is recorded.
    ///
    /// The observed failure mode this exists for is transient: macOS
    /// denied a network volume to the daemon for a moment and allowed
    /// it minutes later (7 Aug 2026), so "try again on the M32
    /// cooldown" converts hours of silently-stranded payloads into one
    /// delayed move. On another failure the cooldown re-arms - each
    /// attempt is one create_dir plus one copy that stops at the first
    /// error, so a persistently absent NAS costs a probe per cycle, not
    /// a re-download.
    pub fn redrive_move(self: &Arc<Self>, nzo_id: &str) -> bool {
        let Some(job) = self.history_job(nzo_id) else {
            return false;
        };
        // Same fence pair the recategorize path takes, for the same
        // reasons: `moving` keeps deletes/retries off the payload while
        // files are in flight, and `finalizing` means the tail already
        // owns the directory. The fence is dropped by the guard inside
        // the blocking task, so it holds exactly as long as files can
        // be moving; the early-out paths below release it by hand.
        if !self.mover.moving.lock_ok().insert(nzo_id.to_string()) {
            return false;
        }
        struct MoveClaim(Arc<Daemon>, String);
        impl Drop for MoveClaim {
            fn drop(&mut self) {
                self.0.mover.moving.lock_ok().remove(&self.1);
            }
        }
        let claim = MoveClaim(self.clone(), nzo_id.to_string());
        // Still in history, asked AFTER the marker and under the history
        // lock - the lookup above was before it, and a retry or delete
        // that sampled `moving` in between found nothing, took the record
        // out and re-queued it. Retry stamps `Queued` only after an
        // unlocked stretch (its directory claim), so the state test below
        // can still read `Completed` for a record that has already left.
        // `Daemon::mover_process` carries the whole argument (9 Nov 2026
        // sweep).
        if !self.history.lock_ok().iter().any(|x| Arc::ptr_eq(x, &job)) {
            return false; // claim drops here, releasing the fence
        }
        let (out_dir, cat) = {
            let mut g = job.lock_ok();
            if g.state != JobState::Completed || g.finalizing || g.move_failed.is_empty() {
                return false; // claim drops here, releasing the fence
            }
            // Disarm before the attempt so a success does not leave a
            // stale cooldown ticking; a failure re-arms below.
            g.auto_retry_at = None;
            g.auto_retry_why = None;
            (g.out_dir.clone(), g.category.clone())
        };
        let d = self.clone();
        let job2 = job.clone();
        let id2 = nzo_id.to_string();
        // The copy is bulk I/O - blocking pool, with the fence riding
        // along in `claim` so it cannot be released before the move
        // settles.
        tokio::task::spawn_blocking(move || {
            let _claim = claim;
            info!(target: "move", "{id2}: retrying the move to the completed folder");
            // B087: a sibling's move may already have carried this filed
            // job's episode along with the shared season folder.
            let (moved, split, failed) = match d.carried_by_a_sibling(&job2, &out_dir, &cat) {
                Some(dest) => (Some(dest), None, None),
                None => d.relocate_completed(&out_dir, &cat, None),
            };
            let mut j = job2.lock_ok();
            j.move_failed = failed.unwrap_or_default();
            j.move_split = match &split {
                Some(src) => src.to_string_lossy().to_string(),
                None => String::new(),
            };
            if let Some(dest) = &moved {
                j.filed = j.tv_sort && is_season_dir(dest);
                j.out_dir = dest.clone();
            }
            // Arms the NEXT rung, or stops the ladder. The disarm above
            // ran before the attempt, so this is the only thing that
            // can leave a stamp behind.
            d.settle_move_attempt(&mut j);
            drop(j);
            // The mover's hazard exactly (see `mover_process`), plus
            // the ladder's own stamps: without them a restart retries a
            // move that already landed.
            d.history_publish_move(&job2, &out_dir, moved.as_deref());
            d.save_queue();
        });
        true
    }

    /// The drawer button's redrive: forget the failed-attempt count
    /// first, then try.
    ///
    /// A user pressing "Try the move now" has almost always just fixed
    /// the thing that was wrong - mounted the volume, granted the
    /// share, freed the disk - so the ladder starts again from its
    /// first rung, and a job the daemon had given up on becomes
    /// automatic again. Without the reset, one manual press on a job at
    /// the give-up count would try exactly once and go quiet forever.
    pub fn retry_move_now(self: &Arc<Self>, nzo_id: &str) -> bool {
        if let Some(job) = self.history_job(nzo_id) {
            job.lock_ok().move_attempts = 0;
        }
        self.redrive_move(nzo_id)
    }

    /// Re-queue a history record to run again. A COMPLETED record is
    /// refused: retry is what SAB's `mode=retry` and the dashboard's
    /// Retry mean, and both mean "run the failed job again". A finished
    /// job's payload is whole on disk in the folder the retry would aim
    /// the re-download at, and with the record out of history the
    /// record-only claim reads that folder as Free - so accepting it
    /// spent a full re-fetch writing over a verified result, flipped an
    /// *arr's completed id back to queued, and if the re-run failed left
    /// a Failed row naming the good payload for `failed_delete_files` to
    /// remove (20 Nov 2026 sweep, daemon-state-2). [`Self::redownload`]
    /// is the deliberate "download it again" door, and places a
    /// completed record fresh instead of in place.
    pub fn retry(&self, nzo_id: &str) -> bool {
        self.retry_checked(nzo_id).is_ok()
    }

    /// [`Self::retry`], saying why on a refusal, for a caller that has
    /// somewhere to put the reason.
    pub fn retry_checked(&self, nzo_id: &str) -> Result<(), &'static str> {
        self.retry_inner(nzo_id, false)
    }

    /// Download a history record again, a COMPLETED one included - the
    /// NZBGet `HistoryRedownload` meaning. A completed record is never
    /// re-run in place: it takes the fresh-placement branch below, the
    /// claim a re-add asks for, so the re-download goes to a directory of
    /// its own. The previous result is left in place, untouched, and NO
    /// replace is recorded: the record leaves history before the claim is
    /// asked, so its old folder is named by nobody and reads as Occupied
    /// (files no record owns), never Payload, and `choose_out_dir` climbs
    /// to `.2` with `replaces = None`. Taking the old folder over after
    /// verify would mean naming it in `replaces` by hand; that was
    /// deliberately not done, because a mover-relocated record's `out_dir`
    /// is the library folder, which a re-download must never delete.
    pub fn redownload(&self, nzo_id: &str) -> bool {
        self.retry_inner(nzo_id, true).is_ok()
    }

    fn retry_inner(&self, nzo_id: &str, completed_ok: bool) -> Result<(), &'static str> {
        // Same transaction as `enqueue`: this picks an output directory
        // by the same claim rule and republishes the job into the queue,
        // so it must not interleave with an add (or another retry)
        // making the same decision about the same folder.
        let publish = self.add_lock.lock_ok();
        // `hist_owed` BEFORE `history`, the order `queue_rows` takes them
        // in, and held to the removal below - see the carry there.
        let mut owed = self.hist_owed.lock_ok();
        let mut h = self.history.lock_ok();
        // A recategorize is moving this job's payload right now. Taking
        // it out of history and re-queueing it would start writers at
        // the path the move is emptying, and the move would then point
        // the record at the destination while the download continued at
        // the source. The auto-retry timer fires from the scheduler, so
        // this is not a race the user has to lose deliberately.
        //
        // UNDER the history lock, which is the half that makes it work
        // (review H7). `history_change_cat` raises its `moving` marker and
        // THEN re-verifies the record is still in history; a check taken
        // outside this lock could pass just before the marker went up
        // while the move still proceeded. Both REST and JSON-RPC history
        // delete already sample it here; retry read it one lock too
        // early, so a recategorize could re-verify the record present,
        // block on `add_lock`, and then move the payload of a job this
        // call had already pulled out of history and re-queued - leaving
        // a full payload at the destination named by no record, while
        // the re-queued job downloaded the release again into the
        // directory the move was emptying.
        if self.mover.moving.lock_ok().contains(nzo_id) {
            info!(target: "retry", "{nzo_id}: refused - its files are being moved right now");
            return Err("its files are being moved right now");
        }
        let Some(pos) = h.iter().position(|j| j.lock_ok().nzo_id == nzo_id) else {
            return Err("no such job in history");
        };
        // A password unlock is finalizing this record right now - it is
        // extracting/renaming/moving under `out_dir` and will write the
        // committed state back when it settles. Removing and re-queueing
        // the record here would reassign that directory under the
        // running task (review sweep 3 Aug H1). Checked under the history
        // lock: set_password raises the flag and then re-verifies the
        // record is still present under this same lock, so whichever
        // committed second sees the other.
        if h[pos].lock_ok().finalizing {
            info!(target: "retry", "{nzo_id}: refused - an unlock is finalizing it right now");
            return Err("an unlock is finalizing it right now");
        }
        // Under the same hold, so the record stays exactly where it is.
        let was_completed = h[pos].lock_ok().state == JobState::Completed;
        if was_completed && !completed_ok {
            info!(target: "retry", "{nzo_id}: refused - it completed; retry re-runs failed jobs");
            return Err("this job completed - retry re-runs failed jobs only");
        }
        // Q2's other direction: from this removal until `commit_to_queue`'s
        // save lands, the record's only durable copy is its history.jsonl
        // row - and a concurrent "Save queue" compaction snapshots
        // `self.history`, which no longer holds it. Register the id so the
        // compaction carries the disk row, exactly as park does around its
        // prewrite window. Guard drops on every exit below.
        let _inflight = self.hist_inflight_begin(nzo_id);
        // ...and a record history REFUSED has no disk row for that guard
        // to carry: its only durable copy is the queue store's terminal
        // row, which `queue_rows` stopped publishing - and dropped from
        // `hist_owed` for good - the moment the record was in neither
        // list. So an owed entry is marked in transit under the same
        // `hist_owed` hold as the removal (`Owed::in_transit`; 13 Oct
        // 2026 sweep, F2), and `hist_carry_landed` ends it once the
        // queue holds the record. What `hist_carry_across` does for park
        // and library play, spelled out because this hold has to span
        // the checks above.
        if let Some(o) = owed.get_mut(nzo_id)
            && Arc::ptr_eq(&o.job, &h[pos])
        {
            o.in_transit = true;
        }
        let job = h.remove(pos);
        drop(h);
        drop(owed);
        #[cfg(any(test, feature = "test-support"))]
        super::storecut::retry_gap(self);
        // A TV-filed job's out_dir is the SHARED `Show/Season NN` library
        // folder. Re-queueing it as-is would point the whole re-download
        // (journal, volume writers, and every later "delete this job's
        // files") at a directory that belongs to the season, not the job.
        // Give it a fresh private directory instead.
        //
        // So does a job whose old folder someone else has taken since it
        // failed: a Failed record reads as Free, so a re-add of the same
        // name is handed exactly that directory, and re-queueing this one
        // as-is would put two live jobs in it - or, once the re-add has
        // finished, aim this download straight at its verified payload,
        // which is the collision `DirClaim::Payload` exists to prevent.
        // Checked AFTER the history removal above, so an ordinary failed
        // retry still finds its own folder unclaimed and reuses it in
        // place: re-adds must not climb .2/.3/.4.
        let (filed, category, name, cur) = {
            let j = job.lock_ok();
            (
                j.filed,
                j.category.clone(),
                j.name.clone(),
                j.out_dir.clone(),
            )
        };
        // With NO job lock held: dir_claim locks every job in the queue
        // and history.
        let taken = matches!(self.dir_claim(&cur), DirClaim::Active | DirClaim::Payload);
        // A job's out_dir is the absolute path baked in from the
        // download-folder setting IN FORCE WHEN IT WAS ADDED. If that
        // setting has since changed - the user picked a new download folder,
        // or a settings.json was carried between two machines where the old
        // path (a since-unplugged drive, a differently mounted volume) does
        // not even exist - the captured path no longer sits under the
        // current root. Re-running the job as-is would keep writing to, or
        // fail EACCES/ENOENT against, a folder the user has deliberately
        // moved away from (field repro 9 Aug: out_dir was changed to a
        // mounted path, yet retry still targeted the old /Volumes/... one).
        // Re-derive it from the CURRENT root + this job's category, exactly
        // as a fresh add resolves it. A path still under the current root is
        // left untouched, so an ordinary failed retry keeps its own folder,
        // its journal and its progress. (Every refile below resolves the
        // category through `cat_dir`, so a cat_meta `dir` rename lands where
        // a fresh add of that category would. It used to re-derive
        // `<root>/<category>` and file the job outside the folder the user
        // configured; Gemini 14 Oct 2026 sweep, H3.)
        // TODO 317: a write-through job's out_dir is DELIBERATELY
        // outside the download root - it is under its category's
        // destination - so the root test alone calls every one of them
        // stale and refiles it back into the download folder, throwing
        // away its journal and its progress on an ordinary retry. A
        // path under the destination this category currently resolves
        // to is not stale. Asked of `move_dest_root` rather than of the
        // write-through setting, so turning the setting off does not
        // strand a job that is already down there: what makes the path
        // valid is that a destination for the category still exists.
        let wt_root = self.write_through_root(&category);
        let stale = !cur.starts_with(crate::naming::out_dir(self))
            && !self
                .move_dest_root(&category)
                .is_some_and(|(root, _)| cur.starts_with(&root));
        // A completed record reaching here came through `redownload`:
        // its own folder holds the verified result, so it is placed
        // fresh, never re-run in place over it.
        if filed || taken || stale || was_completed {
            // The claim a FRESH placement asks for, and this is one: the
            // record left history above and every candidate below is a
            // directory it is moving TO, never the one it is leaving. A
            // folder holding files that no record names (a result whose
            // history row was cleared without its files) read as Free
            // under the record-only claim, and the re-download then
            // wrote straight into it. The in-place reuse that
            // `dir_claim_for_add`'s doc warns about is the OTHER branch,
            // which never reaches this call. Gemini 14 Oct 2026 sweep, H3.
            let claim = |p: &std::path::Path| self.dir_claim_for_add(p);
            // The destination root already IS this category's folder
            // under write-through; otherwise it is `cat_dir`, the folder
            // a fresh add of this category is placed under. The stem is
            // spelled as `refile_out_dir` and `Daemon::enqueue` spell it -
            // that function's note about the sites having to agree
            // applies to both arms.
            let root = wt_root.clone().unwrap_or_else(|| self.cat_dir(&category));
            let stem = nzbkit::disk::sanitize_filename_capped(name.trim_end_matches(".nzb"));
            let (dir, replaces) = crate::job::choose_out_dir(&root.join(&stem), &stem, &claim);
            let mut j = job.lock_ok();
            info!(
                target: "retry",
                "{}: {} {} - re-downloading into {} instead",
                j.nzo_id,
                if filed {
                    "was filed into"
                } else if taken {
                    "another job now owns"
                } else if was_completed {
                    "completed into"
                } else {
                    "targeted a download folder that is no longer configured:"
                },
                j.out_dir.display(),
                dir.display()
            );
            j.out_dir = dir;
            j.replaces = replaces;
            // TODO 317: the refile just decided which root this job
            // downloads under, so the record that says whether it owes
            // a move at completion has to follow it. A job refiled OUT
            // of a destination (write-through since turned off) now
            // owes the mover a visit; one refiled INTO one does not.
            j.write_through = wt_root.is_some();
            j.filed = false;
            // The journal that backed those bytes is in the OLD folder,
            // so nothing is on disk at the new one: this retry really
            // does start from zero, and the queue row must say so rather
            // than inherit a percentage from a directory it has just
            // been moved out of. (An ordinary failed retry keeps its
            // folder, its journal and its figure.)
            j.downloaded_bytes = 0;
            // The two travel together: the job is no longer in the season
            // folder, so the suffix its old files carried there is not an
            // answer about anything this record now owns.
            j.filed_suffix = None;
        }
        let had_del_on_drop;
        {
            let mut j = job.lock_ok();
            j.state = JobState::Queued;
            // A retry is an instruction to RUN the job, so it cannot
            // arrive back in the queue holding a pause `pick_job` will
            // skip it for (review sweep 2, 3 Aug M4). The flag reaches
            // here from a pause taken while the job was in its
            // post-network tail, which the tail correctly ignored and
            // then left set; the shared transition now refuses to set
            // it there at all, and this is the belt to that brace - a
            // failed record's pause flag describes nothing either way.
            j.paused = false;
            // TODO 358 item 1: read before `clear_failure` takes the
            // code - see where `health` is cleared below.
            let gave_up = j.fail_code == Some(FailKind::Gone)
                && j.health
                    .as_ref()
                    .is_some_and(crate::health::PostHealth::no_server_can_supply);
            j.clear_failure();
            // §207: the verdict goes with the run it explained. `stamp`
            // only overwrites on Some, so a re-run too short (or too
            // unclassifiable) to earn one would otherwise keep the first
            // attempt's verdict on its record (bug sweep 22 Aug 2026).
            // Also drops fail_detail, the finished stamps and
            // postproc_secs - a retry parked by preflight or give-up
            // never reaches the tail that rewrites the last one.
            j.clear_attempt_verdicts();
            // The locked verdict goes with the run too (18 Nov 2026
            // sweep B093). Left set, a re-run that fails for an
            // unrelated reason - missing articles, a removed folder -
            // never reaches the finalize write-back that clears it, so
            // the new Failed row still reads as locked: the password
            // control instead of Retry, kept out of "clear failed",
            // its files kept on delete. The same leak the demote arm
            // had (see `locked_failure_probe`). If the archive is
            // still locked, finalize raises the flag again; the
            // password the user supplied stays in `password`.
            j.password_required = false;
            // A retry is a new run, so its manifest's "when this job
            // began" is its own first pick (B125).
            j.run_began_unix = None;
            // M5: a row an NZBGet delete verb filed here carries the
            // delete's mark, and the queued-prefetch shape keeps its
            // tombstone too (the sidecar tail may still land an Ok).
            // A retry is an instruction to RUN the job: left set, the
            // mark would refile the next park as "deleted", and the
            // tombstone would make pick_job skip the row forever.
            j.delete_status.clear();
            j.tombstone = false;
            // One field further again, for the NZBGet pair: a row an
            // *arr hid with `HistoryDelete` is re-queued by
            // `HistoryRedownload` off the very same facade, and a
            // re-queued job the user asked to RUN must not park back
            // into a history the display still refuses to show. See
            // `Job::hidden`.
            j.hidden = false;
            // Same reasoning one field further: a retry is an
            // instruction to RUN the job and KEEP what it produces. The
            // delete that filed this row set `del_on_drop` on the same
            // Arc, and for the `finalizing` shape the HANDLER files the
            // row while the tail is still on its way to park - so the
            // record can reach here with the flag still set, and the
            // first park after a successful re-run would delete the
            // payload it just produced (review sweep 14 Aug H1). park
            // now spends the flag as it reads it; this is the belt to
            // that brace and the only cover for the row filed by hand.
            had_del_on_drop = std::mem::replace(&mut j.del_on_drop, false);
            j.retries += 1;
            // A due-or-pending auto-retry is consumed by ANY retry (manual
            // included) - never leave a stale past-due stamp that would
            // re-trigger endlessly from history.
            j.auto_retry_at = None;
            // Travels with the stamp: a cleared retry has no reason left
            // to explain, and a stale token would caption the NEXT
            // failure's row with the last one's cause.
            j.auto_retry_why = None;
            // TODO §77: the pre-flight verdict is about a moment that has
            // passed. A retry exists BECAUSE the answer may have changed -
            // the automatic one runs on exactly the theory that propagation
            // has filled the gaps since - so the row must not go on showing
            // what the servers said before the last attempt. Cleared rather
            // than aged out: the prober re-samples a job with no verdict on
            // its next idle tick, which is the answer worth having here.
            //
            // EXCEPT a retry of the opt-in give-up's own failure (TODO 358
            // item 1). Since the start sample, a give-up no longer needs a
            // verdict on the record to fire: cleared here, the next start
            // would re-sample the same dead post and fail the job again
            // seconds after the user asked for it to run. So the verdict
            // stays, WAIVED - the same flag a reorder sets, which both the
            // give-up and the auto-defer already honour - with its probe
            // count reset so the prober still re-samples it as fresh, and
            // that re-sample carries the waiver forward
            // (`tasks::health`). Pressing Retry on a give-up is the user
            // asserting they want the download; the bar says nothing
            // about that.
            j.health = match (gave_up, j.health.take()) {
                (true, Some(mut h)) => {
                    h.waived = true;
                    h.probes = 0;
                    Some(h)
                }
                _ => None,
            };
        }
        // The reservation that flag owned dies with it. A delete of an
        // active/lane/finalizing job sets `del_on_drop` AND reserves the
        // out_dir so `dir_claim` cannot hand it out in the gap, and
        // `park_gen` is the only release - but a retry bumps `retries`,
        // which is half of `record_generation`, so the old tail's
        // `park_gen` takes its stale-generation early return and never
        // reaches that release. Nothing else removes it: that arm does
        // not push the directory onto `doomed`, so the post-batch
        // `reserved_dirs` loops never see it either, and the release
        // could not use its own directory again for the life of the
        // process. Released here, beside the flag it belongs to, because
        // a retry is exactly what makes the deferred delete moot.
        if had_del_on_drop {
            self.reserved.lock_ok().remove(&cur);
        }
        // §158 item 1: claim the history -> queue move BEFORE the queue
        // write below, so the copy that write makes durable carries the
        // higher `move_seq` and a kill before the tombstone resolves in
        // the QUEUE's favour. Until this existed the reconciliation had
        // only precedence to go on, and precedence quietly undid the
        // retry - the record was still there and still retryable, but the
        // button the user pressed had done nothing.
        moveseq::stamp_move(&job);
        let seq = job.lock_ok().move_seq;
        self.queue.lock_ok().push_back(job.clone());
        // In the live queue: its own row is the one to publish now, so
        // the carry (if this record was owed) ends here.
        self.hist_carry_landed(&job, nzo_id, false);
        drop(publish);
        // Queue first, tombstone second, and never the tombstone on its
        // own - `commit_to_queue` holds the ordering and the reasons for
        // it, shared with the library-stream activation that moves a
        // record the same way.
        self.commit_to_queue(nzo_id, seq, moveseq::Requeue::Retry);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{jv, with_daemon};

    /// 20 Nov 2026 sweep daemon-state-2: retry is "run the FAILED job
    /// again". A completed record's payload is whole in the very folder a
    /// retry would aim the re-download at, so the dashboard's bulk Retry
    /// over a select-all (or a raw `mode=retry`) must leave it exactly
    /// where it is, in history, still Completed.
    #[test]
    fn retry_refuses_a_completed_record_and_leaves_it_in_history() {
        with_daemon("retry-completed", |d| {
            let dir = crate::naming::out_dir(d).join("Done.Release.2024");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("done.mkv"), b"verified payload").unwrap();
            d.history.lock_ok().push(jv(
                "SABnzbd_nzo_done",
                "Done.Release.2024",
                serde_json::json!({"out_dir": dir.to_string_lossy(), "state": "Completed"}),
            ));

            assert_eq!(
                d.retry_checked("SABnzbd_nzo_done"),
                Err("this job completed - retry re-runs failed jobs only")
            );
            assert!(!d.retry("SABnzbd_nzo_done"));
            assert!(d.queue.lock_ok().is_empty(), "nothing was re-queued");
            let h = d.history.lock_ok();
            assert_eq!(h.len(), 1, "the record stays in history");
            let g = h[0].lock_ok();
            assert_eq!(g.state, JobState::Completed);
            assert_eq!(g.retries, 0);
            assert_eq!(g.out_dir, dir);
        });
    }

    /// The deliberate door: `redownload` (NZBGet's HistoryRedownload
    /// meaning) runs a completed record again, but never in place over
    /// its verified payload - it is placed fresh in a climbed sibling
    /// directory, and the previous result is left untouched with no
    /// replace recorded (see the doc on `redownload`).
    #[test]
    fn redownload_of_a_completed_record_is_placed_fresh() {
        with_daemon("redownload-completed", |d| {
            let dir = crate::naming::out_dir(d).join("Again.Release.2024");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("done.mkv"), b"verified payload").unwrap();
            d.history.lock_ok().push(jv(
                "SABnzbd_nzo_again",
                "Again.Release.2024",
                serde_json::json!({"out_dir": dir.to_string_lossy(), "state": "Completed"}),
            ));

            assert!(d.redownload("SABnzbd_nzo_again"));
            let q = d.queue.lock_ok();
            let job = q
                .iter()
                .find(|j| j.lock_ok().nzo_id == "SABnzbd_nzo_again")
                .expect("re-queued")
                .clone();
            let g = job.lock_ok();
            assert_eq!(g.state, JobState::Queued);
            assert_ne!(g.out_dir, dir, "never re-run in place over the payload");
            assert_eq!(
                g.out_dir.parent(),
                dir.parent(),
                "placed beside the old result, not elsewhere"
            );
            assert_eq!(
                g.replaces, None,
                "no takeover of the old folder is recorded"
            );
            assert_eq!(g.downloaded_bytes, 0);
            assert!(
                std::fs::read(dir.join("done.mkv")).is_ok(),
                "the previous result is untouched"
            );
        });
    }

    /// A failed record is still retryable, in place: the guard is about
    /// Completed only.
    #[test]
    fn retry_checked_still_accepts_a_failed_record() {
        with_daemon("retry-failed-ok", |d| {
            let dir = crate::naming::out_dir(d).join("Failed.Release.2024");
            d.history.lock_ok().push(jv(
                "SABnzbd_nzo_failed",
                "Failed.Release.2024",
                serde_json::json!({"out_dir": dir.to_string_lossy(), "state": "Failed"}),
            ));
            assert_eq!(d.retry_checked("SABnzbd_nzo_failed"), Ok(()));
            assert_eq!(
                d.retry_checked("SABnzbd_nzo_nope"),
                Err("no such job in history")
            );
        });
    }

    /// 20 Nov 2026 sweep daemon-state-5: `auto_retry_mins` saturates to
    /// u64::MAX seconds, and the move ladder's `now + secs` overflowed
    /// (a panic here, a deadline in the PAST in release).
    #[test]
    fn a_huge_auto_retry_setting_arms_a_future_move_deadline() {
        with_daemon("retry-huge-move", |d| {
            d.auto_retry_secs.store(u64::MAX, Ordering::Relaxed);
            let job = jv(
                "SABnzbd_nzo_mv",
                "Mv.Release",
                serde_json::json!({"state": "Completed"}),
            );
            let mut j = job.lock_ok();
            j.move_failed = "EACCES".into();
            let now = unix_now() as u64;
            d.settle_move_attempt(&mut j);
            let at = j.auto_retry_at.expect("armed");
            assert!(
                at > now,
                "the deadline wrapped into the past: {at} <= {now}"
            );
            assert!(at <= now + super::super::daemon_park::AUTO_RETRY_DELAY_CAP_SECS + 5);
        });
    }

    #[test]
    fn retry_deadline_never_wraps() {
        use super::super::daemon_park::{AUTO_RETRY_DELAY_CAP_SECS, retry_deadline};
        assert_eq!(retry_deadline(100, 60), 160);
        assert_eq!(
            retry_deadline(100, u64::MAX),
            100 + AUTO_RETRY_DELAY_CAP_SECS
        );
        assert_eq!(retry_deadline(u64::MAX - 1, 60), u64::MAX);
    }
}
