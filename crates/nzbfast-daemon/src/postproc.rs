//! §129 perf lane: the post-processing lane.
//!
//! The download worker used to hold the slot hostage to the PREVIOUS
//! job's tail: `prev_tail.await` meant job N+1's drain could not hand
//! the line to job N+2 until job N's repair/unpack/move finished, so
//! consecutive damaged or compressed jobs serialized completely (the
//! 8 Aug 2026 queue-continuity and profiling rounds are the
//! evidence). This module generalizes "at most one outstanding tail the
//! worker eventually blocks on" into a bounded lane the worker never
//! blocks on, except for honest backpressure.
//!
//! Contract, in one sentence: a job's ticket is in the lane if and only
//! if the job sits in the queue list as `Finishing` - tickets enter at
//! net-drain (where `net_done` fires today, AFTER the worker's
//! singleton accounting) and leave only via `park`.
//!
//! What the lane does NOT do: touch anything inside `get_with_progress`.
//! The engine's own tail (settle, repair, unpack, the §100 journal
//! handshake, §101's gates) keeps its exact ordering because it lives
//! inside the fetch task, which `run_tail` merely awaits from a
//! different place than the old inline closure did.
//!
//! Kill-switch: `NZBFAST_POSTPROC_INLINE=1` forces width 1 AND
//! worker-blocking submission - byte-for-byte the old scheduling
//! envelope, kept as a bisection tool.

use super::*;
use std::sync::atomic::AtomicUsize;

/// Post-processing longer than this gets a line in the log naming what
/// it cost. Two minutes: past any plausible unlock probe, identity
/// lookup or sweep, and comfortably inside what a real repair or a
/// large disk unpack is allowed to spend without comment.
const TAIL_SLOW_SECS: f64 = 120.0;

/// Test seam: [`run_tail`] trips it once the download task has resolved
/// and before the tail's FIRST mutation of the record - the window a
/// delete-then-retry lands in. Keyed by nzo_id so a lane tail belonging
/// to some other test can never wander into a two-party barrier that is
/// not its own. Same two-stage shape as `daemon_park::PARK_GEN_BARRIER`:
/// first barrier says the window is open, second says the test has
/// staged its retry and releases it.
#[cfg(test)]
pub(crate) static TAIL_GEN_BARRIER: Mutex<
    Option<(String, Arc<std::sync::Barrier>, Arc<std::sync::Barrier>)>,
> = Mutex::new(None);

/// Test seam: the lane supervisor trips it after `submit` has marked the
/// job `Finishing` and sampled the generation, and BEFORE it waits for a
/// lane slot - the interval `TAIL_GEN_BARRIER` cannot reach, because
/// that one opens inside `run_tail`, long after the two unbounded waits
/// this seam covers (the run permit at width 2, and the oracle fold on
/// the index write mutex). Same two-stage shape and the same nzo_id key
/// as `TAIL_GEN_BARRIER`: an unkeyed global barrier does not fail the
/// parallel bin run, it HANGS it (15 Aug, twice).
#[cfg(test)]
pub(crate) static SUBMIT_GEN_BARRIER: Mutex<
    Option<(String, Arc<std::sync::Barrier>, Arc<std::sync::Barrier>)>,
> = Mutex::new(None);

/// Everything the old inline tail closure captured, as a named ticket.
/// The worker builds it between `net_rx` and lane submission, after the
/// per-job accounting that must read the hub singletons before the next
/// job resets them (quota, usage, reliability, oracle drain, the
/// verifier/extractor snapshots).
pub struct PostprocTicket {
    pub job: Arc<Mutex<Job>>,
    /// The running engine task - settle, repair, unpack, nested pass
    /// all happen inside it. The lane awaits it; nothing reorders it.
    pub fetch: tokio::task::JoinHandle<Result<()>>,
    /// Snapshotted pre-handoff: still THIS job's, even after the next
    /// job swaps the hub's slot.
    pub verifier: Option<Arc<nzbkit::live::LiveVerifier>>,
    pub shaper: Option<Arc<nzbkit::extract::Extractor>>,
    /// TODO 309: which route this run's resume took, snapshotted
    /// pre-handoff like the two above. `None` where this run replayed
    /// nothing, which includes every job that was not a resume.
    pub resume_route: Option<crate::streamhub::ResumeRoute>,
    pub log_mark: u64,
    pub dl_bytes: u64,
    pub dl_secs: f64,
    pub on_disk_bytes: u64,
    pub index_job_guard: IndexJobGuard,
    /// Retention insurance: this run banked a deferred row's payload
    /// (`no_extract`), so the tail re-queues the row paused instead of
    /// filing it - see the insurance arm in `run_tail`. Run state,
    /// not a read of the record, for the reason `Running::insurance`
    /// gives.
    pub insurance: bool,
    /// M29 oracle samples the runner drained off the hub for this job.
    /// Ingested here rather than there: the fold takes the index write
    /// mutex, and the runner must never wait on it.
    #[cfg(feature = "indexer")]
    pub oracle_samples: Vec<nzbkit::oracle::Sample>,
    /// This job's per-provider article/byte/cap facts and its post
    /// date, read off the pool at network drain. Folded into the
    /// 30-day quality ledger down in `run_tail`, once the outcome
    /// those facts sat under is known.
    pub prov_facts: Vec<crate::provquality::HostFacts>,
    pub prov_post_unix: i64,
}

/// The bounded lane. Width says how many tails may RUN at once; the
/// backpressure threshold (`saturated`, at 2x width of running plus
/// waiting tickets) is what keeps a fast line over a slow disk honest -
/// the worker stops picking new jobs with a stated reason instead of
/// filling the disk with undone unpacks.
#[derive(Clone)]
pub struct PostprocLane {
    pub d: Arc<Daemon>,
    pub width: usize,
    pub inline: bool,
    /// RUN permits (fair FIFO): a submitted ticket waits here until a
    /// lane slot frees. Admission order is submission order.
    pub slots: Arc<tokio::sync::Semaphore>,
    /// Tickets submitted and not yet parked (running + waiting).
    /// Shared with the daemon (`Daemon::postproc_backlog`), which is
    /// where `note_queue_idle` reads it: the lane belongs to the runner,
    /// so a counter owned here would be unreachable from the emit.
    pub backlog: Arc<AtomicUsize>,
}

impl PostprocLane {
    pub fn new(d: Arc<Daemon>) -> Self {
        let inline = std::env::var("NZBFAST_POSTPROC_INLINE").is_ok_and(|v| v == "1");
        let width = if inline {
            1
        } else {
            (d.postproc_jobs.load(Ordering::Relaxed) as usize).clamp(1, 4)
        };
        if inline {
            info!(
                target: "lane",
                "NZBFAST_POSTPROC_INLINE=1 - post-processing runs inline \
                 (width 1, the worker blocks on each tail)"
            );
        }
        PostprocLane {
            backlog: d.postproc_backlog.clone(),
            d,
            width,
            inline,
            slots: Arc::new(tokio::sync::Semaphore::new(width)),
        }
    }

    pub fn backlog(&self) -> usize {
        self.backlog.load(Ordering::Relaxed)
    }

    /// Take the lane's custody of a job BEFORE its terminal state is
    /// stamped, for the three runner arms that end a job without ever
    /// starting the pipeline.
    ///
    /// [`Self::submit`] needs no such thing: the row it takes is
    /// `Downloading` right up to the hold that marks it `Finishing`, so
    /// the queue walk in `note_queue_idle` covers the hand-over with no
    /// gap. Those arms stamp `Failed` (or `Completed`) on a row that is
    /// then neither busy in that walk nor yet counted here, and a
    /// concurrent park landing in between would announce the drain over
    /// a job whose `job.failed` is still owed. Small window, same defect
    /// as the two the counter exists for; reserving first removes it
    /// rather than narrowing it.
    pub fn reserve(&self) -> BacklogTicket {
        self.backlog.fetch_add(1, Ordering::Relaxed);
        BacklogTicket {
            backlog: self.backlog.clone(),
            cap: self.cap(),
            d: self.d.clone(),
        }
    }

    /// The backpressure bound: running + waiting at twice the width.
    pub fn cap(&self) -> usize {
        self.width * 2
    }

    pub fn saturated(&self) -> bool {
        self.backlog() >= self.cap()
    }

    /// Hand one finished download's tail to the lane. Marks the job
    /// `Finishing` (the moment it stops being a download) and returns
    /// immediately - unless the inline kill-switch is set, in which
    /// case this awaits the whole tail like the old scheduler did.
    ///
    /// A pause-suspended job only needs to release its output handles
    /// and return to `Queued`: it bypasses `self.slots` and
    /// `fold_oracle_samples` so two slow repairs/unpacks or a busy index
    /// cannot strand a paused download in `Finishing`.
    pub async fn submit(&self, t: PostprocTicket) {
        let (fast_suspended, gen0) = {
            let j = t.job.lock_ok();
            (j.suspended && !j.tombstone, Daemon::record_generation(&j))
        };
        if fast_suspended {
            self.submit_suspended_fast(t, gen0).await;
        } else {
            self.enqueue_to_lane(t, None).await;
        }
    }

    /// Fast requeue path for a pause-suspended job: await `fetch` drain
    /// off the runner, release output handles, and return the record to
    /// `Queued` without waiting on `PostprocLane` semaphore permits or
    /// `fold_oracle_samples`. Falls back to `enqueue_to_lane` if the
    /// job actually completed (`Ok`) or lost its suspension before
    /// draining.
    async fn submit_suspended_fast(&self, mut t: PostprocTicket, gen0: (u32, u64)) {
        let lane = self.clone();
        let supervisor = tokio::spawn(async move {
            let fetch = std::mem::replace(&mut t.fetch, tokio::spawn(async { Ok(()) }));
            let res = match fetch.await {
                Ok(r) => r,
                Err(e) => Err(anyhow::anyhow!("download task panicked: {e}")),
            };
            if let Some(ex) = &t.shaper
                && let Err(e) = ex.release_outputs()
            {
                warn!(target: "cleanup", "could not release the output handles: {e}");
            }
            let (same_gen, is_suspended_requeue, tail_id) = {
                let g = t.job.lock_ok();
                let same = Daemon::same_generation(&g, Some(gen0));
                (
                    same,
                    same && g.suspended && !g.tombstone && res.is_err(),
                    g.nzo_id.clone(),
                )
            };
            if !same_gen {
                return;
            }
            if is_suspended_requeue {
                release_requeued_tail(&lane.d, &tail_id);
                let requeued = {
                    let mut j = t.job.lock_ok();
                    if Daemon::same_generation(&j, Some(gen0)) && j.suspended && !j.tombstone {
                        j.state = JobState::Queued;
                        j.suspended = false;
                        j.clear_attempt_verdicts();
                        j.downloaded_bytes = t.on_disk_bytes;
                        info!(
                            target: "pause",
                            "{} parked back in the queue ({:.2} GB already on disk)",
                            j.nzo_id,
                            t.on_disk_bytes as f64 / 1e9
                        );
                        true
                    } else {
                        false
                    }
                };
                if requeued {
                    lane.d.save_queue();
                    drop(t);
                    lane.d.note_queue_idle();
                    return;
                }
            }
            t.fetch = tokio::spawn(async move { res });
            lane.enqueue_to_lane(t, Some(gen0)).await;
        });
        if self.inline {
            let _ = supervisor.await;
        }
    }

    /// Normal lane admission: mark `Finishing`, sample `gen0` (or verify
    /// `expected_gen`), increment backlog, acquire a slot permit, and
    /// run `run_tail`.
    async fn enqueue_to_lane(&self, t: PostprocTicket, expected_gen: Option<(u32, u64)>) {
        // The round of this record's life the whole tail belongs to,
        // sampled under the SAME hold that marks it Finishing - i.e. at
        // the instant the lane takes custody.
        //
        // It used to be sampled inside `run_tail`, after two unbounded
        // waits: the run permit (width 2 by default, so a third finished
        // job parks here behind two unpacks) and the M29 oracle fold,
        // which takes the index write mutex - the same mutex a retention
        // reap has held for hours. A delete verb files a `Finishing` job
        // into history and a retry of that row re-queues the SAME Arc one
        // generation on; landing in either wait made gen0 the RETRY's
        // generation, so every fence below it - the verdict, the stats,
        // finalize, the hooks, park - passed happily and did to the live
        // retry exactly what read-only sweep 2's H1 fence exists to stop
        // (review sweep 3, H1). The fence was at the wrong end of the wait.
        let gen0 = {
            let mut j = t.job.lock_ok();
            if let Some(expected) = expected_gen
                && Daemon::record_generation(&j) != expected
            {
                return;
            }
            j.state = JobState::Finishing;
            // §129 4a: the per-stage transition the schema promises -
            // the download is done, the tail (verify remainder, unlock,
            // rename, move, scripts) begins.
            // event-arm-gate: a STATE, not a moment - the queue row's
            // own `s.finishing` renders the word "Finishing" from the
            // next poll. §129 1b finding (b) is the rule.
            self.d.life_emit(
                "job.finishing",
                json!({
                    "nzo_id": j.nzo_id,
                    "name": j.name,
                    "category": j.category,
                }),
            );
            Daemon::record_generation(&j)
        };
        // Coalesced: a crash before the debounced write lands restores
        // the job from an OLDER snapshot, which the wildcard state arm
        // reads as Queued either way, and the journal replays the
        // network phase for free. What the deferral buys is not writing
        // a 14,500-job file four times per completion (issue #38).
        self.d.save_queue_soon();
        self.backlog.fetch_add(1, Ordering::Relaxed);
        let d = self.d.clone();
        let slots = self.slots.clone();
        let ticket = BacklogTicket {
            backlog: self.backlog.clone(),
            cap: self.cap(),
            d: self.d.clone(),
        };
        let job = t.job.clone();
        // The outer task is the per-job supervisor: it owns the lane
        // slot, catches a panicked tail (the inner JoinHandle surfaces
        // it) and guarantees the job record cannot vanish - only `park`
        // removes it from the queue list, and every arm below ends in
        // `park`.
        let supervisor = tokio::spawn(async move {
            // The count comes down when the ticket drops, wherever that
            // happens - end of this body, a panic in the crashed-tail
            // arm, the semaphore expect, or the task being dropped at
            // shutdown. The slot permit is already RAII; a decrement
            // that ran only on the happy path leaked once per panicked
            // park, and cap() leaks left saturated() true over an idle
            // daemon until restart.
            let _ticket = ticket;
            #[cfg(test)]
            {
                // The id is read BEFORE the seam lock, like
                // `daemon_park`'s: a job lock taken under the seam guard
                // orders the two the other way round from every other
                // reader of this record.
                let id = job.lock_ok().nzo_id.clone();
                let seam = SUBMIT_GEN_BARRIER
                    .lock_ok()
                    .clone()
                    .filter(|(k, _, _)| *k == id);
                if let Some((_, open, release)) = seam {
                    open.wait();
                    release.wait();
                }
            }
            let _slot = slots
                .acquire_owned()
                .await
                .expect("the lane semaphore is never closed");
            let tail = tokio::spawn(run_tail(d.clone(), t, gen0));
            if let Err(e) = tail.await {
                // Fenced like every other write this tail owns: the
                // crash arm files Failed onto the record, and if the
                // record was deleted and retried while the tail ran that
                // record now belongs to a live download.
                if file_crashed_tail(&job, &e, Some(gen0)) {
                    crate::hooks::run_post_job_hooks_gen(&d, &job, Some(gen0));
                }
                d.park_gen(job, Some(gen0));
            }
        });
        if self.inline {
            let _ = supervisor.await;
        }
    }

    /// Hand the lane a job that finished WITHOUT a download: the
    /// post-job hooks in the order `park` needs them, then `park`,
    /// off the caller's thread. Returns as soon as the tail is
    /// queued.
    ///
    /// The queue runner has three arms that end a job before the
    /// pipeline ever starts - the metadata-only library pick, the
    /// §138 give-up on a post no server carries, and the opt-in
    /// pre-flight Impossible verdict - and they owe history the same
    /// ordering every other completion owes: the post-processing
    /// script has to be FINISHED before the row appears, because the
    /// word in that row (`Completed`, and `Failed` just as much) is
    /// what a SAB client acts on. See
    /// `Daemon::run_post_job_hooks_before_park` for why that word is
    /// a contract rather than a status line.
    ///
    /// What the runner cannot do is await it in place: those arms run
    /// on the picker's own loop, so a user script would stall every
    /// other job in the queue for its whole run - up to
    /// `script_timeout_secs`, an hour by default. This is where the
    /// difference is paid instead. A tail here costs exactly what a
    /// download's tail costs: one lane slot, one unit of backlog, and
    /// therefore the lane's own backpressure once the tails outnumber
    /// the width - so a slow script spends POST-PROCESSING capacity,
    /// with the runner stating the reason, rather than queue capacity
    /// with no reason stated at all. That is the whole point of the
    /// lane existing.
    ///
    /// Two things it deliberately does NOT do that [`Self::submit`]
    /// does. It does not mark the job `Finishing`: the terminal state
    /// is already decided and set, `resolve_scripts` and the SAB_*
    /// environment are read FROM it, and a job that reads Finishing
    /// while its script runs would hand that script the wrong answer.
    /// And it emits no `job.finishing` lifecycle event, because no
    /// download stage ended here - there was none.
    ///
    /// A crash inside this window is already answered: the queue row
    /// is terminal, and `restore_records` routes a terminal queue row
    /// into history on the next start (losing the hooks, which it
    /// says).
    ///
    /// The unit of backlog is the caller's to take, through
    /// [`Self::reserve`], and it must be taken BEFORE the terminal
    /// state is stamped - see there.
    pub async fn submit_hooks_only(&self, job: Arc<Mutex<Job>>, ticket: BacklogTicket) {
        // The fence, taken at the handoff. These arms used to park on
        // the very next statement, where nothing could get between
        // them and no fence was needed; a tail that can now run for an
        // hour is exactly the long-running caller `park_gen` grew its
        // generation check for - a delete verb files the row from
        // under it, a retry re-queues the same Arc, and an unfenced
        // park would consume the button the user just pressed.
        let gen0 = Some(Daemon::record_generation(&job.lock_ok()));
        let d = self.d.clone();
        let slots = self.slots.clone();
        let supervisor = tokio::spawn(async move {
            let _ticket = ticket;
            let _slot = slots
                .acquire_owned()
                .await
                .expect("the lane semaphore is never closed");
            // Same supervisor shape as a download's tail, for the same
            // reason: only `park` takes the record off the queue list,
            // so a panicked hook run must not be allowed to leave it
            // there. The inner task is what makes the park below
            // unconditional.
            let hooks = tokio::spawn({
                let (d, job) = (d.clone(), job.clone());
                async move { crate::hooks::run_post_job_hooks_before_park(&d, &job, gen0).await }
            });
            if let Err(e) = hooks.await {
                file_crashed_tail(&job, &e, gen0);
            }
            // Close the bracket `tasks.rs` opened at pick, exactly as the
            // full lane does at the end of its tail. Without it these
            // three arms park with `log_end` still 0, and `mode=report`
            // reads "no closing mark" as "still running" and runs the
            // span to the present - so a job that finished an hour ago
            // is handed every line every OTHER job has printed since.
            // Same generation fence as the full lane, and for the same
            // reason: a record that left this lane's custody belongs to
            // a live download now.
            {
                let mut j = job.lock_ok();
                if Daemon::same_generation(&j, gen0) {
                    j.log_end = nzbkit::logtee::mark();
                }
            }
            d.park_gen(job, gen0);
        });
        if self.inline {
            let _ = supervisor.await;
        }
    }
}

/// One unit of lane backlog, paid back on Drop.
///
/// The withdraw-the-hold half lives here too: the guard loop re-reads
/// `saturated()` only once a second, so clearing where the lane drains
/// takes the stale "waiting for post-processing to catch up" sentence
/// off the screen sooner. Re-read rather than reason from fetch_sub's
/// return: a submit may have raced in behind us, and the fresher number
/// is the honest one. `clear_postproc_hold` checks the KIND, so a disk
/// or quota hold raised in between survives.
///
/// §129 4a: and the `queue.idle` edge, for the same reason and off the
/// same re-read. `note_queue_idle` refuses to announce a drain while
/// this counter is up (see `Daemon::postproc_backlog`), so the call
/// `park_gen` makes at the end of the LAST tail is always suppressed -
/// by that tail's own ticket, which is still held. This is the retry
/// that gets it said. Drop-based, so a supervisor that panicked or was
/// dropped at shutdown gives the edge back too; a hand-placed call
/// after `park_gen` would not, and a lost edge is a queue-finished
/// action that never fires.
pub struct BacklogTicket {
    backlog: Arc<AtomicUsize>,
    cap: usize,
    d: Arc<Daemon>,
}

impl Drop for BacklogTicket {
    fn drop(&mut self) {
        self.backlog.fetch_sub(1, Ordering::Relaxed);
        let left = self.backlog.load(Ordering::Relaxed);
        if left < self.cap {
            clear_postproc_hold(&self.d);
        }
        // Only the ticket that leaves the lane empty can unblock the
        // scan, so the others would take the queue lock to learn
        // nothing. Two tickets dropping together may both read 0 and
        // both call, which the latch answers; what cannot happen is
        // nobody calling, because the LAST decrement of a lane that
        // stays empty reads 0 by construction, and a submit racing in
        // to spoil the read brings its own ticket - and its own drop -
        // with it.
        if left == 0 {
            self.d.note_queue_idle();
        }
    }
}

/// Stop the recovery-volume side-fetches of every named job.
///
/// The delete arms already tombstone a `Finishing` job and rely on
/// the tombstone making its tail a no-op at `park` - correct for the
/// filing, silent about the network. A damaged set's repair pulls
/// parity over its own small pool, and that fetch has no share of
/// `hub.abort`: those handles belong to whatever is DOWNLOADING now
/// (see `owns_hub`), which since the lane is routinely a different
/// job. So a deleted job went on asking a provider for volumes
/// nobody would read, for as long as the retry ladder took.
///
/// THE REPAIR IS STOPPED TOO, since 12 Sep 2026. This said "Only the
/// network is stopped. A repair already patching bytes runs to its end
/// and parks - cutting it mid-write would leave a half-patched file
/// behind", which was the right caution against a cut nothing had
/// specified. It is specified now: `SideCancel::cancel` raises the
/// job's `par2repair::PauseGate`, the engine's hashing, feed, solve and
/// patch loops poll it, and `RepairError::Cancelled` states what is
/// left - nothing at all before the patch, and during it every
/// temp-staged member removed, none renamed in, and an in-place member
/// with some subset of its MISSING blocks filled. That is MONOTONE, so
/// the file is no worse than it was and a re-run repairs it from the
/// same recovery data. The half-patched file the old caution feared
/// cannot happen.
///
/// A repair inside the ONE window that is not polled - the solve's
/// work-stealing unit grid, where a parked worker would starve the
/// pool - still finishes that grid first, which is seconds on a
/// structured set. See `par2repair::control::PauseGate`.
///
/// Unknown ids are silently skipped: a queued job that never ran, a
/// CLI run, a job already parked.
pub fn cancel_tail_fetches(d: &Daemon, hit: impl Fn(&str) -> bool) {
    for (id, c) in d.hub.tail_cancel.lock_ok().iter() {
        if hit(id) {
            info!(target: "lane", "{id}: stopping recovery fetches - the job was deleted");
            c.cancel();
        }
    }
}

/// "When this job began" for the settle manifest's carry-forward (NP-07):
/// when this RUN first started writing, falling back to when it was
/// queued only for a job restored mid-run, which has no run stamp. Not
/// `queued_unix` first: an earlier episode in a shared season folder that
/// finished after this one was queued then read as this job's work (18
/// Nov 2026 sweep B125). See `Job::run_began_unix`.
pub(crate) fn produced_since(j: &Job) -> Option<i64> {
    j.run_began_unix.or(j.queued_unix)
}

/// A tail that hands its record back to the QUEUE gives back the
/// per-job hub registrations its run made, before the record is
/// runnable again.
///
/// `run_tail` stamps `finalizing` into `activity` as soon as the
/// download resolves, and the engine registered the job's recovery
/// cancel handle in `tail_cancel` when it began; `park_gen` is what
/// clears both, and the re-queue arms never reach it. Left behind, a
/// re-queued row read as a tail still running: a cancel's Undo saw
/// `cancelled_run_still_holds` and climbed to `<stem>.2` away from the
/// partials, a delete of the row leaked both entries and made
/// `/stream/<id>` wait out its admit timeout instead of answering 404
/// at once, and a queue pause read `tail_phase` as `Moving` and did not
/// suspend it (Gemini 4 sweep 10 Nov 2026, DT-03).
///
/// Called BEFORE the arm flips the record back to `Queued`, so a pick
/// that lands right after the flip registers its own handles into maps
/// this call has already finished with.
pub(crate) fn release_requeued_tail(d: &Daemon, id: &str) {
    d.hub.activity.lock_ok().remove(id);
    d.hub.unpack.lock_ok().remove(id);
    d.hub.tail_cancel.lock_ok().remove(id);
}

/// Drop the lane's backpressure hold, and only that one.
///
/// `queue_hold` is one slot shared by every reason the runner can
/// stop picking (disk, postproc, quota), so a blind `= None` here
/// would erase a min-free hold raised while a tail was finishing and
/// leave the header claiming downloads are running. Kind-checked
/// under the same lock the write takes, so there is no window
/// between the test and the clear.
pub(super) fn clear_postproc_hold(d: &Daemon) {
    let mut h = d.queue_hold.lock_ok();
    if h.as_ref().is_some_and(|(kind, _, _)| kind == "postproc") {
        *h = None;
    }
}

/// The lane task panicked (or was cancelled by a dying runtime): file
/// the job Failed with the journal untouched, so a user retry re-runs
/// the tail from what is on disk. Same contract `finalize_completed`
/// already keeps for its inner `spawn_blocking`.
///
/// Fenced to the round the lane took custody of, and the check shares
/// the write's hold: a delete verb plus a retry can hand this record to
/// a new generation while the tail runs, and stamping Failed then does
/// not file a dead job - it fails a download that is at that moment
/// queued to run. Returns whether the filing happened, which is what
/// decides if the hooks are owed.
fn file_crashed_tail(
    job: &Arc<Mutex<Job>>,
    e: &tokio::task::JoinError,
    gen0: Option<(u32, u64)>,
) -> bool {
    warn!(target: "lane", "post-processing task died: {e}");
    let mut j = job.lock_ok();
    if !Daemon::same_generation(&j, gen0) {
        return false;
    }
    j.state = JobState::Failed;
    j.fail_message = crate::with_build(
        "post-processing crashed (internal error) - retry the job to re-run it".to_string(),
    );
    // Ours, unambiguously: a task on this machine died. `Local` is what
    // the string classifier's catch-all answers too, and stating it
    // means the answer no longer rests on the catch-all staying put.
    j.fail_code = Some(FailKind::Local);
    j.finished_at = Some(Instant::now());
    j.finished_unix = Some(unix_now());
    true
}

/// The settle manifest, plus the `.par2` sweep that issue #18 holds back
/// until it is written.
///
/// Split out of [`run_tail`] rather than left inline: with the deferred
/// sweep in it that tail measured 580 lines against
/// `tools/size-gate.py`'s 500-line function ceiling, and those ceilings
/// only ever go down. The seam is the natural one - everything here
/// happens after `finalize_completed_gen` and before the post-job hooks,
/// and nothing later in the tail reads the verifier or the extractor.
///
/// Both snapshots are borrowed rather than moved because the CALLER owns
/// them: they are THIS job's even after the next job swaps the hub's
/// slot, which is the whole reason the ticket carries them.
///
/// **CALLED BY EVERY TAIL THAT AWAITS `finalize_completed_gen`, and
/// that is a correctness requirement rather than tidiness.** The
/// deferral is a HOLD, so whoever arms it owes the release: with
/// `write_manifest` on, `finalize_cleanup_exts` drops `par2` from the
/// finalize sweep and only this function ever puts it back. The
/// prefetch's own tail (`sidecar::completion_tail`) did not call it,
/// which was invisible while the flag was opt-in and became "every
/// prefetch-completed folder keeps its recovery files forever" the day
/// §310 turned the flag on. A `verifier` of `None` is a normal caller
/// and not a degenerate one - it means no manifest is owed here, so the
/// sweep simply happens, exactly as it did before the deferral existed.
/// (There are two production tails and no more: [`run_tail`] and
/// `sidecar::completion_tail`. `job::finalize_completed`, the third
/// caller a grep finds, is the `cfg(test)` wrapper the finalize-marker
/// tests drive and is not a tail.)
///
/// `gen0` is an `Option` for the same reason `Daemon::same_generation`
/// takes one: a caller with no round to fence against passes `None` and
/// every check below reads as "this record has not moved".
pub(super) async fn settle_manifest_and_deferred_par2_sweep(
    d2: &Arc<Daemon>,
    job2: &Arc<Mutex<Job>>,
    verifier: Option<&Arc<nzbkit::live::LiveVerifier>>,
    shaper: Option<&Arc<nzbkit::extract::Extractor>>,
    gen0: Option<(u32, u64)>,
) {
    // ISSUE #18: the `.par2` sweep is HELD BACK for the manifest write
    // below, and this is where it lands instead.
    //
    // `par_cleanup` is on by default and used to delete the recovery
    // files inside `finalize_completed_gen`, which `run_tail` awaits
    // before it calls this - so a crash, a kill or a power cut between
    // the two left the payload with no PAR2 on disk AND no manifest,
    // which is the one state the whole feature exists to prevent.
    // `job::par2_sweep_deferred` takes `par2` off that function's sweep
    // list when the manifest is owed, and it is the single predicate
    // both ends read: a hand-copied condition here would drift into
    // either double-deleting or never deleting.
    //
    // The ORDERING of the manifest write is deliberately NOT changed.
    // Writing a provisional manifest before cleanup was the other
    // correction on offer and is wrong: at that point the tail has not
    // renamed or TV-filed, so the recorded names would be pre-finalize
    // names in a directory that may not be the final one, and
    // `write_reconciled`'s carry-forward would merge that bogus manifest
    // into a shared season folder.
    //
    // What this does NOT close, said rather than half-fixed: the
    // SNIFFED-volume sweep in `get/settle/noset.rs` deletes spent volumes
    // during the download, long before either of these. It cannot be
    // deferred to here - settle does not know the final directory and its
    // sniff is directory-wide - and threading the manifest flag down to
    // it is more plumbing than the defect justifies, since those are
    // archive volumes rather than the recovery data a re-check needs.
    let par2_deferred = super::job::par2_sweep_deferred(d2);
    // `finalize_completed_gen` runs its sweep for a Completed record and
    // no other, so the deferred half belongs to exactly that state too -
    // sweeping a failed job's recovery files here would delete something
    // the old code never touched. Short-circuited, so the default (no
    // manifest, so nothing deferred) takes no lock at all.
    let mut par2_may_sweep = par2_deferred && job2.lock_ok().state == JobState::Completed;
    // The settle manifest. The parsed PAR2 set is still alive on this
    // ticket, and this is the LAST moment it is - the Arcs drop with
    // the tail. Written after finalize so the names on disk are final;
    // a file the tail renamed is re-matched inside `write_reconciled`
    // by (length, first-16k MD5) rather than trusted by name. A write
    // failure is a warning, never a job verdict: the payload is
    // exactly as verified either way, only the future re-check is
    // poorer for it.
    //
    // It is not free any more, and this is where the time goes: since
    // 2 Sep 2026 `write_reconciled` READS every file the recovery set
    // never covered - the extracted film, which is the half of an
    // archive post a library actually keeps - and records a CRC32 grid
    // for it, so it can be convicted and healed rather than recorded as
    // present and unverifiable. Measured at 0.11 s/GiB, read included
    // (`manifest::grid_from_disk`), against 1.49 s/GiB for the
    // whole-file MD5 that was the other option, which is why there is
    // no setting to turn it off separately from the manifest itself. It
    // is on the blocking pool with every other filesystem step on this
    // tail.
    if d2.write_manifest.load(Ordering::Relaxed)
        && let Some(sets) = verifier
            .map(|v| v.sets())
            .filter(|s: &Vec<_>| !s.is_empty())
    {
        let (dir, name, sha, done, since) = {
            let j = job2.lock_ok();
            (
                j.out_dir.clone(),
                j.name.clone(),
                j.nzb_sha.clone(),
                j.state == JobState::Completed,
                produced_since(&j),
            )
        };
        if done {
            let archive = shaper.and_then(|e| e.archive_shape()).is_some();
            let wrote = tokio::task::spawn_blocking(move || {
                let mut m = crate::manifest::Manifest::from_sets(&sets, &name, &sha, archive);
                // NP-07: what this job wrote is told apart from what an
                // earlier job left in a shared folder by when it began.
                m.set_produced_since(since);
                m.write_reconciled(&dir)
            })
            .await;
            match wrote {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    warn!(target: "queue", "settle manifest not written: {e}");
                    // KEEP the recovery files. The manifest was owed and
                    // is not there, so the .par2 set is now the only
                    // proof of this payload on the disk - deleting it to
                    // honour a cleanup default would leave the directory
                    // uncheckable by anything, which is strictly worse
                    // than leaving clutter a later retry can sweep.
                    par2_may_sweep = false;
                }
                Err(e) => {
                    warn!(target: "queue", "settle manifest task failed: {e}");
                    par2_may_sweep = false;
                }
            }
        }
    }
    if par2_may_sweep {
        // Re-asked under ONE hold, after the manifest await above: the
        // finalize-time sweep this deferral replaced ran inside the
        // `finalizing` window that `retry` refuses, and this half runs
        // after that window closed - so a fast retry (the NZBGet delete
        // verb's re-queue of the SAME Arc, documented below at the
        // suspended arm) can have taken the record a generation on
        // while `write_reconciled` hashed the payload. Sweeping ITS
        // out_dir's recovery files then would delete the very data the
        // new round needs. Same fence as the counter fold below.
        let dir = {
            let j = job2.lock_ok();
            (Daemon::same_generation(&j, gen0) && j.state == JobState::Completed)
                .then(|| j.out_dir.clone())
        };
        let Some(dir) = dir else {
            return;
        };
        // Blocking (a directory walk plus deletes, possibly through the
        // Trash), so it goes to the pool the same way every other
        // filesystem step on this tail does rather than onto the worker.
        let swept =
            tokio::task::spawn_blocking(move || crate::smart::cleanup(&dir, &["par2".to_string()]))
                .await;
        match swept {
            Ok((removed, par2)) => {
                if removed > 0 {
                    let mut j = job2.lock_ok();
                    if Daemon::same_generation(&j, gen0) {
                        // Folded into the SAME counters the finalize
                        // sweep feeds, or the history drawer's cleanup
                        // line would under-report by exactly the
                        // recovery files - the half it exists to name.
                        //
                        // `cleaned_trash` only when nothing has answered
                        // it yet: the finalize sweep records it at ITS
                        // own sweep time because the setting is live, and
                        // overwriting that with a later reading would
                        // relabel deletes that already happened.
                        if j.cleaned_files == 0 {
                            j.cleaned_trash = crate::smart::delete_to_trash()
                                && !crate::smart::trash_unresponsive();
                        }
                        j.cleaned_files = j.cleaned_files.saturating_add(removed as u32);
                        j.cleaned_par2 = j.cleaned_par2.saturating_add(par2 as u32);
                    }
                }
            }
            Err(e) => {
                warn!(
                    target: "cleanup",
                    "the .par2 sweep held back for the settle manifest did not finish: {e}"
                );
            }
        }
    }
}

/// Fold this job's per-provider facts into the 30-day quality ledger,
/// now that the outcome they sat under is settled.
///
/// CALLED FROM THE TAIL and not from network drain, which is where the
/// facts were READ: "did this job need repair" is a property of the
/// verifier's final count, and "was it a replacement for a posting that
/// could not be finished" is a property of the record - neither exists
/// until the tail's verdict block has run. The oracle fold at the top of
/// [`run_tail`] takes the same split for the same shape of reason.
///
/// A watchdog DEMOTION is not an outcome and is skipped: the job goes
/// back in the queue and will settle again, so filing it here would
/// count one release twice and call the first half a provider problem.
///
/// Its own function rather than a block in [`run_tail`] because that
/// function sits within a couple of dozen lines of the size gate's
/// per-function ceiling, and every feature that lands in the tail from
/// here on has to do the same.
fn fold_provider_quality(
    d: &Arc<Daemon>,
    job: &Arc<Mutex<Job>>,
    facts: Vec<crate::provquality::HostFacts>,
    post_unix: i64,
    demoted: bool,
    gen0: (u32, u64),
) {
    if demoted || facts.is_empty() {
        return;
    }
    // The record is read into a verdict and the lock dropped BEFORE the
    // ledger's own mutex is taken: a job lock held across another of the
    // daemon's mutexes orders the two the opposite way from every other
    // reader of this record, which is how lock-order bugs are grown.
    let outcome = {
        let j = job.lock_ok();
        // A tombstoned record is the user's own delete arriving while
        // the tail settled - not an outcome any provider earned, so it
        // is skipped by the demotion's own argument above. The
        // suspended, insurance and disk-full arms make the same call by
        // returning before this fold ever runs; the delete has no arm
        // of its own, so the skip lives here. And a record that has
        // left this tail's round (a fast user retry after finalize
        // filed it) belongs to the round that owns it now: reading its
        // state here would file a re-queued job as a provider Failed.
        if j.tombstone || Daemon::record_generation(&j) != gen0 {
            return;
        }
        provquality_outcome(&j)
    };
    d.provquality.record(
        &crate::provquality::JobFacts {
            hosts: facts,
            post_unix,
            outcome,
        },
        unix_now(),
    );
}

/// How this settled record reads to the quality ledger.
///
/// The precedence is stated once, here, and is the one in
/// [`crate::provquality::Outcome`]'s own doc: a job that arrived
/// as a REPLACEMENT for a different posting is `Rescued` whatever else
/// it did, because "a second copy of this release saved it" is the fact
/// worth counting and it is invisible from the article counters alone.
/// Below that, a completion whose payload had to be rebuilt is
/// `Repaired` - `bad_blocks` is the verifier's own final count and is
/// `None` where nothing verified at all, which is not evidence of
/// anything and correctly reads as a plain completion.
fn provquality_outcome(j: &Job) -> crate::provquality::Outcome {
    use crate::provquality::Outcome;
    let done = j.state == JobState::Completed;
    if done && !j.alt_from.is_empty() {
        Outcome::Rescued
    } else if !done {
        Outcome::Failed
    } else if j.bad_blocks.is_some_and(|b| b > 0) {
        Outcome::Repaired
    } else {
        Outcome::Completed
    }
}

/// The tail itself: a verbatim move of the worker's old inline closure
/// (tasks.rs `run_worker`), with the captured state read off the ticket.
/// Runs settle-result filing, the suspended/park-on-full-disk arms,
/// verdict + stats onto the record, `finalize_completed`, hooks, `park`.
///
/// `gen0` is the round of the record's life the LANE took custody of,
/// sampled by `submit` under the same hold that wrote `Finishing`. It is
/// a parameter and not a local sample on purpose - see the note there.
pub(super) async fn run_tail(d2: Arc<Daemon>, t: PostprocTicket, gen0: (u32, u64)) {
    let PostprocTicket {
        job: job2,
        fetch,
        verifier,
        shaper,
        resume_route,
        log_mark,
        dl_bytes,
        dl_secs,
        on_disk_bytes,
        index_job_guard,
        insurance,
        #[cfg(feature = "indexer")]
        oracle_samples,
        prov_facts,
        prov_post_unix,
    } = t;
    let _index_job_guard = index_job_guard;
    // When this tail started, for `Job::postproc_secs`. Taken before
    // the oracle fold below rather than after `fetch.await`, because the
    // fold takes the index write mutex and a wait there is time the user
    // spends looking at a `Finishing` row like any other.
    let tail_began = Instant::now();
    // M29: fold this job's per-article outcomes into the availability
    // ledger. On the lane, not on the runner - `with_index` waits on
    // the index write mutex, and a wait there stops the queue picking
    // at all (see `settle_job_tail`). Here the wait costs one lane
    // slot, which the lane's own backpressure already accounts for and
    // reports as a hold.
    #[cfg(feature = "indexer")]
    fold_oracle_samples(&d2, &job2, oracle_samples).await;
    let res = match fetch.await {
        Ok(r) => r,
        Err(e) => Err(anyhow::anyhow!("download task panicked: {e}")),
    };
    // The download is over: hand the operating system back
    // every output file descriptor before anything else runs.
    //
    // `Extractor::finish` deliberately KEEPS its writers open
    // (see `release_outputs`), and the hub leaves the extractor
    // installed until the NEXT job starts - so on an idle
    // daemon a finished job's handles are held indefinitely.
    // On unix an unlinked file with a live descriptor keeps
    // its blocks, and unlinking those files is exactly what
    // happens after a download: cleanup deletes the volumes,
    // then an *arr imports the release and removes the
    // folder. The space never came back, the folder would not
    // delete over a share that cannot remove an open file,
    // and restarting the daemon was the only cure (reported
    // on Unraid, 2 Aug). A FAILED or paused job holds its
    // partial volumes open just as long, so this sits above
    // every exit path below rather than in the completed arm.
    //
    // Parking, not clearing: the extractor stays installed,
    // so the shape/CRC latch below and `writers_snapshot`
    // keep working. Nothing that serves bytes needs these
    // handles - `serve_range` opens the path itself, and a
    // finished job streams from disk through
    // `find_completed_media` - and the sweeps and renames in
    // `finalize_completed` are happier with them closed.
    if let Some(ex) = &shaper
        && let Err(e) = ex.release_outputs()
    {
        warn!(target: "cleanup", "could not release the output handles: {e}");
    }
    // The engine's own pipeline is over, so its last activity token -
    // "extracting", written when the disk-unpack ladder began - has
    // stopped being true. Everything below is the daemon's tail, and it
    // says so from here on: see `Daemon::note_tail_stage`.
    // The id is read into a local FIRST, so the job lock is released
    // before the activity lock is taken. Same discipline as
    // `daemon_park`'s seam: a job lock held across another of the
    // daemon's mutexes orders the two the opposite way from every other
    // reader of this record, and that is how lock-order bugs are grown.
    let tail_id = job2.lock_ok().nzo_id.clone();
    d2.note_tail_stage(&tail_id, "finalizing");
    // The record may have left this lane's custody while the download
    // ran, and everything below here writes to it: terminal state,
    // statistics, timestamps, the finalize marker, the payload
    // directory, the pp-script and the notification targets.
    //
    // The fence used to start at the very last statement - `park_gen` -
    // so the guard covered the filing and nothing that had already
    // happened to the record by the time it was reached. One of the
    // NZBGet delete verbs files a `Finishing` job into history from
    // under the lane, and a RETRY of that row (retryable by design)
    // clears the tombstone and re-queues the SAME Arc one generation
    // on. The old tail then stamped `Completed` plus the old run's
    // statistics onto the freshly queued record, ran the whole
    // finalization over the retry's output directory - unlock, rename,
    // TV filing, the move to the destination folder - and fired the
    // pp-script and every notification target for it, before park
    // finally declined to file it (read-only sweep 2, H1).
    //
    // Checked here and again inside each write's own lock hold below:
    // this one is what stops the tail dead, those are what make the
    // guard and the write one operation.
    #[cfg(test)]
    {
        let seam = TAIL_GEN_BARRIER
            .lock_ok()
            .clone()
            .filter(|(id, _, _)| *id == job2.lock_ok().nzo_id);
        if let Some((_, open, release)) = seam {
            open.wait();
            release.wait();
        }
    }
    if !Daemon::same_generation(&job2.lock_ok(), Some(gen0)) {
        info!(
            target: "lane",
            "{}: the record left this post-processing tail's custody while it ran \
             (deleted, or deleted and sent round again) - leaving the round that owns it alone",
            job2.lock_ok().nzo_id
        );
        d2.park_gen(job2, Some(gen0));
        return;
    }
    // M23e: a pause aborted this job - put it back in the
    // queue (not history) so resume continues it from the
    // journal. If it somehow completed despite the abort,
    // fall through and file it normally.
    let was_suspended = {
        let g = job2.lock_ok();
        g.suspended && !g.tombstone
    };
    if was_suspended && res.is_err() {
        release_requeued_tail(&d2, &tail_id);
        {
            let mut j = job2.lock_ok();
            j.state = JobState::Queued;
            j.suspended = false;
            // The abort still ran whyslow::stamp at network-drain; that
            // verdict describes the stint that was cut short, not the
            // job, and the resumed run captures its own.
            j.clear_attempt_verdicts();
            // What is on disk, not what this run fetched:
            // the queue row reports its percentage from this
            // while paused, and a job paused twice would
            // otherwise report only the second stint. It was
            // not recorded here at all - a paused row read
            // 0% with the full size still to go, which is
            // the exact reading that has users deleting a
            // job whose journal is intact.
            j.downloaded_bytes = on_disk_bytes;
            info!(
                target: "pause",
                "{} parked back in the queue ({:.2} GB already on disk)",
                j.nzo_id,
                on_disk_bytes as f64 / 1e9
            );
        }
        d2.save_queue();
        return;
    }
    job2.lock_ok().suspended = false;
    // Retention insurance: this run banked a deferred row's payload and
    // owes it back to the QUEUE, never to history. Sits after the
    // suspended arm (a pause-abort during an insurance fetch is the
    // same re-queue, taken there) and before the disk-full park (an
    // insurance fetch that filled the disk must not be re-queued
    // unpaused under a hold it never asked to wait out). Same
    // no-await-since-the-generation-check safety as the suspended arm.
    //
    // Ok means the volumes are materialized and journaled: `fetched`
    // retires the row from the picker, and promotion is now just an
    // unpause - the ordinary run resumes from the journal and extracts
    // from disk. (A promotion that landed MID-fetch has already cleared
    // `paused`, so the re-queued row is picked up by the very next
    // ordinary pick and finishes the normal way.) Err keeps everything
    // the journal holds and climbs the bounded attempt ladder; a post
    // that is already dying is precisely the one the user must hear
    // about at promotion, from the run they asked for.
    if insurance && !job2.lock_ok().tombstone {
        release_requeued_tail(&d2, &tail_id);
        {
            let mut j = job2.lock_ok();
            j.state = JobState::Queued;
            // The abort/demote machinery may have judged this stint;
            // none of it may outlive the errand (a demote flag left set
            // would send the row through park's requeue arms later).
            j.demote = false;
            j.clear_attempt_verdicts();
            j.downloaded_bytes = on_disk_bytes;
            match &res {
                Ok(()) => {
                    j.fetched = true;
                    j.insurance_note.clear();
                    info!(
                        target: "insurance",
                        "{}: payload banked ({:.2} GB on disk) - extract runs at promotion",
                        j.nzo_id,
                        on_disk_bytes as f64 / 1e9
                    );
                }
                Err(e) => {
                    j.insurance_attempts += 1;
                    // The same sentence the log line carries, kept on
                    // the record so the queue row can say it too: a post
                    // whose articles are already going is the one thing
                    // the user has to hear about EARLY, and until now
                    // the ladder retired it in silence.
                    j.insurance_note = e.to_string();
                    info!(
                        target: "insurance",
                        "{}: background fetch stopped (attempt {}): {e} - progress kept in the journal",
                        j.nzo_id, j.insurance_attempts
                    );
                }
            }
        }
        d2.save_queue();
        return;
    }
    // TODO 332: A LONG REPAIR WAS FORECAST AND THIS RUN STOOD BACK FROM
    // IT, so the row owes itself to the QUEUE and never to history. The
    // whole feature's user-visible half is this arm: the job goes to the
    // back of the queue ONCE, carrying a reason the drawer prints, so
    // the person has a chance to see what is coming and stop it.
    //
    // ASKED OF THE HANDLE, NOT OF `res`, and that is the load-bearing
    // choice. Two repair sites can defer and they surface it differently
    // - the download disk repair unwinds with `RepairError::Deferred`,
    // so `res` is an `Err`, while the late-set pass answers a tuple and
    // can only `break`, so `res` is `Ok` and the run "succeeded" with a
    // late set unrepaired. One gate, read once, covers both; keying off
    // the error would have filed the second case Completed over a set
    // nothing repaired.
    //
    // THE MARK IS SET HERE AND NOWHERE ELSE. `repair_deferred` is what
    // makes the policy "defer once, then repair": the worker ANDs it
    // into `JobSpec::defer_long_repair`, so the next pass arms no veto,
    // forecasts the same long repair and gets on with it. Setting it in
    // the same lock hold as the requeue is what stops a job that defers
    // from cycling forever, which is the one failure this feature can
    // cause on its own.
    //
    // Sits BELOW the insurance arm (an insurance fetch extracts nothing
    // and arms no veto, so it cannot reach here) and ABOVE the disk-full
    // park, whose hold is about a resource this row is not waiting on.
    // Same no-await-since-the-generation-check safety as both.
    //
    // Nothing on disk is lost: the veto is answered before the fold,
    // before the solve and before the patch, so the payload and the
    // journal are exactly what the download left, and the second pass
    // resumes from them.
    //
    // THE ID IS TAKEN FIRST, on purpose: `park_gen` holds a job record
    // and then reaches for `tail_cancel` to release the handle, so
    // taking the two the other way round here would be a lock-order
    // inversion between two live paths. One `let` is what keeps it a
    // job-then-hub read like every other.
    let deferred_repair = {
        let id = job2.lock_ok().nzo_id.clone();
        d2.hub
            .tail_cancel
            .lock_ok()
            .get(&id)
            .and_then(|c| c.repair_deferred())
    };
    if let Some(d) = deferred_repair
        && !job2.lock_ok().tombstone
    {
        release_requeued_tail(&d2, &tail_id);
        {
            let mut j = job2.lock_ok();
            j.state = JobState::Queued;
            // Never again for this job - see `Job::repair_deferred`.
            j.repair_deferred = true;
            // The abort/demote machinery may have judged this stint and
            // none of it may outlive the errand, exactly as the
            // insurance arm says of the same flag.
            j.demote = false;
            j.clear_attempt_verdicts();
            j.downloaded_bytes = on_disk_bytes;
            // The watchdog's own scheduling state, used for what it is
            // for: `deferred` is what `pick_job` reads to run this row
            // only when nothing else is runnable, which IS "the back of
            // the queue", and the drawer prints `defer_reason` with
            // "tried <t> ago" off the stamp. The stamp goes on WITH the
            // flag, never apart from it (see `daemon_park`'s demote arm).
            j.deferred = true;
            j.defer_at = unix_now().max(0) as u64;
            // `defer_count` IS DELIBERATELY NOT TOUCHED. It is the
            // SLOW-JOB watchdog's own ladder budget - `stall`'s
            // `defer_count >= 3` is what stops a job that keeps
            // stalling from being demoted forever - and this deferral
            // is not a stall and is bounded by something else entirely
            // (`repair_deferred`, which allows exactly one). Counting
            // it here would spend a third of a budget belonging to a
            // different mechanism, and a download that had been
            // demoted twice for being slow would silently lose the
            // watchdog's last turn to a repair notice.
            //
            // AND THE BACK OF THE QUEUE IS WHERE THE ROW GOES, not a
            // timer: `pick_job` runs a `deferred` row only when nothing
            // else is runnable, which is the ruling's own words. On an
            // otherwise EMPTY queue that means the job comes straight
            // back and repairs at once - the notice has been published
            // on the row either way, and inventing a minimum wait here
            // would be the "block until I answer" the ruling refuses.
            // MINUTES, never a countdown: `est_secs` is an order of
            // magnitude fitted to two points on one box - see
            // `par2repair::RepairForecast::est_secs`. `0` is the shape
            // nobody has measured, and saying nothing about time is the
            // honest answer for it.
            j.defer_reason = if d.est_secs > 0 {
                format!(
                    "this download needs a long repair - roughly {} minute(s) to rebuild {} \
                     block(s). It goes ahead on its own next time round; remove it now if you \
                     would rather not wait.",
                    d.est_secs.div_ceil(60),
                    d.missing_blocks
                )
            } else {
                format!(
                    "this download needs a long repair to rebuild {} block(s). It goes ahead \
                     on its own next time round; remove it now if you would rather not wait.",
                    d.missing_blocks
                )
            };
            info!(
                target: "repair",
                "{}: a long repair was forecast ({} block(s), about {} minute(s)) - the job \
                 goes back to the queue once so it can be stopped; the next pass repairs it",
                j.nzo_id,
                d.missing_blocks,
                d.est_secs.div_ceil(60)
            );
        }
        d2.save_queue();
        return;
    }
    // Mid-download disk full: park under the min-free hold
    // instead of failing - see `park_on_full_disk`.
    if park_on_full_disk(&d2, &job2, res.as_ref().err(), on_disk_bytes, gen0).await {
        return;
    }
    let demoted = {
        let mut j = job2.lock_ok();
        // The check and the first write it guards, under ONE hold. The
        // disk-full arm above awaits, so the entry check is stale by
        // the time this runs.
        if !Daemon::same_generation(&j, Some(gen0)) {
            None
        } else {
            match &res {
                Ok(_) => {
                    j.state = JobState::Completed;
                    j.fetched = true;
                }
                Err(e) => record_failure(&mut j, e, log_mark),
            }
            j.downloaded_bytes = dl_bytes;
            j.elapsed_secs = dl_secs;
            // A verdict only where something actually verified.
            // `live_counts()` is (ok + bad, bad): no verifier at
            // all (par2-less post) and a verifier that mapped
            // nothing (the resume case) both check zero blocks,
            // and neither is evidence the payload is clean. Keep
            // an earlier run's verdict rather than overwriting it
            // with "unknown" - a retry that maps nothing in
            // stream must not erase what the first pass proved.
            let (checked, bad) = verifier.as_ref().map_or((0, 0), |v| v.live_counts());
            if checked > 0 {
                j.bad_blocks = Some(bad);
                j.verify_blocks = checked;
            }
            // Latch the shape for history. Keep whatever a
            // previous run learned if this one recognized
            // nothing (a resume maps nothing in-stream, and
            // reporting "no archive" for a retried RAR5 set
            // would be a downgrade, not an update).
            if let Some(tag) = shaper.as_ref().and_then(|e| e.archive_shape()) {
                j.archive_shape = tag.tag();
            }
            // Same latch-don't-downgrade rule, same reason:
            // a resumed run maps nothing in-stream, and the
            // headers this key came from are not on disk to
            // read again.
            if let Some((_, crc)) = shaper.as_ref().and_then(|e| e.inner_crc()) {
                j.inner_crc = crc;
            }
            // TODO 309: which route THIS run's resume took, and
            // deliberately NOT under the latch rule the two above
            // share. Their fact is a property of the SET and is
            // unreadable on a run that mapped nothing, so keeping
            // an earlier answer is an improvement. The route is a
            // property of the RUN, sitting beside `downloaded_bytes`
            // and `elapsed_secs`, which are overwritten every time
            // for the same reason: a report that showed this run's
            // figures under the previous run's route would be
            // describing two different downloads at once. So it is
            // written unconditionally, `None` included - a retry
            // that resumed nothing correctly says nothing.
            j.resume_route = resume_route;
            j.finished_at = Some(Instant::now());
            j.finished_unix = Some(unix_now());
            // A demotion only HAPPENED if the watchdog's abort
            // actually took the download down. When the flag
            // loses the race with the finish line the job is a
            // plain completion: it gets its hooks below, and
            // park files it to history (clearing the flag)
            // instead of re-queueing a finished release.
            Some(res.is_err() && j.demote)
        }
    };
    let Some(demoted) = demoted else {
        info!(
            target: "lane",
            "{}: the record was sent round again while this tail was settling - \
             leaving its verdict, its files and its hooks to the round that owns it",
            job2.lock_ok().nzo_id
        );
        d2.park_gen(job2, Some(gen0));
        return;
    };
    // Feed the watchdog's reference: every job's average
    // network rate is an observed "the line can do this"
    // sample (short bursts are too noisy to count).
    if dl_secs >= 0.5 && dl_bytes > 0 {
        let avg = (dl_bytes as f64 / dl_secs) as u64;
        d2.best_rate_bps.fetch_max(avg, Ordering::Relaxed);
    }
    finalize_completed_gen(&d2, &job2, Some(gen0)).await;
    // AFTER finalize, deliberately: `settle_locked_failure` inside it
    // can flip a password-locked Failed record to Completed, and the
    // quality ledger must file the outcome history will show - not the
    // one the verdict block wrote a few lines earlier. The fold's own
    // generation fence covers the await this ordering introduces.
    fold_provider_quality(&d2, &job2, prov_facts, prov_post_unix, demoted, gen0);
    settle_manifest_and_deferred_par2_sweep(
        &d2,
        &job2,
        verifier.as_ref(),
        shaper.as_ref(),
        Some(gen0),
    )
    .await;
    // A watchdog demotion is not a completion - no
    // script and no notification; park() requeues it
    // deferred.
    //
    // Awaited, and awaited HERE: the next statement files this job into
    // history, and history saying "Completed" is what a SAB client
    // imports on. The post-processing script is the step most likely to
    // still be moving the payload, so it has to be finished before the
    // *arr is told where to find it. Only the script is waited for -
    // see `run_post_job_hooks_before_park`.
    //
    // What it costs, so nobody has to rediscover it: a slow script now
    // holds this lane slot for its whole run (bounded by
    // `script_timeout_secs`, an hour by default) instead of being cut
    // loose onto the blocking pool, so a script that takes minutes is
    // post-processing capacity spent - which is what a post-processing
    // step IS, and what the lane's width and its backpressure hold
    // exist to express.
    if !demoted {
        crate::hooks::run_post_job_hooks_before_park(&d2, &job2, Some(gen0)).await;
    }
    // The tail is over: record what it cost. Written under the same
    // generation fence as every other stat this tail owns - a record
    // that left this lane's custody belongs to a live download now, and
    // stamping it with THIS run's timing would be describing the wrong
    // job (read-only sweep 2, H1).
    let tail_secs = tail_began.elapsed().as_secs_f64();
    {
        let mut j = job2.lock_ok();
        if Daemon::same_generation(&j, Some(gen0)) {
            j.postproc_secs = tail_secs;
            // Closes the bracket `tasks.rs` opened at pick: everything
            // this job printed lies between the two, and `mode=report`
            // slices exactly that. Taken here rather than after `park`
            // because park is where the record leaves the queue.
            j.log_end = nzbkit::logtee::mark();
        }
    }
    // Said out loud only when it is worth saying. Post-processing that
    // outlasts the download it followed is the shape a user reports as
    // "stuck at 100%", and until now the log recorded no trace of it at
    // all - so the one line that names the cost is worth more than the
    // silence it replaces. The threshold is deliberately generous: a
    // repair or a big unpack legitimately takes minutes, and a warning
    // that fires on healthy work is a warning people learn to skip.
    if tail_secs >= TAIL_SLOW_SECS {
        warn!(
            target: "lane",
            "{}: post-processing took {tail_secs:.0}s after a {dl_secs:.0}s download - \
             the queue row showed this as a finishing job the whole time",
            tail_id
        );
    }
    // With the generation this lane started on: a delete verb can file
    // this job into history mid-tail, and a retry of that row re-queues
    // the same Arc. Parking it then would consume the retry.
    d2.park_gen(job2, Some(gen0));
}

/// M29: fold one job's per-article outcomes into the availability
/// ledger, on the lane.
///
/// Out of [`run_tail`] on 7 Sep 2026 (claim `debt-split-hot-files-7sep`)
/// at 472 of the size gate's 500-line function ceiling. Verbatim,
/// including the bound and the reasoning behind it; the emptiness guard
/// came in with it.
#[cfg(feature = "indexer")]
async fn fold_oracle_samples(
    d2: &Arc<Daemon>,
    job2: &Arc<Mutex<Job>>,
    oracle_samples: Vec<nzbkit::oracle::Sample>,
) {
    if !oracle_samples.is_empty() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|t| t.as_secs() as i64)
            .unwrap_or(0);
        let d3 = d2.clone();
        let n = oracle_samples.len();
        // Read into a local so the job lock is not held across the
        // activity lock inside `with_index_for_tail` (see `tail_id`
        // below for the ordering rule).
        let fold_id = job2.lock_ok().nzo_id.clone();
        // A blocking SQLite fold does not belong on an async worker,
        // and this one has a whole tail waiting behind it either way.
        //
        // BOUNDED, and that bound is load-bearing. On 20 Aug 2026 an
        // index scan lane wedged mid-I/O against a provider that had
        // stopped answering and held the index write mutex while it
        // sat there; this fold waited 8m46s for it, and because the
        // fold runs before `fetch.await` the whole tail waited with it,
        // showing the user a finishing row that did nothing for nine
        // minutes. The runner is already protected from that exact
        // shape (`index_gate_rendezvous`, issue #38's second wedge);
        // the tail was not.
        //
        // Giving up loses availability samples for one job, which is
        // sampled telemetry and the cheapest thing in this function.
        // The job's own completion is not negotiable against it.
        let folded = tokio::task::spawn_blocking(move || {
            d3.with_index_for_tail(&fold_id, |ix| ix.oracle_ingest(&oracle_samples, now).ok())
                .is_some()
        })
        .await
        .unwrap_or(false);
        if !folded {
            info!(
                target: "oracle",
                "index busy for {}s - dropping {n} availability sample(s) rather than \
                 holding this job's post-processing behind it",
                Daemon::TAIL_INDEX_WAIT.as_secs()
            );
        }
    }
}

/// Everything the record wears when the run FAILED: the state, the
/// message, the failure code, the clauses the message earns, and the
/// diagnostic snapshot.
///
/// Out of [`run_tail`]'s terminal-state match on 7 Sep 2026 (claim
/// `debt-split-hot-files-7sep`) at 472 of the size gate's 500-line
/// function ceiling. Verbatim, one indent level out; every comment came
/// with the statement it explains.
fn record_failure(j: &mut Job, e: &anyhow::Error, log_mark: u64) {
    j.state = JobState::Failed;
    j.fail_message = e.to_string();
    // TODO 307 item 1: the pipeline's own verdict, taken
    // off the error rather than read back out of the
    // sentence it just wrote. `None` for an error no
    // producer classified - an `io::Error` from a move,
    // a config fault - and the classifier below then
    // answers exactly what it always did.
    j.fail_code = crate::failkind::code_of_error(e);
    // TODO §77: fold the pre-flight sample into
    // the failure evidence. "It was already
    // short when you added it" and "it rotted
    // out from under the download" call for
    // different things - a replacement from the
    // indexer versus a retry - and after the
    // fact nothing else can tell them apart.
    //
    // APPENDED, never prefixed: `fail_kind`, the
    // *arr health mapping and the diag tests all
    // key on the opening clause, exactly as the
    // segment census does in `incomplete_reason`.
    if let Some(h) = j.health.as_ref()
        && j.fail_kind().post_unavailable()
        && let Some(clause) = crate::health::failure_clause(h)
    {
        j.fail_message.push_str(&clause);
    }
    // A disk that filled up during the unpack is
    // the one failure where the fix is entirely
    // in the user's hands and the cost of the
    // retry is near zero: the spent-volume sweep
    // only removes volumes after a SUCCESSFUL
    // extraction, so the downloaded parts are
    // still on disk and mode=retry resumes from
    // the article journal without re-fetching a
    // byte. Say so, with the amount to free -
    // the extracted payload is roughly the size
    // of the set. APPENDED, same rule as the
    // health clause above.
    // Not for the mid-download halt: its verdict
    // already says the fetch resumes from the
    // journal, and "only the unpack re-runs"
    // would be flatly wrong for it.
    if crate::disk_full_failure(&j.fail_message) && !crate::disk_full_mid_download(&j.fail_message)
    {
        let clause = format!(
            "; free about {:.1} GB on that disk and hit Retry - the downloaded archive parts are kept, so nothing is re-downloaded and only the unpack re-runs",
            j.total_bytes as f64 / 1e9
        );
        j.fail_message.push_str(&clause);
    }
    // Keep the console block that explains the
    // one-liner. Failures are where a user
    // needs the log MOST and where it is least
    // likely to still be there when they look.
    j.fail_detail = crate::fail_detail_snapshot(log_mark);
}

#[cfg(test)]
mod tests {

    /// B125 (18 Nov 2026 sweep): the manifest's "when this job began" is
    /// when the RUN began; the queue time is only the fallback for a run
    /// restored without its stamp. And a retry starts a new run.
    #[test]
    fn the_manifest_dates_a_job_from_its_run_not_its_queueing() {
        let mut j = crate::job_from_json(&serde_json::json!({
            "nzo_id": "nzo-since", "name": "Show.S01E02", "nzb_path": "/tmp/x.nzb",
            "out_dir": "/tmp/o", "state": "Queued", "queued_unix": 1_000,
        }))
        .unwrap();
        assert_eq!(
            j.run_began_unix, None,
            "a restored record carries no run stamp"
        );
        assert_eq!(
            produced_since(&j),
            Some(1_000),
            "the fallback is the queue time"
        );
        j.run_began_unix = Some(5_000);
        assert_eq!(produced_since(&j), Some(5_000), "the run's own start wins");
        // The stamp: a fresh run takes now and keeps it; a run resuming
        // over bytes already on disk takes its queue time.
        j.run_began_unix = None;
        j.stamp_run_began();
        let first = j.run_began_unix.expect("stamped");
        assert!(first > 1_000, "a fresh run is stamped now");
        j.stamp_run_began();
        assert_eq!(j.run_began_unix, Some(first), "kept across a pause");
        j.run_began_unix = None;
        j.downloaded_bytes = 4096;
        j.stamp_run_began();
        assert_eq!(
            j.run_began_unix,
            Some(1_000),
            "a resumed run reads its queue time"
        );
    }
    use super::*;

    pub fn with_daemon(name: &str, f: impl FnOnce(&Arc<Daemon>)) {
        let dir = std::env::temp_dir().join(format!("nzbfast-lane-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let d = crate::testutil::test_daemon(&dir);
        f(&d);
        // A submission `f` made to a non-inline `PostprocLane` (`d.clone()`
        // held by a `tokio::spawn`ed supervisor) can still be writing
        // the queue store after `f` returns - `submit` only awaits its
        // supervisor when the lane is `inline`. Wait for the backlog to
        // drain before the tree comes down, or a still-running lane task
        // recreates it after the removal below
        // (`research/TMPDIR-SCRATCH-LEAK-2026-08-31.md` section 4).
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while d.postproc_backlog.load(Ordering::Relaxed) != 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "a lane submission from this fixture never drained its backlog"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        drop(d);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// ISSUE #18, both halves against one daemon.
    ///
    /// `par_cleanup` is ON by default and deleted the `.par2` files
    /// inside `finalize_completed_gen`; `write_manifest` was OFF by
    /// default when this was written (ON since 2 Sep 2026) and runs in
    /// [`run_tail`], AFTER that function returns. A
    /// crash in the window left the payload with no PAR2 and no manifest
    /// - the one state the manifest exists to prevent. The fix defers
    /// the deletion past the write, and the two halves are only ever
    /// right TOGETHER: hold `par2` back and never sweep it and the
    /// recovery files stay forever; sweep it without holding it back and
    /// they are deleted twice, the second time from the manifest's own
    /// directory. So the list and the predicate are pinned here, in the
    /// module that owns the second half.
    ///
    /// The manifest-OFF configuration is asserted FIRST and is what
    /// made this a safe fix: with no manifest owed nothing is deferred
    /// and the finalize sweep list is byte-for-byte what it always was.
    /// It is no longer the default - §310 turned `write_manifest` on -
    /// but it is still the state a user who unticks the box is in, and
    /// it is still the arm that proves the deferral is scoped rather
    /// than unconditional, so every arm below stores the flag it means
    /// rather than inheriting one.
    #[test]
    fn the_par2_sweep_is_deferred_only_while_the_settle_manifest_is_owed() {
        with_daemon("par2defer", |d| {
            use crate::job::{finalize_cleanup_exts, par2_sweep_deferred};
            // Manifest OFF, cleanup on: nothing deferred, and the
            // sweep list is what it was before §310 existed.
            d.write_manifest.store(false, Ordering::Relaxed);
            d.par_cleanup.store(true, Ordering::Relaxed);
            assert!(!par2_sweep_deferred(d));
            assert!(
                finalize_cleanup_exts(d).iter().any(|x| x == "par2"),
                "with no manifest owed the finalize sweep still takes the recovery files"
            );

            // Manifest on: the finalize sweep must NOT take them, and
            // the tail must know to.
            d.write_manifest.store(true, Ordering::Relaxed);
            assert!(par2_sweep_deferred(d));
            assert!(
                !finalize_cleanup_exts(d).iter().any(|x| x == "par2"),
                "the recovery files are the only proof until the manifest lands"
            );

            // Nobody sweeping par2 at all: the manifest changes nothing,
            // or turning it on would start deleting recovery data for a
            // user who asked for it to be kept.
            d.par_cleanup.store(false, Ordering::Relaxed);
            assert!(!par2_sweep_deferred(d));
            assert!(!finalize_cleanup_exts(d).iter().any(|x| x == "par2"));

            // The hand-written entry sits in the identical window, so it
            // is deferred too - a predicate that only knew about
            // `par_cleanup` would leave that user in it.
            d.cleanup_exts.lock_ok().push("par2".to_string());
            assert!(par2_sweep_deferred(d));
            assert!(
                !finalize_cleanup_exts(d).iter().any(|x| x == "par2"),
                "a par2 the user listed by hand is held back the same way"
            );
            d.write_manifest.store(false, Ordering::Relaxed);
            assert!(finalize_cleanup_exts(d).iter().any(|x| x == "par2"));

            // Everything else on the list is untouched by any of it.
            d.cleanup_exts.lock_ok().push("nfo".to_string());
            d.write_manifest.store(true, Ordering::Relaxed);
            assert!(finalize_cleanup_exts(d).iter().any(|x| x == "nfo"));
        });
    }

    /// The delete arms reach the right job's recovery fetches and only
    /// that job's. The registry is keyed by owning nzo_id precisely
    /// because the hub's own abort handles are not - aiming a cancel at
    /// the wrong job is the hazard `owns_hub` exists for, and this
    /// registry must not reintroduce it under a new name.
    #[test]
    fn cancel_tail_fetches_hits_the_named_owner_only() {
        with_daemon("cancel", |d| {
            let mine = Arc::new(crate::repair::SideCancel::new());
            let other = Arc::new(crate::repair::SideCancel::new());
            {
                let mut m = d.hub.tail_cancel.lock_ok();
                m.insert("SABnzbd_nzo_mine".to_string(), mine.clone());
                m.insert("SABnzbd_nzo_other".to_string(), other.clone());
            }
            cancel_tail_fetches(d, |id| id == "SABnzbd_nzo_mine");
            assert!(mine.is_cancelled(), "the deleted job's fetches stop");
            assert!(
                !other.is_cancelled(),
                "a job nobody deleted keeps fetching - this is the owns_hub hazard"
            );

            // An id with no registration (a queued job that never ran, a
            // job already parked) is skipped, never a panic.
            cancel_tail_fetches(d, |id| id == "SABnzbd_nzo_ghost");

            // "all" reaches everything, which is what a delete-all asks
            // for.
            cancel_tail_fetches(d, |_| true);
            assert!(other.is_cancelled());
        });
    }

    /// The drain-side clear is kind-scoped. `queue_hold` is one slot for
    /// every guard, so the interesting case is not "does it clear its
    /// own" but "does it leave the others alone" - a tail parking while
    /// the disk guard holds the queue must not report the queue running.
    #[test]
    fn clear_postproc_hold_takes_only_its_own_kind() {
        with_daemon("hold", |d| {
            *d.queue_hold.lock_ok() = Some(("postproc".into(), 4.0, 4.0));
            clear_postproc_hold(d);
            assert!(d.queue_hold.lock_ok().is_none(), "its own hold clears");

            *d.queue_hold.lock_ok() = Some(("disk".into(), 1.5, 20.0));
            clear_postproc_hold(d);
            assert_eq!(
                d.queue_hold.lock_ok().as_ref().map(|(k, ..)| k.clone()),
                Some("disk".to_string()),
                "a min-free hold raised while a tail finished must survive"
            );

            *d.queue_hold.lock_ok() = Some(("quota".into(), 50.0, 50.0));
            clear_postproc_hold(d);
            assert_eq!(
                d.queue_hold.lock_ok().as_ref().map(|(k, ..)| k.clone()),
                Some("quota".to_string()),
                "so must a quota hold"
            );

            // Nothing held: still a no-op, never a panic.
            *d.queue_hold.lock_ok() = None;
            clear_postproc_hold(d);
            assert!(d.queue_hold.lock_ok().is_none());
        });
    }

    /// X5-03 section 9c: the insurance arm and `finalize_completed_gen`
    /// are only ever correct TOGETHER, and in ONE order. A banking run
    /// re-queues the row and returns from the insurance arm before
    /// finalize retires it; a promotion run has nothing to re-queue and
    /// falls through to finalize. Moved below finalize, both break
    /// silently - a banked payload's journal would be unlinked there and
    /// the promotion would report the whole bank as missing segments,
    /// the exact 25 Aug 2026 `no_extract` A/B failure. Nothing else
    /// checks the ordering, and a runtime test would have to lose a race
    /// to notice a hoist - source-scanning, like
    /// `every_queue_hold_set_edge_goes_through_one_helper` in
    /// `tasks_tests.rs`.
    #[test]
    fn the_insurance_arm_returns_before_finalize_ever_runs() {
        let src = include_str!("postproc.rs");
        let body = src
            .split_once("pub(super) async fn run_tail(")
            .expect("run_tail exists")
            .1
            .split_once("\n#[cfg(test)]\nmod tests {")
            .expect("run_tail is the last item before the test module")
            .0;
        let insurance = body
            .find("if insurance && !job2.lock_ok().tombstone {")
            .expect("the insurance arm exists in run_tail");
        let finalize = body
            .find("finalize_completed_gen(&d2, &job2, Some(gen0)).await;")
            .expect("the finalize call exists in run_tail");
        assert!(
            insurance < finalize,
            "the insurance arm must sit ABOVE finalize_completed_gen - \
             moved below it, a banked payload's journal is unlinked \
             before the re-queue that was meant to keep it"
        );
    }

    /// A ticket for a job that is already whole on disk: the download
    /// task hands back Ok immediately, so the tail is all that runs.
    fn done_ticket(d: &Arc<Daemon>, job: &Arc<Mutex<Job>>) -> PostprocTicket {
        PostprocTicket {
            job: job.clone(),
            fetch: tokio::spawn(async { Ok(()) }),
            verifier: None,
            shaper: None,
            resume_route: None,
            log_mark: 0,
            dl_bytes: 1_000,
            dl_secs: 1.0,
            on_disk_bytes: 1_000,
            index_job_guard: d.begin_index_job(),
            insurance: false,
            // No articles were fetched, so there is nothing for the
            // availability ledger to learn.
            #[cfg(feature = "indexer")]
            oracle_samples: Vec::new(),
            // ...nor for the provider-quality ledger, for the same
            // reason: no provider took part in this ticket.
            prov_facts: Vec::new(),
            prov_post_unix: 0,
        }
    }

    /// The lane tail belongs to ONE round of a record's life, and the
    /// fence used to start at its very last statement.
    ///
    /// `park_gen` carries the generation, so the FILING declined a
    /// record that had been retried out from under the tail - but
    /// everything ahead of it did not. A delete verb files a `Finishing`
    /// job into history, the user retries that row (retryable by
    /// design), and the same Arc comes back to the queue one generation
    /// on. The old tail then stamped `Completed` and the old run's
    /// statistics onto the freshly queued record, ran the whole
    /// finalization over the retry's output directory, and fired the
    /// pp-script and every notification target for a release that was at
    /// that moment waiting to download again (read-only sweep 2, H1).
    ///
    /// Driven through `TAIL_GEN_BARRIER` because the window between the
    /// download resolving and the first write is zero-width without one.
    /// Both directions in one test on purpose: the seam is a global, and
    /// a guard that declines everything would pass the stale half alone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_lane_tail_never_writes_over_a_record_that_was_retried_out_from_under_it() {
        let dir = std::env::temp_dir().join(format!("nzbfast-lane-tailgen-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let d = crate::testutil::test_daemon(&dir);

        // --- the stale direction ---------------------------------------
        let out = crate::naming::out_dir(&d).join("Laned.Release");
        std::fs::create_dir_all(&out).expect("payload dir");
        let job = Arc::new(Mutex::new(
            job_from_json(&json!({
                "nzo_id": "nzo-tailgen-1",
                "name": "Laned.Release",
                "nzb_path": dir.join("laned.nzb").to_string_lossy(),
                "out_dir": out.to_string_lossy(),
                "state": "Queued",
            }))
            .expect("job"),
        ));
        // What the lane submission does before it hands the ticket over,
        // including the generation sample that goes with the ticket.
        let gen0 = {
            let mut j = job.lock_ok();
            j.state = JobState::Finishing;
            Daemon::record_generation(&j)
        };
        d.queue.lock_ok().push_back(job.clone());

        let open = Arc::new(std::sync::Barrier::new(2));
        let release = Arc::new(std::sync::Barrier::new(2));
        *TAIL_GEN_BARRIER.lock_ok() =
            Some(("nzo-tailgen-1".to_string(), open.clone(), release.clone()));

        let ticket = done_ticket(&d, &job);
        let tail = tokio::spawn(run_tail(d.clone(), ticket, gen0));

        // The download has resolved and the tail has written nothing
        // yet. This is the window.
        let o2 = open.clone();
        tokio::task::spawn_blocking(move || o2.wait())
            .await
            .unwrap();
        // The delete verb: the Finishing row leaves the queue and is
        // filed into history, tombstoned.
        d.queue.lock_ok().retain(|j| !Arc::ptr_eq(j, &job));
        {
            let mut g = job.lock_ok();
            g.state = JobState::Failed;
            g.tombstone = true;
            g.delete_status = "MANUAL".into();
            g.fail_message = "deleted from the queue".into();
            g.finished_unix = Some(1);
        }
        d.history.lock_ok().push(job.clone());
        // ...and the user presses Retry on it, which is an instruction
        // to RUN: the tombstone goes and the same Arc is queued again,
        // one generation on.
        assert!(
            d.retry("nzo-tailgen-1"),
            "the filed delete row is retryable"
        );
        let r2 = release.clone();
        tokio::task::spawn_blocking(move || r2.wait())
            .await
            .unwrap();
        tail.await.expect("lane tail");
        *TAIL_GEN_BARRIER.lock_ok() = None;

        {
            let g = job.lock_ok();
            assert_eq!(
                g.state,
                JobState::Queued,
                "the stale tail stamped its own verdict onto the record the retry queued"
            );
            assert!(!g.fetched, "and reported the retry as already downloaded");
            assert!(
                !g.finalizing,
                "and left the retry carrying a finalize marker"
            );
        }
        assert!(
            d.queue
                .lock_ok()
                .iter()
                .any(|j| j.lock_ok().nzo_id == "nzo-tailgen-1"),
            "the stale tail pulled the freshly retried row out of the queue"
        );
        assert_eq!(
            d.history
                .lock_ok()
                .iter()
                .filter(|j| j.lock_ok().nzo_id == "nzo-tailgen-1")
                .count(),
            0,
            "and filed it into history, consuming the retry the user pressed"
        );

        // --- the live direction ----------------------------------------
        // Same tail, nothing taken away from it: it must still complete
        // the job and file it. A fence that declines everything would
        // look green above and break every download.
        let out2 = crate::naming::out_dir(&d).join("Ordinary.Release");
        std::fs::create_dir_all(&out2).expect("payload dir");
        let job2 = Arc::new(Mutex::new(
            job_from_json(&json!({
                "nzo_id": "nzo-tailgen-2",
                "name": "Ordinary.Release",
                "nzb_path": dir.join("ordinary.nzb").to_string_lossy(),
                "out_dir": out2.to_string_lossy(),
                "state": "Queued",
            }))
            .expect("job"),
        ));
        let gen2 = {
            let mut j = job2.lock_ok();
            j.state = JobState::Finishing;
            Daemon::record_generation(&j)
        };
        d.queue.lock_ok().push_back(job2.clone());
        run_tail(d.clone(), done_ticket(&d, &job2), gen2).await;
        {
            let g = job2.lock_ok();
            assert_eq!(
                g.state,
                JobState::Completed,
                "an untouched job still completes"
            );
            assert!(g.fetched);
        }
        assert_eq!(
            d.history
                .lock_ok()
                .iter()
                .filter(|j| j.lock_ok().nzo_id == "nzo-tailgen-2")
                .count(),
            1,
            "and the tail still files it into history"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// DT-03 (Gemini 4 sweep, 10 Nov 2026): every arm that hands the
    /// record back to the QUEUE gives back the hub registrations the run
    /// made. Before the fix a re-queued row kept `finalizing` in
    /// `activity` and its cancel handle in `tail_cancel`, so it read as a
    /// tail still running to the Undo, the stream admit and the pause.
    /// Three of the four arms driven for real; the fourth (the long
    /// repair deferral) needs a forecast 8,192-block repair to reach and
    /// takes the same one-line call.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_requeued_tail_leaves_no_hub_registration_behind() {
        let dir = std::env::temp_dir().join(format!("nzbfast-lane-requeue-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let d = crate::testutil::test_daemon(&dir);
        for arm in ["suspended", "insurance", "diskfull"] {
            let id = format!("nzo-requeue-{arm}");
            let out = crate::naming::out_dir(&d).join(format!("Requeue.{arm}"));
            std::fs::create_dir_all(&out).expect("payload dir");
            let job = Arc::new(Mutex::new(
                job_from_json(&json!({
                    "nzo_id": id,
                    "name": format!("Requeue.{arm}"),
                    "nzb_path": dir.join(format!("{arm}.nzb")).to_string_lossy(),
                    "out_dir": out.to_string_lossy(),
                    "state": "Queued",
                }))
                .expect("job"),
            ));
            let gen0 = {
                let mut j = job.lock_ok();
                j.state = JobState::Downloading;
                j.suspended = arm == "suspended";
                Daemon::record_generation(&j)
            };
            d.queue.lock_ok().push_back(job.clone());
            d.hub
                .tail_cancel
                .lock_ok()
                .insert(id.clone(), Arc::new(crate::repair::SideCancel::new()));
            let mut ticket = done_ticket(&d, &job);
            match arm {
                "suspended" => {
                    ticket.fetch = tokio::spawn(async { Err(anyhow::anyhow!("paused")) });
                }
                "insurance" => ticket.insurance = true,
                _ => {
                    d.min_free.store(u64::MAX, Ordering::Relaxed);
                    ticket.fetch = tokio::spawn(async {
                        Err(anyhow::anyhow!("out of disk space writing a volume"))
                    });
                }
            }
            run_tail(d.clone(), ticket, gen0).await;
            d.min_free.store(0, Ordering::Relaxed);
            assert_eq!(
                job.lock_ok().state,
                JobState::Queued,
                "{arm}: the fixture's own premise - the arm re-queued the row"
            );
            assert!(
                !d.hub.activity.lock_ok().contains_key(&id),
                "{arm}: a re-queued row still reads as a tail in `activity`"
            );
            assert!(
                !d.hub.tail_cancel.lock_ok().contains_key(&id),
                "{arm}: a re-queued row still holds its tail cancel handle"
            );
            assert_eq!(d.tail_phase(&id), None, "{arm}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A width-1 lane whose `submit` waits for its own supervisor, so a
    /// test can drive one ticket end to end. Byte-for-byte what
    /// `NZBFAST_POSTPROC_INLINE=1` builds, without touching the process
    /// environment (which every other test in this binary shares).
    fn inline_lane(d: &Arc<Daemon>) -> PostprocLane {
        PostprocLane {
            d: d.clone(),
            width: 1,
            inline: true,
            slots: Arc::new(tokio::sync::Semaphore::new(1)),
            // The DAEMON's counter, exactly as `new` takes it. A private
            // one here would compile and would quietly take the
            // `queue.idle` suppression out of every lane test - the
            // counter is only worth anything because `note_queue_idle`
            // reads the same cell the tickets move.
            backlog: d.postproc_backlog.clone(),
        }
    }

    /// The generation the tail is fenced to must be the one the LANE
    /// took custody of, not one sampled after its waits.
    ///
    /// `submit` marks the job `Finishing` and returns; the supervisor
    /// then waits for a run permit (width 2 by default, so a third
    /// finished job really does park there behind two unpacks) and
    /// `run_tail` then waits on the M29 oracle fold, which takes the
    /// index write mutex - a wait a retention reap has held for hours.
    /// gen0 was sampled after BOTH. A delete verb files the `Finishing`
    /// row into history and a retry of it re-queues the same Arc one
    /// generation on, so a delete+retry landing in either wait made gen0
    /// the RETRY's own generation and every fence downstream waved the
    /// stale tail through: Completed and the old run's statistics onto
    /// the queued record, finalization over the retry's directory, the
    /// pp-script and every notification target fired, and park consuming
    /// the retry (review sweep 3, H1).
    ///
    /// Driven through `SUBMIT_GEN_BARRIER`, which opens in exactly that
    /// interval - `TAIL_GEN_BARRIER` cannot reach it, because it sits on
    /// the far side of both waits.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_lane_fences_on_the_generation_it_took_custody_of() {
        let dir =
            std::env::temp_dir().join(format!("nzbfast-lane-submitgen-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let d = crate::testutil::test_daemon(&dir);

        let out = crate::naming::out_dir(&d).join("Waiting.Release");
        std::fs::create_dir_all(&out).expect("payload dir");
        let job = Arc::new(Mutex::new(
            job_from_json(&json!({
                "nzo_id": "nzo-submitgen-1",
                "name": "Waiting.Release",
                "nzb_path": dir.join("waiting.nzb").to_string_lossy(),
                "out_dir": out.to_string_lossy(),
                "state": "Downloading",
            }))
            .expect("job"),
        ));
        d.queue.lock_ok().push_back(job.clone());

        let open = Arc::new(std::sync::Barrier::new(2));
        let release = Arc::new(std::sync::Barrier::new(2));
        *SUBMIT_GEN_BARRIER.lock_ok() =
            Some(("nzo-submitgen-1".to_string(), open.clone(), release.clone()));

        let lane = inline_lane(&d);
        let ticket = done_ticket(&d, &job);
        let submitted = tokio::spawn(async move { lane.submit(ticket).await });

        // The job is Finishing, the ticket is in the lane, and the tail
        // has not started: this is the window the semaphore and the
        // oracle fold hold open in production.
        let o2 = open.clone();
        tokio::task::spawn_blocking(move || o2.wait())
            .await
            .unwrap();
        // The delete verb: a Finishing row leaves the queue tombstoned
        // and is filed into history.
        d.queue.lock_ok().retain(|j| !Arc::ptr_eq(j, &job));
        {
            let mut g = job.lock_ok();
            g.state = JobState::Failed;
            g.tombstone = true;
            g.delete_status = "MANUAL".into();
            g.fail_message = "deleted from the queue".into();
            g.finished_unix = Some(1);
        }
        d.history.lock_ok().push(job.clone());
        assert!(
            d.retry("nzo-submitgen-1"),
            "the filed delete row is retryable"
        );
        let r2 = release.clone();
        tokio::task::spawn_blocking(move || r2.wait())
            .await
            .unwrap();
        submitted.await.expect("lane submission");
        *SUBMIT_GEN_BARRIER.lock_ok() = None;

        {
            let g = job.lock_ok();
            assert_eq!(
                g.state,
                JobState::Queued,
                "the stale tail stamped its verdict onto the record the retry queued"
            );
            assert!(!g.fetched, "and reported the retry as already downloaded");
            assert!(
                !g.finalizing,
                "and left the retry carrying a finalize marker"
            );
        }
        assert!(
            d.queue
                .lock_ok()
                .iter()
                .any(|j| j.lock_ok().nzo_id == "nzo-submitgen-1"),
            "the stale tail pulled the freshly retried row out of the queue"
        );
        assert_eq!(
            d.history
                .lock_ok()
                .iter()
                .filter(|j| j.lock_ok().nzo_id == "nzo-submitgen-1")
                .count(),
            0,
            "and filed it into history, consuming the retry the user pressed"
        );

        // The live direction, through the same seam-less path: a lane
        // submission nobody touched still completes and files its job. A
        // fence that declined everything would pass the half above and
        // break every download.
        let out2 = crate::naming::out_dir(&d).join("Untouched.Release");
        std::fs::create_dir_all(&out2).expect("payload dir");
        let job2 = Arc::new(Mutex::new(
            job_from_json(&json!({
                "nzo_id": "nzo-submitgen-2",
                "name": "Untouched.Release",
                "nzb_path": dir.join("untouched.nzb").to_string_lossy(),
                "out_dir": out2.to_string_lossy(),
                "state": "Downloading",
            }))
            .expect("job"),
        ));
        d.queue.lock_ok().push_back(job2.clone());
        inline_lane(&d).submit(done_ticket(&d, &job2)).await;
        assert_eq!(
            job2.lock_ok().state,
            JobState::Completed,
            "an untouched submission still completes"
        );
        assert_eq!(
            d.history
                .lock_ok()
                .iter()
                .filter(|j| j.lock_ok().nzo_id == "nzo-submitgen-2")
                .count(),
            1,
            "and the lane still files it into history"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `queue.idle` must never be said while a tail still owes its
    /// `job.completed` - including a tail that is, at that instant, in
    /// neither the queue nor history.
    ///
    /// The lane runs tails concurrently (`postproc_jobs`, default 2), so
    /// two jobs' parks overlap. `park_gen` retains the row out of the
    /// queue a hundred lines before it pushes the record into history,
    /// and it ends with `note_queue_idle`, whose scan asks only the
    /// QUEUE. Job A's park landing inside job B's window therefore saw
    /// an empty queue, won the latch CAS and announced the drain between
    /// the two `job.completed`s - with B in neither list for a
    /// subscriber that reacted by reading history for what had just
    /// finished (23 Aug 2026, off the `queue_handoff` ring dump).
    ///
    /// Driven by moving the tickets by hand rather than by racing two
    /// real tails: the ordering under test is an INVARIANT of the
    /// counter, and the two tails on the fixture that found this park
    /// about 16 ms apart, either way round on a loaded box. The events
    /// this asserts on are the real ones - `park_gen` emits them.
    #[test]
    fn an_overlapping_tail_holds_the_idle_edge_until_it_has_completed() {
        let dir = std::env::temp_dir().join(format!("nzbfast-lane-idle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let d = crate::testutil::test_daemon(&dir);
        let lane = inline_lane(&d);

        let park_me = |id: &str, name: &str| {
            let out = crate::naming::out_dir(&d).join(name);
            let job = Arc::new(Mutex::new(
                job_from_json(&json!({
                    "nzo_id": id,
                    "name": name,
                    "nzb_path": dir.join("x.nzb").to_string_lossy(),
                    "out_dir": out.to_string_lossy(),
                    "state": "Completed",
                    "finished_unix": 1,
                }))
                .expect("job"),
            ));
            d.queue.lock_ok().push_back(job.clone());
            job
        };
        let a = park_me("nzo-laneidle-a", "Overlap.A");
        let b = park_me("nzo-laneidle-b", "Overlap.B");
        // Armed the way an add arms it: both tails are in the lane's
        // custody, which is the state two overlapping parks start from.
        d.queue_idle_latch.store(false, Ordering::Relaxed);
        let seat_a = lane.reserve();
        let seat_b = lane.reserve();

        // A parks first and finds an empty queue - B's row is still in
        // it here, but B's own park will take it out long before B's
        // record reaches history, and this is the emit that used to run
        // in that window.
        d.park_gen(a, None);
        d.queue.lock_ok().clear();
        d.park_gen(b, None);
        let kinds = |d: &Arc<Daemon>| -> Vec<String> {
            d.life_since(0)
                .0
                .iter()
                .filter_map(|e| e["kind"].as_str())
                .filter(|k| k.starts_with("job.completed") || *k == "queue.idle")
                .map(str::to_string)
                .collect()
        };
        assert_eq!(
            kinds(&d),
            vec!["job.completed", "job.completed"],
            "the drain was announced while a tail was still in the lane"
        );

        // The tails leave. Only the LAST ticket may say it, and it must:
        // every `note_queue_idle` the parks made was suppressed, so a
        // ticket that stayed silent would lose the edge altogether and
        // with it the queue-finished action.
        drop(seat_a);
        assert_eq!(
            kinds(&d),
            vec!["job.completed", "job.completed"],
            "a lane that is still busy has not drained"
        );
        drop(seat_b);
        assert_eq!(
            kinds(&d),
            vec!["job.completed", "job.completed", "queue.idle"],
            "the last ticket out owes the edge its parks could not say"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_suspended_job_requeues_without_waiting_on_saturated_postproc_slots() {
        let dir =
            std::env::temp_dir().join(format!("nzbfast-lane-suspend-fast-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let d = crate::testutil::test_daemon(&dir);
        let lane = PostprocLane::new(d.clone());

        // Saturate every PostprocLane slot to simulate busy repairs/unpacks.
        let mut held = Vec::new();
        for _ in 0..lane.width {
            held.push(lane.slots.clone().acquire_owned().await.unwrap());
        }

        let id = "nzo-fast-suspend-1";
        let out = crate::naming::out_dir(&d).join("Fast.Suspend");
        std::fs::create_dir_all(&out).expect("payload dir");
        let job = Arc::new(Mutex::new(
            job_from_json(&json!({
                "nzo_id": id,
                "name": "Fast.Suspend",
                "nzb_path": dir.join("fast.nzb").to_string_lossy(),
                "out_dir": out.to_string_lossy(),
                "state": "Queued",
            }))
            .expect("job"),
        ));
        {
            let mut j = job.lock_ok();
            j.state = JobState::Downloading;
            j.suspended = true;
        }
        d.queue.lock_ok().push_back(job.clone());
        d.hub.activity.lock_ok().insert(id.to_string(), "fetching");
        d.hub
            .tail_cancel
            .lock_ok()
            .insert(id.to_string(), Arc::new(crate::repair::SideCancel::new()));

        let mut ticket = done_ticket(&d, &job);
        ticket.fetch = tokio::spawn(async { Err(anyhow::anyhow!("paused")) });
        ticket.on_disk_bytes = 123_456;

        lane.submit(ticket).await;

        let deadline = Instant::now() + std::time::Duration::from_secs(2);
        while job.lock_ok().state != JobState::Queued && Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        {
            let j = job.lock_ok();
            assert_eq!(j.state, JobState::Queued);
            assert!(!j.suspended);
            assert_eq!(j.downloaded_bytes, 123_456);
        }
        assert_eq!(lane.backlog(), 0);
        assert!(!d.hub.activity.lock_ok().contains_key(id));
        assert!(!d.hub.tail_cancel.lock_ok().contains_key(id));
        assert!(
            !d.life_since(0)
                .0
                .iter()
                .any(|e| e["kind"] == "job.finishing" && e["nzo_id"] == id),
            "suspended requeue must not enter Finishing"
        );
        drop(held);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_suspended_job_that_actually_completed_falls_back_to_the_lane() {
        let dir = std::env::temp_dir()
            .join(format!("nzbfast-lane-suspend-ok-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let d = crate::testutil::test_daemon(&dir);
        let lane = PostprocLane::new(d.clone());

        let id = "nzo-fast-suspend-ok";
        let out = crate::naming::out_dir(&d).join("Fast.Suspend.Ok");
        std::fs::create_dir_all(&out).expect("payload dir");
        let job = Arc::new(Mutex::new(
            job_from_json(&json!({
                "nzo_id": id,
                "name": "Fast.Suspend.Ok",
                "nzb_path": dir.join("fastok.nzb").to_string_lossy(),
                "out_dir": out.to_string_lossy(),
                "state": "Queued",
            }))
            .expect("job"),
        ));
        {
            let mut j = job.lock_ok();
            j.state = JobState::Downloading;
            j.suspended = true;
        }
        d.queue.lock_ok().push_back(job.clone());

        let ticket = done_ticket(&d, &job);
        lane.submit(ticket).await;

        let deadline = Instant::now() + std::time::Duration::from_secs(2);
        while !d
            .history
            .lock_ok()
            .iter()
            .any(|h| h.lock_ok().nzo_id == id)
            && Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let hist = d.history.lock_ok();
        let entry = hist
            .iter()
            .find(|h| h.lock_ok().nzo_id == id)
            .expect("completed suspended job must fall back to the lane and file to history");
        assert_eq!(entry.lock_ok().state, JobState::Completed);
        drop(hist);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
