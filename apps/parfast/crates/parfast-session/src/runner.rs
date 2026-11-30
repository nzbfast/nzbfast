//! One worker thread per job, and the three controls a host has over it.
//!
//! # The snapshot is the only channel
//!
//! A job publishes into an `Arc<Mutex<JobSnapshot>>` and rings a wake
//! function; the host polls. There is no event stream, no queue of
//! deltas and no callback carrying data, because every one of those is
//! a cross-thread hazard in a UI toolkit and both hosts would have to
//! solve it separately. A snapshot is a value: whoever reads it owns
//! it, whenever they like, from wherever they like.
//!
//! # The process-global knobs
//!
//! `nzbkit::mem::set_cpu_workers`, `set_process_budget`,
//! `par2repair::reset_joint_reach` and `digest_cache::publish` are
//! PROCESS-wide (`set_file_workers` is the CLI's `-T`, which has no
//! GUI counterpart, so this crate never calls it). A CLI sets them
//! once in `run_with` and exits; a long-lived app has to set them per
//! job - and to UNSET them per job, because a knob nobody writes is
//! the last job's and not the engine's (see [`apply_knobs`]) - and
//! with two jobs running at once the last writer wins. That is not a
//! bug this crate can fix - it
//! is what the engine's interface is - so the queue takes a lock around
//! the setting and the START of the job, the Settings pane says
//! plainly that the performance knobs are shared above concurrency 1,
//! and [`KnobLock`] is the one place any of those FOUR is written.
//!
//! A FIFTH process-global engine knob is written in this crate and is
//! deliberately not one of them: `nzbkit::par2::set_fast_check`, the
//! verify tier, which `Session::new` chooses once for the whole
//! session and never revisits (the reasoning is at that call). It sits
//! outside [`KnobLock`] because it is not per-job - no job carries a
//! value for it, so there is no last writer to lose to. If the CLI's
//! `--slow` ever gets a Settings field it becomes per-job, and then it
//! moves into [`apply_knobs`] with the other four.
//!
//! # What cancel and pause can actually reach today
//!
//! Honestly, and this is what `pf_capabilities` reports:
//!
//! * a VERIFY is cancellable and pausable between members, through
//!   `parfast::verify::SurveyWatch` - so a 200-member set stops within
//!   one member's hashing;
//! * a REPAIR is cancellable at the engine's survey handshake
//!   (`parfast::repair::RepairWatch::before_fold`, where nothing is
//!   written yet) AND from inside the repair itself, since 12 Sep 2026
//!   (`RepairWatch::control`, plan section 4.2 item 1): the engine's
//!   hashing loop, feed, solve and patch all poll this job's cancel and
//!   report a fraction back into the snapshot. Pause parks in all of
//!   them except the SOLVE, whose work grid is a shared queue - see
//!   `nzbkit::par2repair::control::PauseGate`. The job's [`Control`] IS
//!   the engine's gate rather than a copy of it, so one press means one
//!   thing;
//! * a CREATE is cancellable and reports its phases from INSIDE the
//!   engine, since 12 Sep 2026 (`parfast::create::CreateWatch` ->
//!   `nzbkit::par2gen::control`): the member hashing, the fold or the
//!   transform, and the volume writes all poll this job's cancel and
//!   report a fraction back into the snapshot, and a cancelled create
//!   leaves NOTHING on disk - the engine unlinks the index and every
//!   volume it wrote, because a volume's critical packets are patched
//!   in last and a half-written set names no member. Pause parks at a
//!   fold window, a batch boundary and a member's block range, and NOT
//!   inside a transform, whose stripes come off a shared queue - the
//!   same exception the repair's solve has;
//! * a CHECKSUM job is cancellable and pausable between files.
//!
//! A control that cannot be honoured is still RECORDED - the job goes
//! to `cancelled` when it finishes - so a host never shows a button
//! that does nothing, and `pf_capabilities.pause` is what a host reads
//! to decide whether to show one at all.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use nzbkit::par2repair;
use parfast::out::{Level, Sink};

use crate::job::{
    ChecksumFormat, ChecksumResult, CreateSpec, JobError, JobKind, JobResult, JobSnapshot, JobSpec,
    JobState, Phase, RepairSpec, VerifySpec, WrittenFile,
};
use crate::planner;
use crate::settings::Settings;
use crate::survey::{SurveyModel, Verdict};

/// The three controls, as one shared value.
///
/// # It is the ENGINE's gate, not a second copy of it
///
/// Since 12 Sep 2026 the two bits live in
/// `nzbkit::par2repair::PauseGate` and this type is a thin face over
/// it. That is deliberate and it is the whole point: a repair's fold,
/// solve and write loops poll the ENGINE's cancel, and a `Control` that
/// kept its own pair beside it would be two sources of truth for one
/// button - the host presses Cancel, one of them is set, and whether
/// the repair stops depends on which loop happened to be running.
/// [`engine_gate`](Self::engine_gate) hands the very same value to
/// `par2repair::RepairControl`.
///
/// The gate's own doc carries the argument for the shape: why the state
/// is under a mutex rather than in atomics beside it (the wait loop
/// must open on a terminating check that reads the guard - the shape
/// `tools/wait-recheck-gate.py` refuses to classify otherwise), why
/// pause is a condvar and not a spin, and the rule about where a
/// PauseGate may park. Every caller of [`gate`](Self::gate) in this
/// crate is between units of work - between two members of a verify,
/// between two files of a checksum - which is that rule.
#[derive(Debug, Default)]
pub struct Control {
    gate: Arc<par2repair::PauseGate>,
}

impl Control {
    pub fn new() -> Arc<Control> {
        Arc::new(Control::default())
    }

    /// The gate to hand `par2repair::RepairControl`, so the engine's
    /// loops poll THIS job's cancel and park on THIS job's pause.
    pub fn engine_gate(&self) -> Arc<par2repair::PauseGate> {
        self.gate.clone()
    }

    pub fn cancel(&self) {
        self.gate.cancel();
    }

    pub fn set_paused(&self, paused: bool) {
        self.gate.set_paused(paused);
    }

    pub fn is_cancelled(&self) -> bool {
        self.gate.is_cancelled()
    }

    pub fn is_paused(&self) -> bool {
        self.gate.is_paused()
    }

    /// Block while paused; answer `false` once cancelled.
    pub fn gate(&self) -> bool {
        self.gate.gate()
    }
}

/// The shared snapshot plus the host's wake function.
///
/// The wake carries NO data and may fire on any thread; that rule is
/// the whole of the threading contract both apps are written against,
/// and it is why this type hands out nothing but a `&JobSnapshot`
/// under a lock.
pub struct Publisher {
    pub snapshot: Mutex<JobSnapshot>,
    /// An `Arc` rather than a `Box` so [`Publisher::ring`] can take a
    /// handle to it and let go of this mutex BEFORE calling - see there.
    wake: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// When the job started running, set by [`run`]. Every update made
    /// while the job is running or paused stamps `elapsed_ms` from it.
    ///
    /// Until 9 Nov 2026 only the verify's per-member hook and the final
    /// update wrote `elapsed_ms`, so a create, a repair or a posting set
    /// showed "0.0 s" elapsed for its whole run however long it took -
    /// found driving the mac app over a 24 GiB create. Stamped here
    /// rather than in each progress sink, so a sink added tomorrow
    /// cannot forget it.
    started: Mutex<Option<Instant>>,
}

impl Publisher {
    /// Bounded for the wire on the way in, as every update is below: a
    /// RESTORED snapshot comes through here from the store, and a store
    /// written before the bound carried whatever the old rate was
    /// (`JobSnapshot::bound_for_wire`).
    pub fn new(mut snapshot: JobSnapshot) -> Arc<Publisher> {
        snapshot.bound_for_wire();
        Arc::new(Publisher {
            snapshot: Mutex::new(snapshot),
            wake: Mutex::new(None),
            started: Mutex::new(None),
        })
    }

    /// The job began running at `at`; see the field.
    pub fn mark_started(&self, at: Instant) {
        *self.started.lock().unwrap_or_else(|p| p.into_inner()) = Some(at);
    }

    pub fn set_wake(&self, f: Option<Box<dyn Fn() + Send + Sync>>) {
        *self.wake.lock().unwrap_or_else(|p| p.into_inner()) = f.map(Arc::from);
    }

    /// Change the snapshot and ring the host. The lock is NEVER held
    /// across the wake: a host that calls back into the session from
    /// its wake handler would deadlock on it, and that is exactly what
    /// a UI thread does when it marshals and polls.
    pub fn update(&self, f: impl FnOnce(&mut JobSnapshot)) {
        self.update_quiet(f);
        self.ring();
    }

    /// [`Publisher::update`] with NO wake, for a caller that is holding
    /// a session lock. It rings once the lock is gone; the wake carries
    /// no data, so ringing a moment later is the same wake.
    ///
    /// Not an optimisation - it is the other half of the API.md promise
    /// that "the session never holds a lock across the callback". Every
    /// `update` under `Inner::jobs` used to ring from inside it, so a
    /// host whose wake handler polls (which API.md explicitly permits,
    /// and which is what a host that polls from its wake DOES) re-entered
    /// `snapshot()` on the ringing thread and wedged on a `std` mutex
    /// that is not reentrant. Cancelling a queued job was the shortest
    /// route to it.
    pub fn update_quiet(&self, f: impl FnOnce(&mut JobSnapshot)) {
        // Read before the snapshot lock, so the two are never nested.
        let started = *self.started.lock().unwrap_or_else(|p| p.into_inner());
        let mut s = self.snapshot.lock().unwrap_or_else(|p| p.into_inner());
        f(&mut s);
        // Only while the job is live: the final update writes the job's
        // own figure with the state, and a finished job's clock stops.
        if let Some(t) = started
            && matches!(s.state, JobState::Running | JobState::Paused)
        {
            s.elapsed_ms = s.elapsed_ms.max(t.elapsed().as_millis() as u64);
        }
        // EVERY snapshot a host or the store is given came through here,
        // so this is the one place the wire bound has to be.
        s.bound_for_wire();
    }

    pub fn ring(&self) {
        // TAKEN, not borrowed: the callback is allowed to call back in,
        // and `set_wake` is one of the doors it may come through. Holding
        // this mutex across `w()` made replacing the wake from inside a
        // wake a deadlock of its own, beside the jobs-lock one above.
        let held = self
            .wake
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(Arc::clone);
        if let Some(w) = held {
            w();
        }
    }

    pub fn get(&self) -> JobSnapshot {
        self.snapshot
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

/// The one place any process-global engine knob is written.
///
/// Held for the whole job and not merely for the write: two jobs that
/// each set their own thread count and then both ran would be running
/// under whichever set it last, which is worse than running under one
/// of them on purpose.
///
/// A READ-WRITE lock since 15 Sep 2026, and a job takes the write side
/// unless the queue started it [`Job::shared`]. Before that it was a
/// mutex held for the whole job, which also meant a concurrency above 1
/// started a second job only for it to wait here. The read side is for
/// exactly one case, [`crate::pairing`]'s: two large single-file creates
/// the queue has checked set the SAME knobs, so both writing them is one
/// value written twice.
///
/// # This lock is per SESSION; the knobs are per PROCESS
///
/// A real gap, and an unreachable one - checked 17 Sep 2026 and recorded
/// here so the next host does not have to re-derive it. Two `Session`s
/// in one process would serialise against two different locks over one
/// set of globals, and the FFI permits that: `pf_session_new` may be
/// called as often as a host likes. Neither shipped wrapper does. The
/// mac app builds exactly one `FfiCore` (`App.swift`) and the Windows
/// app exactly one (`App.xaml.cs`), each once at launch, and both apps
/// are single-instance. A host that wants a second Session needs this
/// lock moved to a process-wide static FIRST - the type is deliberately
/// the only thing that would have to change.
///
/// # Writers are preferred, by hand
///
/// The second field counts write-side jobs WAITING for the lock. A job
/// takes its side by trying, so that it can still be cancelled while it
/// waits (`hold_knobs`), and a writer that only polls is never queued
/// inside the `RwLock`: read-side creates started after it kept taking the
/// lock between its polls, and a job that said "Waiting for the job ahead"
/// was overtaken by the jobs behind it (Mythos sweep review). So a reader
/// does not take the lock while this is above zero.
pub struct KnobLock(pub RwLock<()>, AtomicUsize);

impl KnobLock {
    pub fn new() -> Arc<KnobLock> {
        Arc::new(KnobLock::default())
    }
}

impl Default for KnobLock {
    fn default() -> KnobLock {
        KnobLock(RwLock::new(()), AtomicUsize::new(0))
    }
}

/// Apply a job's performance knobs. EVERY knob is written on EVERY job,
/// including the ones this job does not name.
///
/// Returns nothing, deliberately: the engine has no way to hand the
/// previous values back, so there is nothing to save and restore and a
/// caller that believed otherwise would be wrong. That is why the reset
/// is a door of the engine's own - `mem::clear_cpu_workers` and
/// `mem::clear_process_budget`, which put a knob back to the state it is
/// in when no entry point has ever spoken - rather than a value stashed
/// here.
///
/// # "Auto" means the ENGINE'S default, not the last job's number
///
/// SETTLED 17 Sep 2026, lead 2 of
/// `research/CODEX-SWEEP-2026-09-17-VERDICTS.md`. Until then each knob
/// was written only for a positive `Some`, so a job carrying `None` ran
/// under whatever the PREVIOUS job had published: one job at 4 threads
/// and the next left on Auto ran at 4 threads, with the pane saying
/// Auto. The other coherent answer was to keep the stickiness and stop
/// both apps calling it Auto. Three things decided it this way:
///
/// * [`crate::settings::Performance::threads`] already PROMISED it -
///   "`None` is `nzbkit::mem::cpu_workers()`". A promise the code did
///   not keep is not a policy.
/// * `digest_cache` below has published in BOTH directions since it
///   landed, for the identical reason, stated there: a job must never
///   inherit the last one's store. Two knobs in one function answering
///   that question opposite ways is an oversight, not a design.
/// * The sticky reading has no surface to read it off. The number in
///   force came from a job that has FINISHED, and may have come from a
///   per-job override ([`crate::job::Perf`],
///   [`crate::job::VerifyOptions::threads`]) that was never in the
///   Settings pane at all - so nothing on screen would ever name it.
///   "Leave it alone" is defensible for a knob a user can SEE; it is not
///   one for a knob whose value is invisible.
///
/// `Some(0)` is Auto here and not a zero-width pool. Both panes map
/// their Auto row to `null`, so the only source of a 0 is a host writing
/// the JSON by hand, and the engine reads a published 0 as a SERIAL run
/// - the one answer nobody asked for.
///
/// Pinned by `parfast-ffi`'s `tests/knobs.rs`, which reads the live
/// `mem::cpu_workers()` from INSIDE a second job rather than reading
/// this function's spec back to itself. It sits in that crate and not
/// in this one's unit tests because it needs a process to itself - the
/// header of that file says why, and the reason is this function.
fn apply_knobs(threads: Option<usize>, memory_mb: Option<u64>, digest_cache: bool) {
    match threads.filter(|&t| t > 0) {
        Some(t) => nzbkit::mem::set_cpu_workers(t),
        None => nzbkit::mem::clear_cpu_workers(),
    }
    match memory_limit_bytes(memory_mb) {
        // `from_user_limit`, not a struct literal: this is a figure a
        // person typed into the Settings pane's Memory limit picker (or
        // sent as `Perf::memory_mb` over the FFI), and that funnel is
        // what lets `par2repair::fastpar::clamp_to_published` RAISE the
        // repair's solve window to meet it, not just lower it - the same
        // reason `-m` and the daemon's `mem_limit` setting both go
        // through it. It also clamps and warns on its own, so the
        // hand-rolled `.max(MemBudget::MIN)` this replaced was a second
        // copy of a floor `with_total` already owns.
        Some(bytes) => nzbkit::mem::set_process_budget(nzbkit::mem::MemBudget::from_user_limit(
            bytes,
            "the Memory limit setting",
        )),
        None => nzbkit::mem::clear_process_budget(),
    }
    // The joint Forney solve's ARM is not published, deliberately. It is
    // the engine's default on every class that can run it, and the CLI
    // stopped touching it when `--fast` was dropped (d89e1027da). This
    // used to publish `fast_solver` - default `false` - so every job the
    // apps ran forced the slower solve the CLI no longer uses (Gemini
    // sweep H11, 14 Oct 2026). `fast_solver` now selects nothing, as
    // `verify_options` already said; `NZBFAST_FORNEY_JOINT` stays the
    // measurement control. Pinned by `parfast-ffi`'s
    // `tests/joint_arm.rs`, in a process of its own for `knobs.rs`'s
    // reason. The reach report is still per job.
    nzbkit::par2repair::reset_joint_reach();
    // The Settings pane's "Remember checksums of large files", published
    // in BOTH directions for the CLI's reason (`parfast::run_with`): a job
    // must never inherit the last one's store. Always the per-user store;
    // an account with no cache folder simply runs without one.
    nzbkit::digest_cache::publish(if digest_cache {
        nzbkit::digest_cache::DigestCache::at_default_location()
    } else {
        None
    });
}

/// A per-job knob over the Settings pane's, with `Some(0)` read as unset
/// on BOTH sides. `job.or(setting)` let a job's `Some(0)` - Auto, as
/// [`apply_knobs`] says - shadow a positive setting and then filter to
/// Auto, so a job that asked for nothing in particular ran unlimited past
/// the user's thread and memory caps, and `pairing::shape_of` read two
/// identical Auto creates as different (19 Nov 2026 sweeps N-APP-06 /
/// F32). Every site that resolves a thread count or a memory limit goes
/// through this one function.
pub(crate) fn knob<T: Copy + PartialEq + Default>(job: Option<T>, setting: Option<T>) -> Option<T> {
    let set = |v: Option<T>| v.filter(|&n| n != T::default());
    set(job).or_else(|| set(setting))
}

/// The bytes a Memory limit of `memory_mb` asks for, or `None` for Auto.
/// `Some(0)` is Auto, as for the thread count above. The ONE mapping from
/// the setting to a figure: [`apply_knobs`] publishes it and
/// `planner::job_budget_total` prices a preview's volumes with it, so the
/// pane and the run cannot read one setting two ways.
pub(crate) fn memory_limit_bytes(memory_mb: Option<u64>) -> Option<u64> {
    memory_mb
        .filter(|&m| m > 0)
        .map(|mb| mb.saturating_mul(1024 * 1024))
}

/// [`Control::gate`], with the job's STATE kept in step.
///
/// A host presses Pause and then looks at the snapshot; if the state
/// still said `running` while the worker was parked, the button would
/// appear not to have worked. The two halves are here rather than
/// inside `Control` because `Control` is shared with the queue, which
/// pauses a job that has not started yet and has no worker to park.
pub fn gated(job: &Job) -> bool {
    if job.control.is_paused() {
        job.publisher.update(|s| {
            if s.state == JobState::Running {
                s.state = JobState::Paused;
            }
        });
    }
    let go = job.control.gate();
    if go {
        job.publisher.update(|s| {
            if s.state == JobState::Paused {
                s.state = JobState::Running;
            }
        });
    }
    go
}

/// Everything one job needs to run.
pub struct Job {
    pub spec: JobSpec,
    pub control: Arc<Control>,
    pub publisher: Arc<Publisher>,
    pub knobs: Arc<KnobLock>,
    pub settings: Settings,
    /// Take the [`KnobLock`]'s READ side rather than its write side. Set by
    /// the queue for a create [`crate::pairing`] may start a second create
    /// beside, and for nothing else.
    pub shared: bool,
}

/// Run one job to completion on the calling thread.
pub fn run(job: &Job) {
    #[cfg(test)]
    run_seam(job);
    let started = Instant::now();
    job.publisher.mark_started(started);
    job.publisher.update(|s| {
        s.state = JobState::Running;
        s.phase = Phase::Scanning;
        s.progress = 0.0;
    });
    let held = if gated(job) { hold_knobs(job) } else { None };
    let outcome = if held.is_none() {
        Outcome::cancelled()
    } else {
        let _held = held;
        match &job.spec {
            JobSpec::Create { create } => run_create(job, create, started),
            JobSpec::Verify { verify } => run_verify(job, verify, started),
            JobSpec::Repair { repair } => run_repair(job, repair, started),
            JobSpec::ChecksumCreate { checksum_create } => {
                crate::runner::checksums::create(job, checksum_create, started)
            }
            JobSpec::ChecksumVerify { checksum_verify } => {
                crate::runner::checksums::verify(job, checksum_verify, started)
            }
            JobSpec::PostingSet { posting_set } => posting::run(job, posting_set, started),
        }
    };
    let elapsed = started.elapsed().as_millis() as u64;
    // A cancel that arrived while the work was already past its last
    // honouring point still decides the STATE: a host that pressed
    // Cancel must not be told the job simply finished. That is right
    // for work which can stop part-way, which is nearly all of it - a
    // half-repaired file, a verify abandoned between members.
    //
    // It is NOT right for work the engine COMMITTED, and until 12 Sep
    // 2026 there was no way to say so. A PAR2 create is all-or-nothing:
    // it either sealed the whole set or removed every file it wrote,
    // and it says which in its exit code. Labelling a sealed set
    // "Cancelled" left a complete, valid recovery set on disk that the
    // job named none of and that API.md forbids the host to offer to
    // clean up. So an outcome may now declare itself the engine's - see
    // `Outcome::committed`. Three do: a sealed create, a finished posting
    // set (both halves on disk and named), and a repair that completed
    // (9 Nov 2026 sweep, A9's GUI twin: every member renamed in, which a
    // Cancel cannot take back either).
    let state = final_state(job.control.is_cancelled(), &outcome);
    job.publisher.update(|s| {
        s.state = state;
        s.phase = Phase::Finishing;
        s.elapsed_ms = elapsed;
        s.eta_ms = None;
        // A rate is a figure about work in progress, and a finished job's
        // last one was persisted and shown forever (Mythos sweep 18 Nov
        // 2026, H-F4).
        s.rate_bytes_per_s = None;
        s.progress = if state == JobState::Done {
            1.0
        } else {
            s.progress
        };
        s.result = outcome.result;
        s.error = outcome.error;
        if let Some(m) = outcome.survey {
            s.survey = Some(m);
        }
        if state == JobState::Cancelled {
            s.phase_text = "Cancelled".to_string();
        }
    });
}

/// The knob lock's guard a job holds for its whole run: the READ side for
/// a [`Job::shared`] create, the write side for everything else.
type KnobGuard<'a> = (
    Option<std::sync::RwLockReadGuard<'a, ()>>,
    Option<std::sync::RwLockWriteGuard<'a, ()>>,
);

/// Take this job's side of the [`KnobLock`], or `None` when the job was
/// cancelled while it waited.
///
/// # A job waiting here is still a job a host can cancel
///
/// Above concurrency 1 the queue starts a second job that then waits here
/// for the first, and this used to be a blocking `write()`: the job said
/// `running` at 0%, a Cancel answered OK and changed nothing, and pausing
/// the job AHEAD froze this one for as long as that pause lasted (Mythos
/// sweep 18 Nov 2026, G-F8). So the lock is TRIED, and between tries the
/// job's own control is read: a cancel ends the wait, a pause shows as
/// `paused`, and the sentence under the bar says what it is waiting for.
/// The wait itself is the lock's reason for existing and is unchanged.
fn hold_knobs(job: &Job) -> Option<KnobGuard<'_>> {
    use std::sync::TryLockError;
    /// This writer's place in [`KnobLock`]'s waiting count, given back on
    /// every way out of the wait.
    struct Waiting<'a>(&'a AtomicUsize);
    impl Drop for Waiting<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    let mut waiting: Option<Waiting<'_>> = None;
    let mut said = false;
    loop {
        let got = if job.shared {
            if job.knobs.1.load(Ordering::SeqCst) > 0 {
                None
            } else {
                match job.knobs.0.try_read() {
                    Ok(g) => Some((Some(g), None)),
                    Err(TryLockError::Poisoned(p)) => Some((Some(p.into_inner()), None)),
                    Err(TryLockError::WouldBlock) => None,
                }
            }
        } else {
            match job.knobs.0.try_write() {
                Ok(g) => Some((None, Some(g))),
                Err(TryLockError::Poisoned(p)) => Some((None, Some(p.into_inner()))),
                Err(TryLockError::WouldBlock) => {
                    if waiting.is_none() {
                        job.knobs.1.fetch_add(1, Ordering::SeqCst);
                        waiting = Some(Waiting(&job.knobs.1));
                    }
                    None
                }
            }
        };
        if let Some(g) = got {
            // The state is left as the wait last set it: a job still
            // paused parks at the engine's first gate, which says so.
            if said {
                job.publisher.update(|s| s.phase_text.clear());
            }
            return Some(g);
        }
        if job.control.is_cancelled() {
            return None;
        }
        let paused = job.control.is_paused();
        let mut moved = !said;
        job.publisher.update_quiet(|s| {
            if !said {
                s.phase_text = "Waiting for the job ahead to finish".to_string();
            }
            let next = match (s.state, paused) {
                (JobState::Running, true) => JobState::Paused,
                (JobState::Paused, false) => JobState::Running,
                (other, _) => other,
            };
            moved |= next != s.state;
            s.state = next;
        });
        said = true;
        if moved {
            job.publisher.ring();
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// A hook a test installs to stand at the top of [`run`] - to make one
/// job panic, which nothing reachable from a spec does on purpose. Each
/// hook is handed the job and must return at once for any job it does
/// not recognise: the seam is process-global and `cargo test` runs this
/// whole lib in one process (see `queue::PERSIST_SEAM` for the same
/// rule). A LIST, so two tests standing in one seam at once never
/// replace each other's hook.
#[cfg(test)]
pub(crate) static RUN_SEAM: Seam = Seam::new();

/// A test-only list of hooks at one named moment in a job. See
/// [`RUN_SEAM`] and [`REPAIR_RETURNED_SEAM`].
#[cfg(test)]
pub(crate) struct Seam(Mutex<Vec<SeamHook>>);

#[cfg(test)]
pub(crate) type SeamHook = Arc<dyn Fn(&Job) + Send + Sync>;

#[cfg(test)]
impl Seam {
    const fn new() -> Seam {
        Seam(Mutex::new(Vec::new()))
    }

    /// Install `f` until the returned guard drops.
    pub(crate) fn add(&'static self, f: SeamHook) -> SeamGuard {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(Arc::clone(&f));
        SeamGuard {
            seam: self,
            hook: f,
        }
    }

    fn fire(&self, job: &Job) {
        // Cloned out and the lock released first: a hook may panic, and
        // one that did while this was held would poison every other
        // test's seam.
        let hooks: Vec<SeamHook> = self.0.lock().unwrap_or_else(|p| p.into_inner()).clone();
        for h in hooks {
            h(job);
        }
    }
}

/// Removes its hook from its [`Seam`] when dropped.
#[cfg(test)]
pub(crate) struct SeamGuard {
    seam: &'static Seam,
    hook: SeamHook,
}

#[cfg(test)]
impl Drop for SeamGuard {
    fn drop(&mut self) {
        self.seam
            .0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|h| !Arc::ptr_eq(h, &self.hook));
    }
}

#[cfg(test)]
fn run_seam(job: &Job) {
    RUN_SEAM.fire(job);
}

/// The state a finished job REPORTS, which is its own outcome unless a
/// late cancel overrides it. Named rather than inlined because it is a
/// rule with two halves and a test that pins only one of them would
/// look complete - see the comment at its one call site.
fn final_state(cancelled: bool, outcome: &Outcome) -> JobState {
    if cancelled && !outcome.committed {
        JobState::Cancelled
    } else {
        outcome.state
    }
}

/// What one job's own work came to, before the cancel flag is applied.
struct Outcome {
    state: JobState,
    result: Option<JobResult>,
    error: Option<JobError>,
    survey: Option<SurveyModel>,
    /// Whether the ENGINE committed this outcome, so a late cancel must
    /// not rewrite it. False for everything that can be stopped
    /// part-way, which is nearly everything - see the cancel rule at
    /// the one site that reads this.
    committed: bool,
}

impl Outcome {
    fn cancelled() -> Outcome {
        Outcome {
            state: JobState::Cancelled,
            result: None,
            error: None,
            survey: None,
            committed: false,
        }
    }
    fn failed(code: &str, message: impl Into<String>) -> Outcome {
        Outcome {
            state: JobState::Failed,
            result: None,
            error: Some(JobError::new(code, message)),
            survey: None,
            committed: false,
        }
    }
}

/// A sink that appends to the job's log tail and rings the host.
fn sink_for(job: &Job) -> Sink {
    let pub_ = Arc::clone(&job.publisher);
    let cap = job.settings.log_tail_lines.max(1);
    let mut sink = Sink::tapped(Box::new(move |line, is_err| {
        pub_.update(|s| {
            let line = if is_err {
                format!("! {line}")
            } else {
                line.to_string()
            };
            if s.log_tail.len() >= cap {
                s.log_tail.remove(0);
            }
            s.log_tail.push(line);
        });
    }));
    sink.set_level(job.settings.advanced.log_level);
    sink
}

/// The `parfast` options a verify or a repair runs under.
fn verify_options(
    par2: &std::path::Path,
    extra: &[std::path::PathBuf],
    o: &crate::job::VerifyOptions,
    purge: bool,
    level: i32,
) -> parfast::cli::Options {
    parfast::cli::Options {
        level,
        // 0 is Auto, as `apply_knobs` reads it, and never a `-t0` on the
        // job's command line, which the CLI refuses.
        threads: o.threads.filter(|&t| t > 0),
        purge,
        rename_only: o.rename_only,
        data_skip: o.data_skipping,
        // `-S` without `-N` is the reference's own refusal, so a leaway
        // with no skipping is dropped rather than sent to a parser that
        // would refuse the whole line.
        skip_leaway: o.skip_leaway.filter(|_| o.data_skipping),
        // `fast` went with parfast's `--fast` (d89e1027da): the joint
        // solve it armed is the engine's default on every class that
        // can run it, so `o.fast_solver` now selects nothing and the
        // setting stays in the model only until the two apps drop the
        // toggle. `slow` is the CLI's whole-file verdict; the app has no
        // counterpart yet and takes the default, which `Session::new`
        // sets process-wide.
        par2: Some(par2.to_path_buf()),
        files: extra.to_vec(),
        // A path from a picker or a drop, so `?` and `*` in it are part
        // of a real name and not the shell patterns the CLI refuses
        // (B190).
        literal_set_name: true,
        ..Default::default()
    }
}

/// The `parfast v` / `parfast r` line equivalent to a verify or repair
/// job, spelt from the SAME `Options` the job runs under, for
/// `JobSnapshot::command`. That field was documented and never filled
/// (Gemini sweep M18.5), so a host's "show the equivalent command" had
/// nothing from the core for these two kinds. The log level is the
/// app's setting rather than the job's and is left out, as `-T` is.
pub(crate) fn verify_command_line(o: &parfast::cli::Options, repair: bool) -> String {
    let mut parts = vec![
        "parfast".to_string(),
        if repair { "r" } else { "v" }.to_string(),
    ];
    parts.extend(verify_command_args(o).iter().map(|a| planner::quote(a)));
    parts.join(" ")
}

/// [`verify_command_line`]'s argv, unquoted, which the round-trip test
/// parses back.
fn verify_command_args(o: &parfast::cli::Options) -> Vec<String> {
    let mut a = Vec::new();
    if let Some(t) = o.threads {
        a.push(format!("-t{t}"));
    }
    if o.purge {
        a.push("-p".to_string());
    }
    if o.rename_only {
        a.push("-O".to_string());
    }
    if o.data_skip {
        a.push("-N".to_string());
    }
    if let Some(s) = o.skip_leaway {
        a.push(format!("-S{s}"));
    }
    if let Some(p) = &o.par2 {
        a.push(p.to_string_lossy().into_owned());
    }
    a.extend(o.files.iter().map(|f| f.to_string_lossy().into_owned()));
    a
}

/// The verify half, orchestrated here rather than through
/// `parfast::verify::run` because the SURVEY is the product: `run`
/// answers an exit code and prints, and a block map cannot be drawn
/// from either.
fn run_verify(job: &Job, spec: &VerifySpec, started: Instant) -> Outcome {
    let opts = verify_options(
        &spec.par2,
        &spec.extra_dirs,
        &spec.options,
        false,
        job.settings.advanced.log_level,
    );
    apply_knobs(
        knob(spec.options.threads, job.settings.performance.threads),
        job.settings.performance.memory_mb,
        job.settings.performance.digest_cache,
    );
    let mut sink = sink_for(job);
    let command = verify_command_line(&opts, false);
    job.publisher.update(|s| {
        s.command = command;
        s.phase = Phase::Scanning;
        s.phase_text = "Reading the recovery set".to_string();
        s.survey = Some(SurveyModel::pending(
            spec.par2
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            spec.par2
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
        ));
    });
    let mut loaded = match parfast::verify::load(&opts, &mut sink) {
        Ok(l) => l,
        Err(code) => {
            return Outcome {
                state: JobState::Failed,
                result: Some(JobResult {
                    exit_code: Some(code),
                    ..Default::default()
                }),
                error: Some(JobError::new(
                    "load_failed",
                    format!("could not load {}", spec.par2.display()),
                )),
                survey: None,
                committed: false,
            };
        }
    };
    parfast::verify::print_set_summary(&loaded, &mut sink);
    job.publisher.update(|s| {
        s.phase = Phase::Hashing;
    });
    let watch = HashWatch {
        job,
        started,
        bytes: declared_bytes(&loaded.set.files),
    };
    let Some((mut survey, bits)) =
        parfast::verify::survey_watched(&loaded, &opts, &mut sink, &watch)
    else {
        return Outcome::cancelled();
    };
    if survey.damaged() {
        survey.recovery_blocks = parfast::verify::ensure_recovery(&mut loaded);
    }
    parfast::verify::print_targets(&survey, &mut sink);
    // THE CLI'S VERDICT, donors and all (`parfast::verify::run_watched`):
    // a missing member whose whole bytes sit in the folder under another
    // name is a rename and owes no parity. Without the donors an
    // index-only set with one member renamed read "not possible", exit 2,
    // where `parfast v` says possible and this session's own Repair
    // finishes it (19 Nov 2026 parfast sweep F30).
    let donors = parfast::verify::whole_file_donors(&loaded, &opts, &survey);
    let code = parfast::verify::print_verdict_with(&loaded, &survey, &donors, &mut sink);
    let candidates = parfast::verify::extra_candidates(&loaded, &survey);
    let mut model = SurveyModel::from_parfast(&loaded, &survey, &bits, &candidates);
    // And the model's verdict is the code's, which also answers for a
    // non-recovery member the model does not see: a missing one exits 2
    // and the model said Complete beside it (F29).
    model.verdict = Verdict::of_exit(code);
    Outcome {
        state: JobState::Done,
        result: Some(JobResult {
            exit_code: Some(code),
            ..Default::default()
        }),
        error: None,
        survey: Some(model),
        committed: false,
    }
}

/// The repair, through `parfast::repair::run_watched` so every safety
/// rail - the `<name>.1` backup aside, the `-p` purge's provenance
/// rule, the `-B` refusal - is the CLI's own and not a second copy.
fn run_repair(job: &Job, spec: &RepairSpec, started: Instant) -> Outcome {
    let mut opts = verify_options(
        &spec.par2,
        &spec.extra_dirs,
        &spec.options,
        spec.purge,
        job.settings.advanced.log_level,
    );
    // "Keep damaged copies" is its own decision and not `-p`'s half of
    // one: the CLI's purge removes this run's backups with the recovery
    // files, which took the copy a user had ticked to keep, and an
    // unticked box kept it anyway because nothing read the field
    // (Gemini sweep H7, 14 Oct 2026). The engine still owns the delete,
    // under its provenance and protected-member rules.
    opts.backups = if spec.keep_damaged {
        parfast::cli::BackupPolicy::Keep
    } else {
        parfast::cli::BackupPolicy::Remove
    };
    apply_knobs(
        knob(spec.options.threads, job.settings.performance.threads),
        job.settings.performance.memory_mb,
        job.settings.performance.digest_cache,
    );
    let mut sink = sink_for(job);
    let command = verify_command_line(&opts, true);
    // What the set says about itself, read NOW: a `-p` repair deletes the
    // index this comes from, and the engine's survey carries none of it.
    let described = describe_set(&spec.par2);
    job.publisher.update(|s| {
        s.command = command;
        s.phase = Phase::Hashing;
        s.phase_text = "Verifying before repair".to_string();
    });
    // ONE cancel bit and ONE pause bit for the whole job: the engine's
    // gate IS the job's `Control`, adapted rather than mirrored. A
    // second copy of either would be the two-sources-of-truth bug this
    // crate exists to avoid - a host pressing Pause and watching the
    // state stay `running` is exactly the shape `gated` was written for.
    let watch = FoldWatch {
        job,
        started,
        control: par2repair::RepairControl::new(
            Some(Arc::new(RepairProgress::new(job.publisher.clone()))),
            Some(job.control.engine_gate()),
        ),
        par2: &spec.par2,
        described: described.as_ref(),
    };
    // The recovery files on disk BEFORE the repair, so the result can say
    // whether a purge HAPPENED rather than whether one was asked for. The
    // flag was `spec.purge && repaired`, and a rename-only repair returns
    // success before the engine's cleanup, so the app reported "purged"
    // over an index and volumes still on disk (18 Nov 2026 sweep, 10).
    let set_before = if spec.purge {
        recovery_files_on_disk(&spec.par2)
    } else {
        Vec::new()
    };
    let code = parfast::repair::run_watched(&opts, &mut sink, &watch);
    // The window a late Cancel lands in, named for the test that stands
    // in it - see `REPAIR_RETURNED_SEAM`.
    #[cfg(test)]
    repair_returned_seam(job);
    // THE EXIT CODE DECIDES, for the create's reason (`run_create_banded`
    // carries the whole argument). A repair whose engine honoured a
    // cancel never answers success - `repair::run_watched` turns it into
    // "repair possible" - so `EXIT_SUCCESS` means every member was made
    // whole and renamed in, and the purge (if asked) has run. This read
    // the cancel FLAG first, so a Cancel that landed after the engine's
    // last poll reported a completed repair as Cancelled with no result:
    // repaired files on disk, backups consumed, recovery files possibly
    // purged, and a job saying nothing happened.
    if code != parfast::EXIT_SUCCESS && job.control.is_cancelled() {
        return Outcome::cancelled();
    }
    // The map the watch captured before the fold, brought forward. A
    // repair that completed made every member whole, so the strip is
    // redrawn from the verdict rather than from a THIRD pass over the
    // payload - `repair::run` has already read it twice.
    let repaired = code == parfast::EXIT_SUCCESS;
    let mut model = watch.take_survey();
    let repaired_files = model
        .as_ref()
        .map(|m| {
            m.files
                .iter()
                .filter(|f| f.status != crate::survey::FileStatus::Complete)
                .count()
        })
        .unwrap_or(0);
    if let Some(m) = model.as_mut() {
        // A repair over a set that needed nothing exits 0 too, and the
        // watch captured its model all the same (`before_fold` runs for
        // every described survey), so `Repaired` was reported over files
        // nothing touched. `Complete` is the verify's word for that set,
        // and the truth (Mythos sweep 18 Nov 2026, G-F13).
        m.verdict = match (repaired, repaired_files) {
            (true, 0) => Verdict::Complete,
            (true, _) => Verdict::Repaired,
            (false, _) => Verdict::Failed,
        };
        if repaired {
            for f in &mut m.files {
                f.status = crate::survey::FileStatus::Complete;
                f.blocks_ok = f.blocks_total;
                f.found_as = None;
            }
            m.recovery_needed = 0;
            m.block_runs = if m.source_blocks == 0 {
                Vec::new()
            } else {
                vec![[
                    u64::from(crate::survey::block_state::PRESENT),
                    m.source_blocks as u64,
                ]]
            };
        }
        describe_model(m, &spec.par2, described.as_ref(), repaired);
        m.bound_for_wire();
    }
    let state = if repaired {
        JobState::Done
    } else {
        JobState::Failed
    };
    Outcome {
        state,
        result: Some(JobResult {
            repaired_files: if repaired { repaired_files } else { 0 },
            // From the OUTCOME: every recovery file that was there before
            // the run is gone now. Asking was never the same as happening.
            purged: spec.purge
                && repaired
                && !set_before.is_empty()
                && set_before.iter().all(|p| !p.exists()),
            exit_code: Some(code),
            ..Default::default()
        }),
        error: (!repaired).then(|| {
            JobError::new(
                if code == parfast::EXIT_REPAIR_NOT_POSSIBLE {
                    "unrepairable"
                } else {
                    "repair_failed"
                },
                format!("parfast exited {code}"),
            )
        }),
        survey: model,
        // A completed repair is finished work a late cancel may not
        // unmake, for the reason given at the exit-code check above.
        committed: repaired,
    }
}

/// See the call site in [`run_repair`]: a test's hook into the moment
/// the engine has returned and the runner has not yet read the cancel
/// flag, which is sub-millisecond and cannot be raced from outside. Same
/// rules as [`RUN_SEAM`].
#[cfg(test)]
pub(crate) static REPAIR_RETURNED_SEAM: Seam = Seam::new();

#[cfg(test)]
fn repair_returned_seam(job: &Job) {
    REPAIR_RETURNED_SEAM.fire(job);
}

/// A checksum create's last moment before it publishes: every file is
/// hashed and the manifest is staged, the rename has not happened. Same
/// rules as [`RUN_SEAM`].
#[cfg(test)]
pub(crate) static CHECKSUM_STAGED_SEAM: Seam = Seam::new();

#[cfg(test)]
fn checksum_staged_seam(job: &Job) {
    CHECKSUM_STAGED_SEAM.fire(job);
}

/// ...and its first moment after: the rename has replaced the manifest.
#[cfg(test)]
pub(crate) static CHECKSUM_PUBLISHED_SEAM: Seam = Seam::new();

#[cfg(test)]
fn checksum_published_seam(job: &Job) {
    CHECKSUM_PUBLISHED_SEAM.fire(job);
}

/// Is `name` a file of the recovery set based on `base`? The index
/// itself, or one of its volumes under EITHER spelling - the engine's
/// fixed `vol000+01` or the renamed `vol0+1` / `vol0-0` the CLI leaves
/// behind, which is why this matches the `vol` prefix and not a width.
///
/// ONE predicate, read by the no-overwrite guard before a create and by
/// the written-file report after it: a file the guard would not protect
/// but the report would claim is a file destroyed without warning and
/// then listed as this job's own output.
///
/// The base is matched exactly (the engine writes it as given) and the
/// `.par2` / `.vol` parts in any case, because the index keeps the case
/// the user typed (`set.PAR2`) while `parfast::create` strips that
/// suffix case-blind (Gemini sweep H9).
///
/// The volume part must be a real volume's SHAPE - `vol`, digits, `+` or
/// `-`, digits - and not merely start with `vol`. The prefix test claimed
/// `Show.Vol.1.par2` and `Show.volume.par2` for a set called `Show`,
/// which the written-file report then listed as this job's output and
/// the posting set's overwrite path DELETED (9 Nov 2026 sweep, A40).
fn set_member(base: &str, name: &str) -> bool {
    let Some(rest) = name.strip_prefix(base) else {
        return false;
    };
    let rest = rest.to_ascii_lowercase();
    if rest == ".par2" {
        return true;
    }
    let Some(span) = rest
        .strip_prefix(".vol")
        .and_then(|r| r.strip_suffix(".par2"))
    else {
        return false;
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    span.split_once(['+', '-'])
        .is_some_and(|(first, second)| digits(first) && digits(second))
}

/// Every file of `index`'s recovery set on disk now - the index itself
/// and each volume [`set_member`] recognises, in the index's folder.
fn recovery_files_on_disk(index: &std::path::Path) -> Vec<std::path::PathBuf> {
    let dir = index
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    // The SET's base, not the file's: a set opened through a volume
    // (`Movie.vol0+1.par2`) read `Movie.vol0+1` as its base and missed
    // the index and every other volume (19 Nov 2026 parfast sweep F33).
    let named = planner::base_name(index);
    let base = without_volume(&named);
    let mut found: Vec<std::path::PathBuf> = std::fs::read_dir(&dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            set_member(base, &name) || same_member_in_another_case(&dir, base, &name)
        })
        .map(|e| e.path())
        .collect();
    found.sort();
    found
}

/// `base` without a trailing volume part (`.vol0+1`, any case), which is
/// what a volume's own name carries before `.par2`.
fn without_volume(base: &str) -> &str {
    let lower = base.to_ascii_lowercase();
    let Some(at) = lower.rfind(".vol") else {
        return base;
    };
    // `.vol` is ASCII, so `at` is a char boundary in `base` as well, and
    // `set_member` is the one judge of a real volume shape.
    let stem = &base[..at];
    if set_member(stem, &format!("{base}.par2")) {
        stem
    } else {
        base
    }
}

/// A file whose name is a member of `base`'s set in every letter but the
/// case of the base, and which the requested spelling OPENS: one file
/// under two spellings, which is a case-insensitive volume (APFS's
/// default, NTFS). The base match is exact, so `movie.par2` missed
/// `Movie.par2` there, and a create refused nothing and failed, and a
/// purge called an index it had deleted "not purged" (F33). On a
/// case-sensitive volume the requested spelling is a different file or
/// none, and nothing changes.
fn same_member_in_another_case(dir: &std::path::Path, base: &str, name: &str) -> bool {
    let Some(head) = name.get(..base.len()) else {
        return false;
    };
    if head == base || !head.eq_ignore_ascii_case(base) {
        return false;
    }
    let respelt = format!("{base}{}", &name[base.len()..]);
    set_member(base, &respelt) && same_file(&dir.join(&respelt), &dir.join(name))
}

/// What tells one file from another under the same name: a file the
/// create published was renamed into place, so its inode (unix) or
/// creation time (windows) and its modification time are new.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<std::time::SystemTime>,
    identity: u64,
}

impl FileStamp {
    fn of(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        let identity = {
            use std::os::unix::fs::MetadataExt;
            meta.ino()
        };
        #[cfg(windows)]
        let identity = {
            use std::os::windows::fs::MetadataExt;
            meta.creation_time()
        };
        #[cfg(not(any(unix, windows)))]
        let identity = 0;
        FileStamp {
            len: meta.len(),
            modified: meta.modified().ok(),
            identity,
        }
    }
}

/// {name -> stamp} for every file of `index`'s recovery set on disk now.
fn set_member_stamps(index: &std::path::Path) -> std::collections::BTreeMap<String, FileStamp> {
    recovery_files_on_disk(index)
        .into_iter()
        .filter_map(|path| {
            let meta = std::fs::metadata(&path).ok()?;
            let name = path.file_name()?.to_string_lossy().into_owned();
            Some((name, FileStamp::of(&meta)))
        })
        .collect()
}

/// The first file of `output`'s recovery set already on disk, if any.
/// See [`set_member`], and the guard in [`run_create`] that reads this.
fn existing_set_member(output: &std::path::Path) -> Option<std::path::PathBuf> {
    // Sorted (by `recovery_files_on_disk`) so the message names the same
    // file every time rather than whatever the directory handed back first.
    recovery_files_on_disk(output).into_iter().next()
}

/// The create, through `parfast::create::run` for the same reason.
fn run_create(job: &Job, spec: &CreateSpec, _started: Instant) -> Outcome {
    run_create_banded(job, spec, (0.0, 1.0))
}

/// [`run_create`] drawing its bar inside `band` - `(base, span)` of the
/// job's 0..1 - which is how a posting set puts its PAR2 half after its
/// RAR half on one bar. A plain create is the whole band.
fn run_create_banded(job: &Job, spec: &CreateSpec, band: (f64, f64)) -> Outcome {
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
    left_out.drop_own_outputs(&spec.output);
    // WHAT THE WALK COULD NOT TAKE IN, said twice: once into the log
    // tail the moment it is known, and once into the result the pane
    // shows beside Done. The preview says it too, but the preview is a
    // different moment - the walk happens AGAIN here, over a tree that
    // may have changed, and a folder that became unreadable since the
    // pane was drawn would otherwise reach nobody. See
    // `planner::LeftOut`.
    let mut coverage = left_out.lines();
    // ...and what the create itself will leave out, taken from the same
    // function the preview reads, so the run's members are the pane's.
    let members = match planner::par2_members(spec, members) {
        Ok((m, dropped)) => {
            coverage.extend(dropped);
            m
        }
        Err(e) => return Outcome::failed(e.code, e.message),
    };
    if !coverage.is_empty() {
        let mut early = sink_for(job);
        for line in &coverage {
            early.line(Level::Terse, line);
        }
    }
    let preview = match planner::preview_under(spec, &job.settings) {
        Ok(p) => p,
        Err(e) => return Outcome::failed(e.code, e.message),
    };
    let (mut opts, _warnings) = match planner::options_for(spec, &members) {
        Ok(v) => v,
        Err(e) => return Outcome::failed(e.code, e.message),
    };
    // The run must use the SAME switches as the preview or it would
    // write a set the pane never described, so both sides read ONE
    // translation - `planner::options_for`, which resolves the volume
    // scheme as well as everything else. It did not always: the scheme
    // was resolved inside `preview` alone, and this argv was built from
    // an `Options` that had never seen it, so every scheme a user
    // picked was written as the exponential default. The line below is
    // unchanged; what changed is that `options_for` now returns the
    // whole answer. See its doc comment and
    // `queue::tests::a_create_writes_exactly_the_files_its_preview_drew`.
    let args: Vec<String> = std::iter::once("c".to_string())
        .chain(planner::command_args(
            &opts,
            &members,
            spec,
            preview.recovery_blocks,
        ))
        .collect();
    match parfast::cli::parse("parfast", &args) {
        Ok(parsed) => opts = parsed.opts,
        Err(e) => return Outcome::failed("bad_plan", e.message),
    }
    opts.level = job.settings.advanced.log_level;
    // The output path came out of a save panel, not a shell (B190).
    opts.literal_set_name = true;
    apply_knobs(
        knob(spec.perf.threads, job.settings.performance.threads),
        knob(spec.perf.memory_mb, job.settings.performance.memory_mb),
        job.settings.performance.digest_cache,
    );
    // THE WHOLE SET, not just the index. A create writes one `.par2`
    // and N `.vol...par2` beside it, the engine writes those volumes
    // under its own fixed-width spelling and the CLI renames them to
    // par2cmdline's widths afterwards - and this guard asked only
    // whether `spec.output` existed. A set whose index had been deleted
    // (or which was written under a different `-f`) left its volumes
    // sitting there, and a create submitted with `overwrite = false`
    // replaced every one of them and reported Done. The pane's own
    // protection, on the only files it protects.
    //
    // The predicate is `set_member` - the SAME one the run reads the
    // written set back with below - so what the guard protects and what
    // the create claims cannot drift apart. It is deliberately wider
    // than the exact planned names: a volume of some earlier, differently
    // sliced run of this base is still a file this create is about to
    // destroy.
    //
    // A PREFLIGHT, and it is now the FIRST of two. It is what gives the
    // good message - the path of the file that is in the way, under an
    // `exists` code a host can act on - and it is the only one of the
    // pair that can say anything at all, because the engine answers a
    // refused open with an exit code and nothing else.
    //
    // It cannot be the only one: a set that appears between this check
    // and the engine's first open is not caught here, and two creates
    // started together on one base walk straight through it. The engine
    // has an `O_EXCL` door of its own since 17 Sep 2026 (claim
    // `par2gen-no-clobber-create`), reached by `--no-clobber` on the
    // argv above - `planner::options_for` sets it from this same
    // `spec.overwrite` and `planner::command_args` spells it, so the
    // line the pane SHOWS carries it too. Belt and brace: this check
    // for the message, the open for the guarantee.
    if !spec.overwrite
        && let Some(clash) = existing_set_member(&spec.output)
    {
        return Outcome::failed("exists", format!("{} already exists", clash.display()));
    }
    job.publisher.update(|s| {
        // The preview's own line, which is the argv this create parsed
        // its `Options` from (see above) - filled for the snapshot that
        // `JobSnapshot::command` promises and nothing set (M18.5).
        s.command = preview.command.clone();
        s.phase = Phase::Solving;
        s.phase_text = format!(
            "Creating {} recovery blocks over {} source blocks",
            preview.recovery_blocks, preview.block_count
        );
    });
    // Every set member already on disk, with its identity, so the result
    // below can name only what THIS create published. See `written`.
    let before = set_member_stamps(&spec.output);
    let mut sink = sink_for(job);
    // ONE cancel bit and ONE pause bit, as for the repair above: the
    // engine's gate IS this job's `Control`.
    let watch = CreateProgress::watch(job, band);
    let code = parfast::create::run_watched(&opts, &mut sink, &watch);
    // THE ENGINE'S VERDICT DECIDES, and the order of these two checks
    // is the whole of it.
    //
    // A create is ATOMIC: `EXIT_SUCCESS` means the complete, sealed set
    // is on disk, and a create that really honoured a cancel returns a
    // failure code having removed every file it wrote (`par2gen`'s
    // `CreateTrail`, and `create::run`'s `Err(Cancelled)` arm). So the
    // two cases are already perfectly separated by the code, and until
    // 12 Sep 2026 this read the cancel FLAG first and threw that
    // separation away: a Cancel that lost the race by milliseconds -
    // the engine takes its last poll immediately before sealing the
    // volumes - reported `Cancelled` with `result: None`, so a complete
    // valid recovery set sat on disk with the job claiming none and
    // API.md telling the host not to offer to clean up after it. That
    // is the one outcome nobody wants: files the user paid for that the
    // app refuses to name.
    //
    // Now a job reports cancelled only when the engine actually
    // unwound, which is what makes API.md's "a cancelled create leaves
    // NOTHING" true rather than aspirational, and what lets a host act
    // on it. The cost is showing Done to somebody who pressed Cancel,
    // which is accurate - that is what happened - and was weighed
    // against the alternative of a contract no host can rely on.
    if code != parfast::EXIT_SUCCESS {
        if job.control.is_cancelled() {
            return Outcome::cancelled();
        }
        return Outcome {
            state: JobState::Failed,
            result: Some(JobResult {
                exit_code: Some(code),
                warnings: coverage,
                ..Default::default()
            }),
            error: Some(JobError::new(
                "create_failed",
                format!("parfast exited {code}"),
            )),
            survey: None,
            committed: false,
        };
    }
    // What is ON DISK, not what was planned, and only what THIS create
    // published. Since 9 Nov 2026 the engine writes par2cmdline's names
    // itself (`par2gen::VolumeNaming`), so plan and disk agree; the
    // directory is still the authority, because it is what the user will
    // see. `set_member` matches no staging name (`.<name>.<pid>-<n>.tmp`),
    // so a leftover of a killed run is never reported as this job's output.
    //
    // A basename scan alone claimed an OLDER run's volume as new: an
    // overwrite create at exponent 0 over a set once written from 99 left
    // `set.vol099+1.par2` untouched on disk and listed it in `written`,
    // bytes and mtime unchanged (18 Nov 2026 sweep, 18). The engine
    // publishes by renaming a staged file into place, so every file it
    // wrote carries a new identity; a member whose stamp is the one it had
    // before the run is somebody else's output and stays off the list.
    // The old file itself stays on disk under the existing overwrite rule.
    let mut written: Vec<WrittenFile> = set_member_stamps(&spec.output)
        .into_iter()
        .filter(|(name, stamp)| before.get(name) != Some(stamp))
        .map(|(name, stamp)| WrittenFile {
            name,
            size: stamp.len,
        })
        .collect();
    written.sort_by(|a, b| a.name.cmp(&b.name));
    Outcome {
        state: JobState::Done,
        result: Some(JobResult {
            written,
            exit_code: Some(code),
            warnings: coverage,
            ..Default::default()
        }),
        error: None,
        survey: None,
        // The engine sealed this set. See the exit-code comment above:
        // a late cancel may not rewrite it, because its work is
        // all-or-nothing and already finished. (It was the ONE such
        // outcome when this was written; `run`'s comment lists the rest.)
        committed: true,
    }
}

/// The bytes a set's FileDescs declare, SATURATING. Each length is wire
/// data with nothing bounding it when no IFSC packet is present, so two
/// members declaring 2^63 bytes each overflowed the plain `.sum()`: a
/// panic in a debug build (caught, and the verify failed) and a silent
/// wrap in a release one (Mythos sweep 18 Nov 2026, H-N1). The CLI
/// saturates the same total.
fn declared_bytes(files: &[nzbkit::par2::Par2File]) -> u64 {
    files
        .iter()
        .fold(0u64, |acc, f| acc.saturating_add(f.length))
}

/// The verify pass's progress and cancel, as `parfast` sees them.
struct HashWatch<'a> {
    job: &'a Job,
    started: Instant,
    bytes: u64,
}

impl parfast::verify::SurveyWatch for HashWatch<'_> {
    fn should_continue(&self) -> bool {
        gated(self.job)
    }

    fn member_done(&self, done: usize, total: usize) {
        let frac = if total == 0 {
            1.0
        } else {
            done as f64 / total as f64
        };
        let ms = self.started.elapsed().as_millis() as u64;
        let rate = (frac > 0.0 && ms > 0)
            .then(|| ((self.bytes as f64 * frac) / (ms as f64 / 1000.0)) as u64);
        let eta = (frac > 0.0 && frac < 1.0).then(|| ((ms as f64) * (1.0 - frac) / frac) as u64);
        self.job.publisher.update(|s| {
            s.phase = Phase::Hashing;
            s.phase_text = format!("Hashing {done} of {total} files");
            s.progress = frac;
            s.elapsed_ms = ms;
            s.eta_ms = eta;
            s.rate_bytes_per_s = rate;
        });
    }
}

/// The repair's pre-fold moment - the survey is captured for the block
/// map - and, since 12 Sep 2026, the control the engine reports through
/// for the rest of it.
///
/// The two are one type because they answer one job: `before_fold` is
/// the last moment nothing is written, and [`RepairProgress`] is
/// everything after it.
struct FoldWatch<'a> {
    job: &'a Job,
    started: Instant,
    /// Handed to the engine once, at the top of the repair. Holds the
    /// job's own [`Control`] as the pause gate, so one Pause press
    /// parks the engine and one Cancel press is seen by its loops -
    /// there is no second copy of either bit.
    control: par2repair::RepairControl,
    /// The set's own description, for the picture drawn mid-repair - see
    /// [`describe_model`].
    par2: &'a std::path::Path,
    described: Option<&'a (u64, Vec<(String, u64)>)>,
}

/// The engine's progress, as the one bar and the one sentence a host
/// draws.
///
/// WHY THE WEIGHTS ARE HERE AND NOT IN THE ENGINE. The engine reports
/// four phases in four different units and refuses to weigh them,
/// because only a caller knows what its user is waiting on
/// (`par2repair::RepairPhase`). This is that decision, taken once for
/// both apps so they cannot disagree: the verify half is the first
/// 45% of a repair's bar, the fold the next 40%, the solve 10% and the
/// write the last 5%. Those are the shape of an ordinary damaged repair
/// on the measured corpus - the fold and the hashing dominate, the
/// structured solve is seconds - and they are a LABELLING choice, not a
/// prediction: a bar that is honest about which phase is running and
/// monotone within it beats one that lies smoothly.
///
/// # And the SWEEP those weights sit inside
///
/// A memory-capped repair sweeps the payload once per SLAB, re-entering
/// `Fold` and `Solve` at every one (`par2repair`'s two drivers), so
/// their `(done, total)` says where this SWEEP is and nothing about
/// where the repair is. Weighing them without the sweep count froze
/// this bar at the literal figure 0.95 for slabs 2..N - measured here
/// 17 Sep 2026 over the engine's own recorded four-sweep sequence, and
/// three quarters of the slabbed work read `0.9500` while the sentence
/// under it went on counting. That is the daemon's defect of 16 Sep
/// 2026 (`research/REPAIR-SLABBED-BAR-2026-09-16.md`), in the second
/// copy of it, and this is that fix.
///
/// **The split is by SWEEP, not by phase**, and the obvious version is
/// wrong in exactly the way that would leave the defect in place:
/// giving `Fold` the `i`th slice of `[0.45, 0.85)` and `Solve` the
/// `i`th slice of `[0.85, 0.95)` puts sweep 1's solve ABOVE sweep 2's
/// fold, so a monotone bar swallows every later fold just as it does
/// today. So `[0.45, 0.95)` is cut into `of` equal sweep segments and
/// the 40/10 weighting lives INSIDE each one. `Verify` runs once before
/// any of it and `Write` once after, so neither is swept.
///
/// At `of == 1` the arithmetic is the pre-sweep split - to within a
/// float ULP rather than to the bit, which
/// `a_repair_that_does_not_slab_keeps_the_bar_it_always_had` states as
/// the tolerance it checks.
struct RepairProgress {
    publisher: Arc<Publisher>,
    /// The sweep frame: which slab, and how many. `(0, 1)` until the
    /// engine says otherwise - a repair that does not slab announces
    /// `(0, 1)` once and one with no blocks to rebuild announces
    /// nothing, and `(0, 1)` is the right reading of both.
    ///
    /// Relaxed: `slab` is the driver thread, at the top of its sweep,
    /// before that sweep's `begin(Fold, ..)` and never concurrent with
    /// a `progress`.
    slab: AtomicU32,
    slabs: AtomicU32,
}

impl RepairProgress {
    /// A sink publishing into `publisher`, framed as one sweep of one
    /// until the engine says otherwise.
    fn new(publisher: Arc<Publisher>) -> RepairProgress {
        RepairProgress {
            publisher,
            slab: AtomicU32::new(0),
            slabs: AtomicU32::new(1),
        }
    }

    /// `(bar offset, bar span)` for a phase in sweep `slab` of `of`.
    fn band(phase: par2repair::RepairPhase, slab: u32, of: u32) -> (f64, f64) {
        use par2repair::RepairPhase as P;
        let of = f64::from(of.max(1));
        let i = f64::from(slab).min(of - 1.0);
        match phase {
            P::Verify => (0.0, 0.45),
            // The two swept phases, inside sweep `i`'s own segment of
            // the half-open `[0.45, 0.95)` the sweeps share.
            P::Fold => (0.45 + 0.50 * i / of, 0.40 / of),
            P::Solve => (0.45 + (0.50 * i + 0.40) / of, 0.10 / of),
            P::Write => (0.95, 0.05),
        }
    }
}

impl par2repair::ProgressSink for RepairProgress {
    fn slab(&self, index: usize, of: usize) {
        self.slabs
            .store(u32::try_from(of.max(1)).unwrap_or(1), Ordering::Relaxed);
        self.slab
            .store(u32::try_from(index).unwrap_or(0), Ordering::Relaxed);
    }

    fn progress(&self, phase: par2repair::RepairPhase, done: u64, total: u64) {
        use par2repair::RepairPhase as P;
        let (base, span) = RepairProgress::band(
            phase,
            self.slab.load(Ordering::Relaxed),
            self.slabs.load(Ordering::Relaxed),
        );
        let frac = if total == 0 {
            0.0
        } else {
            (done as f64 / total as f64).clamp(0.0, 1.0)
        };
        let pct = (frac * 100.0).round() as u64;
        self.publisher.update(|s| {
            s.phase = match phase {
                P::Verify => Phase::Hashing,
                P::Fold | P::Solve => Phase::Solving,
                P::Write => Phase::Writing,
            };
            s.phase_text = match phase {
                P::Verify => format!("Verifying before repair - {pct}%"),
                // "Folding", not "Reading": since 17 Sep 2026 this
                // phase's figure counts bytes XORed into the syndrome
                // rows rather than bytes handed to the worker that
                // does it, and on a set whose corpus the verify pass
                // kept there is no read in it at all.
                P::Fold => format!("Combining the good blocks - {pct}%"),
                P::Solve => format!("Rebuilding the missing blocks - {pct}%"),
                P::Write => format!("Writing the repaired files - {pct}%"),
            };
            // MONOTONE ACROSS PHASES as well as within one: the bands
            // above run in the order the engine enters them, and a bar
            // that went backwards at a hand-over would read as a
            // restart.
            s.progress = s.progress.max(base + span * frac);
        });
    }
}

/// The create's progress and cancel, as `parfast` sees them.
///
/// # Why the create's bar is not banded like the repair's
///
/// [`RepairProgress`] gives each of the repair's four phases a slice of
/// the bar, because they run one after another. A create's do NOT: it
/// hashes the members on one thread while the fold reads the same
/// payload on another - that overlap is what the creator's whole
/// pipeline is built around - and on the fused arm the fold's own
/// reader does the hashing, so the hash phase never reports at all.
/// Banding them would make the bar jump backwards on one shape and
/// stall at 45% on the other.
///
/// So HASHING and the FOLD share one span, 0 to 90%, and the bar is
/// whichever of the two is further along - honest on every arm, and
/// monotone because the snapshot only ever takes the larger value. The
/// volume WRITES are the last 10%.
///
/// # The batch frame, and the three ways this bar pegged without it
///
/// A memory-capped create folds the set a BATCH of volumes at a time.
/// `Verify` is sized once for the whole create and `Write` is sized
/// once over every recovery slice of the set, but `Fold` is re-sized at
/// every batch (`par2gen::recovery_slices`), so its `(done, total)`
/// says where THIS batch is and nothing about where the create is.
/// Merging the three with `max` and no frame pegged the bar three
/// separate ways on an 18-batch create, all of them during batch 1:
///
/// 1. the scan reads the payload ONCE, beside batch 1, so `Verify`
///    reached 100% of the shared span there and `max` held the bar at
///    90% for the seventeen batches after it;
/// 2. `Fold` itself ran 0 to 100% of that span within batch 1 and was
///    then discarded at every later batch, for the same reason;
/// 3. and `Write`, which `par2gen::volwrite` steps after EVERY batch,
///    put the bar over 90% as soon as batch 1's volumes were flushed -
///    so even with 1 and 2 fixed, seventeen eighteenths of the create
///    would have shared the last tenth of the bar. This one is the
///    dominant peg and it is not in the report that found the other
///    two: `Write` overlaps the fold on the stripe-first arm as well
///    (the volumes are laid out up front and filled by chunk), where it
///    took the bar to 90% within the first chunk of a ONE-batch create.
///
/// That is the shape the daemon's slabbed repair bar had until 16 Sep
/// 2026 (`research/REPAIR-SLABBED-BAR-2026-09-16.md`), and the fix is
/// that one: the engine announces the frame through
/// [`par2repair::ProgressSink::slab`]
/// (`nzbkit::par2gen::control::CreateControl::batch`), `Fold` is placed
/// INSIDE it, `Verify` may not push the bar past the end of the batch
/// it runs beside, and the writes wait for their turn.
///
/// `parfast c`'s own meter does exactly this (`parfast::control`'s
/// `CreateMeter`) and the two must not disagree: one job showing two
/// percentages is a defect whichever side moved.
///
/// ON A ONE-BATCH CREATE - every create that fits the accumulator
/// budget, so nearly all of them - the first two rules are arithmetic
/// identities over the old ones and the figures are unchanged to the
/// bit. `a_one_batch_create_draws_exactly_the_bar_it_always_did` is
/// that claim.
///
/// # Why the writes wait, which is a real change on every arm
///
/// Rule 3 has no one-batch identity: holding the write band back until
/// the hash-and-fold band is full changes what a one-batch stripe-first
/// create draws, deliberately. Drawing the writes as they arrive is not
/// a bar - it is 90% reached in the first seconds and then a tenth of a
/// bar for the rest of the create - and it flickers `phase_text`
/// between "Building the recovery blocks" and "Writing the recovery
/// volumes" for the whole of the overlap, because the two phases really
/// are running at once. Held, the bar is the hashing and the folding
/// until they are done and the volume writes after, which is the order
/// the user is told about, the order `parfast c` prints
/// (`Processing:` runs to 100 before `Writing:` takes the line) and the
/// order par2cmdline prints. The cost, stated: the writes that already
/// happened during the fold are not owed a second showing, so on the
/// arms where the overlap is total the last tenth crosses quickly.
struct CreateProgress {
    publisher: Arc<Publisher>,
    /// The fold batch frame: which batch, and how many there are.
    /// `(0, 1)` until the engine says otherwise, which is the right
    /// reading of a create that folds in one pass and of the
    /// stripe-first transform, which announces nothing.
    ///
    /// Relaxed: `slab` is the driver thread, once per batch, before
    /// that batch's `begin(Fold, ..)` and never concurrent with a
    /// `progress` of its own - and the only other reader is a scan
    /// thread whose `Verify` fraction is a cap on a bar, not a
    /// correctness bit.
    batch: AtomicU32,
    batches: AtomicU32,
    /// Set once the hash-and-fold band is FULL, which is the gate on
    /// the write band - see the type doc. A separate flag rather than a
    /// read of `s.progress`, so a held write frame never takes the
    /// snapshot lock or rings the host's wake.
    ///
    /// EITHER phase can set it, which is deliberate and is why it is
    /// not named for the fold. The band holds whichever of the two is
    /// further along, so a hash that reaches the end of it has left
    /// nothing for the fold to move: the bar would sit at 0.90 with the
    /// writes still held, which is the freeze this whole type is about.
    /// On a multi-batch create the hash cannot reach the end anyway,
    /// because it is capped at the batch it runs beside.
    band_full: AtomicBool,
    /// Where on the job's bar this create draws: `(base, span)`, so its
    /// own 0..1 lands at `base + span * x`. `(0, 1)` for a plain create;
    /// a posting set's second half otherwise.
    band: (f64, f64),
}

impl CreateProgress {
    /// The watch to hand `parfast::create::run_watched`: this job's own
    /// gate, and a sink that publishes into its snapshot.
    fn watch(job: &Job, band: (f64, f64)) -> CreateWatch {
        CreateWatch {
            control: nzbkit::par2gen::control::CreateControl::new(
                Some(Arc::new(CreateProgress::new(job.publisher.clone(), band))),
                Some(job.control.engine_gate()),
            ),
        }
    }

    /// A sink publishing into `publisher`, framed as one batch of one
    /// until the engine says otherwise.
    fn new(publisher: Arc<Publisher>, band: (f64, f64)) -> CreateProgress {
        CreateProgress {
            publisher,
            band,
            batch: AtomicU32::new(0),
            batches: AtomicU32::new(1),
            band_full: AtomicBool::new(false),
        }
    }
}

/// The create's half of [`FoldWatch`]: one control, fetched once.
struct CreateWatch {
    control: nzbkit::par2gen::control::CreateControl,
}

impl parfast::create::CreateWatch for CreateWatch {
    fn control(&self) -> nzbkit::par2gen::control::CreateControl {
        self.control.clone()
    }
}

impl par2repair::ProgressSink for CreateProgress {
    fn slab(&self, index: usize, of: usize) {
        self.batches
            .store(u32::try_from(of.max(1)).unwrap_or(1), Ordering::Relaxed);
        self.batch
            .store(u32::try_from(index).unwrap_or(0), Ordering::Relaxed);
    }

    fn progress(&self, phase: par2repair::RepairPhase, done: u64, total: u64) {
        use par2repair::RepairPhase as P;
        let frac = if total == 0 {
            0.0
        } else {
            (done as f64 / total as f64).clamp(0.0, 1.0)
        };
        let pct = (frac * 100.0).round() as u64;
        let of = f64::from(self.batches.load(Ordering::Relaxed).max(1));
        let i = f64::from(self.batch.load(Ordering::Relaxed)).min(of - 1.0);
        // The bar this frame asks for, in the 0..0.90 hash-and-fold
        // span, or `None` for a frame that is not allowed to draw.
        let band = match phase {
            // This batch's own fraction, placed inside the batch frame.
            P::Fold => Some((i + frac) / of),
            // The hash, which cannot speak for a batch it never ran
            // beside - see the type doc.
            P::Verify => Some(frac.min((i + 1.0) / of)),
            // A create has nothing to solve; `par2gen` never sends it.
            P::Solve => return,
            // The writes, held until the fold has finished with the bar.
            P::Write => None,
        };
        if band.is_some_and(|b| b >= 1.0) {
            self.band_full.store(true, Ordering::Relaxed);
        }
        if band.is_none() && !self.band_full.load(Ordering::Relaxed) {
            return;
        }
        self.publisher.update(|s| {
            s.phase = match phase {
                P::Verify => Phase::Hashing,
                P::Write => Phase::Writing,
                _ => Phase::Solving,
            };
            s.phase_text = match phase {
                P::Verify => format!("Hashing the source files - {pct}%"),
                P::Write => format!("Writing the recovery volumes - {pct}%"),
                _ => format!("Building the recovery blocks - {pct}%"),
            };
            // MONOTONE, as it always was: every hand-over this bar has -
            // the hashing and the folding trading places as the further
            // on of the two, one batch to the next - can present a
            // smaller figure than the one already on screen, and a bar
            // that falls back reads as a restart.
            let (base, span) = self.band;
            s.progress = s.progress.max(
                base + span
                    * match band {
                        Some(b) => 0.90 * b,
                        None => 0.90 + 0.10 * frac,
                    },
            );
        });
    }
}

impl FoldWatch<'_> {
    /// The model the watch built, if it reached the handshake at all.
    fn take_survey(&self) -> Option<SurveyModel> {
        self.job
            .publisher
            .snapshot
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .survey
            .clone()
    }
}

impl parfast::repair::RepairWatch for FoldWatch<'_> {
    fn control(&self) -> par2repair::RepairControl {
        self.control.clone()
    }
    fn before_fold(&self, survey: &parfast::verify::Survey) -> bool {
        let ms = self.started.elapsed().as_millis() as u64;
        let mut model = model_from_counts(survey);
        describe_model(&mut model, self.par2, self.described, false);
        model.bound_for_wire();
        self.job.publisher.update(|s| {
            s.phase = Phase::Solving;
            // An intact set reaches this too, and "Rebuilding 0 of N
            // blocks" described work that was not going to happen.
            s.phase_text = match survey.owed() {
                0 => "Nothing to rebuild".to_string(),
                owed => format!("Rebuilding {owed} of {} blocks", survey.total_blocks),
            };
            s.elapsed_ms = ms;
            s.survey = Some(model);
        });
        gated(self.job)
    }
}

/// A survey model from per-member COUNTS alone - what the repair path
/// has before the fold.
///
/// The positions in this strip are not measured: the engine's survey
/// reports how many of a member's blocks are present, not which, so
/// the present ones are drawn first. A verify job draws the real
/// positions (it has the bitmap); this is the transient picture during
/// a repair and `crates/parfast-ffi/API.md` says so.
fn model_from_counts(survey: &parfast::verify::Survey) -> SurveyModel {
    use crate::survey::{FileRow, FileStatus};
    use parfast::verify::Target;

    let mut files = Vec::with_capacity(survey.targets.len());
    let mut runs: Vec<[u64; 2]> = Vec::new();
    for (slot, (name, t)) in survey.targets.iter().enumerate() {
        let (status, ok, total) = match t {
            Target::Found => (FileStatus::Complete, 0usize, 0usize),
            Target::Damaged { have, total } => (FileStatus::Damaged, *have, *total),
            Target::Missing => (FileStatus::Missing, 0, 0),
        };
        // By count, not through a `total`-long bitmap: `total` is wire
        // data (Gemini 4 sweep PF-12).
        crate::survey::push_counted(&mut runs, status, ok, total);
        files.push(FileRow {
            name: name.clone(),
            size: 0,
            status,
            blocks_ok: ok,
            blocks_total: total,
            found_as: None,
            progress: 1.0,
            slot,
        });
    }
    let mut model = SurveyModel {
        set_name: String::new(),
        folder: String::new(),
        block_size: 0,
        source_blocks: survey.total_blocks,
        recovery_available: survey.recovery_blocks,
        recovery_needed: survey.owed(),
        verdict: if survey.repairable() {
            Verdict::Repairable
        } else {
            Verdict::Unrepairable
        },
        files,
        block_runs: runs,
    };
    model.bound_for_wire();
    model
}

/// The largest `.par2` [`describe_set`] reads whole when its seeking frame
/// comes out short. 64 MiB: an index over PAR2's 32,768-member ceiling is a
/// few MB.
const DESCRIBE_WHOLE_READ_CAP: u64 = 64 << 20;

#[cfg(test)]
thread_local! {
    /// Whole-file reads [`describe_set`] made on this thread, for the test
    /// that pins [`DESCRIBE_WHOLE_READ_CAP`].
    static DESCRIBE_WHOLE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The block size and each member's declared length, from the CRITICAL
/// packets of the set's index file alone (framed by seeking, as
/// `parfast::verify` frames a volume, so no parity byte is read). `None`
/// when the index is missing or will not parse; the repair then reports
/// what the engine's survey has and nothing more.
fn describe_set(par2: &std::path::Path) -> Option<(u64, Vec<(String, u64)>)> {
    use nzbkit::par2::{self, Par2Set};
    let file = std::fs::File::open(par2).ok()?;
    let len = file.metadata().ok()?.len();
    // The seeking frame first, and the whole file when that comes out
    // short: a damaged recovery LENGTH swallows the critical packets
    // behind it from the frame, and only the whole read resyncs past it
    // (Gemini 4 sweep PF-01, `Par2Set::describes_every_member`).
    let framed = par2::sparse_frame(&file, len)
        .and_then(|frame| Par2Set::parse(&[&frame.bytes]).ok())
        .filter(Par2Set::describes_every_member);
    // ...but never a whole RECOVERY VOLUME. The frame fails "on any
    // structural anomaly", and a damaged volume is the ordinary input to a
    // repair, so a user who opened a damaged multi-GB `.volNNN+MMM.par2`
    // had all of it read into memory, outside every budget, for display
    // data the function already says it may go without (Mythos sweep
    // 18 Nov 2026, G-F11). An index is critical packets alone and is far
    // under the cap however many members it describes.
    let set = match framed {
        Some(set) => set,
        None if len > DESCRIBE_WHOLE_READ_CAP => return None,
        None => {
            #[cfg(test)]
            DESCRIBE_WHOLE_READS.with(|n| n.set(n.get() + 1));
            Par2Set::parse(&[&std::fs::read(par2).ok()?]).ok()?
        }
    };
    Some((
        set.block_size,
        set.files
            .iter()
            .map(|f| (f.name.clone(), f.length))
            .collect(),
    ))
}

/// Fill what a repair's survey ([`model_from_counts`]) cannot know: the
/// set's name and folder, its block size, each member's size and, once
/// the repair completed, every member's block count.
///
/// Without this the window drew a finished repair with a blank title, a
/// "0 bytes" block size and "0 bytes" beside every file - found driving
/// the mac app against the real engine on 9 Nov 2026; the mock filled
/// them, so nothing had shown it.
fn describe_model(
    m: &mut SurveyModel,
    par2: &std::path::Path,
    described: Option<&(u64, Vec<(String, u64)>)>,
    repaired: bool,
) {
    if m.set_name.is_empty() {
        m.set_name = par2
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
    }
    if m.folder.is_empty() {
        m.folder = par2
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
    }
    let Some((block_size, members)) = described else {
        return;
    };
    if m.block_size == 0 {
        m.block_size = *block_size;
    }
    for f in &mut m.files {
        // By slot first, as `SurveyModel::from_parfast` pairs them: two
        // members may share a name (Gemini 4 sweep PF-14).
        let Some((_, length)) = members
            .get(f.slot)
            .filter(|(n, _)| *n == f.name)
            .or_else(|| members.iter().find(|(n, _)| *n == f.name))
        else {
            continue;
        };
        if f.size == 0 {
            f.size = *length;
        }
        let blocks = if *block_size == 0 {
            0
        } else {
            usize::try_from(length.div_ceil(*block_size)).unwrap_or(usize::MAX)
        };
        // Only once the repair completed: before then the block map is
        // built from the engine's counts, which say nothing of a whole
        // member's blocks, and a row must not claim blocks the map lacks.
        if repaired && f.blocks_total == 0 {
            f.blocks_total = blocks;
            f.blocks_ok = blocks;
        }
    }
}

/// A key equal for two paths naming the SAME file on disk - through a
/// symlink, a hard link, or two spellings of one path - and `None` for a
/// path that is not there at all.
///
/// The identity, not the spelling: a checksum create asked to write its
/// manifest over one of its own inputs is the same destruction whether
/// the user typed the path twice, pointed at a symlink to it, or hard
/// linked it beside itself.
fn same_file_key(path: &std::path::Path) -> Option<String> {
    // Follows links deliberately: a symlink and its target are one file
    // for the purpose of "am I about to overwrite my input".
    let md = std::fs::metadata(path).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(format!("{}:{}", md.dev(), md.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = md;
        Some(
            std::fs::canonicalize(path)
                .ok()?
                .to_string_lossy()
                .to_lowercase(),
        )
    }
}

/// Do these two paths name the same file on disk? [`same_file_key`] on
/// both, with a missing file never equal to anything.
fn same_file(a: &std::path::Path, b: &std::path::Path) -> bool {
    match (same_file_key(a), same_file_key(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// The two checksum jobs, which are wholly this crate's - see
/// [`crate::checksum`] for why they are not `nzbfast-engine`'s parser.
/// The posting set: RAR 5 plus a PAR2 set over it, one job.
mod posting;

mod checksums {
    use super::*;
    use crate::checksum;
    use crate::job::{ChecksumCreateSpec, ChecksumVerifySpec};

    pub(super) fn create(job: &Job, spec: &ChecksumCreateSpec, started: Instant) -> Outcome {
        let members = match crate::planner::expand_sources(
            &spec.sources,
            if spec.relative {
                crate::job::PathMode::Relative
            } else {
                crate::job::PathMode::Basename
            },
            spec.output.parent(),
            // NOT the PAR2 rule. A checksum manifest is not a recovery
            // set: `sha256sum` hashes what it is given, and both of
            // par2cmdline's source exclusions are silently wrong here -
            // a folder holding a PAR2 set produced a manifest with every
            // `.par2` missing from it, and a dot-file named explicitly
            // as a source was dropped with nothing said. The manifest
            // then verified CLEAN, because what is not in it is not
            // checked. See `planner::SourceRules`.
            crate::planner::SourceRules::All,
        ) {
            Ok(m) => m,
            Err(e) => return Outcome::failed(e.code, e.message),
        };
        // As `run_create`: a manifest that covers less than the folder
        // the user chose says so, on the log and on the result. It
        // matters MORE here than it does for a create, because what is
        // not in a manifest is not checked - the verify that reads this
        // file back reports CLEAN over the gap.
        let coverage = members.left_out.lines();
        if !coverage.is_empty() {
            let mut early = sink_for(job);
            for line in &coverage {
                early.line(Level::Terse, line);
            }
        }
        let members = members.members;
        // THE MANIFEST IS NOT ONE OF ITS OWN INPUTS. A recursive source
        // over the folder the manifest sits in picks the manifest up on
        // the SECOND run, so the file recorded its own previous contents
        // and then mismatched itself the moment it was rewritten - and
        // the aliasing case below is worse still. Dropped silently and
        // not refused: a whole folder is the ordinary way to ask for
        // this, and "hash everything here except the answer" is what the
        // user meant by it.
        let out_id = same_file_key(&spec.output);
        let members: Vec<_> = members
            .into_iter()
            .filter(|m| {
                m.path != spec.output && !(out_id.is_some() && same_file_key(&m.path) == out_id)
            })
            .collect();
        // AN INPUT NAMED AS THE OUTPUT IS REFUSED, and this is the whole
        // of P1: the write below is an unconditional `fs::write`, so
        // `parfast` asked to checksum `payload.bin` INTO `payload.bin`
        // replaced the file it was protecting with a one-line manifest
        // of what it used to be, and reported Done. The filter above
        // removes the alias from a folder expansion; an explicitly named
        // one is a refusal, because dropping it silently would leave a
        // manifest that does not cover the file the user pointed at.
        if let Some(clash) = spec.sources.iter().find(|s| {
            s.path == spec.output || (out_id.is_some() && same_file_key(&s.path) == out_id)
        }) {
            return Outcome::failed(
                "output_is_a_source",
                format!(
                    "{} is both a source and the checksum file to write; \
                     choose a different output",
                    clash.path.display()
                ),
            );
        }
        if members.is_empty() {
            return Outcome::failed(
                "no_sources",
                "no files to check: add at least one file, or a folder that holds one \
                 besides the checksum file itself",
            );
        }
        // NEVER WRITE A MANIFEST THIS SAME CODE CANNOT READ BACK. A
        // checksum file's names are resolved relative to its OWN
        // directory (`checksum::resolve`), so a source that does not sit
        // under that directory has no name this format can carry:
        // `expand_sources` falls back to the source's own - usually
        // ABSOLUTE - path, and the checker then finds nothing at all.
        // The file the user just hashed verifies as Missing while
        // sitting untouched where it always was.
        //
        // Asked as a ROUND TRIP rather than as a list of bad shapes:
        // each name is put back through the reader's own resolver and
        // must come out pointing at the file it was made from. That is
        // the property that matters, it needs no second reading of the
        // traversal rules, and it catches whatever a future name rule
        // would catch too.
        let out_dir = spec
            .output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        if let Some(stray) = members.iter().find(|m| {
            !checksum::resolve(&out_dir, &m.name)
                .is_some_and(|back| back == m.path || same_file(&back, &m.path))
        }) {
            return Outcome::failed(
                "outside_checksum_folder",
                format!(
                    "{} is not inside {}, so no name in the checksum file can point at it; \
                     write the checksum file beside the files it covers",
                    stray.path.display(),
                    out_dir.display()
                ),
            );
        }
        // ...and the LINE must read back as the name. The reader trims
        // an SFV line and skips `;` / `#` comments, so a name with a
        // leading or trailing space or a leading comment marker in an
        // SFV was written and then verified as Missing; the round trip
        // above put the raw name through the resolver and never through
        // the line (Gemini sweep M1). A digest-first line keeps its name
        // byte for byte since 18 Nov 2026, so those names pass here.
        if let Some(odd) = members.iter().find(|m| {
            checksum::name_as_read_back(&m.name, spec.format).as_deref() != Some(m.name.as_str())
        }) {
            return Outcome::failed(
                "unrepresentable_name",
                format!(
                    "{:?} cannot be written into a .{} file so that it reads back as the \
                     same name; rename it or choose another format",
                    odd.name,
                    spec.format.extension()
                ),
            );
        }
        let total = members.len();
        let entries: Vec<(String, std::path::PathBuf)> = members
            .iter()
            .map(|m| (m.name.clone(), m.path.clone()))
            .collect();
        // THE GATE IS ROUND THE HASHING, which is where the work is.
        // This loop used to run first and only build the list above -
        // so the progress bar reached 100% before a single byte was
        // read, and the whole hashing pass then happened inside one
        // uninterruptible call. A Cancel pressed during a large folder
        // was noticed when the LAST file finished, against an API.md
        // that promises cancellation between files.
        let text = match checksum::write_text_watched(&entries, spec.format, |i| {
            if !gated(job) {
                return false;
            }
            publish_file_progress(job, i, total, started, "Hashing");
            true
        }) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => return Outcome::cancelled(),
            Err(e) => return Outcome::failed("io", e.to_string()),
        };
        // STAGED and renamed over, the same shape the queue store uses:
        // a failed or interrupted write must not leave a truncated
        // manifest where a complete one was.
        let tmp = staging_path(&spec.output);
        if let Err(e) = std::fs::write(&tmp, text.as_bytes()) {
            let _ = std::fs::remove_file(&tmp);
            return Outcome::failed("io", format!("{}: {e}", tmp.display()));
        }
        // THE CANCELLATION BOUNDARY IS HERE, immediately before the
        // publication, and nowhere later. The per-file hook above asks
        // before each HASH, so the last file went straight from hashing
        // to the rename below: a Cancel accepted during it replaced the
        // existing manifest and then reported `cancelled` over the new
        // one (18 Nov 2026 sweep, 11). So the flag is read once more
        // with the staged bytes ready, and a cancel that lands here
        // leaves the old manifest exactly as it was.
        #[cfg(test)]
        checksum_staged_seam(job);
        if job.control.is_cancelled() {
            let _ = std::fs::remove_file(&tmp);
            return Outcome::cancelled();
        }
        if let Err(e) = std::fs::rename(&tmp, &spec.output) {
            let _ = std::fs::remove_file(&tmp);
            return Outcome::failed("io", format!("{}: {e}", spec.output.display()));
        }
        #[cfg(test)]
        checksum_published_seam(job);
        let size = std::fs::metadata(&spec.output)
            .map(|m| m.len())
            .unwrap_or(0);
        Outcome {
            state: JobState::Done,
            result: Some(JobResult {
                written: vec![WrittenFile {
                    name: spec
                        .output
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    size,
                }],
                checksum: Some(ChecksumResult {
                    ok: total,
                    ..Default::default()
                }),
                warnings: coverage,
                ..Default::default()
            }),
            error: None,
            survey: None,
            // PUBLISHED: the rename has replaced whatever manifest was
            // there, so a cancel that arrives from here on lost the race
            // and the job reports what it did - Done, naming the file -
            // rather than `cancelled` over a manifest it wrote.
            committed: true,
        }
    }

    pub(super) fn verify(job: &Job, spec: &ChecksumVerifySpec, started: Instant) -> Outcome {
        // BYTES, then decoded: `read_to_string` refused a UTF-16 file and
        // read a UTF-8 BOM into the first name. See `checksum::decode_text`.
        // BOUNDED: see `checksum::MANIFEST_READ_CAP`.
        //
        // OPENED AS AN ORDINARY FILE, and capped on the handle and on the
        // read. A `metadata` look and a plain `std::fs::read` ran here,
        // under the knob lock's write guard: a fifo reports length 0, so it
        // passed the cap and the read blocked forever on a fifo with no
        // writer, uncancellable, holding the lock every later job waits on;
        // `/dev/zero` or a file growing past the look read without bound
        // (19 Nov 2026 sweeps N-APP-02 / F28). The handle's own length is
        // asked first so a huge ordinary file is refused unread; the `take`
        // holds the line against one that grows after that.
        let too_large = || {
            Outcome::failed(
                "too_large",
                format!(
                    "{}: larger than the {} MiB a checksum file may be",
                    spec.file.display(),
                    checksum::MANIFEST_READ_CAP >> 20
                ),
            )
        };
        let io = |e: std::io::Error| Outcome::failed("io", format!("{}: {e}", spec.file.display()));
        let file = match checksum::open_ordinary(&spec.file) {
            Ok(f) => f,
            Err(e) => return io(e),
        };
        match file.metadata() {
            Ok(m) if m.len() > checksum::MANIFEST_READ_CAP => return too_large(),
            Ok(_) => {}
            Err(e) => return io(e),
        }
        let mut bytes = Vec::new();
        if let Err(e) = std::io::Read::read_to_end(
            &mut std::io::Read::take(file, checksum::MANIFEST_READ_CAP + 1),
            &mut bytes,
        ) {
            return io(e);
        }
        if bytes.len() as u64 > checksum::MANIFEST_READ_CAP {
            return too_large();
        }
        let text = match checksum::decode_text(&bytes) {
            Ok(t) => t,
            Err(e) => {
                return Outcome::failed(e.code, format!("{}: {e}", spec.file.display()));
            }
        };
        let hint = spec
            .file
            .extension()
            .and_then(|e| e.to_str())
            .and_then(ChecksumFormat::from_extension);
        let parsed = match checksum::parse(&text, hint) {
            Ok(p) => p,
            Err(e) => return Outcome::failed(e.code, e.message),
        };
        let base = spec
            .file
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        let total = parsed.entries.len();
        let mut tally = ChecksumResult::default();
        // The rows are capped AS THEY ARE MADE (`checksum::RowCap`), and
        // the log keeps only its last `log_tail_lines` of them, so a verify
        // of a manifest of millions holds a bounded number of either.
        let cap = job.settings.log_tail_lines.max(1);
        let mut rows = checksum::RowCap::default();
        let mut tail: std::collections::VecDeque<String> = std::collections::VecDeque::new();
        for (i, e) in parsed.entries.iter().enumerate() {
            if !gated(job) {
                return Outcome::cancelled();
            }
            publish_file_progress(job, i, total, started, "Checking");
            let one = checksum::ChecksumFile {
                format: parsed.format,
                entries: vec![e.clone()],
            };
            let row = match checksum::check(&one, &base) {
                Ok(mut r) => r.remove(0),
                Err(err) => return Outcome::failed("io", err.to_string()),
            };
            let word = match row.status {
                checksum::RowStatus::Ok => {
                    tally.ok += 1;
                    "OK"
                }
                checksum::RowStatus::Mismatch => {
                    tally.mismatch += 1;
                    "MISMATCH"
                }
                checksum::RowStatus::Missing => {
                    tally.missing += 1;
                    "MISSING"
                }
            };
            if tail.len() == cap {
                tail.pop_front();
            }
            tail.push_back(format!("{}: {word}", row.name));
            rows.push(row);
        }
        let clean = tally.mismatch == 0 && tally.missing == 0;
        // Read off before the tally is moved into the result below.
        let (mismatch, missing) = (tally.mismatch, tally.missing);
        // Held to `log_tail_lines` like every other log line (`sink_for`):
        // the rows are in `result.checksum.entries` anyway (every non-OK
        // one, and OK ones up to `checksum::ENTRY_ROWS_CAP`), and a
        // 100,000-entry manifest put 100,000 lines into a snapshot the
        // host re-reads at every wake.
        job.publisher.update(|s| {
            s.log_tail.extend(tail);
            let over = s.log_tail.len().saturating_sub(cap);
            s.log_tail.drain(..over);
        });
        // CAPPED, the counts staying whole: the rows ride in every
        // snapshot and in the persisted queue (Mythos sweep 18 Nov 2026,
        // G-F15). See `checksum::RowCap`.
        let (entries, entries_omitted) = rows.finish();
        Outcome {
            state: if clean {
                JobState::Done
            } else {
                JobState::Failed
            },
            result: Some(JobResult {
                checksum: Some(ChecksumResult {
                    entries,
                    entries_omitted,
                    ..tally
                }),
                ..Default::default()
            }),
            error: (!clean).then(|| {
                JobError::new(
                    "checksum_mismatch",
                    format!("{mismatch} mismatched, {missing} missing of {total}"),
                )
            }),
            survey: None,
            committed: false,
        }
    }

    /// Where a checksum create stages its manifest before renaming it
    /// over `output`. UNIQUE per call - the process id and a counter -
    /// and not the fixed `<output>.<ext>.parfast-tmp` it used to be: two
    /// jobs writing the same output at concurrency above 1 shared that
    /// one staging file, so one could rename the other's half-written
    /// bytes into place, or find its own gone (Gemini sweep M18.6).
    pub(super) fn staging_path(output: &std::path::Path) -> std::path::PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        output.with_extension(format!(
            "{}.parfast-tmp-{}-{n}",
            output
                .extension()
                .map(|e| e.to_string_lossy().into_owned())
                .unwrap_or_default(),
            std::process::id()
        ))
    }

    fn publish_file_progress(job: &Job, i: usize, total: usize, started: Instant, verb: &str) {
        let frac = if total == 0 {
            1.0
        } else {
            i as f64 / total as f64
        };
        let ms = started.elapsed().as_millis() as u64;
        job.publisher.update(|s| {
            s.phase = Phase::Hashing;
            s.phase_text = format!("{verb} {} of {total} files", i + 1);
            s.progress = frac;
            s.elapsed_ms = ms;
        });
    }
}

/// A job kind's own name, for the queue's table.
pub fn kind_label(kind: JobKind) -> &'static str {
    match kind {
        JobKind::Create => "Create",
        JobKind::Verify => "Verify",
        JobKind::Repair => "Repair",
        JobKind::ChecksumCreate => "Checksum",
        JobKind::ChecksumVerify => "Check",
        JobKind::PostingSet => "Posting set",
    }
}

/// The Mythos 18 Nov 2026 sweep's runner regressions (G-F8, G-F11,
/// G-F15, H-F4, H-N1), in a file of their own.
#[cfg(test)]
mod mythos_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// Gemini 4 sweep PF-14 and PF-12, on the repair's model: two members
    /// sharing a FileDesc name each get THEIR OWN length (paired by slot,
    /// not by name), and a wire-supplied length no host can decode or
    /// draw is bounded rather than wedging the worker or the hosts.
    #[test]
    fn a_repair_model_pairs_members_by_slot_and_stays_on_the_wire() {
        let survey = parfast::verify::Survey {
            targets: vec![
                ("same.bin".into(), parfast::verify::Target::Missing),
                ("same.bin".into(), parfast::verify::Target::Missing),
            ],
            total_blocks: usize::MAX,
            available_blocks: 0,
            recovery_blocks: 0,
        };
        let started = std::time::Instant::now();
        let mut m = model_from_counts(&survey);
        let described = (
            4u64,
            vec![("same.bin".into(), 8u64), ("same.bin".into(), u64::MAX)],
        );
        describe_model(
            &mut m,
            std::path::Path::new("/nowhere/set.par2"),
            Some(&described),
            true,
        );
        m.bound_for_wire();
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(m.files[0].size, 8);
        assert_eq!(m.files[1].size, i64::MAX as u64);
        assert_eq!(m.files[0].blocks_total, 2);
        assert_eq!(m.files[1].blocks_total, i32::MAX as usize);
        assert_eq!(m.source_blocks, i32::MAX as usize);
        assert_eq!((m.files[0].slot, m.files[1].slot), (0, 1));
    }

    /// The no-overwrite guard and the written-file report read one
    /// predicate, and it has to recognise the set the engine writes for
    /// an index typed in upper or mixed case (Gemini sweep H9).
    /// The verify/repair line a snapshot carries parses back into the
    /// switches the job ran under (Gemini sweep M18.5: the field was
    /// never filled), quoting included.
    #[test]
    fn the_verify_and_repair_command_lines_parse_back_to_the_jobs_options() {
        let o = crate::job::VerifyOptions {
            rename_only: true,
            data_skipping: true,
            skip_leaway: Some(128),
            fast_solver: None,
            threads: Some(3),
        };
        let extra = vec![std::path::PathBuf::from("/abs/other dir")];
        for (repair, purge) in [(false, false), (true, false), (true, true)] {
            let opts = verify_options(
                std::path::Path::new("/abs/my set.par2"),
                &extra,
                &o,
                purge,
                0,
            );
            let line = verify_command_line(&opts, repair);
            assert!(
                line.starts_with(if repair { "parfast r " } else { "parfast v " }),
                "{line}"
            );
            assert!(line.contains("'/abs/my set.par2'"), "quoted: {line}");
            let argv: Vec<String> = std::iter::once(if repair { "r" } else { "v" }.to_string())
                .chain(verify_command_args(&opts))
                .collect();
            let back = parfast::cli::parse("parfast", &argv).expect("parses").opts;
            assert_eq!(back.threads, opts.threads, "{line}");
            assert_eq!(back.purge, opts.purge, "{line}");
            assert_eq!(back.rename_only, opts.rename_only, "{line}");
            assert_eq!(back.data_skip, opts.data_skip, "{line}");
            assert_eq!(back.skip_leaway, opts.skip_leaway, "{line}");
            assert_eq!(back.par2, opts.par2, "{line}");
            assert_eq!(back.files, opts.files, "{line}");
        }
    }

    /// Two checksum creates over one output never share a staging file
    /// (Gemini sweep M18.6), and the staging file still sits beside the
    /// output, so the rename over it stays on one filesystem.
    #[test]
    fn two_checksum_creates_stage_to_different_files() {
        let out = std::path::Path::new("/abs/dir/sums.sfv");
        let a = checksums::staging_path(out);
        let b = checksums::staging_path(out);
        assert_ne!(a, b);
        for p in [&a, &b] {
            assert_eq!(p.parent(), out.parent(), "{p:?}");
            assert!(
                p.to_string_lossy()
                    .starts_with("/abs/dir/sums.sfv.parfast-tmp-"),
                "{p:?}"
            );
        }
    }

    #[test]
    fn a_set_member_is_recognised_whatever_case_its_suffix_is_in() {
        let base = planner::base_name(std::path::Path::new("/abs/Movie.PAR2"));
        assert_eq!(base, "Movie");
        for name in [
            "Movie.par2",
            "Movie.PAR2",
            "Movie.Par2",
            "Movie.vol000+01.par2",
            "Movie.vol0+1.PAR2",
            "Movie.VOL3-7.par2",
        ] {
            assert!(set_member(&base, name), "{name} is one of the set's");
        }
        for name in ["Movie.mkv", "movie.par2", "Movie2.par2", "Movie.par2.bak"] {
            assert!(!set_member(&base, name), "{name} is not one of the set's");
        }
    }

    /// A40: a name that merely STARTS with `.vol` is not a volume. The
    /// prefix test claimed every one of these for a set called `Show`,
    /// and the posting set's overwrite path deletes what this claims.
    #[test]
    fn only_a_real_volume_shape_is_a_set_member() {
        for name in [
            "Show.Vol.1.par2",
            "Show.volume.par2",
            "Show.vol.par2",
            "Show.vol+1.par2",
            "Show.vol1+.par2",
            "Show.vol1x2.par2",
            "Show.vol1+2+3.par2",
        ] {
            assert!(!set_member("Show", name), "{name} is not a volume");
        }
        for name in ["Show.vol0+1.par2", "Show.vol00+01.par2", "Show.vol3-7.par2"] {
            assert!(set_member("Show", name), "{name} is a volume");
        }
    }
    use std::sync::atomic::{AtomicBool, Ordering};

    /// The gate blocks while paused and comes back the moment the
    /// pause is lifted - the property a Pause button is.
    #[test]
    fn the_gate_parks_while_paused_and_returns_on_resume() {
        let c = Control::new();
        c.set_paused(true);
        let c2 = Arc::clone(&c);
        let done = Arc::new(AtomicBool::new(false));
        let d2 = Arc::clone(&done);
        let h = std::thread::spawn(move || {
            let ok = c2.gate();
            d2.store(true, Ordering::SeqCst);
            ok
        });
        // Not a sleep-and-hope: the flag must still be false while the
        // worker is parked, and the only way past is the resume below.
        for _ in 0..20 {
            if done.load(Ordering::SeqCst) {
                panic!("the gate let a paused job through");
            }
            std::thread::yield_now();
        }
        c.set_paused(false);
        assert!(h.join().expect("gate thread"), "resume lets it through");
    }

    /// A cancel WHILE PAUSED takes effect at once. Without this a
    /// cancelled job would sit parked until somebody pressed Resume,
    /// which is the one thing they are not going to do.
    #[test]
    fn a_cancel_while_paused_releases_the_gate_and_answers_false() {
        let c = Control::new();
        c.set_paused(true);
        let c2 = Arc::clone(&c);
        let h = std::thread::spawn(move || c2.gate());
        c.cancel();
        assert!(!h.join().expect("gate thread"));
    }

    #[test]
    fn a_cancelled_control_never_parks_again() {
        let c = Control::new();
        c.cancel();
        c.set_paused(true);
        assert!(!c.gate(), "a cancelled control answers immediately");
        assert!(!c.is_paused(), "cancel outranks pause");
    }

    /// The wiring, end to end and with no clock in it: a create job
    /// whose Control is ALREADY cancelled reaches the engine, unwinds
    /// at its first poll, and leaves nothing on disk.
    ///
    /// What it would catch: a `run_create` that built a watch and did
    /// not pass it, or passed a control holding a SECOND gate. Either
    /// writes the whole set and returns `Done`, and both are the
    /// two-sources-of-truth shape `Control`'s doc exists for. Nothing
    /// here races - `run_create` is called directly, so the cancel is
    /// in place before the first member is opened.
    #[test]
    fn a_create_whose_job_is_cancelled_writes_nothing_and_reports_cancelled() {
        use crate::job::{
            BlockSpec, CreateSpec, PathMode, RecoverySpec, Source, UnicodePolicy, VolumeSpec,
        };
        let d = std::env::temp_dir().join(format!(
            "parfast-session-createcancel-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("temp dir");
        std::fs::write(d.join("a.bin"), vec![5u8; 200_000]).expect("member");
        let spec = CreateSpec {
            sources: vec![Source {
                path: d.join("a.bin"),
                recursive: false,
            }],
            path_mode: PathMode::Basename,
            base_path: None,
            block: Some(BlockSpec::Size { size: 2_048 }),
            recovery: Some(RecoverySpec::Count { count: 20 }),
            output: d.join("set.par2"),
            volumes: VolumeSpec::Pow2,
            first_recovery_block: 0,
            comment: String::new(),
            overwrite: false,
            std_naming: false,
            unicode: UnicodePolicy::Auto,
            perf: Default::default(),
        };
        let job = Job {
            spec: JobSpec::Create {
                create: spec.clone(),
            },
            control: Control::new(),
            publisher: Publisher::new(JobSnapshot::queued(
                1,
                JobKind::Create,
                "2026-09-12T00:00:00Z".into(),
                false,
            )),
            knobs: KnobLock::new(),
            shared: false,
            settings: Settings::default(),
        };
        job.control.cancel();
        let outcome = run_create(&job, &spec, Instant::now());
        assert_eq!(
            outcome.state,
            JobState::Cancelled,
            "error: {:?}",
            outcome.error
        );
        let left: Vec<String> = std::fs::read_dir(&d)
            .expect("read dir")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".par2"))
            .collect();
        assert!(
            left.is_empty(),
            "a cancelled create job left files: {left:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A Cancel that lost the race to a SEALED set reports Done and
    /// names the files, rather than reporting Cancelled and naming
    /// none.
    ///
    /// # Why the race is not raced here
    ///
    /// The window is between the engine's last poll - which it takes
    /// immediately before sealing the volumes - and the runner reading
    /// the flag, so it is sub-millisecond and cannot be hit on purpose
    /// from outside. Nothing here tries. The create is run to
    /// completion for real, which establishes the two facts that matter
    /// (the engine returns a COMMITTED outcome, and the set is on
    /// disk), and the cancel is then applied to `final_state`, which is
    /// the rule the runner applies at exactly that seam.
    ///
    /// Both halves of that rule are pinned. A test that checked only
    /// the create would pass just as well against a runner that ignored
    /// every late cancel for every job kind, which is the opposite
    /// defect and a worse one.
    #[test]
    fn a_cancel_that_lost_the_race_to_a_sealed_set_reports_done_and_names_the_files() {
        use crate::job::{
            BlockSpec, CreateSpec, PathMode, RecoverySpec, Source, UnicodePolicy, VolumeSpec,
        };
        let d = std::env::temp_dir().join(format!(
            "parfast-session-latecancel-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("temp dir");
        std::fs::write(d.join("a.bin"), vec![5u8; 200_000]).expect("member");
        let spec = CreateSpec {
            sources: vec![Source {
                path: d.join("a.bin"),
                recursive: false,
            }],
            path_mode: PathMode::Basename,
            base_path: None,
            block: Some(BlockSpec::Size { size: 2_048 }),
            recovery: Some(RecoverySpec::Count { count: 20 }),
            output: d.join("set.par2"),
            volumes: VolumeSpec::Pow2,
            first_recovery_block: 0,
            comment: String::new(),
            overwrite: false,
            std_naming: false,
            unicode: UnicodePolicy::Auto,
            perf: Default::default(),
        };
        let job = Job {
            spec: JobSpec::Create {
                create: spec.clone(),
            },
            control: Control::new(),
            publisher: Publisher::new(JobSnapshot::queued(
                1,
                JobKind::Create,
                "2026-09-12T00:00:00Z".into(),
                false,
            )),
            knobs: KnobLock::new(),
            shared: false,
            settings: Settings::default(),
        };
        // Uncancelled: the engine runs to the end and seals the set.
        let outcome = run_create(&job, &spec, Instant::now());
        assert_eq!(outcome.state, JobState::Done, "error: {:?}", outcome.error);
        assert!(
            outcome.committed,
            "a sealed set must declare itself the engine's, or the rule below has nothing to act on"
        );
        let written = outcome
            .result
            .as_ref()
            .expect("a finished create names what it wrote")
            .written
            .clone();
        assert!(!written.is_empty(), "a finished create wrote no files");
        let on_disk: Vec<String> = std::fs::read_dir(&d)
            .expect("read dir")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".par2"))
            .collect();
        assert_eq!(
            written.len(),
            on_disk.len(),
            "the outcome names {} files and the disk holds {}: {on_disk:?}",
            written.len(),
            on_disk.len()
        );

        // The press lands NOW - after the engine committed.
        job.control.cancel();
        assert_eq!(
            final_state(job.control.is_cancelled(), &outcome),
            JobState::Done,
            "a set that is sealed on disk must not be reported as cancelled"
        );

        // The other half: an outcome the engine did NOT commit still
        // takes the cancel, which is every other job kind.
        let interruptible = Outcome {
            state: JobState::Done,
            result: None,
            error: None,
            survey: None,
            committed: false,
        };
        assert_eq!(
            final_state(true, &interruptible),
            JobState::Cancelled,
            "a late cancel must still decide the state for work that can stop part-way"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A repair that does NOT slab keeps the bar it always had: the
    /// 45/40/10/5 split, phase by phase.
    ///
    /// This is the safety argument for the sweep frame, and both ways a
    /// repair can be one sweep are run - the engine announcing `(0, 1)`
    /// and the engine announcing NOTHING, which is what a repair with
    /// no blocks to rebuild does.
    ///
    /// Checked to within a float ULP and not to the bit, which is the
    /// honest claim: the segment arithmetic reassociates the same
    /// weights, so `0.45 + 0.40/1.0` is one ULP above the literal
    /// `0.85` the table used to carry. Nothing draws a bar to
    /// seventeen digits; a host draws a percentage.
    #[test]
    fn a_repair_that_does_not_slab_keeps_the_bar_it_always_had() {
        use par2repair::ProgressSink;
        use par2repair::RepairPhase as P;
        for announce in [false, true] {
            let p = Publisher::new(JobSnapshot::queued(
                1,
                JobKind::Repair,
                "2026-09-12T00:00:00Z".into(),
                false,
            ));
            let sink = RepairProgress::new(Arc::clone(&p));
            if announce {
                sink.slab(0, 1);
            }
            for (phase, base, span) in [
                (P::Verify, 0.0, 0.45),
                (P::Fold, 0.45, 0.40),
                (P::Solve, 0.85, 0.10),
                (P::Write, 0.95, 0.05),
            ] {
                for done in 0..=4u64 {
                    sink.progress(phase, done, 4);
                    // The pre-sweep table, verbatim.
                    let want: f64 = base + span * (done as f64 / 4.0);
                    assert!(
                        (p.get().progress - want).abs() < 1e-12,
                        "{phase:?} {done}/4 (announce={announce}) drew {} and the pre-sweep \
                         table says {want}",
                        p.get().progress
                    );
                }
            }
        }
    }

    /// THE DEFECT, pinned, and measured off the engine before it was
    /// fixed: a four-sweep repair read the literal figure 0.95 for
    /// sweeps 1, 2 and 3 while the sentence under it went on counting.
    ///
    /// The sequence is the engine's own order - `Verify` once, then per
    /// sweep an announcement, a `Fold` and a `Solve`, then one `Write`
    /// (`research/REPAIR-SLABBED-BAR-2026-09-16.md` section 2 records
    /// it from a real four-sweep repair). Asserted per sweep that BOTH
    /// of its phases moved the bar, which is the discriminating pair: a
    /// bar that merely rose somewhere and landed on full passes against
    /// the unswept bands too.
    #[test]
    fn every_sweep_of_a_slabbed_repair_moves_the_bar() {
        use par2repair::ProgressSink;
        use par2repair::RepairPhase as P;
        const OF: usize = 4;
        let p = Publisher::new(JobSnapshot::queued(
            1,
            JobKind::Repair,
            "2026-09-12T00:00:00Z".into(),
            false,
        ));
        let sink = RepairProgress::new(Arc::clone(&p));
        for step in 1..=4u64 {
            sink.progress(P::Verify, step, 4);
        }
        assert!((p.get().progress - 0.45).abs() < 1e-12, "{:?}", p.get());
        for sweep in 0..OF {
            sink.slab(sweep, OF);
            let opened = p.get().progress;
            for step in 1..=4u64 {
                sink.progress(P::Fold, step, 4);
            }
            let folded = p.get().progress;
            assert!(
                folded > opened,
                "sweep {sweep} of {OF}: its fold did not move the bar ({opened} -> {folded})"
            );
            for step in 1..=4u64 {
                sink.progress(P::Solve, step, 4);
            }
            let solved = p.get().progress;
            assert!(
                solved > folded,
                "sweep {sweep} of {OF}: its solve did not move the bar ({folded} -> {solved})"
            );
            // And no sweep may spend the room the later ones need.
            assert!(
                solved <= 0.95 + 1e-12,
                "sweep {sweep} of {OF} took the bar to {solved}, into the write's band"
            );
        }
        // The last sweep hands the bar to the write exactly where the
        // unswept table handed it over.
        assert!((p.get().progress - 0.95).abs() < 1e-12, "{:?}", p.get());
        for step in 1..=4u64 {
            sink.progress(P::Write, step, 4);
        }
        assert!((p.get().progress - 1.0).abs() < 1e-12, "{:?}", p.get());
    }

    /// A create's bar on a ONE-BATCH create: the two OVERLAPPING
    /// phases share one span and the writes are the last tenth,
    /// monotone throughout.
    ///
    /// This is the mapping `CreateProgress`'s doc argues for, pinned -
    /// because the failure it avoids (a bar that stalls at 45% on one
    /// engine arm and jumps backwards on another) is invisible in any
    /// test that only runs one arm.
    ///
    /// The figures here are the ones this bar drew before the batch
    /// frame landed, to the bit, which is half of the safety argument
    /// for that change - see
    /// `a_one_batch_create_draws_exactly_the_bar_it_always_did` for the
    /// other half. What did change is WHEN the writes may draw: they
    /// now wait for the fold, so the fold is run to full below before
    /// the write is asked for.
    /// A running job's progress updates carry the time it has run. The
    /// create and repair sinks never wrote `elapsed_ms`, so the window
    /// read "0.0 s" for the whole of a 24 GiB create (found driving the
    /// mac app, 9 Nov 2026). And a finished job's clock stops: an update
    /// after the end must not move it.
    #[test]
    fn a_running_jobs_updates_carry_its_elapsed_time() {
        use par2repair::ProgressSink;
        let p = Publisher::new(JobSnapshot::queued(
            1,
            JobKind::Create,
            "2026-11-09T00:00:00Z".into(),
            false,
        ));
        let began = Instant::now()
            .checked_sub(std::time::Duration::from_millis(2_500))
            .expect("an instant 2.5 s ago");
        p.mark_started(began);
        p.update(|s| s.state = JobState::Running);
        let sink = CreateProgress::new(Arc::clone(&p), (0.0, 1.0));
        sink.progress(par2repair::RepairPhase::Verify, 1, 2);
        assert!(p.get().elapsed_ms >= 2_500, "{:?}", p.get().elapsed_ms);
        let repair = RepairProgress::new(Arc::clone(&p));
        repair.progress(par2repair::RepairPhase::Fold, 1, 2);
        assert!(p.get().elapsed_ms >= 2_500, "{:?}", p.get().elapsed_ms);

        p.update(|s| {
            s.state = JobState::Done;
            s.elapsed_ms = 7;
        });
        p.update(|s| s.low_priority = true);
        assert_eq!(p.get().elapsed_ms, 7, "a finished job's clock moved");
    }

    #[test]
    fn a_creates_hash_and_fold_share_one_span_and_the_writes_are_the_last_tenth() {
        use par2repair::ProgressSink;
        let p = Publisher::new(JobSnapshot::queued(
            1,
            JobKind::Create,
            "2026-09-12T00:00:00Z".into(),
            false,
        ));
        let sink = CreateProgress::new(Arc::clone(&p), (0.0, 1.0));
        sink.progress(par2repair::RepairPhase::Verify, 1, 2);
        assert!((p.get().progress - 0.45).abs() < 1e-9, "{:?}", p.get());
        assert_eq!(p.get().phase, Phase::Hashing);
        // The fold, further along than the hashing, moves the bar; the
        // hashing reporting again behind it does NOT move it back.
        sink.progress(par2repair::RepairPhase::Fold, 3, 4);
        assert!((p.get().progress - 0.675).abs() < 1e-9, "{:?}", p.get());
        sink.progress(par2repair::RepairPhase::Verify, 1, 4);
        assert!(
            (p.get().progress - 0.675).abs() < 1e-9,
            "a create bar went backwards"
        );
        // A create has nothing to solve and the engine never sends it;
        // if one ever arrived it must not move a create's bar to 85%.
        let before = p.get().progress;
        sink.progress(par2repair::RepairPhase::Solve, 1, 2);
        assert!((p.get().progress - before).abs() < f64::EPSILON);
        // The fold finishes, which is what hands the bar to the writes.
        sink.progress(par2repair::RepairPhase::Fold, 4, 4);
        assert!((p.get().progress - 0.90).abs() < 1e-9, "{:?}", p.get());
        // The writes are the last tenth, and they land on full.
        sink.progress(par2repair::RepairPhase::Write, 1, 2);
        assert!((p.get().progress - 0.95).abs() < 1e-9, "{:?}", p.get());
        assert_eq!(p.get().phase, Phase::Writing);
        sink.progress(par2repair::RepairPhase::Write, 2, 2);
        assert!((p.get().progress - 1.0).abs() < 1e-9, "{:?}", p.get());
    }

    /// THE SAFETY ARGUMENT FOR THE BATCH FRAME, as a test rather than a
    /// claim: on a create that folds in one batch - every create that
    /// fits the accumulator budget, so nearly all of them - the framed
    /// rules are arithmetic identities over the unframed ones.
    ///
    /// Both ways a create can be one batch are run: the engine
    /// announcing `(0, 1)` (the batched driver with one group) and the
    /// engine announcing NOTHING (the stripe-first transform, which
    /// never calls `batch`). They must give the same bar, because the
    /// frame's default is what makes the silent arm safe.
    ///
    /// Compared against the expression this sink used before the frame,
    /// evaluated here, so the two cannot drift apart silently.
    #[test]
    fn a_one_batch_create_draws_exactly_the_bar_it_always_did() {
        use par2repair::ProgressSink;
        use par2repair::RepairPhase as P;
        for announce in [false, true] {
            let p = Publisher::new(JobSnapshot::queued(
                1,
                JobKind::Create,
                "2026-09-12T00:00:00Z".into(),
                false,
            ));
            let sink = CreateProgress::new(Arc::clone(&p), (0.0, 1.0));
            if announce {
                sink.slab(0, 1);
            }
            let mut want: f64 = 0.0;
            for (phase, done) in [
                (P::Verify, 1u64),
                (P::Fold, 1),
                (P::Verify, 4),
                (P::Fold, 2),
                (P::Verify, 7),
                (P::Fold, 9),
                (P::Verify, 10),
                (P::Fold, 10),
            ] {
                sink.progress(phase, done, 10);
                // The pre-frame rule, verbatim: one 0.0..0.90 span for
                // both phases, the larger of the two wins, monotone.
                want = want.max(0.0 + 0.90 * (done as f64 / 10.0));
                assert_eq!(
                    p.get().progress,
                    want,
                    "{phase:?} {done}/10 (announce={announce}) moved a one-batch bar off the \
                     figure it drew before the batch frame"
                );
            }
        }
    }

    /// THE DEFECT, pinned: an 18-batch create must not spend
    /// seventeen of its eighteen passes at the top of the bar.
    ///
    /// The sequence is the engine's own, in the engine's order
    /// (`par2gen`'s batch loop): the frame is announced before each
    /// batch's fold, the scan runs ONCE beside batch 1 and reaches
    /// 100% there, each batch's fold runs 0 to 100% of its own
    /// re-sized phase, and the volume writes step after every batch
    /// against a total sized over the whole set.
    ///
    /// Three assertions, one per peg the unframed bar had: the hash
    /// cannot take the bar past the end of batch 1, the writes cannot
    /// take it into the last tenth while folding is still to come, and
    /// every batch after the first moves it. Against the unframed
    /// rule all three fail; the two tests above pass against it, which
    /// is why they are not enough on their own.
    #[test]
    fn every_batch_of_a_multi_batch_create_moves_the_bar() {
        use par2repair::ProgressSink;
        use par2repair::RepairPhase as P;
        const OF: usize = 18;
        // The whole set's recovery payload, which is what `Write` is
        // sized over: one volume's worth per batch here.
        const SET: u64 = OF as u64;
        let p = Publisher::new(JobSnapshot::queued(
            1,
            JobKind::Create,
            "2026-09-12T00:00:00Z".into(),
            false,
        ));
        let sink = CreateProgress::new(Arc::clone(&p), (0.0, 1.0));
        let mut last = 0.0f64;
        for b in 0..OF {
            sink.slab(b, OF);
            let opened = p.get().progress;
            for step in 1..=4u64 {
                sink.progress(P::Fold, step, 4);
                if b == 0 {
                    // The scan reads the payload once, beside batch 1.
                    sink.progress(P::Verify, step, 4);
                }
            }
            let folded = p.get().progress;
            assert!(
                folded > opened,
                "batch {b} of {OF} did not move the bar: {opened} -> {folded}"
            );
            assert!(
                folded > last,
                "batch {b} of {OF} did not move the bar past batch {}: {last} -> {folded}",
                b.saturating_sub(1)
            );
            if b == 0 {
                // THE FIRST PEG: the hash finished here and may not
                // speak for the seventeen batches it never ran beside.
                assert!(
                    folded <= 0.90 / OF as f64 + 1e-9,
                    "a finished hash took the bar to {folded} during batch 1 of {OF}"
                );
            }
            // The batch's volumes are flushed. `Write` is sized over
            // the whole set, so this is the create's own write
            // fraction and not the batch's.
            sink.progress(P::Write, b as u64 + 1, SET);
            let written = p.get().progress;
            if b + 1 < OF {
                // THE SECOND PEG, and the dominant one: a write frame
                // may not put the bar into the last tenth while there
                // are batches left to fold.
                assert!(
                    written < 0.90,
                    "batch {b} of {OF}'s volume write took the bar to {written}, into the band \
                     reserved for the writes that outlive the fold"
                );
            }
            last = p.get().progress;
        }
        // The last batch has folded, so the writes own the bar now and
        // the create lands on full.
        sink.progress(P::Write, SET, SET);
        assert!(
            (p.get().progress - 1.0).abs() < 1e-9,
            "a finished create left the bar at {}",
            p.get().progress
        );
    }

    /// A held write frame publishes NOTHING - not the bar, not the
    /// phase word, and no wake to the host.
    ///
    /// The phase word is the half a bar-only test cannot see: `Write`
    /// overlaps `Fold` on the stripe-first arm for the whole of the
    /// create, so a sink that suppressed only the FIGURE would leave
    /// the pane saying "Writing the recovery volumes" while the fold
    /// ran, which is the flicker this rule exists to stop.
    #[test]
    fn a_write_that_arrives_during_the_fold_says_nothing_at_all() {
        use par2repair::ProgressSink;
        use par2repair::RepairPhase as P;
        let p = Publisher::new(JobSnapshot::queued(
            1,
            JobKind::Create,
            "2026-09-12T00:00:00Z".into(),
            false,
        ));
        let woke = Arc::new(AtomicU32::new(0));
        let w2 = Arc::clone(&woke);
        p.set_wake(Some(Box::new(move || {
            w2.fetch_add(1, Ordering::Relaxed);
        })));
        let sink = CreateProgress::new(Arc::clone(&p), (0.0, 1.0));
        sink.progress(P::Fold, 1, 4);
        let after_fold = p.get();
        let wakes = woke.load(Ordering::Relaxed);
        sink.progress(P::Write, 3, 4);
        let after_write = p.get();
        assert_eq!(
            after_write.progress, after_fold.progress,
            "a write drew during the fold"
        );
        assert_eq!(
            after_write.phase_text, after_fold.phase_text,
            "a held write took the phase text"
        );
        assert_eq!(after_write.phase, Phase::Solving);
        assert_eq!(
            woke.load(Ordering::Relaxed),
            wakes,
            "a held write rang the host's wake"
        );
        // And once the fold is done with the bar, the same frame draws.
        sink.progress(P::Fold, 4, 4);
        sink.progress(P::Write, 3, 4);
        assert!((p.get().progress - 0.975).abs() < 1e-9, "{:?}", p.get());
        assert_eq!(p.get().phase, Phase::Writing);
    }

    /// A hash that reaches the end of the shared span opens the write
    /// band too, and on a ONE-BATCH create that is the case that
    /// matters: the two phases run at once and either can be the one
    /// that finishes it.
    ///
    /// Not an oversight in the write's hold, and the alternative is
    /// worse. The span holds whichever of the two is further along, so
    /// a finished hash has left nothing for the fold to move it with -
    /// waiting for the fold as well would leave the bar sitting at 0.90
    /// with the writes still held, which is the freeze the hold exists
    /// to avoid. On a MULTI-batch create the hash cannot reach the end
    /// of the span at all, which
    /// `every_batch_of_a_multi_batch_create_moves_the_bar` pins.
    #[test]
    fn a_finished_hash_hands_a_one_batch_create_to_its_writes() {
        use par2repair::ProgressSink;
        use par2repair::RepairPhase as P;
        let p = Publisher::new(JobSnapshot::queued(
            1,
            JobKind::Create,
            "2026-09-12T00:00:00Z".into(),
            false,
        ));
        let sink = CreateProgress::new(Arc::clone(&p), (0.0, 1.0));
        sink.progress(P::Fold, 1, 4);
        sink.progress(P::Write, 1, 4);
        assert!(
            (p.get().progress - 0.225).abs() < 1e-9,
            "a write drew while the span still had room: {:?}",
            p.get()
        );
        // The hash finishes first, which is all the span has left.
        sink.progress(P::Verify, 4, 4);
        assert!((p.get().progress - 0.90).abs() < 1e-9, "{:?}", p.get());
        sink.progress(P::Write, 1, 4);
        assert!((p.get().progress - 0.925).abs() < 1e-9, "{:?}", p.get());
        assert_eq!(p.get().phase, Phase::Writing);
    }

    /// The publisher must not hold its lock across the wake: a host
    /// marshals the wake to its UI thread and polls, and a wake handler
    /// that polls synchronously would deadlock on a held lock.
    #[test]
    fn the_wake_fires_with_no_lock_held() {
        let p = Publisher::new(JobSnapshot::queued(
            1,
            JobKind::Verify,
            "2026-09-12T00:00:00Z".into(),
            false,
        ));
        let seen = Arc::new(Mutex::new(0usize));
        let p2 = Arc::clone(&p);
        let s2 = Arc::clone(&seen);
        p.set_wake(Some(Box::new(move || {
            // Exactly what a host does: poll from the wake.
            let _ = p2.get();
            *s2.lock().expect("counter") += 1;
        })));
        p.update(|s| s.progress = 0.5);
        assert_eq!(*seen.lock().expect("counter"), 1);
        assert!((p.get().progress - 0.5).abs() < f64::EPSILON);
    }
}
