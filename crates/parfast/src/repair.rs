//! `r` / `repair`: verify, then hand the damage to the engine.
//!
//! Everything up to "Repair is possible." is [`crate::verify`]'s, line
//! for line, because par2cmdline prints the identical block on the way
//! in and a second copy of it here would be a second answer to the same
//! question. What is left is the repair itself, the re-verify, and the
//! `-p` purge.

use nzbkit::par2repair::{
    self, AfterSurvey, MemberSurvey, RepairStatus, ScanReport, SurveyObserver,
};

use crate::cli::Options;
use crate::out::{Level, Sink};
use crate::verify::{self, Loaded, Survey, Target, extra_candidates};

/// Why the run stopped before the engine folded anything.
///
/// Each is a verdict par2cmdline reaches WITHOUT repairing, so each is
/// an [`AfterSurvey::Stop`]. The lines are already printed by the time
/// one of these comes back; what is left is the exit code and, for a
/// clean set, the `-p` purge - a filesystem write, deliberately not
/// done from inside the observer while the engine still holds the
/// directory's packet catalog open.
enum Stopped {
    /// Nothing was wrong. `-p` still applies.
    Clean,
    /// Not enough recovery data and nothing for the adoption scan.
    NotPossible,
    /// The Main packet declares a recovery member no FileDesc describes
    /// (see `Par2Set::undescribed`). Nothing can be repaired or purged.
    Undescribed,
    /// `-O`: the verify verdict, and no reconstruction.
    RenameOnly,
    /// The engine's report could not be matched to the set one-for-one
    /// (see [`verify::survey_from_engine`]), so the caller re-surveys
    /// for itself. Correct, and the cost of the pass this exists to
    /// remove.
    Unmatched,
    /// A [`RepairWatch`] called the repair off: at the handshake, or
    /// through its control from inside the engine. Nothing is printed
    /// for it HERE: a host that refused already knows why, and the
    /// binary's Ctrl-C (`control.rs`, 12 Sep 2026) says "Cancelled" in
    /// `lib.rs`, after the meter's pending line is ended. No captured
    /// conformance row covers it - the reference has no cancel.
    Cancelled,
}

/// What a LONG-LIVED caller is shown before the fold, the one point at
/// which it may call the repair off cleanly, and what it hears from
/// inside the fold.
///
/// [`before_fold`](Self::before_fold) is the engine's own
/// [`AfterSurvey`] handshake: the verify pass is done, the packet walk
/// is done, and NOTHING has been written, so a refusal there leaves the
/// directory exactly as it was, and this crate spells it
/// `Stopped::Cancelled` and exits "repair possible".
///
/// [`control`](Self::control) is the SECOND door, since 12 Sep 2026
/// (plan 4.2 item 1): progress out of the hashing, fold, solve and
/// write loops, a cancel those loops poll, and a pause they park on.
/// A cancel raised through it does NOT come back as `Ok(None)` - the
/// engine unwinds with `RepairError::Cancelled` and this crate turns
/// that into the same "repair possible" code, because nothing about the
/// set is wrong. What a cancelled repair leaves on disk is stated on
/// that variant.
///
/// Both are defaulted, so the in-process watch - which watches nothing
/// and refuses nothing - is still `impl RepairWatch for ()`. The binary
/// passes `control::CliWatch`: Ctrl-C through the gate, progress to the
/// terminal (12 Sep 2026).
pub trait RepairWatch {
    /// The survey the repair is about to act on. `false` calls it off.
    fn before_fold(&self, _survey: &Survey) -> bool {
        true
    }
    /// Progress out, cancel in, pause parked. Asked ONCE, before the
    /// verify pass. See `nzbkit::par2repair::control`.
    fn control(&self) -> par2repair::RepairControl {
        par2repair::RepairControl::default()
    }
}

/// The watch the CLI passes: it watches nothing and refuses nothing.
impl RepairWatch for () {}

/// `r` / `repair`.
pub fn run(opts: &Options, sink: &mut Sink) -> u8 {
    run_watched(opts, sink, &())
}

/// [`run`] that shows a caller the survey before the fold and lets it
/// call the repair off. See [`RepairWatch`].
pub fn run_watched(opts: &Options, sink: &mut Sink, watch: &dyn RepairWatch) -> u8 {
    sink.set_level(opts.level);
    // WHICH set and WHERE, before anything expensive. The engine's own
    // pass needs nothing from us but these two, so it can run BESIDE
    // the load instead of after it - see the scope below.
    let (named, dir, want) = match verify::locate(opts, sink) {
        Ok(v) => v,
        Err(code) => return code,
    };

    let mut stopped: Option<Stopped> = None;
    let mut surveyed: Option<Survey> = None;
    // Did the deferred tail hold "Repair is possible." back because the
    // engine's outlook was already a shortfall? Then `finish` owes the
    // reference's bare negative verdict and none of the post-fold block.
    let mut verdict_held = false;
    let mut loaded_slot: Option<Loaded> = None;
    let mut early: Option<u8> = None;
    // What `back_up_damaged` made, kept outside the scope because the
    // batch itself is handed to the engine thread and joined there,
    // while `-p` needs the list after the fold. Provenance is the ONLY
    // thing that makes a numbered file safe to delete - see
    // `verify::purge`.
    let mut created: Vec<std::path::PathBuf> = Vec::new();
    // Which member each of `created` copies, for `untouched_backups`.
    let mut created_of: Vec<String> = Vec::new();
    // Did the engine reach `before_write`, its promise that nothing was
    // written before it? See the discard after the scope.
    let mut write_began = false;

    // ONE PASS OVER THE PACKETS, AND THE ORDER IS HELD BY THE CHANNELS.
    //
    // The reference prints a `Loading` / `Loaded N new packets` pair per
    // file, every one of them BEFORE the first `Opening:` line, and the
    // conformance table pins that order. Until 10 Sep 2026 `verify::load`
    // earned those lines by reading and MD5-scanning every packet in the
    // set on this thread while the engine's catalog hashed the very same
    // bytes on the worker: 26 ms twice on the published corpus's 108 MB,
    // but 2 GiB twice on a 2 GiB set with 100% parity - and once the
    // engine's scan overlapped its verify pass, that duplicate was the
    // whole critical path of the CLI-versus-driver gap (TODO 334).
    //
    // Now the engine does the one pass and REPORTS it: the observer's
    // `packets_scanned` hands over every validated packet identity as
    // soon as the scan completes, the main thread prints the `Loading`
    // lines from that (`verify::load_scanned`, which reads only the
    // critical packets for itself), then takes the survey and prints the
    // rest. `NZBFAST_PARFAST_LOAD=whole` keeps the old load reachable as
    // the A/B arm, and an engine that fails before its scan completes
    // drops the report channel, which sends the load down that same old
    // path so a failing run prints exactly what it always printed.
    //
    // Nothing races on the filesystem: until the observer answers
    // `Repair` the engine only READS, and the fold - the only writer -
    // starts after the main thread has finished with the directory.
    // The engine's observer. `after_survey` is the channel handshake
    // described above; `before_write` is where the backup copies
    // (`back_up_damaged`, started by `announce` on the main thread and
    // handed over with the action) are waited for - they read the
    // damaged originals, the fold reads them too, and the first write to
    // any of them is what must not overtake the copy. Whatever the
    // engine never reached (a failure before the patch) is joined by the
    // main thread after the scope, so a backup is always whole or absent
    // by the time this command exits.
    struct Observer {
        tx_report: std::sync::mpsc::Sender<ScanReport>,
        tx_members: std::sync::mpsc::Sender<Vec<MemberSurvey>>,
        rx_action: std::sync::mpsc::Receiver<(AfterSurvey, BackupBatch)>,
        /// The extra-file scan's result, and the main thread's
        /// acknowledgement that it has PRINTED it. Both halves are
        /// needed: the printing thread must get the lines out before
        /// the fold's meter starts writing to the same terminal, and
        /// only a blocking handshake can promise that.
        tx_extra: std::sync::mpsc::Sender<(Vec<par2repair::ExtraFileMatch>, Option<Outlook>)>,
        rx_extra_ack: std::sync::mpsc::Receiver<()>,
        /// THE THIRD HANDSHAKE, and it exists for the same reason the
        /// extra-file one does: a damaged original this run could not
        /// back up has to be SAID before the fold's meter starts
        /// writing to the same terminal, and only a blocking
        /// acknowledgement can promise that. It carries the failures
        /// out of `before_write` to the main thread, which owns the
        /// sink. An empty vector is still sent, so the main thread's
        /// `recv` has exactly two outcomes: the engine reached its
        /// first write, or it never did and the sender dropped.
        tx_backup_failed: std::sync::mpsc::Sender<Vec<BackupFailure>>,
        rx_backup_ack: std::sync::mpsc::Receiver<()>,
        pending: BackupBatch,
        /// The engine's block arithmetic, from `repair_outlook`, which
        /// fires immediately before `extra_files_scanned` and rides the
        /// same handshake so the deferred tail can tell "possible" from
        /// "about to be refused" (sweep finding 09, 18 Nov 2026).
        outlook: Option<Outlook>,
        /// The watch's, taken once on the main thread before the engine
        /// thread is spawned - the trait's contract is that it is the
        /// same value every time, and this observer crosses a thread.
        control: par2repair::RepairControl,
    }
    impl SurveyObserver for Observer {
        fn packets_scanned(&mut self, report: &ScanReport) {
            // Unbounded channel: this never blocks the repair thread,
            // and a main thread that is not listening (the A/B arm, or
            // one that already failed) simply never reads it.
            let _ = self.tx_report.send(report.clone());
        }
        fn after_survey(&mut self, members: &[MemberSurvey]) -> AfterSurvey {
            // A dead receiver means the main thread gave up before it
            // could decide; stopping is the safe answer, and it leaves
            // the directory untouched.
            if self.tx_members.send(members.to_vec()).is_err() {
                return AfterSurvey::Stop;
            }
            match self.rx_action.recv() {
                Ok((action, backups)) => {
                    self.pending = backups;
                    action
                }
                Err(_) => AfterSurvey::Stop,
            }
        }
        fn repair_outlook(&mut self, needed: usize, available: usize) {
            self.outlook = Some(Outlook { needed, available });
        }
        fn extra_files_scanned(&mut self, matches: &[par2repair::ExtraFileMatch]) {
            // A dead receiver is a main thread that is no longer
            // printing - it refused, or it failed. Nothing to wait for.
            if self
                .tx_extra
                .send((matches.to_vec(), self.outlook))
                .is_err()
            {
                return;
            }
            let _ = self.rx_extra_ack.recv();
        }
        fn before_write(&mut self) {
            // Joined IN PLACE: the copies are waited for and their
            // failures taken, but `pending.created` stays, because
            // `adoption_exclusions` reads it for the WHOLE repair. A
            // `mem::take` here emptied it, so anything the engine ran
            // after this call - its fold retry after an NTT verify
            // failure keeps this observer - saw this run's own `.n`
            // copies as adoption candidates, and possibly as spent
            // donors (engine lane, 9 Nov 2026).
            let failed = self.pending.join_in_place();
            // Hand them over and WAIT. Not a fire-and-forget: the value
            // of the line is that it lands while the damaged original
            // is still whole, and the first write follows this call.
            // A dead receiver is a main thread that is no longer
            // printing, and then there is nobody to wait for.
            if self.tx_backup_failed.send(failed).is_ok() {
                let _ = self.rx_backup_ack.recv();
            }
        }
        fn control(&self) -> par2repair::RepairControl {
            self.control.clone()
        }
        fn adoption_exclusions(&self) -> &[std::path::PathBuf] {
            // ON by default since 5 Sep 2026 (the review's lead): a backup this
            // repair just made is a copy of a damaged file and can carry no
            // block the original lacks, so scanning it as a donor is pure
            // cost (0.846 -> 0.680 s on the review's 50 MiB-backup fixture; flat
            // on rigs whose backups are not candidates). Older numbered
            // backups stay donors. `NZBFAST_SKIP_NEW_BACKUP_SCAN=0` scans
            // them again, the A/B arm.
            if std::env::var_os("NZBFAST_SKIP_NEW_BACKUP_SCAN").as_deref()
                != Some(std::ffi::OsStr::new("0"))
            {
                &self.pending.created
            } else {
                &[]
            }
        }
    }
    let (engine, leftover) = std::thread::scope(|scope| {
        let (tx_report, rx_report) = std::sync::mpsc::channel::<ScanReport>();
        let (tx_members, rx_members) = std::sync::mpsc::channel::<Vec<MemberSurvey>>();
        let (tx_action, rx_action) = std::sync::mpsc::channel::<(AfterSurvey, BackupBatch)>();
        let (tx_extra, rx_extra) =
            std::sync::mpsc::channel::<(Vec<par2repair::ExtraFileMatch>, Option<Outlook>)>();
        let (tx_extra_ack, rx_extra_ack) = std::sync::mpsc::channel::<()>();
        let (tx_backup_failed, rx_backup_failed) = std::sync::mpsc::channel::<Vec<BackupFailure>>();
        let (tx_backup_ack, rx_backup_ack) = std::sync::mpsc::channel::<()>();
        let edir = dir.clone();
        // The bare arguments AFTER the recovery-set name. par2cmdline
        // takes them as extra data files / donor directories to scan,
        // and the engine's adoption pass has taken a donor list since
        // X6-02 - but both entries here passed `&[]`, so
        // `parfast r set.par2 /backup` walked the set's own directory
        // and nothing else while the reference adopted from `/backup`
        // and repaired. The engine screens every candidate by checksum,
        // so handing it a path that holds nothing useful costs a walk
        // and changes no outcome.
        let donors: Vec<std::path::PathBuf> = opts.files.clone();
        let control = watch.control();
        // For the load fallback below: a cancel during the engine's scan
        // must not be answered with a whole-read load of the set.
        let cancelled_early = control.clone();
        let worker = scope.spawn(move || {
            let mut observe = Observer {
                tx_report,
                tx_members,
                rx_action,
                tx_extra,
                rx_extra_ack,
                tx_backup_failed,
                rx_backup_ack,
                pending: BackupBatch::default(),
                outlook: None,
                control,
            };
            // NAMED, so the engine settles the set from the file the user
            // gave, as the load above does (`v` and `r` read one set).
            let status = par2repair::repair_dir_set_surveyed_named_as(
                &edir,
                &want,
                Some(&named),
                &donors,
                &mut observe,
                par2repair::RetentionCaller::new(par2repair::CallerSite::ParfastRepair),
            );
            (status, observe.pending)
        });

        let mut action = AfterSurvey::Stop;
        let mut backups = BackupBatch::default();
        // Is the announcement's tail waiting on the engine's extra-file
        // answer? See the deferral comment in `announce`.
        let mut deferred_tail = false;
        // The engine's scan report, or the old whole-read load when there
        // is none coming: the A/B arm, or an engine that failed before its
        // scan completed (the sender dropped with the worker's observer).
        let loaded_res = if load_from_scan() {
            match rx_report.recv() {
                Ok(report) => verify::load_scanned(opts, sink, &report),
                // The engine unwound before its scan reported, and if
                // that was a cancel there is nothing to load for: the
                // exit code is the handshake refusal's, and the fold
                // never started.
                Err(_) if cancelled_early.cancelled() => Err(crate::EXIT_REPAIR_POSSIBLE),
                Err(_) => verify::load(opts, sink),
            }
        } else {
            verify::load(opts, sink)
        };
        match loaded_res {
            Err(code) => early = Some(code),
            Ok(mut loaded) => {
                verify::print_set_summary(&loaded, sink);
                // `-B` names where the DATA is; the engine resolves a
                // FileDesc name against the directory it is handed, and
                // that is the directory the `.par2` files live in.
                // Repairing anyway wrote reconstructed files beside the
                // recovery set while the damaged originals under `-B`
                // sat untouched, then re-verified `-B` (still damaged),
                // still printed "Repair complete.", still exited 0, and
                // with `-p` deleted the only recovery data left.
                // Refusing is the honest answer until the engine takes a
                // data path separately from its packet path - a change
                // to `par2repair`'s target walk, not to this caller.
                //
                // VERIFY still honours `-B` in full: it only reads.
                //
                // THE SAME DIRECTORY, not the same SPELLING: `dir` is the
                // set argument's parent (`.` for a bare `set.par2`) and
                // `data_dir` is `-B` as typed, so `cd /data/job && parfast
                // r -B /data/job set.par2` - one directory, two spellings,
                // and SABnzbd passes an absolute `-B` on every repair - was
                // refused with exit 3 by a byte compare (sweep A11, 9 Nov
                // 2026). See `same_dir`.
                if !same_dir(&loaded.data_dir, &loaded.dir) {
                    sink.err(
                        "-B is not supported on repair: the recovery set and the data \
                         files must be in the same directory.",
                    );
                    early = Some(crate::EXIT_INVALID_ARGS);
                } else if loaded.set.recovery_set_id != want {
                    // The engine was started on the set the NAMED file
                    // declares and the load settled on a different one,
                    // which only a directory holding several can do. Its
                    // pass is about somebody else's files, so drop it.
                    stopped = Some(Stopped::Unmatched);
                } else {
                    // A `recv` error is the engine having failed
                    // before it surveyed anything. Nothing to say here:
                    // its own error is the one worth reporting and the
                    // join below carries it out of the scope.
                    if let Ok(members) = rx_members.recv() {
                        match verify::survey_from_engine(&loaded, &members, sink) {
                            Some(mut survey) => {
                                // A quiet load deferred the recovery
                                // packets; the damaged verdicts below read
                                // the count (see `verify::load`).
                                if survey.damaged() {
                                    survey.recovery_blocks = verify::ensure_recovery(&mut loaded);
                                }
                                (action, backups, deferred_tail) =
                                    announce(&loaded, opts, &survey, sink, &mut stopped, true);
                                // The caller's refusal, after `announce`
                                // so the survey it sees is the one the
                                // reference would have printed, and
                                // before the action is sent so the
                                // engine never starts the fold.
                                //
                                // NOT consulted over an Undescribed stop:
                                // that verdict is already decided and is
                                // a failure, and a refusal here turned
                                // its exit 5 into the cancel's 1.
                                let decided = matches!(stopped, Some(Stopped::Undescribed));
                                if !decided && !watch.before_fold(&survey) {
                                    action = AfterSurvey::Stop;
                                    // Joined and REMOVED, not dropped:
                                    // `announce` already started the
                                    // copies, and dropping the batch
                                    // left them running to land `.n`
                                    // files no list recorded - a full
                                    // duplicate per damaged member per
                                    // refused run (sweep A22).
                                    discard_backups(std::mem::take(&mut backups));
                                    stopped = Some(Stopped::Cancelled);
                                    // Nothing is coming to complete the
                                    // held tail: the fold never starts
                                    // (19 Nov 2026 sweep N-PAR-07).
                                    deferred_tail = false;
                                }
                                created = backups.created.clone();
                                created_of = backups.sources.clone();
                                surveyed = Some(survey);
                            }
                            None => stopped = Some(Stopped::Unmatched),
                        }
                    }
                }
                loaded_slot = Some(loaded);
            }
        }
        let _ = tx_action.send((action, backups));
        // THE SECOND HANDSHAKE, and it is answered on every run rather
        // than only on a deferred one: the engine BLOCKS on the
        // acknowledgement, so a main thread that took the answer and
        // said nothing would park the repair. A `recv` error is the
        // engine having finished or failed before the adoption pass -
        // our own `Stop`, a clean set, a cancel - and then there is
        // nobody to acknowledge and nothing to print but the tail we
        // were holding.
        let scanned = rx_extra.recv();
        // ONLY WITH THE ENGINE'S ANSWER IN HAND. A `recv` error here is a
        // run that never reached the adoption pass - a Ctrl-C, an I/O
        // error, or M4-69's `NoDamage` - and completing the tail with no
        // matches and no outlook printed "Repair is possible." over a
        // cancelled or hopeless set (19 Nov 2026 sweep N-PAR-07).
        if deferred_tail && let Ok((matches, outlook)) = scanned.as_ref() {
            let (matches, outlook): (&[par2repair::ExtraFileMatch], Option<Outlook>) =
                (matches.as_slice(), *outlook);
            let (Some(loaded), Some(survey)) = (loaded_slot.as_ref(), surveyed.as_ref()) else {
                // Unreachable: `deferred_tail` is only ever set by the
                // `announce` call above, which runs with both in hand
                // and fills both slots in the same arm.
                unreachable!("a deferred tail always has the load and the survey behind it")
            };
            let mut ignored = None;
            verdict_held = outlook.is_some_and(|o| o.available < o.needed);
            let verdict = announce_tail(loaded, opts, survey, matches, outlook, sink, &mut ignored);
            debug_assert!(
                matches!(verdict, AfterSurvey::Repair) && ignored.is_none(),
                "the tail is only deferred where its verdict cannot be a stop"
            );
        }
        if scanned.is_ok() {
            let _ = tx_extra_ack.send(());
        }
        // THE THIRD HANDSHAKE, answered here because this thread owns
        // the sink. A `recv` error is the engine having stopped, failed
        // or found nothing to repair before it reached its first write,
        // and then there is no backup verdict to print and nobody
        // waiting on one. Whatever comes back is printed BEFORE the ack,
        // so the engine is still parked and the fold's meter has not
        // started.
        if let Ok(failed) = rx_backup_failed.recv() {
            write_began = true;
            report_backup_failures(&failed, sink);
            let _ = tx_backup_ack.send(());
        }
        worker.join().expect("engine survey thread panicked")
    });
    // Non-empty only where `before_write` never ran, so the fold wrote
    // nothing and the damaged original is still whole. Reported anyway:
    // the copy failing says the directory is not writable, which is
    // worth knowing whichever way the run then went.
    report_backup_failures(&join_backups(leftover), sink);

    // AN ENGINE THAT STOPPED BEFORE ITS FIRST WRITE TOUCHED NO MEMBER, so
    // this run's `.n` copies are duplicates of files that are still
    // whole: a cancel (M28, sweep `B-F5`: a 400 MB `big.bin.1` per
    // Ctrl-C that no rerun ever removed) and a failure before the write
    // (M22's CLI half, `C-F6`/`B-F4`: one more full copy per failed
    // attempt). Removed the way the handshake refusal removes them (sweep
    // A22). `before_write` is the engine's promise that nothing was
    // written before it, so once it fired the copies stay: they may be
    // the only copy of an original the failed run replaced.
    if engine.is_err() && !write_began {
        for p in &created {
            let _ = std::fs::remove_file(p);
        }
        created.clear();
        created_of.clear();
    }
    if let Some(code) = early {
        return code;
    }
    let loaded = loaded_slot.expect("load either failed into `early` or filled this");
    // A CANCEL RAISED THROUGH THE CONTROL comes back as an ERROR and not
    // as `Ok(None)`, because the engine unwinds from wherever it was -
    // the hashing loop, the fold, the solve, the patch - rather than
    // answering the survey handshake. It is not a failed repair and must
    // not print like one: nothing is wrong with the set, and "repair
    // possible" is what `Stopped::Cancelled` already says for the
    // refusal at the handshake. BEFORE the re-survey: a cancel that
    // landed in the engine's verify pass left the handshake unanswered,
    // which reads as `Unmatched` below, and answering a Ctrl-C with a
    // second full verify on this thread is the opposite of a cancel.
    if matches!(engine, Err(par2repair::RepairError::Cancelled)) {
        return stop_code(
            &loaded,
            opts,
            Some(Stopped::Cancelled),
            surveyed.as_ref(),
            sink,
        );
    }
    if let Some(Stopped::Unmatched) = stopped {
        return run_resurveying(&loaded, opts, watch, sink);
    }
    let status = match engine {
        // `Ok(None)` is our own `Stop` coming back: `announce` printed
        // the block already, so only the exit code is left. Anything
        // else and the engine folded.
        Ok(None) => return stop_code(&loaded, opts, stopped, surveyed.as_ref(), sink),
        Ok(Some(st)) => Ok(st),
        Err(e) => Err(e),
    };
    let Some(survey) = surveyed else {
        return failed_before_survey(loaded, opts, &status, watch, sink);
    };
    finish(
        &loaded,
        opts,
        &survey,
        status,
        &created,
        &created_of,
        verdict_held,
        sink,
    )
}

/// The surveyed route's answer when the engine failed BEFORE it reached
/// the survey observer - split out of [`run_watched`] at that function's
/// size ceiling, unchanged in what it says.
fn failed_before_survey(
    loaded: Loaded,
    opts: &Options,
    status: &Result<RepairStatus, par2repair::RepairError>,
    watch: &dyn RepairWatch,
    sink: &mut Sink,
) -> u8 {
    // The engine folded BEFORE it reached the survey observer, so
    // there is no survey for `finish` to report against and its
    // error is the whole verdict. Reachable, not defensive: the
    // engine refuses a set whose Main packet names a file id with
    // no FileDesc packet (`par2repair`'s pre-verify walk), while
    // `verify::load` DROPS that id and hands back an Ok set - so
    // ordinary index damage lands here. `stop_code` degrades the
    // same way one arm above rather than panicking; this used to
    // `expect`, which aborted the process with an exit code
    // outside the dialect this crate's whole interface is.
    // The SAME line as `finish`'s `Err` arm, through the same
    // helper, on purpose: this is a failed repair too, it returns
    // the same exit code, and SAB reads the stream and not the code.
    // Leaving one of the two arms unmapped would give a caller a
    // reason for some repair failures and silence for others, which
    // is the half-mapped dialect `repair_failed_line` exists to
    // close.
    // A MEMBER NOTHING DESCRIBES is the one fold here with the
    // reference's own answer: its two lines and exit 6, the code
    // `parfast v` already gives the same set (Mythos sweep M34,
    // `B-F12`). The engine's text carried a Rust byte array (`B-N2`).
    if verify::refuse_undescribed(&loaded, sink) {
        return crate::EXIT_FILE_IO_ERROR;
    }
    // A MEMBER THE ENGINE CANNOT OPEN failed the engine's verify pass
    // before the survey, so `r` printed no table at all and exited 5
    // where `v` had just said "Repair is possible." (Mythos sweep M32,
    // `B-F10`). The two shapes get the references' two answers, measured
    // against par2cmdline 1.3.0 and Turbo 1.5.0, which agree:
    //
    //  * a DIRECTORY where the member should be is renamed aside to the
    //    member's first free backup name (`a.bin.1`), as both references
    //    rename it, and the repair runs again with the member missing,
    //    so `v`'s exit 1 is a repair `r` completes;
    //  * a FILE it may not read gets the CLI's own survey (the member
    //    reads missing, as in `v`), the verdict, the member and the
    //    reason, exit 6, where both references print the same table and
    //    stop with "Could not create ...", exit 6.
    //
    // THE RENAME IS UNDONE UNLESS THE REPAIR SUCCEEDS (19 Nov 2026
    // sweeps N-PAR-04 / F16). It used to run before anything knew
    // whether a repair would follow, so an unrepairable set, `-O`, or a
    // caller's refusal left the user's directory permanently at
    // `a.bin.1/` where both references leave it untouched and exit 2. A
    // member the set PROTECTS is never a slot, and an unreadable FILE
    // member is answered first, by the arm below, since the re-survey
    // would only fail on it with the wrong code.
    if matches!(status, Err(par2repair::RepairError::Io(_)))
        && unopenable_member(&loaded, false).is_none()
    {
        let moved = set_directories_aside(&loaded);
        if !moved.is_empty() {
            let code = run_resurveying(&loaded, opts, watch, sink);
            if code != crate::EXIT_SUCCESS {
                for (orig, dst) in moved.iter().rev() {
                    if std::fs::symlink_metadata(orig).is_err() {
                        let _ = std::fs::rename(dst, orig);
                    }
                }
            }
            return code;
        }
    }
    if let Err(par2repair::RepairError::Io(e)) = status
        && let Some(blocked) = unopenable_member(&loaded, true)
    {
        let mut loaded = loaded;
        let mut survey = verify::survey(&loaded, opts, sink);
        if survey.damaged() {
            survey.recovery_blocks = verify::ensure_recovery(&mut loaded);
        }
        verify::print_targets(&survey, sink);
        // A set too short to repair WITH the member readable is "not
        // possible", exit 2, as par2cmdline answers it; the unreadable
        // member is only the reason when a repair was otherwise on
        // (19 Nov 2026 sweep F42, its second half).
        if verify::print_verdict(&loaded, &survey, sink) == crate::EXIT_REPAIR_NOT_POSSIBLE {
            return crate::EXIT_REPAIR_NOT_POSSIBLE;
        }
        sink.err(&format!(
            "Could not repair \"{}\": {e}",
            verify::shown(&blocked)
        ));
        return crate::EXIT_FILE_IO_ERROR;
    }
    if let Err(e) = status {
        sink.err(&repair_failed_line(e));
    }
    crate::EXIT_REPAIR_FAILED
}

/// Rename every DIRECTORY that stands where a member should be to the
/// member's first free numbered name (`a.bin.1`, `a.bin.2`, ...), the
/// name par2cmdline 1.3.0 and Turbo 1.5.0 both move it to before they
/// rebuild the member (M32). `true` when one was moved. A slot taken by
/// anything, a dangling link included, is skipped, as the backups skip it.
fn set_directories_aside(loaded: &Loaded) -> Vec<(std::path::PathBuf, std::path::PathBuf)> {
    let protected = loaded.protected_keys();
    let mut moved = Vec::new();
    for f in &loaded.set.files {
        let p = loaded.data_path(&f.name);
        if !p.is_dir() {
            continue;
        }
        for n in 1..=u32::from(u16::MAX) {
            let dst = loaded.data_path(&format!("{}.{n}", f.name));
            // A slot another member owns is that member's, present or
            // not, as `back_up_damaged` already skips it.
            if std::fs::symlink_metadata(&dst).is_ok()
                || protected.contains(&verify::path_key(&dst))
            {
                continue;
            }
            if std::fs::rename(&p, &dst).is_ok() {
                moved.push((p, dst));
            }
            break;
        }
    }
    moved
}

/// The first member whose destination exists and cannot be opened as a
/// file - a directory in its place (counted only when `dirs` is set), or
/// one this process may not read. See the surveyed-route arm in
/// [`run_watched`] that asks.
fn unopenable_member(loaded: &Loaded, dirs: bool) -> Option<String> {
    loaded.set.files.iter().find_map(|f| {
        let p = loaded.data_path(&f.name);
        let blocked = if p.is_dir() {
            dirs
        } else {
            // `try_exists`, not `exists`: a path under a directory this
            // process may not search answers `Err(PermissionDenied)`,
            // which `exists` folds into "absent" - and an absent member
            // is a missing one, so the run fell to a bare "Repair
            // Failed." and exit 5 where both references print the table
            // and exit 6 (19 Nov 2026 sweep F42).
            !matches!(p.try_exists(), Ok(false)) && std::fs::File::open(&p).is_err()
        };
        blocked.then(|| f.name.clone())
    })
}

/// Do two directory arguments name ONE directory? Resolved through the
/// filesystem (`.` against an absolute path, a trailing `/`, a symlink),
/// falling back to the byte compare only where either side cannot be
/// resolved - which is the old answer, so a path that does not exist is
/// refused exactly as before.
///
/// Identity is decided by `canonicalize`, which follows links: a `-B`
/// that is a symlink to the set's own directory IS that directory, and
/// the engine, handed `dir`, writes where `-B` would have read.
fn same_dir(a: &std::path::Path, b: &std::path::Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

/// Does the repair's load print from the engine's scan report
/// (`verify::load_scanned`) rather than reading and hashing the set for
/// itself? ON unless the whole-read arm is forced - the two loads print
/// the same bytes, and that is the property the arm exists to keep
/// checkable. Verify's own seeking load answers the same switch, from
/// the same predicate ([`verify::whole_load_forced`]).
fn load_from_scan() -> bool {
    !verify::whole_load_forced()
}

/// Everything par2cmdline prints between the `Target:` table and the
/// fold, and the decision at the end of it: repair, or one of the three
/// verdicts it reaches without repairing.
///
/// Shared by both entries into the engine (the surveyed one and the
/// fallback), so the printed block cannot drift between them.
fn announce(
    loaded: &Loaded,
    opts: &Options,
    survey: &Survey,
    sink: &mut Sink,
    stopped: &mut Option<Stopped>,
    defer: bool,
) -> (AfterSurvey, BackupBatch, bool) {
    verify::print_targets(survey, sink);
    // A member the Main packet declares and nothing describes is not in
    // `survey`, so the clean arm below would call the set whole and `-p`
    // would purge it (sweep A1, 9 Nov 2026). The surveyed route never
    // gets here with one - the engine refuses the set at its target walk,
    // before the survey handshake - but the re-surveying route does,
    // with the load's set rather than the engine's, so the refusal is
    // stated where both routes pass.
    if !loaded.set.undescribed.is_empty() {
        sink.line(Level::Terse, "");
        verify::refuse_undescribed(loaded, sink);
        *stopped = Some(Stopped::Undescribed);
        return (AfterSurvey::Stop, BackupBatch::default(), false);
    }
    // A non-recovery member that fails its MD5 refuses the repair on
    // EVERY arm, before a byte is written: it cannot be repaired, and a
    // run that repaired the rest then printed "Repair complete." and let
    // `-p` purge its only checksum (M30 and its review).
    if verify::refuse_nonrecovery(loaded, sink, true) {
        *stopped = Some(Stopped::NotPossible);
        return (AfterSurvey::Stop, BackupBatch::default(), false);
    }
    if !survey.damaged() {
        sink.line(Level::Terse, "");
        sink.line(
            Level::Terse,
            "All files are correct, repair is not required.",
        );
        *stopped = Some(Stopped::Clean);
        return (AfterSurvey::Stop, BackupBatch::default(), false);
    }
    sink.line(Level::Terse, "");
    // HOLD THE REST BACK WHEN THE ENGINE IS ABOUT TO SAY WHICH EXTRA
    // FILES FED WHICH MEMBER. The reference scans the extra files HERE,
    // between the `Target:` table and "Repair is required.", and prints
    // a result line per donor under the section header; our adoption
    // pass runs inside the engine, after this observer has answered. So
    // the section and everything after it waits for
    // `SurveyObserver::extra_files_scanned`, and the caller prints it
    // from there - which is also the reference's own TIMELINE, the scan
    // being what the pause between the table and the verdict is.
    //
    // It matters because SABnzbd stops reading rename announcements at
    // "Repair is required." (`newsunpack.py`'s `verified` flag): a
    // donor named after that line is a donor it never hears about, and
    // then it keeps the obfuscated names, ships the consumed originals
    // to the completed folder as junk, and reads a joined rar as a
    // phantom set. See `research/SAB-PARFAST-METER-DROPIN-2026-09-17.md`
    // addendum A.
    //
    // Only where a deferred verdict is certain to be `Repair`: `-O`
    // stops here with its own block, and the "Repair is not possible."
    // arm below needs [`adoption_possible`] to say NO - nothing in the
    // directory and nothing on the command line - which is the one case
    // with nothing to wait for anyway. Both sites ask that one function,
    // so the deferral and the verdict cannot disagree about it.
    if defer && !opts.rename_only && adoption_possible(loaded, opts, survey) {
        return (AfterSurvey::Repair, back_up_damaged(loaded, survey), true);
    }
    let action = announce_tail(loaded, opts, survey, &[], None, sink, stopped);
    let backups = match action {
        AfterSurvey::Repair => back_up_damaged(loaded, survey),
        AfterSurvey::Stop => BackupBatch::default(),
    };
    (action, backups, false)
}

/// The engine's block arithmetic after adoption and the donor-parity
/// harvest: `needed` data blocks still missing against `available`
/// recovery blocks. `available < needed` is the `Unrepairable` verdict
/// the fold is about to return. See `SurveyObserver::repair_outlook`.
#[derive(Clone, Copy, Debug)]
struct Outlook {
    needed: usize,
    available: usize,
}

/// Everything `announce` prints from the extra-file scan onwards, and
/// the verdict it reaches - split out because on the surveying route it
/// is printed LATER, once the engine has said which extra files it
/// adopted from. See the deferral comment in [`announce`].
///
/// `matches` is empty on every route that has no engine answer, and an
/// empty list prints what this printed before the deferral existed.
fn announce_tail(
    loaded: &Loaded,
    opts: &Options,
    survey: &Survey,
    matches: &[par2repair::ExtraFileMatch],
    outlook: Option<Outlook>,
    sink: &mut Sink,
    stopped: &mut Option<Stopped>,
) -> AfterSurvey {
    // `-O` RECONSTRUCTS NOTHING, so its verdict is the whole-file renames
    // it can make plus the recovery blocks for the rest - never the
    // engine's block adoption, which `-O` does not run. Asking
    // `adoption_possible` here said "Repair is possible." and exit 1 over
    // a set nothing could fix, where par2cmdline says "not possible" and
    // exits 2 (19 Nov 2026 sweeps N-PAR-06 / F17). The matches are the
    // same plan `rename_only` carries out, and they print as the
    // reference prints its extra-file scan.
    let planned;
    let matches = if opts.rename_only && matches.is_empty() {
        planned = verify::whole_file_donors(loaded, opts, survey);
        planned.as_slice()
    } else {
        matches
    };
    verify::print_extra_scan(loaded, survey, matches, sink);
    sink.line(Level::Terse, "Repair is required.");
    // The census counts what the extra files supply, as `v` and the
    // reference count it (M33, `B-F11`): "62 out of 136 ... 74 recovery
    // blocks will be used" was printed over a set an adopted file made
    // whole, which the repair then completed with no parity at all.
    let credited = verify::credit_matches(survey, matches);
    verify::print_damage_detail(&credited, matches, sink);
    // The block-count gate may only refuse when there is NOTHING for the
    // engine's adoption pass to find.
    //
    // `Survey::repairable` is `recovery_blocks >= owed()`, and `owed()`
    // counts a member as wholly missing unless it sits at its FileDesc
    // name. That is strictly less than the engine knows: it adopts an
    // unnamed file by checksum (`par2repair::adopt`), so a complete
    // payload beside the set under a hash name repairs with ZERO
    // recovery blocks. Refusing on the count alone turned that - the
    // ordinary shape of an obfuscated Usenet post - into "Repair is not
    // possible.", and the reference, which really does scan extra files
    // here, repairs it.
    //
    // Deciding on "is there a candidate at all" rather than dropping the
    // gate keeps the refusal in its printed position for the sets that
    // genuinely are hopeless, which is what the captured conformance
    // rows pin. When a candidate exists we say nothing and let the
    // engine answer; its own `Unrepairable` arm below prints the same
    // block.
    let hopeless = if opts.rename_only {
        !credited.repairable()
    } else {
        !survey.repairable() && !adoption_possible(loaded, opts, survey)
    };
    if hopeless {
        sink.line(Level::Terse, "Repair is not possible.");
        sink.line(
            Level::Terse,
            &format!(
                "You need {} more recovery blocks to be able to repair.",
                credited.owed().saturating_sub(survey.recovery_blocks)
            ),
        );
        *stopped = Some(Stopped::NotPossible);
        return AfterSurvey::Stop;
    }
    // THE ENGINE HAS ALREADY DONE ITS DONOR ARITHMETIC on the deferred
    // route, and when it is short the fold is about to come back
    // `Unrepairable`, whose arm in `finish` prints "Repair is not
    // possible." and the shortfall. Printing "Repair is possible." here
    // as well gave a script reading the first matching line the wrong
    // verdict (parfast sweep finding 09, 18 Nov 2026: one member missing,
    // one intact, an unrelated README beside them). So the positive
    // verdict waits for the engine to establish it, and the negative one
    // stays where `finish` prints it, exactly once.
    if outlook.is_some_and(|o| o.available < o.needed) {
        return AfterSurvey::Repair;
    }
    sink.line(Level::Terse, "Repair is possible.");
    print_plan(&credited, sink);

    // `-O` is rename-only: par2cmdline fixes files that are perfect
    // matches under another name and does NOT reconstruct anything, so
    // it stops here rather than solving. The renames themselves are
    // done by `stop_code`, after the engine has let go of the
    // directory - the same reason `-p` is deferred to there.
    if opts.rename_only {
        *stopped = Some(Stopped::RenameOnly);
        return AfterSurvey::Stop;
    }

    sink.line(Level::Terse, "");
    print_solve_detail(sink);
    AfterSurvey::Repair
}

/// Is there anything for the engine's adoption pass to look at - an
/// unclaimed file in the data directory, or a donor named on the
/// command line that the directory walk does not already reach?
///
/// The second half is sweep A13 (9 Nov 2026). Both repair entries hand
/// `opts.files` to the engine as donors (X6-02), but the gate in
/// [`announce_tail`] asked only [`extra_candidates`], a flat walk of the
/// data directory, so `parfast r set.par2 /backup` with the member whole
/// in `/backup` printed "Repair is not possible." and exited 2 without
/// ever asking the engine that was about to adopt it.
///
/// It counts only an argument that ADDS something, so the refusal keeps
/// its printed position for every other shape: a path that does not
/// exist (parfast expands no wildcard, so SABnzbd's literal
/// `<dir>/<setname>*` lands here), a `.par2`, the data directory itself,
/// and a file inside it - which the flat walk already judged, including
/// the members and this run's own backups it deliberately leaves out.
/// A directory anywhere else counts, because the engine walks it.
fn adoption_possible(loaded: &Loaded, opts: &Options, survey: &Survey) -> bool {
    if !extra_candidates(loaded, survey).is_empty() {
        return true;
    }
    // A MEMBER ON DISK WHOSE BYTES ARE NOT ITS OWN is a candidate too:
    // two members swapped under each other's names each hold every byte
    // the other is missing, and the engine's adoption pass reads them
    // (parfast sweep finding 06, 18 Nov 2026). The flat walk above leaves
    // every member name out, so the set refused with "You need 16 more
    // recovery blocks" until an unrelated file happened to open this
    // gate, and then repaired both byte-for-byte. Whether the engine
    // actually finds enough is its answer to give, and the deferred tail
    // prints it (`Outlook`); this only decides whether to ask.
    if survey
        .targets
        .iter()
        .any(|(_, t)| matches!(t, Target::Damaged { .. }))
    {
        return true;
    }
    // A FILE IN A SUBDIRECTORY is a candidate too: the engine's donor
    // walk is nested, so `a.bin` moved to `sub/obfuscated.bin` was
    // repaired only when an unrelated root file happened to open this
    // gate, and refused with "Repair is not possible." otherwise (19 Nov
    // 2026 sweep F19). Asked through the engine's OWN walk
    // (`source_candidate_files`, the door that exists so a predicate and
    // the walk it predicts cannot reach different distances), keeping
    // only what is below the root, is no member and is no `.par2`: the
    // root itself is the flat walk's above.
    let protected = loaded.protected_keys();
    let nested = par2repair::source_candidate_files(&loaded.data_dir).is_ok_and(|found| {
        found.iter().any(|(p, _)| {
            let below = p
                .strip_prefix(&loaded.data_dir)
                .is_ok_and(|r| r.components().count() > 1);
            let par2 = p
                .extension()
                .and_then(|x| x.to_str())
                .is_some_and(|x| x.eq_ignore_ascii_case("par2"));
            below && !par2 && !protected.contains(&verify::path_key(p))
        })
    });
    if nested {
        return true;
    }
    let Ok(home) = std::fs::canonicalize(&loaded.data_dir) else {
        // No data directory to compare against: every existing argument
        // is something the (empty) walk did not reach.
        return opts.files.iter().any(|p| p.exists());
    };
    opts.files.iter().any(|p| {
        let Ok(real) = std::fs::canonicalize(p) else {
            return false;
        };
        if real.is_dir() {
            return real != home;
        }
        // A named `.par2` is never a donor here: one in the set's
        // directory is already in the engine's catalog and in the load's
        // count (`verify::named_volumes`), and one anywhere else is
        // ignored by par2cmdline 1.3.0 and Turbo 1.5.0 and is not
        // harvested by the engine either, so counting it as a candidate
        // made `v` promise a repair `r` then refused (review of M26).
        let par2 = real
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("par2"));
        // A file in the data directory counts when it was NAMED and is no
        // member: the flat walk leaves `<member>.1` out as this crate's
        // own backup, but a user who names `a.bin.1` is pointing at a
        // donor, and the engine adopts it (sweep F19).
        real.is_file()
            && !par2
            && (real.parent() != Some(home.as_path()) || !protected.contains(&verify::path_key(p)))
    })
}

/// The exit code for a run that stopped before the fold, plus the one
/// filesystem action left over: `-p` on a clean set. Held back until
/// here rather than done inside the observer, which runs while the
/// engine still holds the directory's packet catalog.
fn stop_code(
    loaded: &Loaded,
    opts: &Options,
    stopped: Option<Stopped>,
    survey: Option<&Survey>,
    sink: &mut Sink,
) -> u8 {
    match stopped {
        Some(Stopped::Clean) => {
            // Clean: nothing was damaged, so `back_up_damaged` never
            // ran and this run created no backup to remove.
            if opts.purge {
                verify::purge(loaded, &[], sink);
            }
            crate::EXIT_SUCCESS
        }
        Some(Stopped::NotPossible) => crate::EXIT_REPAIR_NOT_POSSIBLE,
        // The surveyed route's code for the same set, where the engine
        // refuses it and `finish` never runs: one condition, one answer
        // from either route, and since 18 Nov 2026 the reference's (and
        // `v`'s) exit 6 rather than 5 (Mythos sweep M34, `B-F12`).
        Some(Stopped::Undescribed) => crate::EXIT_FILE_IO_ERROR,
        Some(Stopped::RenameOnly) => match survey {
            Some(s) => rename_only(loaded, opts, s, sink),
            // Unreachable: `announce` sets `RenameOnly` from a survey it
            // is holding, and both call sites pass that survey on.
            None => crate::EXIT_REPAIR_POSSIBLE,
        },
        // A caller's own refusal. Nothing was written, so the set is
        // exactly as repairable as it was; "repair possible" is the
        // honest code, and the caller that refused knows why it did.
        Some(Stopped::Cancelled) => crate::EXIT_REPAIR_POSSIBLE,
        // Unreachable: the engine stops only when the observer says so,
        // and every `Stop` above records why first.
        Some(Stopped::Unmatched) | None => crate::EXIT_REPAIR_FAILED,
    }
}

/// `-O`: rename every perfectly-matching file that is sitting under the
/// wrong name, and reconstruct nothing.
///
/// This used to be a printed verdict and no filesystem action at all:
/// `announce` reached "Repair is possible." (the extra-file arm keeps
/// that gate open), then stopped and exited 1 with every file exactly
/// where it was. The help calls `-O` "useful for quickly fixing renamed
/// files", so advertising it while renaming nothing was the whole
/// defect - a complete payload at `a1b2c3d4` beside a set whose
/// FileDesc says `movie.mkv` is the ordinary obfuscated-post shape, and
/// the reference renames it and exits 0.
///
/// Matching is by the FileDesc's own whole-file MD5, which is what
/// "perfect match" means here: `verify_file_md5_path` returns false on a
/// length mismatch before it reads a byte, so the walk costs one hash
/// over the candidates that are the right size and nothing over the
/// rest. A candidate is consumed by the first target it matches, and a
/// target whose name is already occupied on disk is left alone - this
/// command may not overwrite.
///
/// Run AFTER the engine has stopped, never from inside the observer:
/// the engine still holds the directory's packet catalog open there,
/// which is the same reason the `-p` purge waits until here.
fn rename_only(loaded: &Loaded, opts: &Options, survey: &Survey, sink: &mut Sink) -> u8 {
    // A candidate that IS a member's own file under another case is not
    // a spare copy, however its bytes compare. `extra_candidates` claims
    // members by exact path, so on a case-insensitive volume `movie.mkv`
    // on disk for the member `Movie.mkv` is listed as unclaimed - and
    // when a second member carries the same bytes and is missing, the
    // rename below MOVED the first member's only file onto the second's
    // name (sweep section B, 9 Nov 2026). The folded keys are the guard
    // `purge` and the backups already use for the same alias. A candidate
    // whose key is the TARGET'S OWN is still offered to that target: on
    // a case-sensitive volume that is a member renamed only in case, and
    // putting it back is exactly what `-O` is for.
    let protected = loaded.protected_keys();
    // The directory AND the command line (19 Nov 2026 sweeps N-PAR-06 /
    // F17): `parfast r -O set.par2 sub/obf.bin` announced the repair the
    // named donor made possible and then renamed nothing.
    let mut candidates = verify::donor_candidates(loaded, opts, survey);
    let mut renamed = 0usize;
    for (name, target) in &survey.targets {
        if !matches!(target, Target::Missing) {
            continue;
        }
        let Some(file) = loaded.set.files.iter().find(|f| &f.name == name) else {
            continue;
        };
        // A ZERO-LENGTH member matches every empty file in the directory
        // - the MD5 of nothing - so the first one sorted would be taken
        // away from whatever it was and renamed. An empty file is no
        // evidence of anything; such a member is left missing.
        if file.length == 0 {
            continue;
        }
        let dest = loaded.data_path(name);
        // Occupied by anything, a dangling link included: `exists`
        // follows the link and calls it free, and the rename then
        // replaced it despite this command's no-overwrite rule.
        if dest.symlink_metadata().is_ok() {
            continue;
        }
        let own = verify::path_key(&dest);
        let Some(pos) = candidates.iter().position(|c| {
            let key = verify::path_key(c);
            (key == own || !protected.contains(&key))
                && nzbkit::par2::verify_file_md5_path(c, file).unwrap_or(false)
        }) else {
            continue;
        };
        let src = candidates.remove(pos);
        let from_name = src
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_string();
        // A TREE-SHAPED member needs its parent first: `sub/movie.bin`
        // under a `sub/` that does not exist failed ENOENT here, where the
        // fold's own write creates it (N-PAR-06). The same symlink-refusing
        // walk the engine uses, so the rename cannot leave the directory.
        let out_name = nzbkit::disk::member_out_name(name, nzbkit::disk::NamePolicy::Declared);
        let landed = nzbkit::disk::create_out_dirs(&loaded.data_dir, &out_name)
            .and_then(|()| std::fs::rename(&src, &dest));
        match landed {
            Ok(()) => {
                renamed += 1;
                sink.line(
                    Level::Terse,
                    &format!(
                        "Renamed \"{}\" to \"{}\".",
                        verify::shown(&from_name),
                        verify::shown(name)
                    ),
                );
            }
            // THE REFERENCE'S OWN SENTENCE, unquoted and without the
            // errno, because a caller MATCHES it: SABnzbd fails the job
            // with any line containing " cannot be renamed to " as the
            // reason it shows (`newsunpack.py`), and par2cmdline's
            // `DiskFile::Rename` prints exactly
            // `<from> cannot be renamed to <to>` (diskfile.cpp, v1.3.0).
            // "Could not rename to ..." reached no branch of it and was
            // a second spelling of a line the dialect already has. The
            // errno goes with it, which is the price of the dialect -
            // the reference does not print one either.
            //
            // Both names through `shown`, as the success line has them:
            // a FileDesc name is untrusted, and printed raw its control
            // bytes reached the terminal and SABnzbd's stream (N-PAR-06).
            Err(_) => sink.err(&format!(
                "{} cannot be renamed to {}",
                verify::shown(&from_name),
                verify::shown(name)
            )),
        }
    }
    // Everything the set was missing is now at its own name and nothing
    // was damaged, so the set is whole without a single recovery block -
    // which is the outcome `-O` exists to reach.
    let outstanding = survey
        .targets
        .iter()
        .filter(|(_, t)| !matches!(t, Target::Found))
        .count();
    if renamed > 0 && renamed == outstanding {
        sink.line(Level::Terse, "");
        sink.line(Level::Terse, "Repair complete.");
        // A SUCCESSFUL REPAIR IS A SUCCESSFUL REPAIR, however it got there,
        // and `-p` is owed on it. This arm returned before the cleanup
        // `finish` runs, so `r -O -p` restored the payload and left every
        // `.par2` behind where par2cmdline removes them (parfast sweep
        // finding 10, 18 Nov 2026). No backup was made on this route, so
        // there is nothing of this run's own to remove beyond the set.
        purge_after_success(loaded, opts, &[], sink);
        crate::EXIT_SUCCESS
    } else {
        crate::EXIT_REPAIR_POSSIBLE
    }
}

/// The cleanup a SUCCESSFUL repair owes, from whichever route reached it
/// (the fold's `finish`, or `-O`'s rename-only arm): `-p` purges the set
/// and, unless the host keeps them, this run's own backups. The backups'
/// fate is `-p`'s on the command line, which never sets anything but
/// `Reference`; a host may hold the two apart (see `cli::BackupPolicy`).
/// One copy, so the two routes cannot drift apart again (finding 10).
fn purge_after_success(
    loaded: &Loaded,
    opts: &Options,
    created: &[std::path::PathBuf],
    sink: &mut Sink,
) {
    match (opts.purge, opts.backups) {
        (true, crate::cli::BackupPolicy::Keep) => verify::purge(loaded, &[], sink),
        (true, _) => verify::purge(loaded, created, sink),
        (false, crate::cli::BackupPolicy::Remove) => verify::purge_backups(loaded, created, sink),
        (false, _) => {}
    }
}

/// The old two-pass route, kept for the set whose engine report cannot
/// be matched member for member (see [`Stopped::Unmatched`]): survey
/// here, then hand the directory to the engine, which surveys it again.
/// Correct, and slower by exactly the pass this module exists to stop
/// paying.
///
/// The caller's `before_fold` is asked here too, as the surveyed route
/// asks it (19 Nov 2026 sweeps F16 / N-PAR-04: a GUI Cancel was ignored
/// on this route). The engine door below takes no `RepairControl`, so a
/// cancel or pause raised during the fold itself is not seen here.
fn run_resurveying(
    loaded: &Loaded,
    opts: &Options,
    watch: &dyn RepairWatch,
    sink: &mut Sink,
) -> u8 {
    let survey = verify::survey(loaded, opts, sink);
    let mut stopped: Option<Stopped> = None;
    // No observer on this entry point, so nothing can deliver an
    // extra-file answer and the tail prints in place.
    let (action, backups, _) = announce(loaded, opts, &survey, sink, &mut stopped, false);
    if action == AfterSurvey::Stop {
        return stop_code(loaded, opts, stopped, Some(&survey), sink);
    }
    if !watch.before_fold(&survey) {
        discard_backups(backups);
        return stop_code(loaded, opts, Some(Stopped::Cancelled), Some(&survey), sink);
    }
    // The batch is consumed by the join; `-p` still needs to know what
    // it made, so the destinations are taken off it first.
    let created = backups.created.clone();
    let created_of = backups.sources.clone();
    // No `before_write` on this entry point, so the copies finish here,
    // in front of the fold, as they always did on this path - which
    // makes this the one site where the warning is naturally in front
    // of the first write with no handshake to arrange.
    report_backup_failures(&join_backups(backups), sink);
    let set_id = loaded.set.recovery_set_id;
    // The CLI's declared door, not the daemon's `_with_donors_as`: that
    // one let a neighbour set divert this repair to `.dup-` (M02) and
    // resolved `.env` as `_env` (M01). See `repair_dir_set_declared_as`.
    let status = par2repair::repair_dir_set_declared_named_as(
        &loaded.dir,
        &set_id,
        loaded.par_files.first().map(std::path::PathBuf::as_path),
        &opts.files,
        par2repair::RetentionCaller::new(par2repair::CallerSite::ParfastResurvey),
    );
    finish(
        loaded,
        opts,
        &survey,
        status,
        &created,
        &created_of,
        false,
        sink,
    )
}

/// How many bytes the run may say it wrote, and whether to say anything
/// at all - the arithmetic behind [`finish`]'s "Wrote N bytes to disk",
/// split out because the shortfall arm is the half worth a test and the
/// rest of `finish` needs a directory and an engine run to reach.
///
/// `damaged` is every target the survey did not find, with the length
/// its FileDesc declares. `published` is `None` on a verdict that
/// rebuilt the whole set (every damaged target is now on disk), and on a
/// shortfall it is the names the engine actually published - so a
/// shortfall that published nothing returns `None` and prints no line,
/// rather than claiming the payload.
///
/// `renamed` is `RepairReport::files_renamed`: a member whose complete
/// bytes were already on disk under a hash name is landed by a
/// directory operation, so none of its length was written. Counting it
/// is what made the ordinary obfuscated post read "Wrote 600000 bytes
/// to disk" where the reference says 300000, and it is subtracted here
/// rather than at the call site because this is the function the test
/// can reach.
fn wrote_bytes(
    damaged: &[(String, u64)],
    published: Option<&[String]>,
    renamed: &[String],
) -> Option<u64> {
    let bytes: u64 = damaged
        .iter()
        .filter(|(n, _)| published.is_none_or(|p| p.contains(n)))
        .filter(|(n, _)| !renamed.contains(n))
        .map(|(_, len)| len)
        .sum();
    if published.is_some() && bytes == 0 {
        return None;
    }
    // The reference prints this line from INSIDE its write, so a repair
    // that entered no write at all prints nothing. Measured 17 Sep 2026
    // on a two-member set with both members whole-matched under hash
    // names: par2cmdline goes straight from "Repair is possible." to
    // "Repair complete.". The degenerate `damaged.is_empty()` zero below
    // is a different case and is unchanged - nothing was renamed there
    // either.
    if bytes == 0 && !renamed.is_empty() {
        return None;
    }
    Some(bytes)
}

/// [`wrote_bytes`]'s `published` for an engine verdict: `None` where the
/// verdict rebuilt the whole set, otherwise the names it actually wrote
/// - a shortfall's courtesy publishes, and nothing at all for
/// `NoDamage`. See the shortfall note in [`finish`].
fn published_of(status: &Result<RepairStatus, par2repair::RepairError>) -> Option<&[String]> {
    match status {
        Ok(RepairStatus::Unrepairable { partial, .. }) => Some(&partial.files_patched),
        Ok(RepairStatus::NoDamage) => Some(&[]),
        _ => None,
    }
}

/// The lines that say how much of a repair was COPIED rather than
/// computed, or nothing when none of it was.
///
/// The plan line above ("N recovery blocks will be used to repair") is
/// printed from the survey BEFORE the engine runs, so it counts every
/// missing block as a block to reconstruct. The engine then finds any
/// missing block whose bytes already sit intact somewhere on disk - in a
/// donor, an extra file, or another member of the set itself
/// (`par2repair::adopt::harvest_in_set`) - and copies those instead of
/// solving for them. Until 10 Sep 2026 nothing told the user. A field
/// fixture whose ten members were near-copies of one another produced
/// "350 recovery blocks will be used" and then adopted 349 of them, and
/// the resulting 8 s "repair" was benchmarked as a 1,399-block decode for
/// a whole round; par2j prints `Duplicate slice count` / `Input File
/// Slice lost` in the same position and was readable at a glance. This
/// is that line. Normal level, like the plan line it corrects, so `-q`
/// silences both together.
fn adoption_lines(adopted: usize, rebuilt: usize, adopted_from: &[String]) -> Vec<String> {
    if adopted == 0 {
        return Vec::new();
    }
    let mut lines = vec![format!(
        "{adopted} block(s) recovered from duplicate slices already on disk; {rebuilt} rebuilt from recovery data."
    )];
    if !adopted_from.is_empty() {
        const SHOWN: usize = 5;
        let mut from = adopted_from[..adopted_from.len().min(SHOWN)]
            .iter()
            .map(|n| verify::shown(n))
            .collect::<Vec<_>>()
            .join(", ");
        if adopted_from.len() > SHOWN {
            from.push_str(&format!(" and {} more", adopted_from.len() - SHOWN));
        }
        lines.push(format!("Duplicate slices found in: {from}"));
    }
    lines
}

/// The block after the fold: the byte count, the re-verify of what was
/// touched, and the verdict.
fn finish(
    loaded: &Loaded,
    opts: &Options,
    survey: &Survey,
    status: Result<RepairStatus, par2repair::RepairError>,
    // The backup copies this run made, for `-p`. Provenance, not a name
    // shape - see `verify::purge`.
    created: &[std::path::PathBuf],
    // The member each of `created` copies, in the same order.
    created_of: &[String],
    // The deferred tail already knew this was a shortfall and printed no
    // positive verdict (`Outlook`). The reference goes straight from the
    // damage census to "Repair is not possible." there, so the post-fold
    // header is not ours to print either (conformance row
    // `repair-hopeless`, which parfast sweep finding 06 opened onto this
    // route).
    verdict_held: bool,
    sink: &mut Sink,
) -> u8 {
    // Every copy of an original this run did not touch goes now, before
    // anything below reads `created` - see [`untouched_backups`].
    let untouched = untouched_backups(&status, created, created_of);
    for p in &untouched {
        let _ = std::fs::remove_file(p);
    }
    let created: Vec<std::path::PathBuf> = created
        .iter()
        .filter(|p| !untouched.contains(p))
        .cloned()
        .collect();
    let created = created.as_slice();
    // The reference's own reading of this line is the OUTPUT it
    // produced, not the syscalls it made: it reconstructs each damaged
    // member whole, so its figure is the member's length. Our engine
    // patches in place and physically writes only the blocks it
    // rebuilt, but the output produced is the same file, so the same
    // figure is the honest one to report here - a caller reads it as
    // "how much repaired data now exists", and reporting 1,368 where
    // the reference reports 24,576 would answer a question nobody asked.
    //
    // A SHORTFALL is the case that rule must NOT be applied to, and was
    // until 7 Sep 2026. `RepairStatus::Unrepairable` is an `Ok`, and it
    // publishes only the members whose own blocks were all accounted
    // for without a Reed-Solomon pass (`partial`) - on the everyday
    // shortfall, none at all. Summing every non-`Found` target there
    // announced a whole-payload write that never happened: a 2 GiB
    // single-member set whose recovery data came up short printed
    // "Wrote 2147483648 bytes to disk" into a directory that still held
    // no data file at all, and a 10 GiB one claimed 10 GB. That reads as
    // a repair which wrote the WRONG bytes rather than one which wrote
    // none, and a full day was spent looking for the former.
    //
    // `NoDamage` published NOTHING and is answered the same way, which
    // until 9 Nov 2026 it was not: it fell to the whole-set arm and
    // announced every non-`Found` member's length as written, over a run
    // that wrote no byte (the engine found the members byte-exact after
    // all) - and on a re-verify that then disagreed, "Wrote N bytes to
    // disk" sat directly above "Repair Failed." (sweep section B).
    let published = published_of(&status);
    if status.is_ok() {
        let damaged: Vec<(String, u64)> = survey
            .targets
            .iter()
            .enumerate()
            .filter(|(_, (_, t))| !matches!(t, Target::Found))
            .filter_map(|(slot, (n, _))| {
                // By slot first, as the re-verify below reads them: two
                // members may share a name and not a length.
                loaded
                    .set
                    .files
                    .get(slot)
                    .filter(|f| &f.name == n)
                    .or_else(|| loaded.set.files.iter().find(|f| &f.name == n))
                    .map(|f| (n.clone(), f.length))
            })
            .collect();
        // A renamed member wrote nothing; `RepairReport::files_renamed`
        // is the only surface that says so, and it exists only on the
        // `Repaired` verdict (a shortfall never renames).
        let renamed: &[String] = match &status {
            Ok(RepairStatus::Repaired(r)) => &r.files_renamed,
            _ => &[],
        };
        if let Some(bytes) = wrote_bytes(&damaged, published, renamed) {
            sink.line(Level::Normal, &format!("Wrote {bytes} bytes to disk"));
        }
        if let Ok(RepairStatus::Repaired(report)) = &status {
            for l in adoption_lines(
                report.blocks_adopted,
                report.blocks_rebuilt,
                &report.adopted_from,
            ) {
                sink.line(Level::Normal, &l);
            }
        }
    }
    let bare_refusal = verdict_held && matches!(status, Ok(RepairStatus::Unrepairable { .. }));
    if !bare_refusal {
        sink.line(Level::Terse, "");
        sink.line(Level::Terse, "");
        sink.line(Level::Terse, "Verifying repaired files:");
        sink.line(Level::Terse, "");
    }
    match status {
        Ok(RepairStatus::NoDamage) | Ok(RepairStatus::Repaired(_)) => {
            // What the ENGINE already proved, so the re-verify below can
            // stop re-deriving it. See [`engine_proved`].
            // A member that shares its file with another member here is
            // never proved BY NAME, on either arm: the engine diverted it
            // to `.dup-` and its answer is about that path (sweep 20 Nov
            // 2026, `par2-4`; [`verify::Loaded::colliding_members`]).
            let colliding = loaded.colliding_members();
            if let Ok(RepairStatus::Repaired(report)) = &status {
                for line in diverted_lines(loaded, report, &colliding) {
                    sink.err(&line);
                }
            }
            let mut proved = match &status {
                Ok(RepairStatus::Repaired(report)) => engine_proved(survey, report),
                // `NoDamage` IS the engine's proof: it answers that only
                // once each member's whole-file MD5 matched its FileDesc
                // (M4-69's shortfall arbitration). Re-deriving it through
                // `verify_one`, whose block pass stops on the same bad
                // IFSC entry that made the survey say damaged, turned an
                // intact file into "Repair Failed." and exit 5 (19 Nov
                // 2026 sweep F20).
                Ok(RepairStatus::NoDamage) => survey
                    .targets
                    .iter()
                    .filter(|(_, t)| !matches!(t, Target::Found))
                    .map(|(n, _)| n.clone())
                    .collect(),
                _ => std::collections::HashSet::new(),
            };
            proved.retain(|n| !colliding.contains(n));
            // The reference re-verifies and prints a Target line per
            // member a second time. The harness gathers the whole
            // `Target:` family at its first position, so these join the
            // ones printed above rather than appearing here - which is
            // exactly what the captured tables show.
            // Only the targets this repair TOUCHED are re-verified and
            // re-announced. Announcing every member would put a second
            // `Target:` line under a file that was never damaged, and the
            // captured `repair-damaged` row carries exactly three: the
            // damaged member before and after, and the clean one once.
            // Each with its SLOT, so a name two members share is
            // re-verified against each member's own descriptor (see
            // [`verify::verify_one`]).
            let repaired: Vec<(usize, String)> = survey
                .targets
                .iter()
                .enumerate()
                .filter(|(_, (_, t))| !matches!(t, Target::Found))
                .map(|(slot, (n, _))| (slot, n.clone()))
                .collect();
            let mut all_found = true;
            for (slot, name) in &repaired {
                if proved.contains(name) {
                    // The engine wrote this member and proved it by its
                    // whole-file FileDesc MD5 before reporting it. Reading
                    // it back to compute the same digest a second time is
                    // the THIRD whole-set pass over the payload, and it was
                    // 1.510 s of the 1,500-block leg's 2.810 s. The lines
                    // are the ones `verify_one` would have printed.
                    let name = verify::shown(name);
                    sink.line(Level::Normal, &format!("Opening: \"{name}\""));
                    sink.line(Level::Terse, &format!("Target: \"{name}\" - found."));
                } else if let Target::Found = verify::verify_one(loaded, opts, *slot, name, sink) {
                    let name = verify::shown(name);
                    sink.line(Level::Terse, &format!("Target: \"{name}\" - found."));
                } else {
                    all_found = false;
                }
            }
            sink.line(Level::Terse, "");
            // The re-verify is the POINT of this block, so it has to be
            // able to fail. It used to be consumed only to decide
            // whether to print a `Target: ... - found.` line: a member
            // that came back damaged or missing printed nothing, and
            // "Repair complete." plus exit 0 followed anyway - then `-p`
            // deleted the recovery volumes AND the `.1` backup of the
            // damaged original, which is every copy of the data.
            //
            // A script branching on the exit code is the caller that
            // gets hurt, and `EXIT_REPAIR_FAILED` is documented for
            // exactly this ("a repair ran and the result failed its own
            // verification") while never being returned for it.
            if !all_found {
                sink.err("Repair Failed.");
                return crate::EXIT_REPAIR_FAILED;
            }
            sink.line(Level::Terse, "Repair complete.");
            purge_after_success(loaded, opts, created, sink);
            crate::EXIT_SUCCESS
        }
        Ok(RepairStatus::Unrepairable { needed, have, .. }) => {
            sink.line(Level::Terse, "Repair is not possible.");
            sink.line(
                Level::Terse,
                &format!(
                    "You need {} more recovery blocks to be able to repair.",
                    needed.saturating_sub(have)
                ),
            );
            crate::EXIT_REPAIR_NOT_POSSIBLE
        }
        Err(e) => {
            sink.err(&repair_failed_line(&e));
            crate::EXIT_REPAIR_FAILED
        }
    }
}

/// The line a failed repair prints, and A DELIBERATE DIVERGENCE FROM
/// par2cmdline 1.2.0, taken 20 Sep 2026 as a contract decision rather
/// than by accident.
///
/// The reference prints no `Repair Failed.` sentence at 1.2.0 at all: on
/// an I/O failure mid-repair it prints its own `<x> cannot be renamed to
/// <y>` or `Could not write ...` line and exits 6 (measured 18 Sep 2026,
/// three ways, in the READ-ONLY OUTPUT DIRECTORY block of
/// `tools/sab-parser-gate.py`'s header). `Repair Failed.` is the
/// 0.8.1-era sentence SABnzbd's branch was written for, and SAB is the
/// caller that reads this stream.
///
/// WHAT IT BUYS. SAB does not look at the exit code. Every verdict it
/// reaches comes out of a chain of `startswith` tests in
/// `newsunpack.py::par2cmdline_verify`, and the arm for an otherwise
/// unclassified failure is `line.startswith("Repair Failed.")`, whose
/// body is `msg = T("Repairing failed, %s") % line`. So SAB shows THE
/// LINE THAT TOOK THE BRANCH, which is why the reason is on this line
/// and not on a second one: `Repair failed: Permission denied (os error
/// 13)` - lower-case `f`, a colon - matched that branch, and every other
/// branch of that chain, NOT AT ALL, so a permission failure, a
/// read-only volume and every other `io::Error` failed the job with no
/// reason for SAB to show the user. A second line carrying the reason
/// would not help: the branch fires on the FIRST line and SAB
/// interpolates that one.
///
/// WHY THIS IS NOT A NEW KIND OF EDIT. [`failure_reason`] already takes
/// exactly this trade for one error kind - it rewrites `StorageFull`
/// into the reference's WINDOWS sentence so the line reaches SAB's
/// `disk-full` branch on a Mac, where the reference itself cannot reach
/// it. This widens that accepted shape from one `io::ErrorKind` to the
/// whole arm. The two compose in the right order and that is checked,
/// not assumed: SAB tests `"There is not enough space on the disk" in
/// line` EARLIER in the chain than `startswith("Repair Failed.")`, so a
/// full disk still reaches `disk-full` and still reads "Repairing
/// failed, Disk full" rather than the generic verdict.
///
/// WHAT IT COSTS. A script that greps par2cmdline's exact bytes for a
/// failed repair sees a sentence the reference does not print. Nothing
/// in `tools/conformance/`'s matrix reaches this arm - no row induces an
/// I/O failure mid-repair, so no expected table moves - and the
/// divergence is recorded in `tools/conformance/README.md` beside the
/// Creator packet's so the oracle records it rather than a later lane
/// reading it as a defect.
fn repair_failed_line(e: &par2repair::RepairError) -> String {
    format!("Repair Failed. {}", failure_reason(e))
}

/// What a failed repair says went wrong, with ONE substitution: a full
/// disk says so in the reference's words.
///
/// SABnzbd has a "Repairing failed, Disk full" verdict and reaches it on
/// any line containing "There is not enough space on the disk"
/// (`newsunpack.py`). That string is par2cmdline's WINDOWS spelling -
/// `DiskFile::ErrorMessage` is `FormatMessage`, while the POSIX arm of
/// the same `Could not write ...` line prints `strerror`, which is "No
/// space left on device" and matches nothing. So the branch is one the
/// reference itself cannot reach on a Mac or a Linux box, and a full
/// disk reads there as an unexplained repair failure.
///
/// We print the Windows spelling on every platform, deliberately: the
/// message is TRUE wherever the error kind is `StorageFull`, it is the
/// dialect a par2 caller parses, and "the disk is full" is the one
/// repair failure a user can actually do something about. It is NOT
/// dressed up as the reference's whole `Could not write N bytes to X at
/// offset Y:` line - the byte count, the name and the offset are the
/// engine's and do not reach here, and inventing them would be three
/// false facts bought for no branch. It also keeps the line clear of
/// `Could not write ... at offset 0:`, which is an EARLIER arm of SAB's
/// chain (the joinables special case) and would swallow it.
fn failure_reason(e: &par2repair::RepairError) -> String {
    match e {
        par2repair::RepairError::Io(io) if io.kind() == std::io::ErrorKind::StorageFull => {
            "There is not enough space on the disk.".to_string()
        }
        other => other.to_string(),
    }
}

/// One line per colliding member ([`verify::Loaded::colliding_members`])
/// the engine landed somewhere OTHER than at its name, saying where, so
/// the rebuilt bytes a `Repair Failed.` leaves behind can be found. Only
/// names the set declares once, for [`engine_proved`]'s reason.
fn diverted_lines(
    loaded: &Loaded,
    report: &par2repair::RepairReport,
    colliding: &std::collections::HashSet<String>,
) -> Vec<String> {
    report
        .per_file
        .iter()
        .filter(|f| colliding.contains(&f.name))
        .filter(|f| report.files_patched.iter().filter(|n| **n == f.name).count() == 1)
        .filter(|f| verify::path_key(&f.path) != verify::path_key(&loaded.data_path(&f.name)))
        .map(|f| {
            format!(
                "\"{}\" was rebuilt as \"{}\": another member of the set is the same file on this volume.",
                verify::shown(&f.name),
                f.path.display()
            )
        })
        .collect()
}

/// Members the engine has ALREADY proved, by the same whole-file
/// FileDesc MD5 the re-verify would compute.
///
/// `RepairStatus::Repaired`'s contract is "every patched file
/// re-verified by MD5", and it is the write path that enforces it: a
/// rebuild is hashed after it lands and only reaches
/// `RepairReport::files_patched` if it matched (`par2repair.rs`, the
/// self-prove, then `status::drop_unpublished`). A member in that list
/// has been proved; re-reading it here proves nothing new.
///
/// THIS MAY ONLY EVER SHRINK THE RE-VERIFY, NEVER WEAKEN IT. Anything
/// not named here still goes through [`verify::verify_one`], so the
/// guard `3496f44ab` added stands: a member that comes back damaged or
/// missing still fails the run rather than riding "Repair complete."
/// and exit 0 into a `-p` that deletes the recovery volumes AND the
/// `.1` backup of the damaged original. Two shapes rely on that
/// fallback rather than being special-cased:
///
/// * `RepairStatus::NoDamage`, which carries no report at all - reached
///   when the engine's shortfall arbitration finishes a digest the
///   verify pass cut short and a member the IFSC called damaged turns
///   out byte-exact.
/// * a member the engine did not touch, whatever the reason.
///
/// Names are matched only where the SET declares them once. A FileDesc
/// name is not unique - `FileRepair::name`'s own doc says so, two
/// descriptors may declare one name and are given distinct paths - and
/// `files_patched` is a list of names, so on a duplicate "some file
/// called this was proved" is not "this one was". Those fall back too.
fn engine_proved(
    survey: &Survey,
    report: &par2repair::RepairReport,
) -> std::collections::HashSet<String> {
    let mut seen: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for (name, _) in &survey.targets {
        *seen.entry(name.as_str()).or_default() += 1;
    }
    let mut patched: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for name in &report.files_patched {
        *patched.entry(name.as_str()).or_default() += 1;
    }
    report
        .files_patched
        .iter()
        .filter(|n| seen.get(n.as_str()) == Some(&1) && patched.get(n.as_str()) == Some(&1))
        .cloned()
        .collect()
}

/// par2cmdline keeps the damaged original beside the repaired file, as
/// `<name>.1` (then `.2`, and so on), and `-p` is what removes it again.
/// The captured `repair-damaged` row lists `rand.bin.1` in the working
/// directory afterwards, so a drop-in that quietly discarded the
/// original would be throwing away a file the user still has on the
/// reference.
///
/// COPY, not the reference's rename. The engine patches a damaged file
/// in place from the blocks that are still good, so renaming the
/// original aside would make every one of those blocks missing and turn
/// a two-block repair into a whole-file reconstruction. Peak disk is the
/// same either way - the reference also ends up holding both copies.
///
/// BESIDE the fold, not in front of it. The copies only read the
/// damaged originals, which is all the fold does with them too, so they
/// run on their own threads and the engine waits for them in
/// [`SurveyObserver::before_write`], immediately before the first byte
/// is written to any target. Measured on the 1 GiB / 21-member corpus
/// on an i5-10600KF desktop (Windows 11, where `std::fs::copy` really
/// moves the bytes - macOS clones and pays nothing): the serial copy was
/// 0.06 s of the 3-block leg, 0.19 s of the 101-block leg and 0.45 s of
/// the 1,500-block leg, all of it in front of a fold that takes 0.25 to
/// 6 s.
///
/// **"BESIDE" IS A PROPERTY OF THAT CORPUS AND NOT OF THE DESIGN, and on
/// ONE LARGE MEMBER it is the largest single term in the repair.** Twenty-one
/// members mean twenty-one small copies against a fold over all of them;
/// one 8.86 GB member means ONE copy of 8.86 GB against a fold that a
/// one-block repair finishes in 0.9 s, so the wait is what is left of the
/// copy. Measured 16 Sep 2026 on a Core Ultra 9 386H (Windows 11, NTFS),
/// the 8.86 GB single-member set of the 13 Sep tier rounds: `backup join`
/// 4.09 s of a 6.88 s one-block repair, and 6.15 s of a 13.63 s one on an
/// EPYC 9354P (Linux, ext4), against 0.000 s on an M5 Max, where APFS
/// clones. It is FIXED - 0.66 s and 0.24 s at m=100 only because the
/// longer fold covers more of the same copy, which is also why 99 further
/// lost blocks cost the EPYC nothing net - and it is inherent: the
/// join may not move below the patch, which overwrites in place the very
/// bytes the copy still has to read, and a range-split copy of one
/// member is 3x SLOWER than the serial one on that box's NVMe (1.07
/// GB/s serial against 0.33 at four lanes). Do not chase it; the write-up
/// and the three-box table are
/// `research/PARFAST-SINGLE-MEMBER-REPAIR-FIXED-COST-2026-09-16.md`.
/// The
/// `.n` names are still chosen here, serially, so numbering does not
/// depend on which copy starts first; at most four copies run at once,
/// so a set of many damaged members does not fan a thread per file out
/// against the fold's own workers.
fn back_up_damaged(loaded: &verify::Loaded, survey: &verify::Survey) -> BackupBatch {
    // A `.n` that the SET declares is not a free slot, even when
    // nothing is at it yet. `exists()` alone says a missing member's
    // path is free, so a set protecting both `payload.bin` and
    // `payload.bin.1` - with `.1` the member that is missing and about
    // to be reconstructed - would have the backup written AT the repair
    // target, and `-p` would then delete the member it just made.
    // Skipping to the next number costs nothing and cannot collide.
    let protected = loaded.protected_keys();
    let mut jobs: Vec<(std::path::PathBuf, std::path::PathBuf, std::fs::File)> = Vec::new();
    let mut created: Vec<std::path::PathBuf> = Vec::new();
    let mut sources: Vec<String> = Vec::new();
    let mut early_failures: Vec<BackupFailure> = Vec::new();
    for (name, t) in &survey.targets {
        if matches!(t, Target::Found | Target::Missing) {
            continue;
        }
        let src = loaded.data_path(name);
        // Keep counting until a free name exists, as par2cmdline does.
        // This stopped at `.9`, and when all nine were taken the damaged
        // original got NO backup at all - silently, while the fold then
        // overwrote it in place. A repair that eats the evidence is the
        // one outcome a backup exists to prevent, and nine is not a
        // number the format or the reference puts any weight on.
        //
        // The ceiling is a runaway guard, not a policy: reaching it
        // means something else is wrong with the directory, and writing
        // no backup is still better than writing a millionth one.
        //
        // THE SLOT IS CLAIMED, NOT PROBED (9 Nov 2026 review of sweep
        // A22). This chose the first `.n` that `exists()` called free and
        // then `fs::copy` opened it with truncate-and-follow, so a file
        // created in between - or a DANGLING SYMLINK sitting at `name.1`,
        // which `exists()` reports as absent - was overwritten, put on
        // `created`, and could then be deleted by `-p` or by
        // `untouched_backups`. `claim_slot` creates the destination
        // exclusively (`O_EXCL`, which refuses any existing entry,
        // symlinks included), so every path on `created` is provably one
        // this run made, and an occupied slot just moves to the next.
        // macOS only - see `StagedClone`. Everywhere else every slot is
        // claimed by the plain exclusive create.
        #[cfg(target_os = "macos")]
        let staged = stage_clone(&src);
        #[cfg(target_os = "macos")]
        let staged_file = staged.as_ref().map(|s| s.file.as_path());
        #[cfg(not(target_os = "macos"))]
        let staged_file: Option<&std::path::Path> = None;
        for n in 1..=u32::from(u16::MAX) {
            let dst = loaded.data_path(&format!("{name}.{n}"));
            if protected.contains(&verify::path_key(&dst)) {
                continue;
            }
            match claim_slot(staged_file, &dst) {
                Ok(None) => continue,
                Ok(Some(claim)) => {
                    created.push(dst.clone());
                    sources.push(name.clone());
                    if let Some(handle) = claim {
                        jobs.push((src, dst, handle));
                    }
                }
                // Not an occupied slot - the directory refuses creation
                // (read-only, say). Reported like a failed copy, and not
                // on `created`: nothing was made.
                Err(e) => early_failures.push((src, dst, e.to_string())),
            }
            break;
        }
    }
    let failed = std::sync::Arc::new(std::sync::Mutex::new(early_failures));
    if jobs.is_empty() {
        return BackupBatch {
            lanes: Vec::new(),
            created,
            sources,
            failed,
        };
    }
    let lanes = jobs.len().min(4);
    let queue = std::sync::Arc::new(std::sync::Mutex::new(jobs));
    // THE COPY ERROR IS KEPT, and until 20 Sep 2026 it was dropped at
    // this `fs::copy` with a `let _ =`. A read-only output DIRECTORY is
    // the shape that reaches it: the reference cannot rename its
    // original aside there and stops at exit 6, where parfast patches
    // in place and needs nothing from the directory, so it repaired and
    // exited 0 having silently not kept the one copy a backup exists to
    // be. The failure is reported by the caller, which knows when the
    // first write is about to happen; see `report_backup_failures`.
    let lanes = (0..lanes)
        .map(|_| {
            let queue = std::sync::Arc::clone(&queue);
            let failed = std::sync::Arc::clone(&failed);
            std::thread::spawn(move || {
                loop {
                    let next = queue.lock().unwrap_or_else(|e| e.into_inner()).pop();
                    let Some((src, dst, mut out)) = next else {
                        return;
                    };
                    if let Err(e) = fill_backup(&src, &dst, &mut out) {
                        failed.lock().unwrap_or_else(|p| p.into_inner()).push((
                            src,
                            dst,
                            e.to_string(),
                        ));
                    }
                }
            })
        })
        .collect();
    BackupBatch {
        lanes,
        created,
        sources,
        failed,
    }
}

/// The backups of members a finished repair did NOT write, which are
/// copies of originals still sitting untouched beside them.
///
/// THE COPIES START BEFORE THE VERDICT IS KNOWN, on purpose - beside the
/// fold rather than in front of it, see [`back_up_damaged`] - so a run
/// that ends without touching a member still made its `.n` copy. Kept,
/// that is a full duplicate of the damaged file per member per attempt:
/// an Unrepairable verdict left `name.1`, the retry after fetching more
/// recovery data left `name.2`, and the reference, which renames aside
/// only when it actually repairs, leaves none (sweep A22, 9 Nov 2026).
///
/// Only what the ENGINE says it did not write goes: every backup on
/// `NoDamage` (nothing was written), and on a shortfall every backup
/// whose member is absent from `files_patched` - a shortfall still
/// publishes members it could finish without parity, and those
/// originals were replaced, so their copies stay. Any other outcome,
/// errors included, keeps everything here: whether an `Err` wrote first
/// is not something the status says. The surveying route knows it from
/// another source, the `before_write` handshake, and drops a pre-write
/// failure's copies before this runs (see `run_watched`).
fn untouched_backups(
    status: &Result<RepairStatus, par2repair::RepairError>,
    created: &[std::path::PathBuf],
    sources: &[String],
) -> Vec<std::path::PathBuf> {
    created
        .iter()
        .zip(sources)
        .filter(|(_, member)| match status {
            Ok(RepairStatus::NoDamage) => true,
            Ok(RepairStatus::Unrepairable { partial, .. }) => {
                !partial.files_patched.contains(member)
            }
            _ => false,
        })
        .map(|(dst, _)| dst.clone())
        .collect()
}

/// Copy `src` into the claimed backup slot `dst` through its handle, and
/// on ANY failure remove `dst` again: a backup is whole or absent. A copy
/// that died part-way (a full disk; a FAT volume, where macOS has no
/// clone to take) left a short `name.1` beside the warning that no backup
/// was kept, looking like one, and on `created` for `-p` to delete as if
/// it were (Mythos sweep M35, `B-F13`). The slot was claimed exclusively
/// by this run, so the path is ours to remove.
///
/// INTO THE CLAIMED HANDLE, never by path: the path could have been
/// swapped since the claim, the handle cannot. `io::copy` between two
/// files is the kernel's copy on linux (`copy_file_range`). The source's
/// permissions follow, as `fs::copy`'s did.
fn fill_backup(
    src: &std::path::Path,
    dst: &std::path::Path,
    out: &mut std::fs::File,
) -> std::io::Result<u64> {
    let copied = std::fs::File::open(src).and_then(|mut input| {
        // Amortize Windows backup I/O over a 1 MiB buffer on the claimed handle.
        #[cfg(windows)]
        let n = nzbkit::disk::copy_file_streaming(&mut input, out)?;
        #[cfg(not(windows))]
        let n = std::io::copy(&mut input, out)?;
        out.set_permissions(input.metadata()?.permissions())?;
        Ok(n)
    });
    if copied.is_err() {
        let _ = std::fs::remove_file(dst);
    }
    copied
}

/// Wait for a batch whose repair will not run, and remove every copy it
/// made: the originals were never touched, so each copy is a duplicate
/// nothing will ask for. The caller's handshake refusal is the one site.
fn discard_backups(backups: BackupBatch) {
    let created = backups.created.clone();
    let _ = join_backups(backups);
    for p in &created {
        let _ = std::fs::remove_file(p);
    }
}

/// Claim one backup slot: `Ok(None)` when something already occupies
/// `dst` (try the next number), `Ok(Some(None))` when the copy is
/// already complete (a clone linked into place), `Ok(Some(Some(handle)))`
/// when `dst` was created empty and exclusively and the bytes still have
/// to go into `handle`, and `Err` when the directory refuses creation.
///
/// Both claims are EXCLUSIVE and neither follows a link at `dst`:
/// `create_new` is `O_CREAT|O_EXCL`, and `link(2)` fails `EEXIST` on any
/// existing entry, a dangling symlink included. `staged` is a clone of
/// the source already sitting in a private directory (macOS's
/// `StagedClone`); linking it to `dst` is the claim AND the copy.
fn claim_slot(
    staged: Option<&std::path::Path>,
    dst: &std::path::Path,
) -> std::io::Result<Option<Option<std::fs::File>>> {
    if let Some(staged) = staged {
        match std::fs::hard_link(staged, dst) {
            Ok(()) => return Ok(Some(None)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(None),
            // A volume without hard links: the plain create decides.
            Err(_) => {}
        }
    }
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst)
    {
        Ok(f) => Ok(Some(Some(f))),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(None),
        Err(e) => Err(e),
    }
}

/// An APFS clone of a damaged member, made in a directory this run just
/// created, waiting to be linked into its `.n` slot; removed on drop.
///
/// THE CLONE IS WHAT MADE THE COPY FREE ON macOS: `fs::copy` clones on
/// APFS, and a single 8.86 GB member's backup cost 0.000 s on an M5 Max
/// against seconds on NTFS and ext4 (`back_up_damaged`'s note). It is
/// not cloned straight to the slot because `clonefile` FOLLOWS a
/// dangling symlink at its destination - measured 9 Nov 2026, a link at
/// `data.bin.1` had the backup written wherever it pointed - so the clone
/// lands in a fresh directory (`create_dir` is exclusive and follows
/// nothing), where nothing but this run can have put an entry, and an
/// exclusive `link(2)` claims the slot from there.
#[cfg(target_os = "macos")]
struct StagedClone {
    dir: std::path::PathBuf,
    file: std::path::PathBuf,
}

#[cfg(target_os = "macos")]
impl Drop for StagedClone {
    fn drop(&mut self) {
        // A clone of an IMMUTABLE member (`chflags uchg`) is immutable
        // too, `clonefile` copying the flags, so a plain unlink failed and
        // the run left `.parfast-backup.<pid>.<n>/clone` behind - on a
        // refused or failed run as well as a cancelled one - which `rm`
        // cannot remove either (Mythos sweep M37). `stage_clone` clears
        // the flags as it clones; this is the belt for a clone it could
        // not clear.
        if std::fs::remove_file(&self.file).is_err() {
            clear_file_flags(&self.file);
            let _ = std::fs::remove_file(&self.file);
        }
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// Clear every BSD file flag on `path` (`uchg`, `uappnd` and the rest
/// this process may clear), so this run's own staging copy can be linked
/// as a backup a user can delete, and removed. Best effort.
#[cfg(target_os = "macos")]
fn clear_file_flags(path: &std::path::Path) {
    use std::os::unix::ffi::OsStrExt;
    if let Ok(p) = std::ffi::CString::new(path.as_os_str().as_bytes()) {
        // SAFETY: `p` is a NUL-terminated string that lives for the call.
        unsafe { libc::chflags(p.as_ptr(), 0) };
    }
}

/// Clone `src` into a fresh private directory beside it, or `None` where
/// that cannot be done (not APFS, a directory that refuses creation) and
/// the slot is claimed by the plain create instead.
#[cfg(target_os = "macos")]
fn stage_clone(src: &std::path::Path) -> Option<StagedClone> {
    use std::os::unix::ffi::OsStrExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let parent = src.parent()?;
    let dir = parent.join(format!(
        ".parfast-backup.{}.{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&dir).ok()?;
    let staged = StagedClone {
        file: dir.join("clone"),
        dir,
    };
    let s = std::ffi::CString::new(src.as_os_str().as_bytes()).ok()?;
    let d = std::ffi::CString::new(staged.file.as_os_str().as_bytes()).ok()?;
    // SAFETY: both pointers are NUL-terminated strings that live for
    // the whole call; `clonefile` reads them and nothing else.
    if unsafe { libc::clonefile(s.as_ptr(), d.as_ptr(), 0) } != 0 {
        return None;
    }
    // The clone carries the member's flags: an immutable member's clone
    // could be neither linked into its slot as a deletable backup nor
    // removed (M37). Ours, so cleared here.
    clear_file_flags(&staged.file);
    Some(staged)
}

/// Copy lanes and only their newly selected destinations. Existing numbered
/// backups remain donor candidates. Joining still precedes every target write.
#[derive(Default)]
struct BackupBatch {
    lanes: Vec<std::thread::JoinHandle<()>>,
    created: Vec<std::path::PathBuf>,
    /// The member each of `created` is a copy of, by FileDesc name, in
    /// the same order - what [`untouched_backups`] reads.
    sources: Vec<String>,
    /// `(source, destination, error)` for every copy that did not land.
    /// Shared with the lanes, which is why it is behind a lock rather
    /// than returned by a join: a lane reports its own failure and the
    /// join collects them all.
    failed: BackupFailures,
}

impl BackupBatch {
    /// [`join_backups`] that leaves the batch's PATHS behind: the lanes
    /// are joined and the failures handed back, and `created` / `sources`
    /// still say which `.n` files this run made. What the engine's
    /// `before_write` calls, since the observer answers
    /// `adoption_exclusions` from `created` until the repair returns.
    fn join_in_place(&mut self) -> Vec<BackupFailure> {
        let created = self.created.clone();
        let sources = self.sources.clone();
        let failed = join_backups(std::mem::take(self));
        self.created = created;
        self.sources = sources;
        failed
    }
}

/// Damaged originals this run could not keep, as
/// `(source, destination, error)`.
type BackupFailures = std::sync::Arc<std::sync::Mutex<Vec<BackupFailure>>>;

type BackupFailure = (std::path::PathBuf, std::path::PathBuf, String);

/// Wait for every backup copy handed over. A lane that panicked has
/// nothing to report that the missing `.n` file does not already say.
///
/// THE WAIT IS TIMED, under the same `NZBFAST_REPAIR_TIMING` that prints
/// every other phase, and it reports the bytes as well as the seconds.
/// [`back_up_damaged`] says the copy runs BESIDE the fold and is
/// therefore free; that is true of the corpus it was measured on (21
/// members of 1 GiB, 0.06-0.45 s behind a 0.25-6 s fold) and false of
/// one large member, where the copy is the WHOLE member and the fold of
/// a one-block repair is a fraction of it. On the 8.86 GB single-member
/// set this wait is 3.7 s of a 5.9 s repair on a Core Ultra 9 and ~0 on
/// an M5 Max, because APFS clones and NTFS and ext4 copy - and until
/// this line existed the seconds landed inside the engine's `patch`
/// phase, where they read as a write that writes 4.4 MB.
/// `research/PARFAST-SINGLE-MEMBER-REPAIR-FIXED-COST-2026-09-16.md`.
fn join_backups(backups: BackupBatch) -> Vec<BackupFailure> {
    let timing = std::env::var_os("NZBFAST_REPAIR_TIMING").is_some();
    // Sized BEFORE the join, from the destinations this batch declared,
    // so a copy still in flight is counted at what it will be rather
    // than at how far it has got.
    let (n, bytes) = if timing {
        let n = backups.created.len();
        let b: u64 = backups
            .created
            .iter()
            .filter_map(|p| std::fs::metadata(p).ok().map(|m| m.len()))
            .sum();
        (n, b)
    } else {
        (0, 0)
    };
    let t0 = std::time::Instant::now();
    let lanes = backups.lanes.len();
    for h in backups.lanes {
        let _ = h.join();
    }
    if timing && lanes > 0 {
        let done: u64 = backups
            .created
            .iter()
            .filter_map(|p| std::fs::metadata(p).ok().map(|m| m.len()))
            .sum();
        tracing::info!(
            target: "repair-timing",
            "backup join: waited {:.2?} for {n} damaged-original cop{} on {lanes} lane(s),              {:.1} MB at join, {:.1} MB after",
            t0.elapsed(),
            if n == 1 { "y" } else { "ies" },
            bytes as f64 / 1e6,
            done as f64 / 1e6,
        );
    }
    // After the join, so a lane that was still copying when this was
    // called has had its say. A panicked lane leaves nothing here and
    // nothing at the destination, which `-p` and the `created` list
    // both tolerate.
    std::mem::take(&mut *backups.failed.lock().unwrap_or_else(|p| p.into_inner()))
}

/// Say which damaged originals could not be kept, one line each.
///
/// **THE POINT IS WHERE THIS IS CALLED, not what it prints.** The
/// caller on the engine's `before_write` runs it immediately before the
/// first byte reaches any target, which is the last moment the damaged
/// original is still whole: a user who reads it there can interrupt,
/// fix the directory and run again with the original intact. The same
/// words after the patch describe a loss already taken. That is the
/// whole reason this is not simply reported at the end of the run, and
/// it is why the `before_write` caller pays for a blocking handshake to
/// get the line out before the fold's meter starts writing.
///
/// `sink.err`, so `-q -q` does not swallow it: the ladder is silence
/// about progress, not about failure (see [`Sink::err`]). No row of the
/// conformance matrix reaches this - none induces an I/O failure
/// mid-repair - so it diverges from no captured table. par2cmdline has
/// no line to match here in any case: its rename FAILS the run at exit
/// 6 rather than warning, and repairing anyway is the behaviour this
/// crate keeps. `tools/conformance/README.md` records that divergence.
///
/// WHETHER THE REPAIR ITSELF THEN SUCCEEDS is not this function's to
/// promise, and it depends on which write route the engine took: a
/// rebuild staged through `par2repair`'s temp needs the directory just
/// as the reference's rename does and fails there too, where one
/// patched in place needs nothing from it and completes. Both print
/// this line.
fn report_backup_failures(failed: &[BackupFailure], sink: &mut Sink) {
    for (src, dst, err) in failed {
        let name = |p: &std::path::Path| {
            p.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| p.display().to_string())
        };
        sink.err(&format!(
            "Could not keep a backup of the damaged \"{}\" as \"{}\": {err}. \
             Repairing without one, so the damaged original will not be recoverable.",
            name(src),
            name(dst),
        ));
    }
}

/// The `-v` lines between "Repair is required." and "Repair is
/// possible.".
fn print_plan(survey: &verify::Survey, sink: &mut Sink) {
    verify::print_repairable_detail(survey, sink);
}

/// The `-v` solve trace.
///
/// The reference names its own kernels here (`Construction accel: NEON`,
/// `Inversion method: CLMul (SHA3)`), and parfast's engine selects
/// different ones - the AVX-512 GFNI fold, the NTT, the NEON blake2sp -
/// chosen at run time by a different rule. Printing the reference's
/// strings would be a false statement about which code ran, so these
/// lines carry the structure and not the reference's kernel names, and
/// the three `-v` rows are waived in
/// `tools/conformance/allow/par2.txt` with that reason.
fn print_solve_detail(sink: &mut Sink) {
    if !sink.shows(Level::Verbose) {
        return;
    }
    sink.line(Level::Verbose, "Computing Reed Solomon matrix.");
    sink.line(Level::Verbose, "Constructing: done.");
    sink.line(Level::Verbose, "Solving: done.");
    sink.line(Level::Verbose, "");
}

#[cfg(test)]
mod tests {
    /// A full disk says so in the words SABnzbd's "Repairing failed,
    /// Disk full" verdict matches, on every platform - see
    /// [`super::failure_reason`] for why that is the Windows spelling
    /// and why it is deliberate. Everything else is reported verbatim.
    #[test]
    fn a_full_disk_is_reported_in_the_dialect_and_nothing_else_is() {
        let full = nzbkit::par2repair::RepairError::Io(std::io::Error::from(
            std::io::ErrorKind::StorageFull,
        ));
        assert_eq!(
            super::failure_reason(&full),
            "There is not enough space on the disk."
        );
        let other = nzbkit::par2repair::RepairError::Io(std::io::Error::from(
            std::io::ErrorKind::PermissionDenied,
        ));
        assert_ne!(
            super::failure_reason(&other),
            "There is not enough space on the disk."
        );
        let short = nzbkit::par2repair::RepairError::RecoveryShort { have: 1, need: 9 };
        assert_eq!(super::failure_reason(&short), short.to_string());
    }

    /// Nothing adopted prints nothing: the plan line already told the
    /// whole truth, and a "0 block(s) recovered" line would put a new
    /// sentence under every ordinary repair for no information.
    #[test]
    fn adoption_lines_are_silent_when_nothing_was_adopted() {
        assert!(super::adoption_lines(0, 350, &[]).is_empty());
        assert!(super::adoption_lines(0, 0, &["m01.bin".to_string()]).is_empty());
    }

    /// The near-copy field fixture: 349 of 350 blocks copied from a
    /// sibling member, one solved. The count line carries both numbers,
    /// and the donors are named.
    #[test]
    fn adoption_lines_name_the_count_and_the_donors() {
        let from = vec!["m01.bin".to_string(), "m02.bin".to_string()];
        let lines = super::adoption_lines(349, 1, &from);
        assert_eq!(
            lines,
            vec![
                "349 block(s) recovered from duplicate slices already on disk; 1 rebuilt from recovery data.".to_string(),
                "Duplicate slices found in: m01.bin, m02.bin".to_string(),
            ]
        );
    }

    /// Ten members means nine possible donors; the line names five and
    /// counts the rest rather than printing a paragraph.
    #[test]
    fn adoption_lines_truncate_a_long_donor_list() {
        let from: Vec<String> = (1..=9).map(|k| format!("m{k:02}.bin")).collect();
        let lines = super::adoption_lines(1398, 1, &from);
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[1],
            "Duplicate slices found in: m01.bin, m02.bin, m03.bin, m04.bin, m05.bin and 4 more"
        );
    }

    use super::wrote_bytes;
    use nzbkit::par2repair::{RepairReport, RepairStatus};
    use std::path::PathBuf;

    fn report(patched: &[&str]) -> RepairReport {
        RepairReport {
            blocks_rebuilt: 0,
            blocks_adopted: 0,
            adopted_from: Vec::new(),
            files_patched: patched.iter().map(|s| s.to_string()).collect(),
            files_created: Vec::new(),
            files_renamed: Vec::new(),
            consumed_sources: Vec::new(),
            per_file: Vec::new(),
        }
    }

    fn short(patched: &[&str]) -> RepairStatus {
        RepairStatus::Unrepairable {
            needed: 9,
            have: 1,
            adopted: 0,
            partial: report(patched),
        }
    }

    /// `NoDamage` wrote nothing, so it claims nothing: the line the
    /// sweep caught sitting above "Repair Failed.".
    #[test]
    fn no_damage_claims_no_write() {
        let damaged = vec![("a.bin".to_string(), 10u64)];
        let status = Ok(RepairStatus::NoDamage);
        assert_eq!(
            wrote_bytes(&damaged, super::published_of(&status), &[]),
            None
        );
        // ...and a whole-set repair still claims every damaged member.
        let status = Ok(RepairStatus::Repaired(report(&["a.bin"])));
        assert_eq!(
            wrote_bytes(&damaged, super::published_of(&status), &[]),
            Some(10)
        );
    }

    /// A22: which of this run's backups go once the engine has answered.
    /// Every one on `NoDamage`; on a shortfall, those of members it did
    /// not publish; on a completed repair or any error, none.
    #[test]
    fn only_the_backups_of_untouched_members_are_discarded() {
        let created = vec![PathBuf::from("a.bin.1"), PathBuf::from("b.bin.1")];
        let of = vec!["a.bin".to_string(), "b.bin".to_string()];
        let gone = |s: Result<RepairStatus, nzbkit::par2repair::RepairError>| {
            super::untouched_backups(&s, &created, &of)
        };
        assert_eq!(gone(Ok(RepairStatus::NoDamage)), created);
        assert_eq!(gone(Ok(short(&[]))), created);
        assert_eq!(gone(Ok(short(&["b.bin"]))), vec![PathBuf::from("a.bin.1")]);
        assert!(gone(Ok(RepairStatus::Repaired(report(&[])))).is_empty());
        assert!(
            gone(Err(nzbkit::par2repair::RepairError::Io(
                std::io::Error::from(std::io::ErrorKind::PermissionDenied)
            )))
            .is_empty()
        );
    }

    /// The observer's `before_write` joins the copies but must keep the
    /// paths: `adoption_exclusions` reads `created` for the whole repair,
    /// including the engine's fold retry after `before_write`.
    #[test]
    fn joining_the_backups_in_place_keeps_their_paths() {
        let failed: super::BackupFailures = Default::default();
        let lane_failed = std::sync::Arc::clone(&failed);
        let lane = std::thread::spawn(move || {
            lane_failed.lock().unwrap().push((
                PathBuf::from("b.bin"),
                PathBuf::from("b.bin.1"),
                "denied".to_string(),
            ));
        });
        let mut batch = super::BackupBatch {
            lanes: vec![lane],
            created: vec![PathBuf::from("a.bin.1"), PathBuf::from("b.bin.1")],
            sources: vec!["a.bin".to_string(), "b.bin".to_string()],
            failed,
        };
        let first = batch.join_in_place();
        assert_eq!(first.len(), 1, "the lane's failure comes back once");
        assert!(batch.lanes.is_empty());
        assert_eq!(
            batch.created,
            [PathBuf::from("a.bin.1"), PathBuf::from("b.bin.1")]
        );
        assert_eq!(batch.sources, ["a.bin", "b.bin"]);
        // The leftover join after the scope finds nothing more to report.
        assert!(super::join_backups(batch).is_empty());
    }

    /// Sweep 20 Nov 2026 `par2-4`: a set over `File.bin` and `file.bin`
    /// on a case-insensitive volume. The engine rebuilt `file.bin` at
    /// `file.bin.dup-...` and reports it patched BY NAME; the file at its
    /// name is still `File.bin`'s bytes. `finish` must re-verify it at its
    /// name, fail the run, say where the rebuild went, and never purge -
    /// it printed found / "Repair complete." / exit 0 and let `-p` delete
    /// the recovery set.
    #[test]
    fn a_member_the_engine_diverted_to_dup_is_not_proved_by_name() {
        let dir = std::env::temp_dir().join(format!("parfast-case-dup.{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = std::fs::canonicalize(&dir).unwrap();
        std::fs::write(dir.join("File.bin"), b"AAAA").unwrap();
        let f = |name: &str| nzbkit::par2::Par2File {
            file_id: [1; 16],
            name: name.to_string(),
            length: 4,
            md5: [0; 16],
            md5_16k: [0; 16],
            blocks: Vec::new(),
        };
        let index = dir.join("set.par2");
        std::fs::write(&index, b"index").unwrap();
        let loaded = crate::verify::Loaded {
            set: nzbkit::par2::Par2Set {
                recovery_set_id: [7; 16],
                block_size: 4,
                files: vec![f("File.bin"), f("file.bin")],
                undescribed: Vec::new(),
                nonrecovery: Vec::new(),
                recovery_blocks_seen: 1,
                comment: None,
            },
            dir: dir.clone(),
            data_dir: dir.clone(),
            par_files: vec![index.clone()],
            deferred: Vec::new(),
            recovery_validated: Some(1),
        };
        let survey = crate::verify::Survey {
            targets: vec![
                ("File.bin".to_string(), crate::verify::Target::Found),
                ("file.bin".to_string(), crate::verify::Target::Missing),
            ],
            total_blocks: 2,
            available_blocks: 1,
            recovery_blocks: 1,
        };
        let dup = dir.join("file.bin.dup-010101010101");
        let mut rep = report(&["file.bin"]);
        rep.per_file = vec![nzbkit::par2repair::FileRepair {
            name: "file.bin".to_string(),
            blocks_rebuilt: 1,
            blocks_adopted: 0,
            path: dup.clone(),
        }];
        let opts = crate::cli::Options {
            purge: true,
            ..Default::default()
        };
        let mut sink = crate::out::Sink::buffered();
        let code = super::finish(
            &loaded,
            &opts,
            &survey,
            Ok(RepairStatus::Repaired(rep)),
            &[],
            &[],
            false,
            &mut sink,
        );
        let (out, err) = sink.take();
        let purged = !index.exists();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(code, crate::EXIT_REPAIR_FAILED, "{out}{err}");
        assert!(!out.contains("Repair complete."), "{out}{err}");
        assert!(!purged, "the recovery set was purged:\n{out}{err}");
        assert!(err.contains(&dup.display().to_string()), "{out}{err}");
    }

    /// Item 23 of the 30 Nov 2026 sweep, the residue `par2-4` left: two
    /// members declaring the SAME name, not two spellings of one. The
    /// file at that name is the first member's bytes, so the second can
    /// only be wrong there - but the re-verify looked members up by
    /// name, checked the first descriptor twice, printed found twice,
    /// "Repair complete." and exit 0, and `-p` purged the recovery set.
    #[test]
    fn two_members_sharing_one_name_are_re_verified_each_against_its_own() {
        use nzbkit::md5fast::{Digest, Md5};
        let dir = std::env::temp_dir().join(format!("parfast-same-name.{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = std::fs::canonicalize(&dir).unwrap();
        std::fs::write(dir.join("a.bin"), b"AAAA").unwrap();
        let f = |id: u8, body: &[u8]| nzbkit::par2::Par2File {
            file_id: [id; 16],
            name: "a.bin".to_string(),
            length: 4,
            md5: Md5::digest(body).into(),
            md5_16k: Md5::digest(body).into(),
            blocks: Vec::new(),
        };
        let index = dir.join("set.par2");
        std::fs::write(&index, b"index").unwrap();
        let loaded = crate::verify::Loaded {
            set: nzbkit::par2::Par2Set {
                recovery_set_id: [7; 16],
                block_size: 4,
                files: vec![f(1, b"AAAA"), f(2, b"BBBB")],
                undescribed: Vec::new(),
                nonrecovery: Vec::new(),
                recovery_blocks_seen: 2,
                comment: None,
            },
            dir: dir.clone(),
            data_dir: dir.clone(),
            par_files: vec![index.clone()],
            deferred: Vec::new(),
            recovery_validated: Some(2),
        };
        let damaged = || crate::verify::Target::Damaged { have: 0, total: 1 };
        let survey = crate::verify::Survey {
            targets: vec![
                ("a.bin".to_string(), damaged()),
                ("a.bin".to_string(), damaged()),
            ],
            total_blocks: 2,
            available_blocks: 0,
            recovery_blocks: 2,
        };
        let opts = crate::cli::Options {
            purge: true,
            ..Default::default()
        };
        let mut sink = crate::out::Sink::buffered();
        let code = super::finish(
            &loaded,
            &opts,
            &survey,
            Ok(RepairStatus::Repaired(report(&["a.bin", "a.bin"]))),
            &[],
            &[],
            false,
            &mut sink,
        );
        let (out, err) = sink.take();
        let purged = !index.exists();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(code, crate::EXIT_REPAIR_FAILED, "{out}{err}");
        assert!(!out.contains("Repair complete."), "{out}{err}");
        assert!(!purged, "the recovery set was purged:\n{out}{err}");
    }

    /// A1 on the RE-SURVEYING route: the load's set declares a member
    /// nothing describes, so the survey has nothing to call damaged. The
    /// route must stop on the repair's sentence and exit 6 (the
    /// reference's code, M34), never reach "All files are correct" (and a
    /// `-p` purge) or the engine.
    #[test]
    fn the_resurveying_route_refuses_an_undescribed_member_with_exit_6() {
        let dir = std::env::temp_dir().join(format!("parfast-resurvey-a1.{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let loaded = crate::verify::Loaded {
            set: nzbkit::par2::Par2Set {
                recovery_set_id: [7; 16],
                block_size: 4096,
                files: Vec::new(),
                undescribed: vec![(0, [9; 16])],
                nonrecovery: Vec::new(),
                recovery_blocks_seen: 4,
                comment: None,
            },
            dir: dir.clone(),
            data_dir: dir.clone(),
            par_files: Vec::new(),
            deferred: Vec::new(),
            recovery_validated: Some(4),
        };
        let opts = crate::cli::Options {
            purge: true,
            ..Default::default()
        };
        let mut sink = crate::out::Sink::buffered();
        let code = super::run_resurveying(&loaded, &opts, &(), &mut sink);
        let (out, err) = sink.take();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(code, crate::EXIT_FILE_IO_ERROR, "{out}{err}");
        assert!(
            err.contains("No details available for recoverable file number 1."),
            "{out}{err}"
        );
        assert!(!out.contains("All files are correct"), "{out}{err}");
        assert!(!out.contains("Purge par files."), "{out}{err}");
    }

    /// M37: staging the backup of an IMMUTABLE member leaves no
    /// `.parfast-backup.*` directory behind and no immutable copy. macOS
    /// only, which is the only platform that stages through a clone.
    #[cfg(target_os = "macos")]
    #[test]
    fn staging_an_immutable_members_clone_leaves_nothing_behind() {
        use std::os::unix::ffi::OsStrExt;
        let dir = std::env::temp_dir().join(format!("parfast-m37-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("locked.bin");
        std::fs::write(&src, b"locked member").unwrap();
        let c = std::ffi::CString::new(src.as_os_str().as_bytes()).unwrap();
        // SAFETY: NUL-terminated, live for the call. UF_IMMUTABLE = 0x2.
        assert_eq!(unsafe { libc::chflags(c.as_ptr(), 0x2) }, 0);
        let staged = super::stage_clone(&src);
        if let Some(st) = &staged {
            let meta = std::fs::symlink_metadata(&st.file).unwrap();
            use std::os::macos::fs::MetadataExt;
            assert_eq!(meta.st_flags() & 0x2, 0, "the staged clone is immutable");
        }
        drop(staged);
        let left: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        super::clear_file_flags(&src);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(left, ["locked.bin"], "staging left {left:?}");
    }

    /// M35 (`B-F13`): a backup copy that fails leaves no `.n` behind. The
    /// failure here is a source that cannot be opened after the slot was
    /// claimed, which is the same arm a mid-copy ENOSPC takes.
    #[test]
    fn a_failed_backup_copy_leaves_no_partial_file() {
        let dir = std::env::temp_dir().join(format!("parfast-m35-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dst = dir.join("gone.bin.1");
        let _ = std::fs::remove_file(&dst);
        let Ok(Some(Some(mut out))) = super::claim_slot(None, &dst) else {
            panic!("the slot claims");
        };
        let r = super::fill_backup(&dir.join("gone.bin"), &dst, &mut out);
        assert!(r.is_err());
        assert!(!dst.exists(), "a failed copy left {dst:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A11: one directory under two spellings is one directory, and two
    /// directories are still two.
    #[test]
    fn same_dir_resolves_spellings_and_keeps_distinct_dirs_apart() {
        let base = std::env::temp_dir().join(format!("parfast-same-dir.{}", std::process::id()));
        let other = base.join("other");
        std::fs::create_dir_all(&other).unwrap();
        let canon = std::fs::canonicalize(&base).unwrap();
        assert!(super::same_dir(&base, &canon));
        assert!(super::same_dir(&base, &other.join("..")));
        assert!(!super::same_dir(&base, &other));
        // Unresolvable on either side keeps the old byte compare.
        assert!(!super::same_dir(&base.join("absent"), &base));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The full-rebuild shortfall this function exists for: every member
    /// missing, the engine short of recovery blocks, nothing published.
    /// The line must not be printed at all - "Wrote 2147483648 bytes to
    /// disk" over an empty directory reads as a repair that wrote the
    /// WRONG bytes, and was reported as one.
    #[test]
    fn a_shortfall_that_published_nothing_claims_no_write() {
        let damaged = vec![("d.bin".to_string(), 2_147_483_648u64)];
        assert_eq!(wrote_bytes(&damaged, Some(&[]), &[]), None);
    }

    /// A shortfall that DID publish a member counts that member, and
    /// only that member - the courtesy publish is real bytes on disk.
    #[test]
    fn a_shortfall_counts_only_what_it_published() {
        let damaged = vec![("a.bin".to_string(), 10u64), ("b.bin".to_string(), 32u64)];
        let published = ["b.bin".to_string()];
        assert_eq!(wrote_bytes(&damaged, Some(&published), &[]), Some(32));
    }

    /// A whole-set repair keeps the reference's reading: every damaged
    /// member's declared length, whatever the engine physically wrote.
    #[test]
    fn a_completed_repair_counts_every_damaged_member() {
        let damaged = vec![("a.bin".to_string(), 10u64), ("b.bin".to_string(), 32u64)];
        assert_eq!(wrote_bytes(&damaged, None, &[]), Some(42));
        // ...including the degenerate "nothing was damaged" case, which
        // is a zero the caller still prints.
        assert_eq!(wrote_bytes(&[], None, &[]), Some(0));
    }

    /// A member landed by RENAMING its hash-named twin wrote none of
    /// its bytes, and the line must say so - this is the ordinary
    /// obfuscated post, where the reference does a directory operation
    /// per file and writes nothing at all.
    #[test]
    fn a_renamed_member_is_not_counted_as_written() {
        let damaged = vec![("a.bin".to_string(), 10u64), ("b.bin".to_string(), 32u64)];
        let renamed = ["a.bin".to_string()];
        assert_eq!(wrote_bytes(&damaged, None, &renamed), Some(32));
        // Every member a rename is the whole obfuscated post, and the
        // reference prints NO line for it - it never enters the write
        // its "Wrote" comes from.
        let all = ["a.bin".to_string(), "b.bin".to_string()];
        assert_eq!(wrote_bytes(&damaged, None, &all), None);
    }
}
