//! One PAR2 repair attempt over a directory: the driver and its stages,
//! in the order they run. Split from `par2repair.rs` for the size gate.
//!
//! No destination is created or opened before [`open_patch_jobs`]: the
//! driver's last `gate()` and the observer's `before_write` sit between
//! the solve and the patch.

use super::*;

pub(super) fn repair_dir_set_inner(
    cat: &mut PacketCatalog,
    want: Option<[u8; 16]>,
    ctx: &DirContext,
    fresh: bool,
    path: SyndromePath,
    probe: &mut NttProbe,
    mut observe: Option<&mut (dyn SurveyObserver + '_)>,
    att: &census::Attempt,
) -> Result<RepairStatus, RepairError> {
    let dir = cat.dir().to_path_buf();
    let dir = dir.as_path();
    // Progress out, cancel in, pause parked - asked ONCE, here, so a
    // hook site downstream is a cheap branch on an owned value and not a
    // virtual call through an observer another thread cannot borrow.
    // An inert control is what every caller that passes no observer
    // gets, and every site below short-circuits on it. See
    // `par2repair::control`.
    let control = observe.as_deref().map(|o| o.control()).unwrap_or_default();
    let timing = std::env::var_os("NZBFAST_REPAIR_TIMING").is_some();
    let t0 = std::time::Instant::now();
    // Plan preparation is not a phase of its own - it happens inside
    // `Reconstructor::new_with_path`, mid-way through what `mark` calls
    // "feed+fold+solve" - so it is BRACKETED rather than marked, and the
    // denominator it reports is the whole of this function. Measured
    // 8 Sep 2026 over 65 repairs: 0.11-0.76% of a repair on the shapes
    // real sets have, which is why the plan's own arithmetic is not
    // worth optimising (`forney::PrepSpan`).
    let _prep = forney::PrepSpan::start("repair");
    let mut mark = {
        let mut last = t0;
        move |label: &str| {
            if timing {
                let now = std::time::Instant::now();
                info!(
                    target: "repair-timing",
                    "{label}: +{:.2?} (total {:.2?})",
                    now - last,
                    now - t0
                );
                last = now;
            }
        }
    };
    let (mut replay, fed) = scan_criticals(cat, want, ctx, fresh, &mut mark)?;
    let (block_size, file_ids) = replay.main.take().ok_or(RepairError::NoMainPacket)?;
    let bs = block_size as usize;
    // Whether two destination paths that differ only in case name ONE file is
    // a property of this volume, so probe it rather than guessing from the
    // build target (see `disk::case_insensitive_dir`).
    let fold = crate::disk::case_insensitive_dir(dir);

    let (mut targets, n_inputs, sniffed) =
        build_targets(cat, &mut replay, ctx, dir, block_size, file_ids, fold)?;

    let verified = verify_and_settle(
        cat,
        want,
        ctx,
        fold,
        &mut replay,
        fed,
        &mut targets,
        bs,
        n_inputs,
        &control,
        att,
        &mut observe,
        &mut mark,
    )?;
    let (settled, mut retained, rec_locs) = match verified {
        Verified::Restart(resolved) => {
            return repair_dir_set_inner(cat, want, &resolved, true, path, probe, observe, att);
        }
        Verified::Settled {
            ctx,
            retained,
            rec_locs,
        } => (ctx, retained, rec_locs),
    };
    let ctx: &DirContext = settled.as_ref().unwrap_or(ctx);

    let surveyed = survey_and_gate(
        &targets,
        retained.as_ref(),
        &rec_locs,
        bs,
        &control,
        att,
        &mut observe,
    )?;
    let Some((mut missing, mut needs_resize)) = surveyed else {
        return Ok(RepairStatus::NoDamage);
    };

    let mut by_exp = select_recovery_rows(&rec_locs, bs);
    let clean = arbitrate_unfinished_md5(
        &mut targets,
        &mut missing,
        &mut needs_resize,
        by_exp.len(),
        att,
    )?;
    if clean {
        return Ok(RepairStatus::NoDamage);
    }

    let AdoptedState {
        cands,
        donor_from,
        donor_cands,
        adopted,
        whole_claims,
        missing,
        pinned,
        donor_vols,
    } = harvest_adoptions_and_donors(
        dir,
        ctx,
        &targets,
        missing,
        &sniffed,
        &mut by_exp,
        replay.set_id,
        bs,
        &mut observe,
        &mut mark,
    )?;
    let mut cand_reader = adopt::CandReader {
        cands: &cands,
        open: pinned,
    };
    let needed = missing.len();
    let pool = SlicePool {
        cat,
        donor: &donor_vols,
    };
    let FirstSlab {
        reselected,
        shortfall,
        solve,
        recovery,
    } = load_first_recovery_slab(
        &pool,
        &mut by_exp,
        probe,
        &missing,
        n_inputs,
        bs,
        fresh,
        &control,
        &mut mark,
    )?;

    // --- syndrome pass: stream every present slice once ---
    let rebuilt = solve_slabs(
        dir,
        &targets,
        &missing,
        n_inputs,
        bs,
        solve,
        shortfall,
        recovery,
        &pool,
        &mut by_exp,
        fresh,
        reselected,
        &mut retained,
        &adopted,
        &cands,
        &mut cand_reader,
        path,
        probe,
        &control,
        att,
        &mut mark,
    )?;

    // --- patch ---
    // Every write to a target is below this line; the observer's
    // `before_write` contract (see [`SurveyObserver`]) is that nothing
    // above it touched one. Adoption and the feed only read.
    //
    // THE LAST PAUSE POINT, and the cancel that matters most. A cancel
    // raised during the fold or the solve unwinds here, before
    // `before_write` and before any destination is opened, so the
    // directory is exactly as the survey found it - and a solve that
    // was abandoned mid-fold produced blocks that are NOT a repair,
    // which is why this check may never be moved below the patch.
    control.gate()?;
    if let Some(observe) = observe.as_mut() {
        observe.before_write();
    }
    let PatchPlan {
        mut report,
        donors,
        rebuilt_of,
        rebuilt_set,
        whole,
        mut damaged,
        used_sources,
    } = plan_patch(
        dir,
        ctx,
        fold,
        &targets,
        bs,
        &cands,
        &donor_cands,
        donor_from,
        &adopted,
        &whole_claims,
        &missing,
        &rebuilt,
        needs_resize,
        shortfall,
    );
    let (jobs, mut renames) = open_patch_jobs(
        dir,
        fold,
        &targets,
        &damaged,
        &whole,
        &used_sources,
        shortfall,
    )?;
    let cand_reader = std::sync::Mutex::new(cand_reader);
    let unpublished = write_and_verify_patches(
        jobs,
        &mut renames,
        &targets,
        bs,
        &rebuilt,
        &rebuilt_of,
        &adopted,
        &cand_reader,
        shortfall,
        &control,
        &mut mark,
    )?;
    // --- which donors are provably spent ---
    // The proofs, the arms and the §293 rule are `adopt::spent_donors`.
    report.consumed_sources = adopt::spent_donors(
        dir,
        fold,
        &cands,
        &targets,
        &adopted,
        &rebuilt_set,
        bs,
        &ctx.declared,
        donors,
        &whole.cands,
        shortfall.is_some(),
    );
    // Every adopted read and every verify is done - land the rebuilds.
    // The whole-file matches land through the SAME loop: a donor that IS
    // the target is a staged file that needed no writing. Added HERE,
    // past every `cleanup` call site - `cleanup` REMOVES what is in this
    // list, and a donor is not this repair's to delete.
    // CLOSE THE DONOR HANDLES BEFORE ANY RENAME - `CandReader::open`
    // carries the argument and the Windows share mode it removes a
    // dependency on. Every adopted read and every verify is done by
    // here, so the cache has no readers left.
    cand_reader.lock_ok().close_all();
    land_rebuilds(
        renames,
        whole,
        &unpublished,
        &mut damaged,
        &targets,
        shortfall,
        &mut report,
    )?;
    Ok(status::finish(shortfall, needed, adopted.len(), report))
}

/// Bring the catalog up to date and replay packets until the set's
/// critical ones are in. Returns the replay and how many files it was fed.
fn scan_criticals(
    cat: &mut PacketCatalog,
    want: Option<[u8; 16]>,
    ctx: &DirContext,
    fresh: bool,
    mark: &mut impl FnMut(&str),
) -> Result<(SetReplay, usize), RepairError> {
    if !fresh {
        // Reused catalog: recheck every file's identity/size/mtime and
        // selectively rescan whatever moved before trusting a byte of it
        // (the previous set's repair may have patched, recreated, or
        // disambiguated files in this directory).
        cat.refresh()?;
    }
    if cat.is_empty() {
        return Err(RepairError::NoMainPacket);
    }

    // --- incremental packet scan (one file's bytes in memory at a time) ---
    // Critical packets (Main + every FileDesc + IFSC) are duplicated in
    // every volume, so they normally all come out of the FIRST (index)
    // file. On a lazily-built catalog the loop stops reading files as
    // soon as the critical set is complete; the remaining files - the
    // recovery volumes, i.e. almost all the bytes - carry only RecvSlic
    // locations we still need, and that scan runs in the background
    // UNDER the target-verify pass below (disjoint files: .par2 volumes
    // here, data files there). A prebuilt catalog replays the same walk
    // from memory and reads nothing.
    let mut replay = SetReplay::for_door(cat, want, ctx.cli.as_ref().map(|c| c.named.as_deref()))?;
    let mut fed = replay.feed_files(cat, 0, SetReplay::criticals_complete);
    while !replay.criticals_complete() && cat.scan_next()? {
        fed = replay.feed_files(cat, fed, SetReplay::criticals_complete);
    }
    mark("packet scan (critical)");
    Ok((replay, fed))
}

/// Lay the set's files onto the global slice index space. Returns the
/// targets, the input slice count, and the sniffed packet files that are
/// not themselves targets.
fn build_targets(
    cat: &PacketCatalog,
    replay: &mut SetReplay,
    ctx: &DirContext,
    dir: &Path,
    block_size: u64,
    file_ids: Vec<[u8; 16]>,
    fold: bool,
) -> Result<(Vec<Target>, usize, HashSet<PathBuf>), RepairError> {
    let bs = block_size as usize;
    // --- lay the recovery-set files onto the global slice index space ---
    let mut targets: Vec<Target> = Vec::with_capacity(file_ids.len());
    let mut next_slice = 0usize;
    let mut unis = names::unicode_names(cat, replay.set_id, ctx.names);
    for (fno, fid) in file_ids.iter().enumerate() {
        let Some(d) = replay.descs.remove(fid) else {
            // Without the FileDesc we know neither name nor length, and
            // the global constant assignment shifts - unrecoverable here.
            //
            // THE SENTENCE IS THE REFERENCE'S, ORDINAL INCLUDED, and it
            // leads because a caller PARSES it. par2cmdline prints "No
            // details available for recoverable file number N." /
            // "Recovery will not be possible." for this exact condition
            // (par2repairer.cpp, captured from v1.3.0 on 17 Sep 2026),
            // SABnzbd fails the job with that line as the reason it
            // shows the user, and a message that led with our own words
            // reached no branch of it.
            //
            // THE NUMBER IS OURS AND IS DELIBERATELY NOT THE
            // REFERENCE'S. par2cmdline's is `filenumber+1` off a counter
            // it declares at the top of `VerifySourceFiles` and never
            // increments in that loop, so the reference prints "number
            // 1" for every such file however deep in the set it sits -
            // verified against v1.3.0 on 17 Sep 2026, which called the
            // THIRD member number 1. Ours is this walk's real position
            // in the Main packet's recoverable-id list. Do not "fix" it
            // to agree with the reference: the parsed part of the line
            // is the sentence, the ordinal is for a human, and a
            // constant 1 tells that human nothing. The id stays after
            // the sentence, because it is the half an engine caller
            // debugs from.
            return Err(RepairError::Malformed(format!(
                "No details available for recoverable file number {}. Recovery will not be \
                 possible. FileDesc missing for file id {fid:02x?}",
                fno + 1
            )));
        };
        // d.length is attacker-controlled; a huge value makes n_slices
        // enormous. Reject per-file before it can (a) wrap the running
        // sum in `next_slice += n_slices` (release builds have no overflow
        // checks), slipping past the aggregate guard below, or (b) drive a
        // multi-exabyte `vec![false; n_slices]` in verify_target.
        let n_slices_u64 = d.length.div_ceil(block_size);
        if n_slices_u64 > MAX_INPUT_SLICES as u64 {
            return Err(RepairError::Malformed(format!(
                "{}: {n_slices_u64} slices exceeds the PAR2 limit of {MAX_INPUT_SLICES}",
                d.name
            )));
        }
        let n_slices = n_slices_u64 as usize;
        // A disagreeing IFSC packet is FITTED to the declared grid, not
        // fatal and not discarded - `par2.rs::fit_ifsc` is the same
        // reconciliation for the same reason, and this is its second
        // reader, so the two move together or a set parses one way here
        // and another there. Failing the call instead abandoned every
        // other file in the set (19 repairable files lost to one
        // malformed packet) when the recovery blocks to fix them were
        // sitting right there.
        let blocks = replay
            .ifscs
            .remove(fid)
            .map(|b| par2::fit_ifsc(b, d.length, bs as u64))
            .unwrap_or_default();
        // Wire-supplied names never touch the filesystem raw: the door's
        // policy decides the path (`disk::member_path`; tree-preserving,
        // so a VIDEO_TS tree stays a tree) and, on the CLI's, the spelling.
        let name = unis.remove(fid).unwrap_or(d.name);
        let path = crate::disk::member_path(dir, &name, ctx.names);
        targets.push(Target {
            file: Par2File {
                file_id: *fid,
                name,
                length: d.length,
                md5: d.md5,
                md5_16k: d.md5_16k,
                blocks,
            },
            path,
            first_slice: next_slice,
            n_slices,
            present: Vec::new(),
            intact: false,
            exists: false,
            resume: None,
            md5_unfinished: false,
        });
        next_slice = next_slice.saturating_add(n_slices);
    }
    let n_inputs = next_slice;
    if n_inputs > MAX_INPUT_SLICES {
        return Err(RepairError::Malformed(format!(
            "{n_inputs} input slices exceeds the PAR2 limit of {MAX_INPUT_SLICES}"
        )));
    }

    // Two distinct FileDescs can sanitize to the SAME path, and sharing a
    // destination is silent data loss. Hoisted whole to
    // `par2repair/dupclaim.rs` (M4-99/M4-80, 31 Aug 2026), which is also
    // where the report that a declared name could not be honoured lives -
    // this file had eight lines free at the time.
    dupclaim::disambiguate_colliding_targets(&mut targets, &ctx.contested, fold, dir, ctx.names);

    // A sniffed packet file that is also a recovery-set target is data
    // first - keep it eligible for the adoption scan. Compared through
    // `path_identity_key` like every other destination compare in this file:
    // on a case-insensitive volume `Movie.R00` and `movie.r00` name one
    // object, and an exact compare left the file in `exclude`, so the
    // adoption scan never looked at the one file holding the missing blocks
    // and the set reported Unrepairable when it was repairable.
    let mut sniffed = cat.sniffed_paths();
    sniffed.retain(|p| {
        !targets
            .iter()
            .any(|t| path_identity_key(fold, &t.path) == path_identity_key(fold, p))
    });
    Ok((targets, n_inputs, sniffed))
}

/// What the verify pass leaves the driver to do.
enum Verified {
    /// The provisional pass found contested names and was thrown away:
    /// run the attempt again under this settled context.
    Restart(DirContext),
    Settled {
        /// The settled context, when this pass was a provisional one.
        ctx: Option<DirContext>,
        retained: Option<retain::RetainedCorpus>,
        rec_locs: Vec<RecLoc>,
    },
}

#[expect(clippy::too_many_arguments)]
fn verify_and_settle(
    cat: &mut PacketCatalog,
    want: Option<[u8; 16]>,
    ctx: &DirContext,
    fold: bool,
    replay: &mut SetReplay,
    fed: usize,
    targets: &mut [Target],
    bs: usize,
    n_inputs: usize,
    control: &control::RepairControl,
    att: &census::Attempt,
    observe: &mut Option<&mut (dyn SurveyObserver + '_)>,
    mark: &mut impl FnMut(&str),
) -> Result<Verified, RepairError> {
    // --- verify every target from disk, overlapped with the recovery-
    //     volume scan (they touch disjoint files: data files here, .par2
    //     volumes there). A prebuilt catalog has no tail left to scan,
    //     so verify runs alone and the replay just finishes from memory.
    // The verify pass keeps the blocks it proves (up to the retention
    // budget) so the syndrome pass below folds them from memory rather
    // than reading the set a second time - see `retain`.
    // Recorded BEFORE the pass it pays for, so an attempt that is
    // interrupted - or that returns clean and logs nothing at all - is
    // still visible as a corpus somebody bought.
    let retained = att.admit(n_inputs, bs);
    // The hashing loop's own phase. Its `total` is the declared length
    // of every member, which is what the pass reads when nothing is
    // missing; a member that is absent or short costs less and the bar
    // simply arrives early. A cancel raised here unwinds before a byte
    // is written, exactly as an `AfterSurvey::Stop` would.
    control.begin(
        control::RepairPhase::Verify,
        targets.iter().map(|t| t.file.length).sum(),
    );
    if cat.complete() {
        verify_all_targets(targets, bs, retained.as_ref(), control)?;
    } else {
        let mut verify_res: Result<(), RepairError> = Ok(());
        let mut bg_res: Result<(), RepairError> = Ok(());
        std::thread::scope(|s| {
            let h = s.spawn(|| cat.scan_rest());
            verify_res = verify_all_targets(targets, bs, retained.as_ref(), control);
            bg_res = h.join().expect("volume scan worker panicked");
        });
        verify_res?;
        bg_res?;
    }
    control.finish(control::RepairPhase::Verify);
    // The surveying door's PROVISIONAL pass settles here (see
    // `DirContext::settle_names_after_scan`): the catalog is complete,
    // so the name sets can be derived. Only the set the CLI NAMED may
    // contest (M02: a neighbour set's claim diverted the repair to
    // `.dup-`), so `contested` comes back empty and the restart below,
    // which throws this pass away (retained corpus included) and reruns
    // it settled before the observer saw anything, cannot fire from the
    // one door that sets this. `fresh` stays true: nothing was written.
    let settled: Option<DirContext> = if ctx.settle_names_after_scan {
        debug_assert!(cat.complete(), "the scan above completes the catalog");
        let only = ctx.cli.as_ref().and(want).map(|w| HashSet::from([w]));
        let (declared, contested) = cat.declared_and_contested(fold, only.as_ref());
        let resolved = DirContext {
            contested,
            declared,
            settle_names_after_scan: false,
            ..ctx.clone()
        };
        if !resolved.contested.is_empty() {
            att.provisional_discarded(resolved.contested.len());
            drop(retained);
            mark("provisional verify discarded (contested names)");
            return Ok(Verified::Restart(resolved));
        }
        Some(resolved)
    } else {
        None
    };
    replay.feed_files(cat, fed, |_| false);
    let rec_locs = std::mem::take(&mut replay.rec_locs);
    mark("verify targets + volume scan");
    att.verify_done();
    // What the scan validated, for a caller that prints it (see
    // `SurveyObserver::packets_scanned`). Built only when somebody is
    // listening: it is a copy of every packet identity in the set.
    if let Some(observe) = observe.as_mut() {
        observe.packets_scanned(&cat.scan_report());
    }
    Ok(Verified::Settled {
        ctx: settled,
        retained,
        rec_locs,
    })
}

/// The forecast, the long-repair veto and the observer's survey, then the
/// first pause point. Returns the missing slices and the targets that are
/// not intact, or `None` when the attempt ends here as `NoDamage` (an
/// observer's stop included).
fn survey_and_gate(
    targets: &[Target],
    retained: Option<&retain::RetainedCorpus>,
    rec_locs: &[RecLoc],
    bs: usize,
    control: &control::RepairControl,
    att: &census::Attempt,
    observe: &mut Option<&mut (dyn SurveyObserver + '_)>,
) -> Result<Option<(Vec<usize>, Vec<usize>)>, RepairError> {
    // The verify pass is done and NOTHING has been written yet, so this
    // is the one point where an observer can both see the whole set and
    // still refuse the repair. Names are the FileDesc's own, in Main
    // packet order; a caller that prints in its own order matches on
    // them (see [`repair_dir_set_surveyed`]).
    // THE FORECAST, and it is announced to EVERY caller rather than only
    // to the ones that survey.
    //
    // "Repairing" on its own is not information: the same word covers a
    // second and half an hour, and a user watching a long one cannot tell
    // it from a wedged one. This is the last moment before a byte is
    // written and the first at which the answer is known, so it is said
    // here - on the `repair` target, which the daemon's log viewer
    // already shows and every caller already reads - instead of through
    // the observer alone. Twelve call sites reach this function and only
    // parfast passes an observer; a fact this cheap should not be
    // available to one of them.
    //
    // The observer still gets it structurally below, because a caller
    // that wants to ACT on it (defer the job, ask first) needs the fields
    // and not a log line.
    let missing_now: usize = targets
        .iter()
        .map(|t| t.present.iter().filter(|&&ok| !ok).count())
        .sum();
    let forecast = (missing_now > 0).then(|| survey::forecast(rec_locs, missing_now, bs));
    if let Some(f) = forecast.as_ref() {
        if f.is_long() {
            // THE LAST CLAUSE IS CONDITIONAL, and it was not until
            // 12 Sep 2026. It used to end flatly "and nothing reports
            // progress while it runs", which was true of every caller
            // there was: there was no counter and no token anywhere
            // past the survey handshake. Since `par2repair::control`
            // there is, so the sentence is now about THIS caller - a
            // caller that passed a `RepairControl` is told a phase and
            // a fraction from inside the fold for the whole of that
            // half hour, and telling it otherwise would be the more
            // alarming of the two lies. An uncontrolled caller still
            // hears exactly what it heard before. The clause is
            // KEPT rather than deleted because the thing it warns
            // about is still real for the twelve call sites that pass
            // nothing (CLAUDE.md's comment-gate rule).
            warn!(
                target: "repair",
                "large repair ahead: {} block(s) to rebuild ({} MB), and the recovery set \
                 is itself damaged so there is no fast solve for it - expect roughly {} \
                 minute(s){}",
                f.missing_blocks,
                (f.missing_blocks as u64).saturating_mul(f.block_size as u64) / (1 << 20),
                f.est_secs.unwrap_or(0).div_ceil(60),
                if control.is_active() {
                    ", and it reports its progress as it goes"
                } else {
                    ", and nothing reports progress while it runs"
                }
            );
        } else {
            info!(
                target: "repair",
                "repair ahead: {} block(s) to rebuild, {} solve",
                f.missing_blocks,
                match f.solve {
                    survey::SolveKind::Structured => "structured",
                    survey::SolveKind::Unstructured => "unstructured",
                    survey::SolveKind::Short => "no (recovery short before adoption)",
                }
            );
        }
    }
    // TODO 332's LONG-REPAIR VETO (`control::DeferGate`): the last
    // instant nothing is written, ahead of the observer so one repair is
    // never refused twice, `stopped` seeded because a defer IS one here.
    let deferred = forecast.as_ref().is_some_and(|f| control.defer_long(f));
    let observed = observe.is_some();
    let mut stopped = deferred;
    if !deferred && let Some(observe) = observe.as_mut() {
        if let Some(f) = forecast.as_ref() {
            observe.forecast(f);
        }
        let members: Vec<MemberSurvey> = targets
            .iter()
            .map(|t| MemberSurvey {
                name: t.file.name.clone(),
                exists: t.exists,
                intact: t.intact,
                blocks_present: t.present.iter().filter(|&&ok| ok).count().min(t.n_slices),
                blocks_total: t.n_slices,
            })
            .collect();
        stopped = observe.after_survey(&members) == AfterSurvey::Stop;
    }
    // The census's survey record, taken here because this is where the
    // observer's answer exists and BEFORE the stop returns `NoDamage`:
    // a stop is not a clean set, and the two are one value below.
    att.survey(targets, retained, observed, stopped);
    if deferred {
        return Err(control.deferred_error());
    }
    if stopped {
        // The caller's own verdict stands in for the engine's; the
        // surveying entry point turns this into `Ok(None)` and no
        // other entry point can reach it.
        return Ok(None);
    }
    // THE FIRST PAUSE POINT, and it is on the driver thread between two
    // units of work - the verify pass is joined and the fold has not
    // started. Every `gate()` in this driver is placed to that rule;
    // see `control::PauseGate` for why a worker may never park.
    control.gate()?;
    let mut missing: Vec<usize> = Vec::new();
    for t in targets {
        for (i, ok) in t.present.iter().enumerate() {
            if !ok {
                missing.push(t.first_slice + i);
            }
        }
    }
    let needs_resize: Vec<usize> = targets
        .iter()
        .enumerate()
        .filter(|(_, t)| !t.intact)
        .map(|(i, _)| i)
        .collect();
    if missing.is_empty() && needs_resize.is_empty() {
        return Ok(None);
    }
    Ok(Some((missing, needs_resize)))
}

fn select_recovery_rows(rec_locs: &[RecLoc], bs: usize) -> HashMap<u32, RecLoc> {
    // --- pick recovery slices: smallest exponents, deduped ---
    let mut by_exp: HashMap<u32, RecLoc> = HashMap::new();
    let (mut refused, mut shortest) = (0usize, u32::MAX);
    for loc in rec_locs {
        // M4-56, and the same rule the mapped selection applies: a
        // packet longer than one block is the block plus padding and is
        // cut on load; a short one cannot be extended without inventing
        // bytes, so it is refused - out loud, which is the half that was
        // missing. See [`slices::slice_fits_block`].
        if slices::slice_fits_block(loc.len as usize, bs) {
            // Keyed by ROW, not by the wire value - `par2::recovery_row`.
            by_exp
                .entry(crate::par2::recovery_row(loc.exp))
                .or_insert(*loc);
        } else {
            refused += 1;
            shortest = shortest.min(loc.len);
        }
    }
    catalog::warn_short_slices(refused, shortest, bs);
    by_exp
}

/// Returns `true` when the finished digests leave nothing to repair.
fn arbitrate_unfinished_md5(
    targets: &mut [Target],
    missing: &mut Vec<usize>,
    needs_resize: &mut Vec<usize>,
    recovery_rows: usize,
    att: &census::Attempt,
) -> Result<bool, RepairError> {
    // --- arbitration: finish any digest the verify pass cut short ---
    // `verify_pass1` stops the whole-file MD5 at the first failed block
    // (see EARLY STOP there). The one verdict that can turn on the
    // finished digest is a shortfall: a byte-exact file whose IFSC lies
    // about a block counts that block as missing, and if the recovery
    // set cannot cover the count, the honest answer is still "no damage
    // here". So when the missing count already exceeds what the volumes
    // carry, finish those digests now - the cost is the pass this
    // optimisation skipped, paid only on the shortfall path - and let a
    // matching file back out of `missing` before adoption or the verdict
    // ever see it.
    if missing.len() > recovery_rows && targets.iter().any(|t| t.md5_unfinished) {
        let to_finish: Vec<usize> = targets
            .iter()
            .enumerate()
            .filter(|(_, t)| t.md5_unfinished)
            .map(|(ti, _)| ti)
            .collect();
        let machine = crate::mem::cpu_workers();
        let threads = machine.min(to_finish.len()).max(1);
        let chunk = to_finish.len().div_ceil(threads);
        let mut results: Vec<Option<Result<bool, RepairError>>> =
            (0..to_finish.len()).map(|_| None).collect();
        let targets_ref: &[Target] = targets;
        std::thread::scope(|s| {
            for (tchunk, rchunk) in to_finish.chunks(chunk).zip(results.chunks_mut(chunk)) {
                s.spawn(move || {
                    for (&ti, r) in tchunk.iter().zip(rchunk) {
                        let t = &targets_ref[ti];
                        *r = Some(md5_matches(&t.path, &t.file));
                    }
                });
            }
        });
        let mut flipped = 0usize;
        for (&ti, r) in to_finish.iter().zip(results) {
            let clean = r.expect("arbitration worker filled every slot")?;
            let t = &mut targets[ti];
            t.md5_unfinished = false;
            if clean {
                // `md5_matches` is true only at exactly `length` bytes.
                t.intact = true;
                t.present = vec![true; t.n_slices];
                t.resume = None;
                flipped += 1;
            }
        }
        att.arbitrated(flipped);
        if flipped > 0 {
            info!(
                target: "repair",
                "arbitration: {flipped} member(s) the IFSC called damaged hash byte-exact by \
                 FileDesc and are not missing anything"
            );
            *missing = targets
                .iter()
                .flat_map(|t| {
                    t.present
                        .iter()
                        .enumerate()
                        .filter(|&(_, &ok)| !ok)
                        .map(move |(i, _)| t.first_slice + i)
                })
                .collect();
            needs_resize.retain(|&ti| !targets[ti].intact);
            if missing.is_empty() && needs_resize.is_empty() {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Everything adoption and the donor harvests settled. `missing` is final.
struct AdoptedState {
    cands: Vec<(PathBuf, u64)>,
    donor_from: usize,
    donor_cands: std::ops::Range<usize>,
    adopted: HashMap<usize, AdoptSrc>,
    whole_claims: HashSet<usize>,
    missing: Vec<usize>,
    pinned: HashMap<usize, File>,
    donor_vols: Vec<PathBuf>,
}

#[expect(clippy::too_many_arguments)]
fn harvest_adoptions_and_donors(
    dir: &Path,
    ctx: &DirContext,
    targets: &[Target],
    missing: Vec<usize>,
    sniffed: &HashSet<PathBuf>,
    by_exp: &mut HashMap<u32, RecLoc>,
    set_id: Option<[u8; 16]>,
    bs: usize,
    observe: &mut Option<&mut (dyn SurveyObserver + '_)>,
    mark: &mut impl FnMut(&str),
) -> Result<AdoptedState, RepairError> {
    // --- extra-file adoption ---
    // Only when a file failed identification outright (missing, renamed,
    // shifted - nothing on disk verifies) or the damage exceeds the
    // recovery slices on disk. The scan reads whole candidate files, so
    // it must never run on the everyday a-few-blocks-bad repair.
    let any_unidentified = targets
        .iter()
        .any(|t| t.n_slices > 0 && !(t.exists && (t.intact || t.present.iter().any(|&p| p))));
    // `whole_claims` is the fast path's own whole-file-MD5 verdict, which
    // the adoption map cannot be read back for - `adopt::adoption_tally`.
    let (mut cands, donor_from, mut adopted, whole_claims) = if adopt::disabled_for_screen() {
        // The deterministic trap screen: no writer of `adopted` runs,
        // so a repair here can only come out of the recovery set. All
        // THREE writers are gated, not just this one - see
        // `adopt::disabled_for_screen`.
        (Vec::new(), 0, HashMap::new(), HashSet::new())
    } else if !missing.is_empty() && (any_unidentified || missing.len() > by_exp.len()) {
        let mut excluded = sniffed.clone();
        if let Some(observer) = observe.as_ref() {
            excluded.extend(observer.adoption_exclusions().iter().cloned());
        }
        adopt::adopt_blocks(dir, ctx, targets, &missing, bs, &excluded)?
    } else {
        (Vec::new(), 0, HashMap::new(), HashSet::new())
    };
    // §293 donors are the walk's tail; fixed before the escalation appends.
    let donor_cands = donor_from..cands.len();
    // Adopted slices are found, not missing - only the rest needs RS.
    let mut missing: Vec<usize> = missing
        .into_iter()
        .filter(|g| !adopted.contains_key(g))
        .collect();
    // Sweep S3's residue: the solve and the patch reread donor bytes, so
    // a donor deleted after the decision failed the repair from the lazy
    // open. Pin them now; one already gone degrades to dropped adoptions.
    let pinned = adopt::pin_donor_sources(&cands, &donor_cands, &mut adopted, &mut missing);

    // In-set harvest: a slice this set already proved present on disk is
    // this set's own copy of any missing slice declaring the same block
    // checksums, wherever the two files sit. Free to decide and
    // unconditional - see [`adopt::harvest_in_set`] for why it may not
    // wait for a shortfall the way the escalation below does.
    if !adopt::disabled_for_screen() {
        adopt::harvest_in_set(targets, &missing, bs, &mut cands, &mut adopted)?;
    }
    missing.retain(|g| !adopted.contains_key(g));

    // Last-resort escalation: still more damage than recovery on disk -
    // scan identified damaged targets too, which the normal pass skips.
    // A mid-file insertion leaves a file half-verified with the rest of
    // its content byte-shifted inside itself; only a scan of that file
    // can find it. Any target whose bytes end up serving as an adoption
    // source is later rebuilt via temp+rename, never patched in place.
    if !missing.is_empty() && missing.len() > by_exp.len() && !adopt::disabled_for_screen() {
        let start = cands.len();
        cands.extend(escalation_candidates(targets)?);
        if cands.len() > start {
            let missing_set: HashSet<usize> = missing.iter().copied().collect();
            let indices: Vec<usize> = (start..cands.len()).collect();
            // Empty donor range: every slot this scan reads is one of the
            // identified damaged targets appended just above - the
            // repair's OWN files, whose I/O errors must stay fatal.
            adopt::sliding_scan(
                &cands,
                &indices,
                0..0,
                targets,
                &missing_set,
                bs,
                &mut adopted,
            )?;
            missing.retain(|g| !adopted.contains_key(g));
        }
    }
    mark("adoption");
    let cands = cands;
    // `adopted` is final: THREE writers above fill this one map -
    // `adopt::adopt_blocks` (outside the set), `adopt::harvest_in_set`
    // and the escalation's `adopt::sliding_scan` (both inside it) - and
    // `RepairStatus::Unrepairable` reports only its LENGTH. A fourth
    // writer needs nothing here, which is the point: the shortfall
    // surface deliberately says how many blocks adoption found and not
    // where they came from, because a location claim has to be
    // re-derived for every path and the old one ("in files outside the
    // recovery set") was false on two of these three for five weeks.
    // See `nzbfast::repair::adopted_clause`, which carries the whole
    // argument and the reason the donor NAMES were not plumbed here.
    let adopted = adopted;
    let missing = missing;
    let needed = missing.len();
    // DONOR PARITY (claim `donor-parity-catalog-harvest`, 1 Sep 2026):
    // SHORT OF PARITY, AND A DONOR MAY HOLD MORE OF OURS. A donor
    // directory's own recovery volumes are the last thing on disk this
    // engine has never looked at: the adoption walk excludes them (and
    // correctly - it collects files that might BE a member's bytes, and
    // a recovery volume is not a payload member), so a predecessor's
    // par2 has always been dead weight here.
    //
    // It is only worth reading when the id matches, and
    // `catalog::harvest_donor_recovery` carries that argument and the
    // honest size of the prize. Gated on the SHORTFALL and placed
    // HERE - after adoption, where `needed` is final - deliberately:
    // every decision above it (whether to run the adoption scan, the
    // escalation, what `RepairReport` says about donors) reads
    // `by_exp`, and none of them moves. The only outcome that changes
    // is a repair that used to report Unrepairable and can now finish.
    let donor_vols = match set_id {
        Some(id) if needed > by_exp.len() && !ctx.donors.is_empty() => {
            catalog::harvest_donor_recovery(&ctx.donors, dir, &id, bs, by_exp)
        }
        _ => Vec::new(),
    };
    if !donor_vols.is_empty() {
        info!(
            target: "repair",
            "donor parity: {} recovery volume file(s) carry this set's id, \
             {} slice(s) available after the fold",
            donor_vols.len(),
            by_exp.len()
        );
    }
    // The extra-file scan's results, before the fold and free when
    // nothing was adopted - [`SurveyObserver::extra_files_scanned`].
    // AFTER the donor-parity harvest and not straight after adoption
    // (parfast sweep finding 09, 18 Nov 2026): the outlook it is paired
    // with has to be the shortfall verdict below, and that verdict reads
    // `by_exp` as the harvest leaves it. Announced first so a caller that
    // prints "Repair is possible." from the scan handshake can hold it
    // back when the engine is about to refuse.
    if let Some(o) = observe.as_mut() {
        o.repair_outlook(needed, by_exp.len());
        o.extra_files_scanned(&adopt::extra_file_matches(
            dir,
            &cands,
            donor_from,
            targets,
            &adopted,
            bs,
            &whole_claims,
        ));
    }
    Ok(AdoptedState {
        cands,
        donor_from,
        donor_cands,
        adopted,
        whole_claims,
        missing,
        pinned,
        donor_vols,
    })
}

/// The solve's plan and the first slab's recovery bytes.
struct FirstSlab {
    reselected: bool,
    /// `Some(rows on hand)` when the set is short of recovery data.
    shortfall: Option<usize>,
    solve: reconstruct::SolvePlan,
    recovery: Vec<(u32, Vec<u8>)>,
}

#[expect(clippy::too_many_arguments)]
fn load_first_recovery_slab(
    pool: &SlicePool<'_>,
    by_exp: &mut HashMap<u32, RecLoc>,
    probe: &mut NttProbe,
    missing: &[usize],
    n_inputs: usize,
    bs: usize,
    fresh: bool,
    control: &control::RepairControl,
    mark: &mut impl FnMut(&str),
) -> Result<FirstSlab, RepairError> {
    let needed = missing.len();
    // `missing` is final here - adoption has already subtracted every
    // block it found, and a set that adoption brings back UNDER the cap
    // is a legitimate repair, which is why this cannot move any earlier.
    // The shortfall verdict stays first: "you do not have enough
    // recovery data" is the more useful answer when both are true, and
    // it is the order `Reconstructor::new_with_path` would have reached
    // on its own. What this buys over that backstop is the load below.
    //
    // A SHORTFALL NO LONGER RETURNS HERE: the write path below still
    // runs, over `status::publishable` targets only, so a member already
    // proven byte-exact is not thrown away with the set. Verdict and
    // arithmetic are unchanged. See `status::finish`.
    let mut shortfall = (by_exp.len() < needed).then_some(by_exp.len());
    // MEMORY SETS THE PASS COUNT, AND A VERDICT IN ONE CASE ONLY.
    // `check_repair_dim` used to refuse here when the solve's window was
    // over budget, which repaired NOTHING on a set that was perfectly
    // good; the plan below cuts the solve along the block's byte axis
    // instead and sweeps the payload once per slab.
    // `reconstruct::plan_solve` carries the argument, the tiers and the
    // incident. The one case is a DENSE-arm selection whose `m x m`
    // matrix alone is over the budget: no slab shrinks it, and
    // `reconstruct::check_dense_slab_fits` refuses it below (M36).
    //
    // PRICED AFTER SELECTION (TODO 348 C): whether the selected exponents
    // have structure decides the arm, and the arm decides the window - an
    // unstructured set is Gauss-Jordan's two buffers and matrix, never the
    // joint arm's one. `reconstruct::solve_buffers` carries the incident.
    // A27: an attempt after a singular one solves the rows it pinned.
    let reselected = catalog::pin_rows(by_exp, probe.pinned_rows.take(), needed);
    let structured = reconstruct::selection_structured(
        n_inputs,
        missing,
        &catalog::selected_exponents(by_exp, needed),
    );
    let mut solve = if shortfall.is_none() && needed > 0 {
        reconstruct::check_dense_slab_fits(needed, bs, structured, control)?;
        reconstruct::plan_solve_for(needed, bs, structured)
    } else {
        reconstruct::plan_solve_for(0, bs, true)
    };
    // Only the FIRST slab's bytes of each recovery slice: at one slab
    // that is the whole slice and this is the pre-slab load exactly.
    let recovery = if shortfall.is_none() && needed > 0 {
        let mut loaded = load_selected_recovery_span(
            pool,
            by_exp,
            needed,
            bs,
            solve.slabs.range(0, bs),
            !fresh,
        )?;
        // The load re-proves each slice and RE-SELECTS past one that no
        // longer proves, so the selection planned above can lose its
        // structure here. Priced again at its real arm, and loaded again
        // when that moves the slab.
        if let Some(rec) = &loaded
            && structured
        {
            let exps: Vec<u32> = rec.iter().map(|(e, _)| *e).collect();
            let now = reconstruct::selection_structured(n_inputs, missing, &exps);
            reconstruct::check_dense_slab_fits(needed, bs, now, control)?;
            let replanned = reconstruct::plan_solve_for(needed, bs, now);
            if replanned != solve {
                solve = replanned;
                loaded = load_selected_recovery_span(
                    pool,
                    by_exp,
                    needed,
                    bs,
                    solve.slabs.range(0, bs),
                    !fresh,
                )?;
            }
        }
        match loaded {
            Some(loaded) => loaded,
            // Re-proof at pread dropped enough mutated packets to fall
            // short - the same verdict a fresh scan of the changed file
            // would have reached.
            None => {
                shortfall = Some(by_exp.len());
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };
    if solve.slabs.slabs > 1 {
        info!(
            // The target this line had before the split.
            target: "nzbkit_base::par2repair",
            "solve window over budget: {needed} block(s) at {bs} B in {} slab(s) of {} B,              output {:?} - the payload is swept once per slab",
            solve.slabs.slabs, solve.slabs.width, solve.staging
        );
    }
    let solve = solve;
    mark("load recovery");
    Ok(FirstSlab {
        reselected,
        shortfall,
        solve,
        recovery,
    })
}

#[expect(clippy::too_many_arguments)]
fn solve_slabs(
    dir: &Path,
    targets: &[Target],
    missing: &[usize],
    n_inputs: usize,
    bs: usize,
    solve: reconstruct::SolvePlan,
    shortfall: Option<usize>,
    recovery: Vec<(u32, Vec<u8>)>,
    pool: &SlicePool<'_>,
    by_exp: &mut HashMap<u32, RecLoc>,
    fresh: bool,
    reselected: bool,
    retained: &mut Option<retain::RetainedCorpus>,
    adopted: &HashMap<usize, AdoptSrc>,
    cands: &[(PathBuf, u64)],
    cand_reader: &mut adopt::CandReader<'_>,
    path: SyndromePath,
    probe: &mut NttProbe,
    control: &control::RepairControl,
    att: &census::Attempt,
    mark: &mut impl FnMut(&str),
) -> Result<RebuiltStore, RepairError> {
    let block_size = bs as u64;
    let needed = missing.len();
    let blocks_rebuilt = missing.len();
    if blocks_rebuilt == 0 || shortfall.is_some() {
        return Ok(RebuiltStore::Whole(Vec::new()));
    }
    let plan = solve.slabs;
    // Where the output goes. `Whole` takes the solve's own buffers
    // by move and is the pre-slab driver exactly.
    let mut store = match solve.staging {
        reconstruct::Staging::Whole => RebuiltStore::Whole(Vec::new()),
        reconstruct::Staging::Assembled => {
            RebuiltStore::Assembled(vec![vec![0u8; bs]; blocks_rebuilt])
        }
        reconstruct::Staging::Spill => RebuiltStore::spill(dir, blocks_rebuilt, bs as u64)?,
    };
    // The exponents slab 0 selected. Every later slab MUST solve
    // against the same ones: the recovery matrix is a function of
    // this set, so a slab that silently re-selected (a slice going
    // bad between sweeps drops it from the pool and `by_exp` picks
    // again) would solve a DIFFERENT system and write bytes that
    // look repaired and are not. Re-selection is refused below
    // rather than followed.
    let pinned: Vec<u32> = recovery.iter().map(|(e, _)| *e).collect();
    // ...AND BECAUSE IT IS PINNED, SO IS THE BACK-SUBSTITUTION PLAN
    // (TODO 353): see [`backsub_for_sweep`].
    let mut backsub = None;
    let mut recovery = recovery;
    for si in 0..plan.slabs {
        // WHICH SWEEP THIS IS, before anything in it reports.
        // Fold and Solve are entered once per slab, and a caller
        // that weighs the four phases into ONE bar cannot infer the
        // COUNT from the re-entries - it has to reserve the room
        // for sweeps 2..N before sweep 1 spends it. Said here, on
        // the driver thread, rather than left to be guessed:
        // `control::ProgressSink::slab` carries the argument and
        // the incident.
        control.slab(si, plan.slabs);
        // A SLAB BOUNDARY IS A UNIT BOUNDARY: the previous slab's
        // scope has joined and the next one's has not been opened,
        // so this is where a slabbed repair honours a pause. See
        // `control::PauseGate` - a worker may never park, so on a
        // one-slab repair the pause lands at the fold/solve
        // boundary instead and the capability says so.
        control.gate()?;
        let span = plan.range(si, bs);
        let (c0, w) = (span.start, span.len());
        // THE FOLD'S OWN PHASE, and the one this whole module was
        // built for: on an ordinary repair the feed is most of the
        // wall, and until 12 Sep 2026 a progress bar stopped dead
        // here for all of it.
        //
        // SIZED HERE, before the retained corpus is taken, and over
        // EVERY present block of the slab rather than over the work
        // list below. The verify pass keeps what it proved (see
        // `retain`), so on a set that fitted the retention budget
        // the work list is EMPTY and the whole fold arrives from
        // memory - a total taken from `work` would read 0 there,
        // which is a bar that is full before it starts. Adopted
        // blocks are added because they are fed too.
        control.begin(
            control::RepairPhase::Fold,
            targets
                .iter()
                .filter(|t| t.exists)
                .flat_map(|t| {
                    t.present
                        .iter()
                        .enumerate()
                        .filter(|&(_, &p)| p)
                        .map(|(i, _)| {
                            let off = i as u64 * block_size;
                            let whole = (t.file.length - off).min(block_size) as usize;
                            whole.saturating_sub(c0).min(w) as u64
                        })
                })
                .sum::<u64>()
                + adopted.len() as u64 * w as u64,
        );
        if si > 0 {
            recovery = load_selected_recovery_span(pool, by_exp, needed, bs, span, !fresh)?
                .ok_or_else(|| {
                    RepairError::Malformed(format!(
                        "recovery slices became unreadable between slab {si} and the one \
                     before it - the set changed under a repair already in progress"
                    ))
                })?;
            if recovery.iter().map(|(e, _)| *e).ne(pinned.iter().copied()) {
                return Err(RepairError::Malformed(format!(
                    "recovery selection changed at slab {si} of {} - a slabbed solve \
                     must use one recovery set throughout, and re-selecting mid-repair \
                     would rebuild against a different system",
                    plan.slabs
                )));
            }
        }
        // The recovery payloads are widened into the syndrome rows
        // by the constructor and are dead weight afterwards, so they
        // go before the output is allocated - the same reason the
        // pre-slab driver dropped them here.
        let feed_from = std::mem::take(&mut recovery);
        let max_exp = feed_from.last().map_or(0, |&(e, _)| e);
        let built = sweep_reconstructor(
            &mut backsub,
            w,
            n_inputs,
            missing,
            &pinned,
            feed_from,
            path,
            control,
        );
        // A27, the mapped driver's reselect; `repair_dir_set` re-runs.
        let mut rec = catalog::note_singular(
            built,
            si == 0 && !reselected,
            &mut probe.pinned_rows,
            || catalog::independent_rows(n_inputs, missing, by_exp, control),
        )?;
        probe.note_selected(rec.ntt_selected());
        if si == 0 {
            probe.m = missing.len();
            probe.block_size = bs;
            probe.max_exp = max_exp;
            probe.context = dir.display().to_string();
        }
        let held = hand_over_retained(&mut rec, retained, plan.slabs, control, att)?;
        feed_present_blocks(&mut rec, targets, &held, bs, c0, w, control)?;
        feed_adopted_blocks(&mut rec, adopted, cands, cand_reader, bs, c0, w)?;
        // NO `finish(Fold)` HERE: the phase lands inside
        // `finish_owned_reported` below, after the worker is joined.
        // BEFORE THE SOLVE, which is the other multi-minute stretch
        // and the one a cancelled repair must not sit through. On a
        // set whose whole corpus was retained the fold is one
        // hand-over and this is where the cancel lands; on any set
        // big enough to read from disk the readers have already
        // carried it out.
        control.check()?;
        let (r, syn_report) = rec.finish_owned_reported();
        probe.note_used(syn_report.ntt_used);
        if si == 0 {
            probe.n_present = syn_report.n_present;
        }
        match &mut store {
            // One slab: the solve's buffers ARE the output.
            RebuiltStore::Whole(v) => *v = r,
            store => store.put_slab(&r, c0, w)?,
        }
        mark("feed+fold+solve");
    }
    Ok(store)
}

/// What the verify pass held goes to the fold worker first,
/// from memory; only the present blocks it did not hold are
/// read below. A SLABBED solve cannot use it - those batches
/// are whole blocks and this pass wants one slab of each - so
/// it is dropped instead, which is also the right thing to do
/// with `m x block_size` of cache on the one path that is
/// short of memory by definition.
/// Returns the global blocks the corpus covered.
fn hand_over_retained(
    rec: &mut Reconstructor,
    retained: &mut Option<retain::RetainedCorpus>,
    slabs: usize,
    control: &control::RepairControl,
    att: &census::Attempt,
) -> Result<Vec<bool>, RepairError> {
    let held: Vec<bool> = match retained.take() {
        Some(r) if slabs == 1 => {
            let (batches, held) = r.take();
            let (n, bytes) = batches.iter().fold((0usize, 0usize), |(n, b), batch| {
                (n + batch.slices.len(), b + batch.len())
            });
            if std::env::var_os("NZBFAST_REPAIR_TIMING").is_some() {
                info!(
                    target: "repair-timing",
                    "retained from the verify pass: {n} block(s), {:.1} MB",
                    bytes as f64 / 1e6
                );
            }
            // The line above is CONSUMPTION and is gated on a timing
            // env var, which is failure 2 of the caller census. This
            // is the same fact told to the census, which already
            // recorded the admission that paid for it.
            att.consumed(n, bytes);
            for b in batches {
                // NOT STEPPED HERE, 17 Sep 2026. Retained
                // blocks ARE in the phase's total above, but
                // handing them over is instant and the FOLD of
                // them is not, so the syndrome worker steps the
                // phase as it folds instead.
                // `Reconstructor::new_controlled` carries what
                // stepping here measured (40-80 ms whatever the
                // payload) and why a bar at zero was no answer.
                rec.send_batch(b);
            }
            // The worker polls the same cancel and discards
            // instead of folding, so this check is what stops
            // the hand-over itself on a corpus large enough to
            // be several batches.
            if control.cancelled() {
                return Err(RepairError::Cancelled);
            }
            held
        }
        _ => Vec::new(),
    };
    Ok(held)
}

/// Feed this slab's present blocks that the retained corpus did not hold.
fn feed_present_blocks(
    rec: &mut Reconstructor,
    targets: &[Target],
    held: &[bool],
    bs: usize,
    c0: usize,
    w: usize,
    control: &control::RepairControl,
) -> Result<(), RepairError> {
    let block_size = bs as u64;
    // Present-slice reads fan out exactly as in `repair_mapped`
    // (M2c.2): contiguous chunks of the flattened work list per
    // reader (sequential read patterns), each with its own Feeder
    // into the one fold worker. This loop used to run single-file,
    // single-threaded - the only serial data pass left in the
    // disk repair path.
    //
    // Shifted into the slab and clipped to it: a block whose file
    // ends before this slab starts contributes nothing and is
    // dropped here rather than read as a zero-length request.
    let work: Vec<(usize, usize, u64, usize)> = targets
        .iter()
        .enumerate()
        .filter(|(_, t)| t.exists)
        .flat_map(|(ti, t)| {
            t.present
                .iter()
                .enumerate()
                .filter(move |&(i, &p)| p && !held.get(t.first_slice + i).copied().unwrap_or(false))
                .filter_map(move |(i, _)| {
                    let off = i as u64 * block_size;
                    let whole = (t.file.length - off).min(block_size) as usize;
                    let take = whole.saturating_sub(c0).min(w);
                    (take > 0).then_some((t.first_slice + i, ti, off + c0 as u64, take))
                })
        })
        .collect();
    if !work.is_empty() {
        let readers = feed_readers().min(work.len()).max(1);
        let per_reader_batch = rec.per_reader_batch(readers);
        let chunk = work.len().div_ceil(readers);
        let targets_ref = targets;
        // By reference into every reader: `RepairControl` is
        // clonable, but a clone per reader is an Arc bump for
        // nothing - the scope cannot outlive this frame.
        let mut read_results: Vec<Result<(), RepairError>> = (0..readers).map(|_| Ok(())).collect();
        std::thread::scope(|s| {
            for (wchunk, res) in work.chunks(chunk).zip(read_results.iter_mut()) {
                let mut feeder = rec.feeder(per_reader_batch);
                s.spawn(move || {
                    *res = (|| {
                        let mut open: Option<(usize, File)> = None;
                        for &(g, ti, off, take) in wchunk {
                            // PER BLOCK, which is the batch this
                            // loop deals in - one relaxed load
                            // and one relaxed add against a
                            // block-sized read. A reader that
                            // sees the cancel stops feeding; the
                            // fold worker then drains what it
                            // has and `finish` returns blocks
                            // nobody will write, because the
                            // check before the patch refuses
                            // first.
                            //
                            // IT PARKS HERE TOO, which is the
                            // one place in the fold a pause can
                            // be honoured: this reader owns a
                            // static, disjoint chunk of `work`,
                            // so no other thread is waiting for
                            // the block it holds; its Feeder is
                            // its own; it holds no lock; and the
                            // fold worker keeps draining while
                            // it sleeps. `control::PauseGate`
                            // carries the rule and why the
                            // solve's shared unit queue is
                            // excluded from it.
                            control.gate_if_held()?;
                            if open.as_ref().is_none_or(|(oi, _)| *oi != ti) {
                                open = Some((ti, File::open(&targets_ref[ti].path)?));
                            }
                            let f = &open.as_ref().expect("just opened").1;
                            feeder.feed_with(g, take, |buf| {
                                crate::disk::read_exact_at(f, buf, off)
                            })?;
                        }
                        Ok(())
                    })();
                    // feeder drops here → tail batch flushes.
                });
            }
        });
        for r in read_results {
            r?;
        }
    }
    Ok(())
}

/// Adopted blocks are present data too - fed from their source.
fn feed_adopted_blocks(
    rec: &mut Reconstructor,
    adopted: &HashMap<usize, AdoptSrc>,
    cands: &[(PathBuf, u64)],
    cand_reader: &mut adopt::CandReader<'_>,
    bs: usize,
    c0: usize,
    w: usize,
) -> Result<(), RepairError> {
    let mut by_cand: HashMap<usize, Vec<(usize, u64)>> = HashMap::new();
    for (&g, s) in adopted {
        by_cand.entry(s.cand).or_default().push((g, s.offset));
    }
    for (ci, mut list) in by_cand {
        list.sort_unstable_by_key(|&(_, off)| off);
        for (g, off) in list {
            let take = crate::disk::chunk_len(cands[ci].1.saturating_sub(off), bs);
            let data = cand_reader.read(
                AdoptSrc {
                    cand: ci,
                    offset: off,
                },
                take,
            )?;
            // The slab's bytes of an adopted block, on the same
            // clip as a present one.
            let from = c0.min(data.len());
            let to = (c0 + w).min(data.len());
            rec.feed(g, &data[from..to]);
        }
    }
    Ok(())
}

/// What the patch will do, decided before any destination is opened.
struct PatchPlan {
    report: RepairReport,
    donors: HashSet<usize>,
    rebuilt_of: HashMap<usize, usize>,
    rebuilt_set: HashSet<usize>,
    whole: adopt::WholeMatches,
    damaged: Vec<usize>,
    used_sources: HashSet<PathBuf>,
}

#[expect(clippy::too_many_arguments)]
fn plan_patch(
    dir: &Path,
    ctx: &DirContext,
    fold: bool,
    targets: &[Target],
    bs: usize,
    cands: &[(PathBuf, u64)],
    donor_cands: &std::ops::Range<usize>,
    donor_from: usize,
    adopted: &HashMap<usize, AdoptSrc>,
    whole_claims: &HashSet<usize>,
    missing: &[usize],
    rebuilt: &RebuiltStore,
    needs_resize: Vec<usize>,
    shortfall: Option<usize>,
) -> PatchPlan {
    // X6-02c: [`adopt::adopted_from_names`] owns the rule and its argument.
    let adopted_from = adopt::adopted_from_names(dir, cands, donor_cands, adopted);
    // Which candidates donated anything. Turning these into whole paths
    // the CALLER may delete needs a proof about every byte of the file,
    // not just the window that matched, so it waits until after the
    // final verify (see `spent_donors` below).
    let donors: HashSet<usize> = adopted.values().map(|s| s.cand).collect();
    let report = RepairReport {
        blocks_rebuilt: rebuilt.len(),
        blocks_adopted: adopted.len(),
        adopted_from,
        files_patched: Vec::new(),
        files_created: Vec::new(),
        files_renamed: Vec::new(),
        consumed_sources: Vec::new(),
        // Built HERE and not in the patch loop below: that loop walks
        // `damaged` only, and the census is over every target.
        per_file: status::per_file_census(targets, adopted, missing),
    };
    // Bounded by `rebuilt` so it cannot outrun it: a shortfall
    // reconstructs nothing, and an empty map cannot be indexed.
    let rebuilt_of: HashMap<usize, usize> = missing[..rebuilt.len()]
        .iter()
        .enumerate()
        .map(|(m, &g)| (g, m))
        .collect();
    // Global slice ids the repair rebuilt from recovery data - ALL of
    // `missing`, correct only while the spend loop is gated on
    // `shortfall.is_none()`. Read `adopt::proven_spent` before lifting it.
    let rebuilt_set: HashSet<usize> = missing.iter().copied().collect();
    // A target whose every block came from ONE extra file that IS it,
    // whole, is a RENAME and not a rebuild - the reference does a
    // directory operation per file on the ordinary obfuscated post
    // where this engine wrote the payload a second time and left the
    // donor behind. `adopt::whole_file_renames` carries the proof, the
    // five guards and the fixture. The patch loop below skips it once
    // it has made its parent directory, so no destination is opened and
    // no byte is written for it, and it is landed through the rename
    // loop at the end.
    let whole = adopt::whole_file_renames(
        dir,
        fold,
        cands,
        donor_from,
        targets,
        adopted,
        bs,
        &ctx.declared,
        whole_claims,
        shortfall.is_some(),
    );
    let mut damaged: Vec<usize> = needs_resize;
    for (ti, t) in targets.iter().enumerate() {
        if !t.present.iter().all(|&p| p) && !damaged.contains(&ti) {
            damaged.push(ti);
        }
    }
    damaged.sort_unstable();
    if shortfall.is_some() {
        damaged.retain(|&ti| status::publishable(&report.per_file[ti], &targets[ti], ctx));
    }

    // Identified targets (≥1 verified block or an intact MD5) are patched
    // in place - unless their bytes serve as an adoption source. Those,
    // and unidentified targets, are rebuilt to a temp file and renamed in
    // LAST, so no source is overwritten until every adopted read and
    // every whole-file verify has happened.
    // Identity-keyed for the same reason as `adoption_candidates`: the source
    // was found by `read_dir` and the target names itself from the PAR2
    // packet, so a case difference between the two would defeat this check
    // and patch a file in place while it is still being read as a source.
    let used_sources: HashSet<PathBuf> = adopted
        .values()
        .map(|s| path_identity_key(fold, &cands[s.cand].0))
        .collect();
    PatchPlan {
        report,
        donors,
        rebuilt_of,
        rebuilt_set,
        whole,
        damaged,
        used_sources,
    }
}

struct PatchJob {
    ti: usize,
    file: File,
    tmp: Option<PathBuf>,
}

/// Remove the temps a failed patch staged.
fn cleanup(renames: &[(PathBuf, usize)]) {
    for (tmp, _) in renames {
        let _ = std::fs::remove_file(tmp);
    }
}

/// A staged temp and the target it rebuilds.
type Staged = Vec<(PathBuf, usize)>;

/// Pass one of the patch: decide in-place versus temp and open every
/// destination. See [`write_and_verify_patches`] for the three passes.
fn open_patch_jobs(
    dir: &Path,
    fold: bool,
    targets: &[Target],
    damaged: &[usize],
    whole: &adopt::WholeMatches,
    used_sources: &HashSet<PathBuf>,
    shortfall: Option<usize>,
) -> Result<(Vec<PatchJob>, Staged), RepairError> {
    let mut renames: Staged = Vec::new();
    let mut jobs: Vec<PatchJob> = Vec::new();
    for &ti in damaged {
        let t = &targets[ti];
        // A tree-preserved target writes into a subdirectory that may
        // not exist yet (missing-file recreate); the temp file lands in
        // the same parent, so both arms need it. Symlink-refusing, same
        // containment rule as every other tree write. Its error, and the
        // in-place open's below, clean up the temps earlier targets of
        // this loop already staged - a bare `?` left them behind (A23).
        crate::disk::create_out_dirs(dir, &crate::disk::out_name_of(dir, &t.path))
            .inspect_err(|_| cleanup(&renames))?;
        // A whole-file match opens no destination and writes no byte -
        // it is landed by moving the donor, below. It stays in `damaged`
        // as far as THIS line because a tree-shaped target's parent
        // directory has to exist before anything can be renamed into it,
        // and this is the one place that makes it.
        if whole.targets.contains(&ti) {
            continue;
        }
        let identified = t.exists && (t.intact || t.present.iter().any(|&p| p));
        // Shortfall publishes stage - `status::publishable`'s argument.
        let via_temp = !identified
            || shortfall.is_some()
            || used_sources.contains(&path_identity_key(fold, &t.path));
        // In temp mode verified blocks are copied over from the old
        // file; in place they're already where they belong. A member the
        // repair may not WRITE (mode 0444) is rebuilt through a temp and
        // renamed over instead, which needs only the directory - the
        // reference's own route for it (M22, 18 Nov 2026).
        let in_place = if via_temp {
            None
        } else {
            open_in_place(&t.path)
        };
        if let Some(f) = in_place {
            let f = f.inspect_err(|_| cleanup(&renames))?;
            jobs.push(PatchJob {
                ti,
                file: f,
                tmp: None,
            });
        } else {
            // A temp this call provably created. The name used to be fully
            // predictable and opened with `File::create`, which truncates and
            // follows symlinks: a pre-existing `.<name>.nzbfast-repair.tmp`
            // was clobbered and then removed by cleanup, and a symlink there
            // put the truncation on its target. `create_new` cannot do either.
            let base = t
                .path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "file".into());
            // That leaf is a `sanitize_out_name` result and is routinely
            // AT the 255-byte component cap - capping is what produced
            // it - so decorating it raw gives a temp name no filesystem
            // will create, and the rebuild has nowhere to be staged.
            //
            // Held back at the STEM rather than capped on the composed
            // name, unlike the `.dup-` destination above: this name is
            // nobody's identity key (it is created with `create_new` and
            // renamed away), so what matters is that it stays RECOGNISABLE
            // as a repair temp - and capping the composed name truncates
            // the `.nzbfast-repair.` marker off exactly the names that
            // needed shortening.
            //
            // NOTHING SWEEPS IT AFTER A CRASH. This comment used to say it
            // was "swept by its infix", and no such sweep exists (sweep
            // 20 Nov 2026, `par2-3`): cleanup removes it on every
            // in-process failure arm, but a repair killed mid-patch (the
            // OOM kill `rebuilt::sweep_stale_spills` was written for)
            // leaves a member-sized hidden temp behind, and the retry's
            // loop below just takes the next `n`. A safe sweep needs what
            // the spill sweep has and this name does not - an owner pid
            // in the name and an advisory lock held for the temp's life -
            // or it could delete a temp a concurrent repair of the same
            // directory is writing. Until then the infix is what lets a
            // human, or a future sweep, recognise one.
            //
            // ONE closure spells the decoration and the reserve is that
            // same closure over an empty stem, so the two cannot drift:
            // `cap_shared_stem` reserves its LONGEST tail rather than a
            // sum, and the leading `.` costs a byte on the same
            // component as the tail does.
            let decorate = |stem: &str, n: usize| format!(".{stem}.nzbfast-repair.{n}.tmp");
            let base = crate::disk::cap_shared_stem(&base, [decorate("", 1023).as_str()]);
            let mut made = None;
            for n in 0..1024 {
                let candidate = t.path.with_file_name(decorate(&base, n));
                match std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&candidate)
                {
                    Ok(f) => {
                        made = Some((candidate, f));
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => {
                        cleanup(&renames);
                        return Err(e.into());
                    }
                }
            }
            let Some((tmp, tmp_file)) = made else {
                cleanup(&renames);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "no free repair temp name",
                )
                .into());
            };
            // Registered before its bytes land so an error on ANY job
            // cleans it up; a failed write drops it from the list again.
            renames.push((tmp.clone(), ti));
            jobs.push(PatchJob {
                ti,
                file: tmp_file,
                tmp: Some(tmp),
            });
        }
    }
    Ok((jobs, renames))
}

/// Passes two and three, then the proof of everything written. Returns
/// the publishable members that did not land.
///
/// The patch runs in three passes. Pass one, serial and in `damaged`
/// order, decides in-place versus temp and OPENS every destination -
/// temp names are probed with `create_new`, so their allocation has to
/// stay ordered. Pass two writes every target's blocks in parallel:
/// targets are independent files, and the write loop was the last
/// serial data pass in this driver - 1,500 rebuilt 64 KiB blocks
/// spread over 21 files took 101 ms one `pwrite` at a time on an
/// otherwise saturated 32-core repair, a tenth of the whole heavy
/// leg, where the same writes fanned out per file take a few ms.
/// Pass three folds the outcomes back into `checks` / `renames` /
/// `unpublished` in the original order, so the verify and rename
/// that follow see exactly the sequence they always did.
///
/// What moves: an in-place write error used to abort before later
/// targets were touched; now every target's write has run by the time
/// it is reported. That changes nothing a caller can observe - an
/// in-place patch lands rebuilt bytes onto blocks the verify pass
/// already found damaged, and a failed repair is reported as failed
/// either way - and temps are cleaned up on the same error paths.
#[expect(clippy::too_many_arguments)]
fn write_and_verify_patches(
    jobs: Vec<PatchJob>,
    renames: &mut Staged,
    targets: &[Target],
    bs: usize,
    rebuilt: &RebuiltStore,
    rebuilt_of: &HashMap<usize, usize>,
    adopted: &HashMap<usize, AdoptSrc>,
    cand_reader: &std::sync::Mutex<adopt::CandReader<'_>>,
    shortfall: Option<usize>,
    control: &control::RepairControl,
    mark: &mut impl FnMut(&str),
) -> Result<Vec<usize>, RepairError> {
    let block_size = bs as u64;
    // Publishable members that did NOT land - `status::publish_failed`.
    let mut unpublished: Vec<usize> = Vec::new();
    // (path to verify, target index, patched in place) - temps verify
    // before their rename, and only in-place patches may resume the
    // proof from the verify pass's MD5 snapshot (see [`Md5Resume`]).
    let mut checks: Vec<(PathBuf, usize, bool)> = Vec::new();
    // Shared by every writer thread. Adopted blocks come off the PINNED
    // donor handles (`pin_donor_sources`) through one mutex - adoption
    // is a handful of blocks per repair, and reopening donors by path
    // per thread would hand back the identity guarantee pinning bought.
    let write_blocks = |f: &File, t: &Target, copy_present: bool| -> Result<(), RepairError> {
        f.set_len(t.file.length)?;
        let src = if copy_present && t.exists && t.present.iter().any(|&p| p) {
            Some(File::open(&t.path)?)
        } else {
            None
        };
        for (i, &present) in t.present.iter().enumerate() {
            let g = t.first_slice + i;
            let off = i as u64 * block_size;
            let take = (t.file.length - off).min(block_size) as usize;
            // PER BLOCK, and this is the cancel with the consequences -
            // see `RepairError::Cancelled`, which states exactly what a
            // cancelled patch leaves behind. The guarantee that makes it
            // safe lives in this loop: a MISSING block is the only thing
            // written in place (`copy_present` is false for every
            // in-place job, so the `present` arm above is a temp-file
            // arm only), so a half-written in-place patch has strictly
            // more correct blocks than it started with and strictly none
            // fewer. Temps are removed by `cleanup` and nothing is
            // renamed in, so a cancel is re-runnable either way.
            //
            // It parks here too: a patch worker owns a static, disjoint
            // chunk of the job list and holds only its own destination
            // handle. A paused repair therefore stops with a target
            // part-written, which is the same state a cancel leaves and
            // the same state a re-run recovers from.
            control.gate_if_held()?;
            if present {
                if let Some(src) = &src {
                    let mut v = vec![0u8; take];
                    crate::disk::read_exact_at(src, &mut v, off)?;
                    crate::disk::write_all_at(f, &v, off)?;
                    control.step(control::RepairPhase::Write, take as u64);
                }
                continue;
            }
            if let Some(&mi) = rebuilt_of.get(&g) {
                rebuilt.write_block_to(mi, take, f, off)?;
                control.step(control::RepairPhase::Write, take as u64);
            } else if let Some(&s) = adopted.get(&g) {
                let data = cand_reader.lock_ok().read(s, take)?;
                crate::disk::write_all_at(f, &data, off)?;
                control.step(control::RepairPhase::Write, take as u64);
            }
        }
        Ok(())
    };
    // The patch's THREE passes are marked separately, because on the
    // single-large-member shape the phase as a whole is the largest
    // fixed cost on x86 and a single `patch` mark cannot say which pass
    // holds it: 3.07 s of a 5.94 s one-block repair on a Core Ultra 9
    // against 9 ms on an M5 Max, and LOWER at m=100 than at m=1, which
    // is the shape a per-block write cannot make
    // (research/PARFAST-SINGLE-MEMBER-REPAIR-FIXED-COST-2026-09-16.md).
    mark("patch: destinations opened");
    // Pass two: every target's blocks, across threads.
    // Sized from the JOBS and not from the set: a temp-staged member is
    // rewritten whole and an in-place one only where it was damaged, so
    // the two cost wildly different amounts and a bar over declared
    // lengths would crawl through one and jump through the other.
    control.begin(
        control::RepairPhase::Write,
        jobs.iter()
            .map(|j| {
                let t = &targets[j.ti];
                if j.tmp.is_some() {
                    t.file.length
                } else {
                    t.present.iter().filter(|&&p| !p).count() as u64 * block_size
                }
            })
            .sum(),
    );
    let write_results: Vec<Result<(), RepairError>> = if jobs.is_empty() {
        Vec::new()
    } else {
        let threads = crate::mem::cpu_workers().min(jobs.len()).max(1);
        let chunk = jobs.len().div_ceil(threads);
        let mut results: Vec<Option<Result<(), RepairError>>> =
            (0..jobs.len()).map(|_| None).collect();
        let targets_ref = targets;
        let write_blocks = &write_blocks;
        std::thread::scope(|s| {
            for (jchunk, rchunk) in jobs.chunks(chunk).zip(results.chunks_mut(chunk)) {
                s.spawn(move || {
                    for (job, r) in jchunk.iter().zip(rchunk) {
                        let t = &targets_ref[job.ti];
                        *r = Some(write_blocks(&job.file, t, job.tmp.is_some()));
                    }
                });
            }
        });
        results
            .into_iter()
            .map(|r| r.expect("patch worker filled every slot"))
            .collect()
    };
    mark("patch: blocks written");
    // Pass three: outcomes in `damaged` order. Handles close here, before
    // anything re-reads or renames what they wrote.
    for (job, res) in jobs.into_iter().zip(write_results) {
        let t = &targets[job.ti];
        match (res, job.tmp) {
            (Ok(()), None) => checks.push((t.path.clone(), job.ti, true)),
            (Ok(()), Some(tmp)) => checks.push((tmp, job.ti, false)),
            (Err(e), None) => {
                cleanup(renames);
                return Err(e);
            }
            (Err(e), Some(tmp)) => {
                let _ = std::fs::remove_file(&tmp);
                renames.retain(|(p, _)| *p != tmp);
                status::publish_failed(shortfall, &t.file.name, e)
                    .inspect_err(|_| cleanup(renames))?;
                unpublished.push(job.ti);
            }
        }
    }
    control.finish(control::RepairPhase::Write);
    mark("patch");
    // Whole-file MD5 for everything written - files are independent, so
    // verify across threads. Under the fast-check tier (see
    // `verify_pass1_tiered`) the proof is per block instead: the scan
    // ran no chain, so there is no `resume` state, and a full reread
    // chain here would be the whole wall of a single large member.
    let fast_check = crate::par2::fast_check_enabled();
    if !checks.is_empty() {
        let machine = crate::mem::cpu_workers();
        let threads = machine.min(checks.len()).max(1);
        let chunk = checks.len().div_ceil(threads);
        let mut results: Vec<Option<Result<bool, RepairError>>> =
            (0..checks.len()).map(|_| None).collect();
        let targets_ref = targets;
        std::thread::scope(|s| {
            for (cchunk, rchunk) in checks.chunks(chunk).zip(results.chunks_mut(chunk)) {
                s.spawn(move || {
                    for ((path, ti, in_place), r) in cchunk.iter().zip(rchunk) {
                        let t = &targets_ref[*ti];
                        *r = Some(if fast_check {
                            blocks_match_fast(path, &t.file, bs)
                        } else {
                            match &t.resume {
                                Some(res) if *in_place => md5_matches_resumed(path, &t.file, res),
                                _ => md5_matches(path, &t.file),
                            }
                        });
                    }
                });
            }
        });
        unpublished.extend(
            status::verify_results(&checks, results, targets, shortfall)
                .inspect_err(|_| cleanup(renames))?,
        );
    }
    mark("final verify");
    Ok(unpublished)
}
