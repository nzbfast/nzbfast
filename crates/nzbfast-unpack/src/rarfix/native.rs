//! The native in-process RAR extraction path: the vendored `rars`
//! engine driving a parsed volume set out to disk, with TODO 101's
//! volume-eating mode and the chase's resume ledger hanging off it.
//!
//! Split out of `rarfix.rs` verbatim under the TODO 106 recipe (the file
//! was at its size ceiling and the resume hook could not land in it) -
//! a move of the functions, not a redesign. The bomb-guard and
//! deferred-flush writers stay in the parent: the 7z and zip disk arms
//! use them too.

use super::*;
use tracing::{info, warn};

/// Post-repair: run the store-mode extraction over repaired volume files
/// on disk (a straight remap copy - repair already verified the bytes).
/// A success also returns the volume files it read, so a finalize caller
/// can delete exactly the spent set.
pub(crate) fn try_rars_native(
    dir: &std::path::Path,
    first: &std::path::Path,
    password: Option<&str>,
) -> Result<Vec<PathBuf>> {
    let volumes = stem_volume_set(dir, first)?;
    if volumes.is_empty() {
        anyhow::bail!(
            "no volumes found for {}",
            first.file_name().unwrap_or_default().to_string_lossy()
        );
    }
    // Parse WITH the password: header-encrypted (-hp) volumes need it just
    // to read their headers - without it every -hp set silently fell back
    // to the unrar subprocess (and failed outright where unrar is absent).
    let options = nzbkit::mem::rar_read_options(password.map(str::as_bytes));
    // One parse session for the whole set: repeated (salt, kdf count)
    // derivations run once instead of once per volume.
    let mut parse = rars::ReadSession::new(options);
    let archives = volumes
        .iter()
        .map(|path| parse.read_path(path))
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("parsing volumes: {e}"))?;
    // `volumes` and `archives` are the same set in the same order, which
    // is what lets §101's eating mode delete each volume as the extractor
    // finishes with it.
    write_archives_to_spending(dir, &archives, password, &volumes)?;
    Ok(volumes)
}

/// Stream a parsed RAR volume set out to `dir` under each entry's real
/// name, path-sanitized and bounded by the decompression-bomb guard.
/// Shared by the named-set path and the obfuscated-set path.
///
/// Output lands in an `ExtractStaging` dir and is published into `dir`
/// only once the whole set has decoded - the volumes being read are
/// reopened by path for every range, so nothing may be created beside
/// them while extraction runs.
pub(crate) fn write_archives_to(
    dir: &std::path::Path,
    archives: &[rars::Archive],
    password: Option<&str>,
) -> Result<()> {
    write_archives_to_spending(dir, archives, password, &[])
}

/// [`write_archives_to`] that also knows which FILE each archive was
/// parsed from, so a job running under TODO 101's volume-eating mode can
/// delete each one the moment the extractor is finished with it.
///
/// `sources[i]` must be the path `archives[i]` was read from; hand `&[]`
/// when the mapping is not known and the eating path is skipped entirely.
/// Eating additionally requires [`crate::eatvol::armed`] - the per-job
/// arming the daemon does once all of §101's gates have passed - so this
/// is inert for every ordinary unpack.
pub(crate) fn write_archives_to_spending(
    dir: &std::path::Path,
    archives: &[rars::Archive],
    password: Option<&str>,
    sources: &[PathBuf],
) -> Result<()> {
    // TODO 217's rewind lives HERE, not in the pass: a resumed prefix
    // that fails its verification against the re-decode aborts the
    // whole extraction from inside the entry writer, and the only
    // correct answer is to clear the ledger and run the pass once more
    // from byte zero - which is the old behaviour and always correct.
    // `with_mismatch_retry` carries the loop-proof. The one shape that
    // may not retry is a pass that has already eaten source volumes:
    // the retry would read files the first attempt deleted.
    let eaten_any = std::sync::atomic::AtomicBool::new(false);
    // TODO 205 follow-up: TODO 217's rewind above is a second go at ONE
    // set, so
    // the queue row's unpack lane must be put back to where this call
    // found it before the pass reports itself again. Without it the
    // first pass's figures were banked as a whole extra set and the
    // lane read at half the progress it had made. Taken here rather
    // than inside the closure (which is the retry), and replayed at the
    // top of every pass - on the first that restores the state to what
    // it already is. See [`crate::unpackprog::mark`].
    let mark = crate::unpackprog::mark();
    crate::resumeout::with_mismatch_retry(
        || !eaten_any.load(std::sync::atomic::Ordering::Relaxed),
        |mismatch| {
            mark.rewind();
            unpack_pass(dir, archives, password, sources, mismatch, &eaten_any)
        },
    )
}

/// One attempt of [`write_archives_to_spending`]'s extraction: plan the
/// resume, stage, extract, publish. Split from the wrapper so the
/// mismatch rewind can run it twice without duplicating a line of it.
fn unpack_pass(
    dir: &std::path::Path,
    archives: &[rars::Archive],
    password: Option<&str>,
    sources: &[PathBuf],
    mismatch: &crate::resumeout::MismatchFlag,
    eaten_any: &std::sync::atomic::AtomicBool,
) -> Result<()> {
    // Eating needs a source path for EVERY archive: a partial mapping
    // would delete some volumes and keep others, which is the worst of
    // both (space not really freed, retry-without-refetch already lost).
    let eating = crate::eatvol::armed() && !sources.is_empty() && sources.len() == archives.len();
    // Decompression-bomb guard: bound total extracted bytes at the target
    // filesystem's free space minus a reserve, so a crafted archive that
    // unpacks to far more than it downloaded (a store-mode "zip bomb")
    // can't fill the disk. It never trips on a legitimate large extract
    // that actually fits. Active wherever disk_stat answers, which is now
    // every platform we ship - windows included, since GetDiskFreeSpaceExW
    // landed; before that free_bytes was None there and this guard silently
    // did nothing.
    //
    // Under eating the volume bytes come back one file at a time, and
    // that is the entire point of the mode - so the guard has to grow as
    // they do, or it reads the disk as it stands at the FIRST byte
    // (which on a job that armed `low_disk` is nearly full by
    // definition) and kills the extraction the mode exists to rescue.
    //
    // It grows on DELIVERY, never on promise: see [`BombBudget`] for the
    // shape that pre-crediting `volume_bytes(sources)` broke, and why it
    // broke it on the commonest set of all.
    // The budget and the preallocation ceiling disagree about a volume
    // nothing could measure, so they are taken TOGETHER and not derived
    // from each other - see `extract_budget_and_prealloc_cap`, which
    // carries the incident that put this here.
    let (bomb_budget, free_for_output) =
        crate::rarfix::extract_budget_and_prealloc_cap(crate::diskfree::free_bytes(dir));
    let budget = BombBudget::fixed(bomb_budget);
    let credit = budget.credit_handle();
    let written = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    // Members a forfeited chase already wrote a good prefix of, so this
    // pass appends instead of re-extracting from byte zero. Read ONCE,
    // here, on the calling thread: the ledger is a thread-local (see
    // [`crate::resumeout::plan_pass`], which also carries the
    // duplicate-name refusal and clears the partials this pass declines).
    let member_names: Vec<String> = archives
        .iter()
        .flat_map(|a| a.members())
        .filter(|m| !m.meta.is_directory)
        .map(|m| m.meta.name_lossy())
        .collect();
    let resume = crate::resumeout::plan_pass(dir, &member_names);
    let resumed_bytes: u64 = resume.values().map(|(_, len, _)| *len).sum();
    // TODO 205: the queue row's unpack line reads this very counter.
    // Resumed bytes count as work already done, or the row would stall
    // short of its total by exactly the prefix this pass never writes.
    crate::unpackprog::watch(
        &written,
        preflight::archives_unpacked_total(archives),
        resumed_bytes,
    );

    let staging = ExtractStaging::new(dir)?;
    let stage_dir = staging.path().to_path_buf();
    // RAR5 file-copy and hard-link entries, which the engine skips: they
    // are written below from the members they name, and a set that names
    // something it never extracts is refused HERE, before a byte is
    // written or a volume eaten. Empty for a set without one, and then
    // nothing further below runs for it.
    let links = super::redirect::link_entries(archives);
    super::redirect::precheck(&stage_dir, archives, &links)?;
    let resumed_srcs: Vec<PathBuf> = if links.is_empty() {
        Vec::new()
    } else {
        resume.values().map(|(p, _, _)| p.clone()).collect()
    };
    let link_budget = (!links.is_empty()).then(|| (budget.clone(), written.clone()));
    // The vendored extractor drops each entry writer AFTER deciding
    // success on the decoded bytes, and BufWriter's Drop swallows its
    // flush error - so an ENOSPC/EIO on the final buffered tail would
    // publish a short file as a verified extraction (with the source
    // volumes possibly already eaten). DeferredFlushWriter records the
    // swallowed error here; checked below before publish.
    let flush_err: std::sync::Arc<std::sync::Mutex<Option<String>>> =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    let entry_flush_err = flush_err.clone();
    // Which resumed files this pass actually opened. Success hands them
    // to the ledger as finished; a failure takes them away, because an
    // appended-to partial is no longer the clean prefix the ledger's own
    // cleanup can recognise.
    let resumed_opened: std::sync::Arc<std::sync::Mutex<Vec<PathBuf>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let resumed_paths = resumed_opened.clone();
    let verify_flag = mismatch.clone();
    let open = move |meta: &rars::ExtractedEntryMeta| {
        let target = sanitized_entry_path(&stage_dir, &meta.name_lossy()).ok_or_else(|| {
            rars::Error::from(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "archive entry escapes output directory",
            ))
        })?;
        if meta.is_directory {
            std::fs::create_dir_all(&target)?;
            return Ok(Box::new(std::io::sink()) as Box<dyn std::io::Write>);
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // A resumed member is the one entry that does NOT stage: its
        // bytes are already in the output directory and there is no way
        // to append to them from a staging copy (a hardlink would share
        // the inode, so the writes would land in the published file
        // anyway - with none of the atomicity a staged copy implies).
        // Opened for WRITE without truncation, positioned at the mark.
        if let Some((path, len, crc)) = resume.get(meta.name_lossy().as_str()) {
            let f = crate::resumeout::open_at_mark(path, *len)?;
            resumed_paths.lock_ok().push(path.clone());
            return Ok(Box::new(DeferredFlushWriter {
                inner: crate::resumeout::ResumeWriter::verified(
                    *len,
                    *crc,
                    verify_flag.clone(),
                    BombGuardWriter {
                        inner: std::io::BufWriter::new(f),
                        written: written.clone(),
                        budget: budget.clone(),
                    },
                ),
                failed: entry_flush_err.clone(),
            }) as Box<dyn std::io::Write>);
        }
        let created = std::fs::File::create(target)?;
        // Reservation bounded by the free space this pass may use; the
        // engine writes 1 MiB chunks, so the BufWriter is pass-through.
        let _ = nzbkit::disk::preallocate_output(&created, meta.unpacked_size, free_for_output);
        let file = std::io::BufWriter::new(created);
        Ok(Box::new(DeferredFlushWriter {
            inner: BombGuardWriter {
                inner: file,
                written: written.clone(),
                budget: budget.clone(),
            },
            failed: entry_flush_err.clone(),
        }) as Box<dyn std::io::Write>)
    };
    // The volumes the eating pass actually deleted, reserved at publish
    // time: see `ExtractStaging::publish_into_reserving` (B120).
    let mut eaten_paths: Vec<PathBuf> = Vec::new();
    if eating {
        // TODO 101: and the row says so too. Set HERE as well as in the
        // tail that armed the mode, and the two are not redundant: the
        // tail's call is earlier, so a row says what is about to happen
        // before the first set is even parsed, while THIS one is the
        // truthful predicate - `eating` above also requires a source
        // path for every archive, and it is the only one the paths that
        // reach this pass without the tail (the obfuscated ladder, a
        // CLI run) ever make. Idempotent, so both firing is a no-op.
        crate::unpackprog::mark_eating();
        // Taken HERE, on the driving thread, because the delete
        // callback below runs on the extractor's walk and the ladder
        // registration is a thread-local - see
        // `UnpackProgress::note_eaten`, which carries what a
        // thread-local publish lost.
        let row = crate::unpackprog::live_cell();
        info!(
            target: "extract",
            "unpacking {} volume(s), deleting each as it is used up…",
            sources.len()
        );
        let mut eaten = 0usize;
        let mut bytes = 0u64;
        // A HARD delete, deliberately not the trash-aware helper: the
        // whole promise of the mode is that the space comes back this
        // instant, and a Trash on the same filesystem gives back nothing.
        // The callback is only ever reached for a volume rars has
        // finished reading - see the guarantees on
        // `extract_volumes_to_with_progress`.
        let consumed = |i: usize| {
            let Some(path) = sources.get(i) else { return };
            // symlink_metadata, and only single-link regular files
            // count: unlinking a symlink or one name of a hardlinked
            // file releases no data blocks, so crediting the target's
            // length would let the guard spend space the disk never
            // gave back - and meet real ENOSPC mid-extraction after
            // the source names are gone.
            let meta = std::fs::symlink_metadata(path).ok();
            let size = match &meta {
                Some(m) if m.is_file() && sole_link(m) => m.len(),
                _ => 0,
            };
            match std::fs::remove_file(path) {
                Ok(()) => {
                    eaten += 1;
                    eaten_paths.push(path.clone());
                    eaten_any.store(true, std::sync::atomic::Ordering::Relaxed);
                    bytes = bytes.saturating_add(size);
                    // TODO 101: the queue row's unpack line reads this,
                    // the same way it reads `written` above. Published
                    // per delete and not totalled at the end, so a pass
                    // that fails half way has still said what it freed.
                    if let Some(row) = &row {
                        row.note_eaten(size);
                    }
                    // The space is back NOW, so the guard may spend it
                    // now - and not one byte before. A volume we could
                    // not remove credits nothing, which is exactly what
                    // the warning below is about.
                    credit.fetch_add(size, std::sync::atomic::Ordering::Relaxed);
                }
                // Not fatal: extraction has already read this volume, so
                // a file we cannot remove costs space, not correctness.
                Err(e) => {
                    warn!(target: "extract", "could not remove spent volume {}: {e}", path.display())
                }
            }
        };
        let result = rars::extract_volumes_to_with_progress(
            archives,
            // The budgeted options, not bare ones: the parse above used
            // them, but the RAR5 window cap and execution policy are read
            // by the DECODE, so a bare set here let an untrusted header
            // size the dictionary ring outside the budget (VC-S1).
            nzbkit::mem::rar_read_options(password.map(str::as_bytes)),
            open,
            consumed,
        );
        if eaten > 0 {
            info!(
                target: "extract",
                "freed {eaten} spent volume(s) during extraction ({:.1} GB)",
                bytes as f64 / 1e9
            );
        }
        finish_resumed(&resumed_opened, result.is_ok());
        result.map_err(|e| anyhow::anyhow!("{e}"))?;
    } else {
        let result = rars::extract_volumes_to_with_options(
            archives,
            nzbkit::mem::rar_read_options(password.map(str::as_bytes)),
            open,
        );
        finish_resumed(&resumed_opened, result.is_ok());
        result.map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    if let Some(e) = flush_err.lock().unwrap_or_else(|p| p.into_inner()).take() {
        // The decode said yes and the device said no, on a file we were
        // APPENDING to - so it is short by an unknown amount with no
        // record of where. `finish_resumed` has already handed it to the
        // ledger as finished, which is wrong for this one path: take it
        // back and remove it, exactly as an extraction failure would.
        crate::resumeout::discard(&resumed_opened.lock_ok());
        anyhow::bail!("extracted file could not be fully written to disk: {e}");
    }
    if let Some((budget, written)) = &link_budget
        && let Err(e) = super::redirect::materialise(
            staging.path(),
            dir,
            &links,
            &resumed_srcs,
            budget,
            written,
        )
    {
        // The same answer as a short write above: the set did not
        // extract, so nothing it touched is handed on as finished.
        crate::resumeout::discard(&resumed_opened.lock_ok());
        return Err(e);
    }
    staging.publish_into_reserving(dir, &eaten_paths)
}

/// Hand the resumed files to the ledger through their mutex - the
/// entry callback runs on the extractor's own threads, so the list this
/// unlocks is the only settled view of what was opened.
fn finish_resumed(opened: &std::sync::Mutex<Vec<PathBuf>>, ok: bool) {
    crate::resumeout::finish(&opened.lock_ok(), ok);
}

/// True when the file has exactly one directory entry, so unlinking it
/// actually releases its blocks. Non-unix hosts cannot cheaply ask, and
/// hardlinked volume sets are a unix habit - treat single-link as true
/// there.
fn sole_link(m: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::MetadataExt::nlink(m) == 1
    }
    #[cfg(not(unix))]
    {
        let _ = m;
        true
    }
}
