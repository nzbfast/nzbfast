//! The blocking half of a completed job's finalization: unlock, the
//! identity ladder, the cleanup sweeps, and the rename/TV filing.
//!
//! Lifted out of `job.rs::finalize_completed_gen` whole under the size
//! gate (TODO 106). It is a verbatim move: the body ran inside a
//! `spawn_blocking` closure that captured exactly these values and
//! returned exactly these fields, so the cut is where the thread
//! boundary already was. Nothing here decides when it runs, what fence
//! it runs under, or what is written back - all three stay with the
//! caller.
//!
//! It advances the queue row's activity token as it goes
//! (`Daemon::note_tail_stage`). That is the whole reason this stretch
//! is worth naming: it is minutes of work on someone else's machine -
//! a password try-order walk, two third-party identity requests at ten
//! seconds apiece, a sweep, a rename - and until it did, every second
//! of it rendered as "unpacking" on the row.

use super::*;

/// Everything the blocking pass hands back, in the order the caller
/// writes it onto the record. A struct rather than the nine-tuple this
/// was, because the tuple had already outgrown being readable at the
/// call site and `clippy::type_complexity` says so.
pub struct FinalizeOutcome {
    pub(super) needs_pw: bool,
    /// The unlock ladder's own reason for refusing, when it named one.
    ///
    /// Today only a bomb verdict, and it is not a password story at
    /// all: the set may well open with the first candidate once there is
    /// room, so `needs_pw` stays false and the row must not send the
    /// user off to find a password that was never the problem. Written
    /// onto `fail_message` by the caller, which is where a *arr reads
    /// the job's verdict.
    pub(super) unlock_refused: Option<String>,
    pub(super) pw_used: Option<String>,
    pub(super) blocked_by: String,
    pub(super) moved: Option<PathBuf>,
    pub(super) filed_sfx: Option<String>,
    pub(super) filed_ttl: Option<String>,
    pub(super) ident: crate::identity::Identity,
    pub(super) identified: String,
    pub(super) cleaned: (usize, usize, bool),
    /// TODO 358 item 13: the payload held an executable a media-shaped
    /// job never ships, and this is the sentence the job FAILS with.
    /// `Some` means the pass stopped there: nothing was published over a
    /// previous copy, renamed, filed or queued for the mover, so the
    /// caller files the record Failed and the *arr re-grabs.
    pub(super) refused: Option<String>,
}

impl FinalizeOutcome {
    /// What a PANICKED pass leaves behind. The files are untouched -
    /// the panic aborted the body before or during them - so every
    /// field is the "nothing happened" value and the note points the
    /// user at Retry, which re-runs this whole tail.
    pub(super) fn crashed() -> Self {
        FinalizeOutcome {
            blocked_by:
                "post-processing did not finish (internal error) - retry the job to re-run it"
                    .to_string(),
            ..Self::refused(None)
        }
    }

    /// The pass stopped before any step that publishes: every field is
    /// the "nothing happened" value, and `refused` carries why.
    fn refused(why: Option<String>) -> Self {
        FinalizeOutcome {
            needs_pw: false,
            unlock_refused: None,
            pw_used: None,
            blocked_by: String::new(),
            moved: None,
            filed_sfx: None,
            filed_ttl: None,
            ident: crate::identity::Identity::default(),
            identified: String::new(),
            cleaned: (0, 0, false),
            refused: why,
        }
    }
}

/// `publish_over_previous`, but only while `canon` is still ours to take
/// over - asked again at publish time, under `add_lock`.
///
/// `Job::replaces` is decided ONCE, at add (or at a retry's refile), and
/// the canonical directory can change hands in the minutes or hours the
/// replacement spends downloading: the completed result it was meant to
/// replace is deleted with its files, and a NEW add of the same name is
/// then handed the free canonical folder. The bare hand-over renames
/// whatever sits at `canon` aside and the settle deletes it, so the
/// replacement finished by moving the newer job's payload out of the way
/// and removing it - while that job might still be writing into it
/// (9 Nov 2026 sweep A11).
///
/// So the claim is re-read with the rule a FRESH placement uses,
/// `dir_claim_for_add`, because that is what taking a directory over is.
/// `Payload` - a completed record of OURS still names the directory and
/// it is there - is the take-over `replaces` was recorded for. `Free` is
/// a name with nothing on it to protect: absent, empty, or a failed
/// record's leftovers, which an add would reuse in place by the same
/// rule. `Active` (a queued or running job's ground) and `Occupied`
/// (files that no record of ours names) keep the replacement in its own
/// directory, which is the outcome a refused rename already has, so the
/// caller needs no new arm.
///
/// UNDER `add_lock`, check and renames together: every directory
/// decision runs under it (enqueue, retry, recategorize, park's filing
/// window), so an add cannot choose the canonical name between the
/// re-read and the rename into it. The renames are two metadata
/// operations, which is what makes holding it across them affordable.
/// `dir_claim_for_add` locks every record in both lists, so no job lock
/// may be held here - and this pass holds none.
///
/// Generic over the hand-over only because `Published` is private to
/// `job_publish`; the finalize pass passes `publish_over_previous`.
pub(crate) fn publish_over_previous_if_ours<T>(
    d: &Daemon,
    out_dir: &std::path::Path,
    canon: &std::path::Path,
    publish: impl FnOnce() -> Option<T>,
) -> Option<T> {
    let _deciders = d.add_lock.lock_ok();
    match d.dir_claim_for_add(canon) {
        DirClaim::Payload | DirClaim::Free => publish(),
        claim => {
            let why = match claim {
                DirClaim::Active => "a queued or running job holds it",
                _ => "it holds files no record of ours names",
            };
            info!(
                target: "replace",
                "{} is no longer the result this download was set to replace ({why}) - \
                 keeping the new download in {}",
                canon.display(),
                out_dir.display()
            );
            None
        }
    }
}

/// The pass itself. Runs on a blocking thread; takes owned values only,
/// exactly as the closure it replaces did.
#[expect(clippy::too_many_arguments)]
pub(super) fn finalize_payload(
    d3: Arc<Daemon>,
    nzo3: String,
    out2: PathBuf,
    repl2: Option<PathBuf>,
    pw2: Option<String>,
    nzb2: PathBuf,
    site2: String,
    name2: String,
    crc2: u32,
    exts: Vec<String>,
    cat2: String,
    tv2: bool,
) -> FinalizeOutcome {
    // Test hook: hold this job's tail open the way the field
    // does (a Finder-trash stall, a NAS move), so the queue
    // suite can pin the window where the NEXT job has drained
    // but is still Downloading behind this tail. No effect
    // unless the suite sets it.
    if let Some(ms) = std::env::var("NZBFAST_TEST_STALL_FINALIZE_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
    // TODO 358 item 13 (D2): refuse an executable in a media-shaped
    // job, FIRST. Everything below can publish this payload - the A6
    // hand-over takes the canonical directory, the rename and filing
    // move it, and the mover relocates it once this returns - so the
    // question is asked while the payload still sits where it
    // downloaded. The one-pass extraction has already written the
    // archive members out by now, which is why this reads the folder
    // rather than an archive listing; a set that is still LOCKED is
    // asked again after the unlock below opens it.
    if let Some(why) = crate::exerefuse::refuse_executables(&d3, &out2, &name2, &cat2) {
        return FinalizeOutcome::refused(Some(why));
    }
    // A6: this job downloaded beside a previous
    // successful result of the same name. It verified,
    // so it takes the canonical directory over now -
    // before the unlock / still-packed / cleanup /
    // rename steps below, every one of which reads the
    // finished directory and must see the final one.
    //
    // NOT SETTLED HERE. The hand-over parks the previous result and
    // leaves it parked; whether it is deleted or put back is decided at
    // the END of this pass, once the unlock ladder below has said
    // whether the replacement is usable at all. It used to delete the
    // old copy inside the call, which is minutes before that answer
    // exists: an encrypted RAR set completes with its volumes locked by
    // design (the arm just below is what handles it), so a re-add
    // carrying a password nobody has destroyed the user's working
    // unpacked copy of that release and left a folder of archives
    // nothing can open. See `job_publish::Published`. (N1,
    // reports/code-audit-2026-09-17.)
    let mut out2 = out2;
    //
    // And only over a canonical directory that is STILL that previous
    // result: `replaces` was fixed at add, and the name can have changed
    // hands since (9 Nov 2026 sweep A11) - see
    // `publish_over_previous_if_ours`.
    let mut published = repl2.and_then(|canon| {
        publish_over_previous_if_ours(&d3, &out2, &canon, || publish_over_previous(&out2, &canon))
    });
    let mut moved: Option<PathBuf> = None;
    if let Some(p) = &published {
        out2 = p.dir().to_path_buf();
        moved = Some(out2.clone());
    }
    let mut needs_pw = false;
    let mut unlock_refused: Option<String> = None;
    let mut pw_used: Option<String> = None;
    let mut locked_name = String::new();
    if let Some(vol) = crate::unlockpw::encrypted_archive(&out2) {
        // A password try-order walk can be a long stretch of real
        // work (every candidate is an extraction attempt), and it
        // is the one tail stage a user can act on - so name it
        // rather than let it read as "unpacking" like everything
        // else used to.
        d3.note_tail_stage(&nzo3, "unlocking");
        locked_name = vol
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        // §99 try-order keys, read once per locked job: which
        // site supplied the NZB, and who posted it.
        let poster2 = crate::smart::nzb_poster(&nzb2);
        // A refusal that NAMED itself ends the whole walk below rather
        // than being read as "this password did not work" once per
        // candidate. See [`crate::unlockpw::unlock`]. The reason travels in
        // an argument rather than a capture so that the walk can read it
        // between attempts.
        let mut refused: Option<String> = None;
        let spend =
            |pw: &str, refused: &mut Option<String>| match crate::unlockpw::unlock(&out2, pw) {
                Ok(()) => true,
                Err(why) => {
                    *refused = why;
                    false
                }
            };
        match pw2.as_deref() {
            Some(pw) if spend(pw, &mut refused) => {
                // The job's own password worked - refresh the
                // §99 association so the next job from this
                // site or poster tries it first.
                d3.record_unlock_password(&site2, &poster2, pw);
            }
            _ => {
                // SAB/NZBGet-parity passwords file: the job's
                // own password is absent (or just failed), so
                // try the file's candidates - read fresh, so a
                // line added minutes ago counts, in §99 order
                // (site association, poster association, then
                // the file top to bottom). The winner is
                // recorded onto the job below - history then
                // shows has_password, and a retry of this job
                // reuses it directly.
                //
                // A loop rather than `find`, for the stand-down: the
                // walk stops at a named refusal, including one the job's
                // own password already raised above. It is the disk, and
                // every candidate below meets the same one - a full disk
                // used to burn the entire file and then blame the
                // passwords in it.
                let mut winner: Option<(usize, usize, String)> = None;
                let cands = d3.read_unpack_passwords_for_indexed(&site2, &poster2);
                let total = cands.len();
                for (attempt, (entry, pw)) in cands.into_iter().enumerate() {
                    if refused.is_some() {
                        break;
                    }
                    if spend(&pw, &mut refused) {
                        winner = Some((entry, attempt + 1, pw));
                        break;
                    }
                }
                match winner {
                    Some((entry, attempt, pw)) => {
                        // §99: WHICH entry, never the value - the entry
                        // number is the file's own and the only thing
                        // about a password that is safe to log, and the
                        // attempt is what says whether the try-order
                        // earned its keep on this job. Naming both is
                        // the whole diagnostic: an unlock that keeps
                        // landing on attempt 1 is the heuristic
                        // working, and one that walks the file every
                        // time is a site key that never matches.
                        // Deliberately the log and NOT the job report -
                        // that meta is a whitelist and a password entry
                        // has no business in a file the user may share.
                        info!(
                            target: "unlock",
                            "{name2:?}: unlocked with passwords-file entry {entry} of {total}, \
                             on attempt {attempt}"
                        );
                        d3.record_unlock_password(&site2, &poster2, &pw);
                        pw_used = Some(pw);
                    }
                    None if refused.is_some() => {
                        // Not a password story: nothing here was ever
                        // tested against the archive. The reason is the
                        // job's verdict and the 🔑 is not raised.
                        warn!(target: "unlock", "{name2:?}: the unlock was refused - {}",
                            refused.as_deref().unwrap_or_default());
                        unlock_refused = refused.take();
                    }
                    None => {
                        info!(
                            target: "unlock",
                            "{name2:?}: volumes are password-protected - set a password to unpack"
                        );
                        needs_pw = true;
                    }
                }
            }
        }
        // TODO 358 item 13, the second ask: the unlock just wrote the
        // members out, and the first ask above could only see the
        // volumes. A refusal here undoes an A6 hand-over the same way a
        // still-locked replacement does, so the previous copy is what
        // stays under the canonical name.
        if !needs_pw
            && unlock_refused.is_none()
            && let Some(why) = crate::exerefuse::refuse_executables(&d3, &out2, &name2, &cat2)
        {
            // A rollback that cannot complete leaves the payload at the
            // canonical directory, and the record has to say so.
            let mut stuck = None;
            if let Some(p) = published.take() {
                let dir = p.dir().to_path_buf();
                if !p.roll_back() {
                    stuck = Some(dir);
                }
            }
            return FinalizeOutcome {
                pw_used,
                moved: stuck,
                ..FinalizeOutcome::refused(Some(why))
            };
        }
    }
    // Something in a SUCCESSFUL job is still packed
    // and could not be unpacked (today: a zip that is
    // damaged, encrypted with no working password, or
    // uses a method this build does not carry - store
    // and deflate zips have unpacked natively since
    // 30 Jul 2026). Read off the finished directory rather
    // than threaded out of the engine, exactly like
    // the encrypted-volume check above - which also
    // means a resumed or retried job reports it
    // just the same.
    //
    // Sidecars only. A zip that IS the payload
    // fails the job outright now, so it arrives
    // here as a fail_message and never reaches
    // this block; what is left is the
    // `Subs/subs.zip` beside a feature that
    // unpacked fine, which is worth saying and is
    // not worth failing over.
    let mut blocked_by = crate::unsupported_archive_present(&out2)
        .filter(|u| !u.blocking)
        .map(|u| u.display)
        .unwrap_or_default();
    // "never ask" prompt mode: the job completes with the set
    // left packed for manual extraction, and since no failure
    // text will say so, the amber still-packed note has to
    // carry the WHY - the locked archive's own name.
    if needs_pw && blocked_by.is_empty() && d3.password_prompt.lock_ok().as_str() == "never" {
        blocked_by = locked_name;
    }
    // BEFORE the sweeps: the .par2 sidecars the fingerprint
    // rung reads are exactly what a cleanup rule deletes, and
    // `keep_media_only` inside finalize_names deletes them
    // whether or not one is configured.
    // Up to two third-party requests (srrdb, xREL), ten seconds
    // apiece before they give up. On a machine that cannot reach
    // either, this stage alone is twenty seconds of a row that
    // used to say "unpacking".
    d3.note_tail_stage(&nzo3, "identifying");
    let ident = if needs_pw {
        // A still-locked job has no unpacked payload to inspect
        // and no name to teach anything, and its archive headers
        // never parsed - so there is nothing to ask about.
        crate::identity::Identity::default()
    } else {
        crate::naming::resolve_identity(&d3, &nzo3, &out2, &name2, crc2)
    };
    // The counts survive into the job record now (see
    // Job::cleaned_files): these sweeps delete files out of a
    // finished download under settings and defaults, and nothing
    // in the UI ever said so. Whether the deletes were
    // recoverable is read AFTER the sweeps run - the setting is
    // live and the drawer renders later, so only this moment
    // knows - and reading it after means a Trash that latched
    // unresponsive mid-sweep reports "removed", never a Trash
    // that was not really used.
    d3.note_tail_stage(&nzo3, "renaming");
    let mut cleaned = (0usize, 0usize);
    // A still-locked job keeps its archives whatever the list
    // names: they are the payload, parked for the password that
    // unpacks them, and an unlock re-runs this whole pass, the
    // ordinary sweep included, once one opens them. A list naming `rar` / `7z` used to delete
    // them here, leaving that password nothing to open. The rest
    // of the list still applies, so an unlocked job's sweep and
    // a locked job's non-archive deletes are both unchanged.
    let still_locked = needs_pw || unlock_refused.is_some();
    if !exts.is_empty() {
        cleaned = if still_locked {
            crate::smart::cleanup_sparing_archives(&out2, &exts)
        } else {
            crate::smart::cleanup(&out2, &exts)
        };
    }
    // Auto-rename & cleanup run only once the payload is
    // actually unpacked (a still-locked job has no media
    // to rename or non-junk to keep). "Cleanup" there is
    // `finalize_names`' own junk sweep, the `!needs_pw` arm
    // below; the `cleanup_exts` sweep just above has run on
    // a still-locked job too since M23 introduced it, which
    // predates the locked-job arm - sparing its archives.
    // `.or(moved)`: a renamed/relocated folder wins,
    // but an A6 hand-over with no rename still has to
    // report its new directory.
    //
    // The suffix comes back with it: it is what filing
    // wrote onto the files, and only this moment knows
    // it. A still-locked job never got that far, so it
    // has none to record (None, not "").
    // THE HAND-OVER IS SETTLED HERE, and this is the whole of N1.
    //
    // Everything above has run against the payload at its published
    // location, and only now is it known whether that payload is any use
    // to anybody: `needs_pw` says the archives are still locked and no
    // password we hold opens them, and `unlock_refused` says the ladder
    // stood down without testing one (today a bomb verdict). Under
    // either, the replacement is a folder of archives and the previous
    // result was a watchable release - so the swap is undone and both
    // copies survive, the old one back under the canonical name and the
    // new one back in the directory it downloaded into, ready for the
    // Retry that a password makes work.
    //
    // A rollback that cannot complete is reported and nothing is
    // deleted: `moved` then still points at the canonical directory,
    // which is where the payload actually is.
    let unusable = still_locked;
    if let Some(p) = published.take() {
        if unusable {
            // The directory the replacement goes BACK to - never `out2`,
            // which is the canonical path the hand-over published to and,
            // once the rollback below lands, the previous result's folder
            // again. Taking `out2` here pointed every later step at the
            // previous download: keep-media-only swept its files and the
            // refused replacement was named over it (18 Nov 2026 sweep F01).
            let from = p.from().to_path_buf();
            let back = p.dir().to_path_buf();
            if p.roll_back() {
                warn!(
                    target: "replace",
                    "{name2:?}: the replacement is still locked, so {} is back and this \
                     job's payload is at {} - retry it with a password",
                    back.display(),
                    from.display()
                );
                // `finalize_names` is skipped for a still-locked job
                // (see below), so nothing downstream has committed to
                // the published path yet.
                out2 = from;
                moved = None;
            }
        } else {
            p.commit();
        }
    }
    let mut filed_sfx = None;
    let mut filed_ttl = None;
    let mut identify = String::new();
    // UX §18: set only when the relocation stopped part way and
    // left the payload in two directories. Nothing else in the
    // record can say so - `moved` follows the bytes that made
    // it, which is exactly what makes the other half invisible.
    //
    // Gated on the WHOLE unlock outcome, not `needs_pw` alone: a named
    // refusal (`unlock_refused`) leaves `needs_pw` false, and its payload
    // is just as undelivered - an archive the walk could not take, or a
    // set it would not open for want of disk. Renaming and the
    // keep-media-only sweep over that folder delete by exclusion, and
    // the packed archive is exactly what they exclude (18 Nov 2026
    // sweep F01).
    if !still_locked {
        // Rename off the canonical name when an oracle supplied
        // one: `name2` is what the submitter called this and
        // stays on the record, but it is not necessarily what
        // the release IS.
        let naming = if ident.name.is_empty() {
            name2.as_str()
        } else {
            ident.name.as_str()
        };
        let post_year = match post_year_of(&nzb2) {
            0 => crate::identify::current_year(),
            y => y,
        };
        let done = crate::naming::finalize_names(
            &d3,
            &out2,
            &FinalizeJob {
                name: naming,
                cat: &cat2,
                tv_sort: tv2,
                post_year,
            },
        );
        moved = done.moved.or(moved);
        filed_sfx = Some(done.suffix);
        filed_ttl = Some(done.filed_title);
        identify = done.identify;
        cleaned.0 += done.swept;
    }
    let cleaned = (
        cleaned.0,
        cleaned.1,
        crate::smart::delete_to_trash() && !crate::smart::trash_unresponsive(),
    );
    FinalizeOutcome {
        needs_pw,
        unlock_refused,
        pw_used,
        blocked_by,
        moved,
        filed_sfx,
        filed_ttl,
        ident,
        identified: identify,
        cleaned,
        refused: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The defect these stage tokens exist for.
    ///
    /// The pipeline's last activity word is `"extracting"`, written when
    /// the disk-unpack ladder begins, and only `park` ever removes the
    /// entry. Nothing wrote to the map in between, so this whole pass -
    /// unlock, identity, sweeps, rename - reported itself as an unpack,
    /// and so did the post-job script and the history write behind it.
    /// A tester watched four to five minutes of that on a 389 MB
    /// release and reported the job as hung, which is the only sensible
    /// reading of a word that never changes.
    ///
    /// Asserted as "not extracting" rather than as one exact token: the
    /// point is that the pass stops making a claim that has become
    /// false, not that it ends on any particular stage.
    #[test]
    fn the_tail_stops_calling_itself_an_unpack() {
        let dir = std::env::temp_dir().join(format!("nzbfast-tailstage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let d = crate::testutil::test_daemon(&dir);
        // Exactly where `get/tail.rs` leaves it.
        d.hub
            .activity
            .lock_ok()
            .insert("nzo-tailstage".into(), "extracting");
        // The identity ladder reaches srrdb and xREL, which a unit test
        // has no business calling. Off: the stage token is stamped
        // before the ladder either way, which is what is under test.
        d.identity_lookup.store(false, Ordering::Relaxed);
        let out = finalize_payload(
            d.clone(),
            "nzo-tailstage".into(),
            dir.clone(),
            None,
            None,
            dir.join("job.nzb"),
            String::new(),
            "Some.Release.S01E01.1080p-GRP".into(),
            0,
            Vec::new(),
            String::new(),
            false,
        );
        assert!(!out.needs_pw, "an empty directory holds no locked archive");
        assert_ne!(
            d.hub.activity.lock_ok().get("nzo-tailstage").copied(),
            Some("extracting"),
            "the tail must stop reporting an unpack once unpacking is over"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 9 Nov 2026 sweep A11: a replacement takes the canonical directory
    /// over only while it still holds the result it was set to replace.
    ///
    /// The field sequence: A completes at `Name`; B is added as `Name.2`
    /// replacing it; A is deleted with its files; C is added and handed
    /// the now-free `Name`; B completes. The hand-over used to rename
    /// whatever sat at `Name` aside and settle it into the Trash - C's
    /// payload, possibly mid-download. Both of C's states are asserted (a
    /// queued record on the folder, and the files left behind once its
    /// row was cleared), and the record-of-ours case beside them, because
    /// a guard that refused every take-over would pass the first two.
    #[test]
    fn a_replacement_never_takes_over_a_canonical_folder_that_changed_hands() {
        let dir = crate::testutil::scratch_dir("nzbfast-replace-recheck", "a11");
        let d = crate::testutil::test_daemon(&dir);
        let canon = dir.join("Name");
        let mine = dir.join("Name.2");
        let fresh = |p: &std::path::Path, file: &str| {
            let _ = std::fs::remove_dir_all(p);
            std::fs::create_dir_all(p).unwrap();
            std::fs::write(p.join(file), file.as_bytes()).unwrap();
        };
        let try_publish = || {
            publish_over_previous_if_ours(&d, &mine, &canon, || {
                publish_over_previous(&mine, &canon)
            })
        };

        // C queued on the canonical folder.
        fresh(&canon, "c.mkv");
        fresh(&mine, "b.mkv");
        let c = crate::testutil::jv(
            "nzo-a11-c",
            "Name",
            serde_json::json!({"out_dir": canon.to_string_lossy()}),
        );
        d.queue.lock_ok().push_back(c.clone());
        assert!(try_publish().is_none(), "took over a queued job's folder");
        assert!(canon.join("c.mkv").exists() && mine.join("b.mkv").exists());

        // C's row cleared, its files kept: nobody of ours names them.
        d.queue.lock_ok().clear();
        assert!(try_publish().is_none(), "took over files no record names");
        assert!(canon.join("c.mkv").exists() && mine.join("b.mkv").exists());

        // The case `replaces` exists for: our completed result is there.
        let a = crate::testutil::rec(
            "nzo-a11-a",
            serde_json::json!({"out_dir": canon.to_string_lossy()}),
        );
        d.history.lock_ok().push(a);
        let p = try_publish().expect("our own completed result is replaced");
        assert!(
            canon.join("b.mkv").exists(),
            "the replacement is on the name"
        );
        drop(p);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A header-encrypted 7-Zip container: the file list and the payload
    /// are both behind the key, which is the shape a locked release is
    /// posted in and the one `unlockpw::encrypted_archive` answers yes
    /// about.
    fn locked_archive_bytes(key: &str, data: &[u8]) -> Vec<u8> {
        use sevenz_rust2::{
            ArchiveEntry, ArchiveWriter, Password, encoder_options::AesEncoderOptions,
        };
        let mut w = ArchiveWriter::new(std::io::Cursor::new(Vec::new())).unwrap();
        w.set_encrypt_header(true);
        w.set_content_methods(vec![AesEncoderOptions::new(Password::from(key)).into()]);
        w.push_archive_entry(ArchiveEntry::new_file("movie.mkv"), Some(data))
            .unwrap();
        w.finish().unwrap().into_inner()
    }

    /// N1 (reports/code-audit-2026-09-17): a REPLACEMENT that turns out
    /// to be locked does not cost the user the copy it replaced.
    ///
    /// A re-add of a release the user already has downloads beside the
    /// previous result and takes the canonical directory over once it
    /// verifies - and verifying is not the same as being usable. An
    /// encrypted RAR or 7z set completes with its volumes still locked
    /// BY DESIGN: the unlock ladder runs afterwards, in this very
    /// function, and can end with no password that opens it. Publication
    /// deleted the previous result before that ladder had run, so a
    /// re-add carrying a password nobody has replaced a watchable,
    /// unpacked release with a folder of archives nothing can open -
    /// against a publication contract that says in as many words that a
    /// re-add which never finishes costs the user nothing.
    ///
    /// Both directories are read back by their BYTES here. Asserting on
    /// `moved` alone would have passed on the defect: the paths were
    /// right, and the data was gone.
    #[test]
    fn a_locked_replacement_leaves_the_previous_payload_intact() {
        let root = std::env::temp_dir().join(format!(
            "nzbfast-a6-locked-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let d = crate::testutil::test_daemon(&root);
        d.identity_lookup.store(false, Ordering::Relaxed);

        // The release the user already has, unpacked and watchable.
        let canon = root.join("Some.Release.2024.1080p-GRP");
        std::fs::create_dir_all(&canon).unwrap();
        const GOOD: &[u8] = b"the previous, unpacked, watchable copy";
        std::fs::write(canon.join("movie.mkv"), GOOD).unwrap();
        // The completed record of ours that `replaces` was recorded
        // against: the hand-over re-reads the claim at publish time
        // (9 Nov 2026 sweep A11), and a folder no record names is not
        // ours to take over.
        d.history.lock_ok().push(crate::testutil::rec(
            "nzo-a6-previous",
            serde_json::json!({"out_dir": canon.to_string_lossy()}),
        ));

        // The re-add, downloaded beside it: it VERIFIED, and every one
        // of its archives is locked with a password nobody here holds.
        let fresh = root.join("Some.Release.2024.1080p-GRP.2");
        std::fs::create_dir_all(&fresh).unwrap();
        let payload: Vec<u8> = (0..40_000u32).map(|i| (i * 11 + 5) as u8).collect();
        std::fs::write(
            fresh.join("release.7z"),
            locked_archive_bytes("a-key-nobody-here-has", &payload),
        )
        .unwrap();

        let out = finalize_payload(
            d.clone(),
            "nzo-a6-locked".into(),
            fresh.clone(),
            Some(canon.clone()),
            None,
            root.join("job.nzb"),
            String::new(),
            "Some.Release.2024.1080p-GRP".into(),
            0,
            Vec::new(),
            String::new(),
            false,
        );

        assert!(
            out.needs_pw,
            "the replacement is locked and no password opens it"
        );
        assert_eq!(
            std::fs::read(canon.join("movie.mkv")).unwrap(),
            GOOD,
            "the previous payload was destroyed by a replacement that cannot be opened"
        );
        assert!(
            fresh.join("release.7z").is_file(),
            "the locked replacement must survive for the retry a password makes work"
        );
        assert_eq!(
            out.moved, None,
            "a rolled-back hand-over must not report a new directory"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A cleanup list that names archive extensions must never take the
    /// archives of a job that is still LOCKED.
    ///
    /// The `cleanup_exts` sweep runs on every finished job, and an
    /// encrypted set completes with its volumes still packed by design:
    /// they are parked for the password that unlocks them, and an
    /// unlock re-runs this pass, sweep included, once one opens them. A list naming
    /// `rar` / `7z` (a common "tidy up after extraction" setup) used to
    /// delete those volumes on the spot, so the password supplied later
    /// had nothing left to open. Everything else the list names still
    /// goes, which is the control half: the `.nfo` must be swept, or a
    /// rule that skipped the sweep wholesale would pass this too.
    #[test]
    fn a_cleanup_list_never_takes_a_locked_jobs_archive_volumes() {
        let dir = std::env::temp_dir().join(format!(
            "nzbfast-locked-cleanup-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let d = crate::testutil::test_daemon(&dir);
        d.identity_lookup.store(false, Ordering::Relaxed);

        let payload: Vec<u8> = (0..40_000u32).map(|i| (i * 7 + 3) as u8).collect();
        std::fs::write(
            dir.join("release.7z"),
            locked_archive_bytes("a-key-nobody-here-has", &payload),
        )
        .unwrap();
        // RAR volumes beside it, by name and by magic. Their bodies are
        // not real archives; what is under test is that the sweep spares
        // the SHAPE, whatever the unlock ladder made of the contents.
        std::fs::write(dir.join("other.rar"), b"Rar!\x1a\x07\x00 head").unwrap();
        std::fs::write(dir.join("other.r00"), b"continuation bytes").unwrap();
        std::fs::write(dir.join("release.nfo"), b"notes").unwrap();

        let exts = crate::smart::parse_ext_list("rar, r00, 7z, nfo");
        let out = finalize_payload(
            d.clone(),
            "nzo-locked-cleanup".into(),
            dir.clone(),
            None,
            None,
            dir.join("job.nzb"),
            String::new(),
            "Some.Release.2024.1080p-GRP".into(),
            0,
            exts,
            String::new(),
            false,
        );

        assert!(out.needs_pw, "the 7z is locked and no password opens it");
        for kept in ["release.7z", "other.rar", "other.r00"] {
            assert!(
                dir.join(kept).is_file(),
                "{kept} is a locked job's archive volume and the cleanup list deleted it"
            );
        }
        assert!(
            !dir.join("release.nfo").exists(),
            "the rest of the cleanup list must still apply to a locked job"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The control arm, and the one that keeps A6 doing its job: a
    /// replacement that IS usable still takes the canonical directory
    /// over, and the previous result goes.
    ///
    /// Without this, "never delete the old copy" would pass the test
    /// above and silently turn every re-add into two directories.
    #[test]
    fn a_usable_replacement_still_takes_over_and_the_previous_copy_goes() {
        let root = std::env::temp_dir().join(format!(
            "nzbfast-a6-usable-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let d = crate::testutil::test_daemon(&root);
        d.identity_lookup.store(false, Ordering::Relaxed);

        let canon = root.join("Some.Release.2024.1080p-GRP");
        std::fs::create_dir_all(&canon).unwrap();
        std::fs::write(canon.join("movie.mkv"), b"the older copy").unwrap();
        // The completed record of ours that `replaces` was recorded
        // against: the hand-over re-reads the claim at publish time
        // (9 Nov 2026 sweep A11), and a folder no record names is not
        // ours to take over.
        d.history.lock_ok().push(crate::testutil::rec(
            "nzo-a6-previous",
            serde_json::json!({"out_dir": canon.to_string_lossy()}),
        ));

        let fresh = root.join("Some.Release.2024.1080p-GRP.2");
        std::fs::create_dir_all(&fresh).unwrap();
        const BETTER: &[u8] = b"the re-download, unpacked and nothing locked";
        std::fs::write(fresh.join("movie.mkv"), BETTER).unwrap();

        let out = finalize_payload(
            d.clone(),
            "nzo-a6-usable".into(),
            fresh.clone(),
            Some(canon.clone()),
            None,
            root.join("job.nzb"),
            String::new(),
            "Some.Release.2024.1080p-GRP".into(),
            0,
            Vec::new(),
            String::new(),
            false,
        );

        assert!(!out.needs_pw, "nothing here is locked");
        // `moved` is where the payload ENDED UP, which is not necessarily
        // the canonical path: auto-renaming runs for an unlocked job and
        // files the folder under the name the release turned out to
        // have. What matters here is that the hand-over was COMMITTED -
        // the replacement's bytes are the survivor and neither the old
        // copy nor the staging directory is still sitting there.
        let home = out.moved.clone().expect("a published job reports a home");
        // By BYTES and not by name: filing renames the media file onto
        // the release name as well as the folder, so the survivor is
        // read off whatever single file is in there.
        let landed: Vec<Vec<u8>> = std::fs::read_dir(&home)
            .expect("the published directory")
            .flatten()
            .map(|e| std::fs::read(e.path()).unwrap_or_default())
            .collect();
        assert_eq!(
            landed,
            vec![BETTER.to_vec()],
            "the published directory does not hold the replacement's bytes"
        );
        assert!(!fresh.exists(), "the staged directory was left behind");
        assert!(
            home == canon || !canon.exists(),
            "the previous result survived a committed hand-over at {}",
            canon.display()
        );
        // And no parked copy survives a committed hand-over.
        let left: Vec<String> = std::fs::read_dir(&root)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.contains(crate::job::REPLACED_SUFFIX))
            .collect();
        assert!(left.is_empty(), "parked copies left behind: {left:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// TODO 358 item 13: a refused replacement never takes the canonical
    /// directory over. The refusal is asked BEFORE the A6 hand-over, so
    /// the copy the user already has stays exactly where it was, and the
    /// pass reports no new home for the mover to publish from.
    #[test]
    fn a_refused_replacement_never_publishes_over_the_previous_copy() {
        let root = std::env::temp_dir().join(format!(
            "nzbfast-a6-refused-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let d = crate::testutil::test_daemon(&root);
        d.identity_lookup.store(false, Ordering::Relaxed);

        let canon = root.join("Some.Release.2024.1080p-GRP");
        std::fs::create_dir_all(&canon).unwrap();
        const GOOD: &[u8] = b"the previous, watchable copy";
        std::fs::write(canon.join("movie.mkv"), GOOD).unwrap();
        // The completed record of ours that `replaces` was recorded
        // against: the hand-over re-reads the claim at publish time
        // (9 Nov 2026 sweep A11), and a folder no record names is not
        // ours to take over.
        d.history.lock_ok().push(crate::testutil::rec(
            "nzo-a6-previous",
            serde_json::json!({"out_dir": canon.to_string_lossy()}),
        ));
        let fresh = root.join("Some.Release.2024.1080p-GRP.2");
        std::fs::create_dir_all(fresh.join("extras")).unwrap();
        std::fs::write(fresh.join("movie.mkv"), b"new").unwrap();
        // Two levels down: deeper than the cleanup sweeps reach.
        std::fs::write(fresh.join("extras").join("codec.EXE"), b"MZ").unwrap();

        let out = finalize_payload(
            d.clone(),
            "nzo-a6-refused".into(),
            fresh.clone(),
            Some(canon.clone()),
            None,
            root.join("job.nzb"),
            String::new(),
            "Some.Release.2024.1080p-GRP".into(),
            0,
            Vec::new(),
            String::new(),
            false,
        );

        let why = out.refused.expect("a film holding a program is refused");
        assert!(why.contains("codec.EXE"), "{why}");
        assert_eq!(
            out.moved, None,
            "a refused payload must not report a new home"
        );
        assert_eq!(std::fs::read(canon.join("movie.mkv")).unwrap(), GOOD);
        assert!(
            !fresh.join("extras").join("codec.EXE").exists(),
            "the refused program is still in the folder"
        );
        assert!(
            fresh.join("movie.mkv").is_file(),
            "only the program is taken"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
