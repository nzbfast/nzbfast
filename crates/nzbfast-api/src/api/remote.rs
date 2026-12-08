//! Phone-remote parity arms (§18): the SAB calls LunaSea and nzb360
//! send that fall outside the *arr-certified surface, plus the helpers
//! the /jsonrpc facade shares for the same operations (rename, sort).
//! Kept out of queue.rs deliberately - that file is close to the size
//! gate's ceiling, and these arms are a client-compat appendix rather
//! than core queue behaviour.

use super::*;

pub(crate) fn dispatch(
    d: &Arc<Daemon>,
    req: &mut nzbfast_http::Request,
    params: &std::collections::HashMap<String, String>,
    mode: &str,
    ctx: &ApiCtx<'_>,
    api_body: &mut Option<Vec<u8>>,
) -> Option<Value> {
    Some(match mode {
        // Real SAB's top-level move: mode=switch&value=<nzo>&value2=<pos>.
        // The queue arm (mode=queue&name=switch) has carried the same
        // logic since §96; this spelling is the one LunaSea uses, and
        // its parser requires the answer wrapped as {"result":
        // {"position": N}} - SAB's own shape - where the queue arm
        // answers {"status", "position"}.
        "switch" => {
            let mut p = params.clone();
            p.insert("name".into(), "switch".into());
            let inner = queue::dispatch(d, req, &p, "queue", ctx, api_body)?;
            match inner.get("position").and_then(Value::as_i64) {
                Some(pos) if inner.get("status").and_then(Value::as_bool) == Some(true) => {
                    json!({"result": {"position": pos, "priority": 0}})
                }
                _ => inner,
            }
        }
        _ => return None,
    })
}

/// NZBGet's `editqueue GroupMoveOffset`: Param is a signed count of
/// positions, as a string. LunaSea's queue reorder sends ONLY this
/// form, never MoveTop/MoveBottom.
pub(crate) fn move_by_offset(d: &Arc<Daemon>, ids: &[i64], offset: i64) -> bool {
    let nzo_int = crate::sabcompat::nzo_int;
    let mut ok = false;
    let mut q = d.queue.lock_ok();
    // One id per call is what the clients send; a multi-id move
    // applies the offset to each in a stable order.
    for id in ids {
        if let Some(from) = q.iter().position(|j| nzo_int(&j.lock_ok().nzo_id) == *id) {
            // `offset` is parsed straight off the JSON-RPC parameter, so
            // it can be any i64: a plain `+` overflows (a debug-build
            // panic, and in release a wrap that clamps to the WRONG end
            // - i64::MAX sends the job to the top instead of the bottom).
            // Saturate, then clamp.
            let to = (from as i64)
                .saturating_add(offset)
                .clamp(0, q.len() as i64 - 1) as usize;
            if let Some(j) = q.remove(from) {
                q.insert(to, j);
                ok = true;
            }
        }
    }
    ok
}

/// NZBGet's `editqueue GroupPause`/`GroupResume`, by the ids' numeric
/// half. Moved verbatim out of jr_editqueue (§18 pushed that fn past
/// the size gate); the history on each step:
///
/// - Pausing a job also stops its prefetch (same as the /api handler):
///   the sidecar is the one part of a "paused" job that would keep
///   downloading.
/// - Through the shared transition, not a bare flag write (review sweep
///   2, 3 Aug M4). Setting `paused` on a job in its verify/repair/
///   unpack tail changes nothing about the tail - it runs to
///   completion - but the flag STAYS, and an auto-retry then requeued
///   the job with `paused` still true, where `pick_job` skips it
///   forever. The /api arm has refused that since the tail guard
///   landed; the jsonrpc copy had its own and never got it.
/// - The flag alone only bites when the job next enters the queue, so
///   pausing the item that is actually downloading did nothing while
///   answering success - hence `suspend_matching`.
/// - Pausing the last runnable job idles the queue with no park, and
///   this facade answered true without saying so while the REST arm
///   has announced it since the 10 Aug sweep (review sweep 14 Aug M4).
///   Resume takes the same call, deliberately: it never EMITS on its
///   own (the latch keeps a still-idle queue silent), and the re-arm a
///   resume owes lives inside `apply_pause`, under the queue lock the
///   loop holds.
pub(crate) fn pause_by_ids(d: &Arc<Daemon>, ids: &[i64], pause: bool) -> bool {
    let nzo_int = crate::sabcompat::nzo_int;
    if pause {
        d.poke_sidecar(|id| ids.contains(&nzo_int(id)));
    }
    let mut ok = false;
    for j in d.queue.lock_ok().iter() {
        let mut g = j.lock_ok();
        if ids.contains(&nzo_int(&g.nzo_id)) && queue::apply_pause(d, &mut g, pause) {
            ok = true;
        }
    }
    if pause {
        d.suspend_matching(true, |g| ids.contains(&nzo_int(&g.nzo_id)));
    }
    if ok {
        d.note_queue_idle();
    }
    ok
}

/// NZBGet's `editqueue GroupSetName`, by the ids' numeric half.
pub(crate) fn rename_by_ids(d: &Arc<Daemon>, ids: &[i64], newname: &str) -> bool {
    let nzo_int = crate::sabcompat::nzo_int;
    if newname.is_empty() {
        return false;
    }
    // Collect first, act after the queue lock is gone: the rename
    // takes add_lock and the job's own lock, the same order the
    // recategorize arm keeps.
    let targets: Vec<Arc<Mutex<Job>>> = d
        .queue
        .lock_ok()
        .iter()
        .filter(|j| ids.contains(&nzo_int(&j.lock_ok().nzo_id)))
        .cloned()
        .collect();
    let mut fences = Vec::new();
    let mut renamed: Vec<(Arc<Mutex<Job>>, String)> = Vec::new();
    for j in targets {
        let old_name = j.lock_ok().name.clone();
        if let Ok(fence) = rename_queued(d, &j, newname) {
            fences.push(fence);
            renamed.push((j, old_name));
        }
    }
    if fences.is_empty() {
        return false;
    }
    // Persisted HERE, with every fence still held, not left to
    // `jr_editqueue`'s tail save: a refused store has to roll the moved
    // trees back under the fences, and by the tail they are gone (review
    // C10). The label goes back first, before any fence lifts, so no
    // job can start carrying the new name over the restored path.
    if d.save_queue() {
        return true;
    }
    for (j, old_name) in renamed {
        j.lock_ok().name = old_name;
    }
    for f in fences {
        f.rollback();
    }
    false
}

/// NZBGet's `editqueue GroupSetParameter`. The one parameter clients
/// send on their own is *Unpack:Password (LunaSea's set-password
/// action); it maps onto the same per-job password the SAB facade's
/// rename value3 sets. Anything else is recorded in pp_params, where
/// the *arrs' drone GUID already lives.
pub(crate) fn set_parameter(d: &Arc<Daemon>, ids: &[i64], param: &str) -> bool {
    let nzo_int = crate::sabcompat::nzo_int;
    let (pname, pval) = param.split_once('=').unwrap_or((param, ""));
    let mut ok = false;
    for j in d.queue.lock_ok().iter() {
        let mut g = j.lock_ok();
        if !ids.contains(&nzo_int(&g.nzo_id)) {
            continue;
        }
        if pname.eq_ignore_ascii_case("*Unpack:Password") {
            g.password = Some(pval.to_string()).filter(|p| !p.is_empty());
        } else {
            g.pp_params.retain(|(n, _)| n != pname);
            g.pp_params.push((pname.to_string(), pval.to_string()));
        }
        ok = true;
    }
    ok
}

/// Rename a queued job, re-deriving its output directory from the new
/// name through the same queued-recategorize transaction change_cat
/// runs - a rename controls filesystem routing exactly as a category
/// does, so writing the label alone would leave the record saying one
/// folder while the job downloads into another. Serves both fronts:
/// SAB's `mode=queue&name=rename` and NZBGet's `GroupSetName`.
///
/// Persisting the result is the CALLER's, as it is for the
/// `requeue_category` this wraps - and both fronts do it, with the
/// returned fence still held and the save's verdict checked: a refused
/// store rolls the whole edit back, label and moved bytes together
/// (review C10). It stays a caller's job because the two doors keep
/// writing after this returns (the password, on the SAB side), and one
/// save at the end of the batch stores the whole edit rather than a
/// half-applied record - and renames N jobs in one queue.json rewrite
/// rather than N. `remote_compat.rs` pins the NZBGet door end to end.
pub(crate) fn rename_queued(
    d: &Arc<Daemon>,
    job: &Arc<Mutex<Job>>,
    newname: &str,
) -> Result<queue::Relocation, &'static str> {
    // Untrusted: a single contained path component, like enqueue - the
    // name is joined under out_root when the directory is derived.
    let newname = nzbkit::disk::sanitize_filename(newname.trim());
    if newname.is_empty() {
        return Err("empty name");
    }
    // Review finding F-06: the fence is BOUND, so it covers the label write too.
    // The directory swap and the move behind it are fenced by
    // `requeue_category` itself, but this door publishes a second thing
    // after that call returns, and dropping the guard on the `?` would
    // reopen the window for exactly as long as the two statements below
    // take. A job started in that gap would emit `job.started` with the
    // OLD name beside the directory derived from the new one - the two
    // halves of one rename, disagreeing, in the record the user reads.
    // Non-queued jobs are already refused inside.
    let fence = queue::requeue_category(d, job, queue::Refile::Name(&newname))?;
    // Test hook: hold exactly that second window open - the directory
    // is published and the label has not caught up yet - so the suite
    // can let the runner at the job inside it. It is two statements
    // wide on a live daemon, so nothing can land in it on purpose and
    // the BINDING above was pinned by no test at all (measured 25 Aug
    // 2026: downgrade `_fence` to `_` and the whole repo stays green).
    // Announced, so the case can rendezvous on the log instead of on a
    // sleep. No effect unless the suite sets it.
    if let Some(ms) = std::env::var("NZBFAST_TEST_STALL_RENAME_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    {
        info!(target: "queue", "test stall in the rename fence window");
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
    job.lock_ok().name = newname;
    // The name is a queue payload rider AND, since N12, an input to the
    // cached owned-title set, so the store above owes the revision a
    // bump. `rename_arm` follows with a `save_queue` that bumps anyway;
    // `rename_by_ids` (NZBGet's GroupSetName) does not itself - its
    // store is `jr_editqueue`'s tail save - so without this the
    // store-before-bump rule the caches rely on would sit outside the
    // function that knows a rename happened. Bumping here covers both
    // doors from one place, and the second bump on the SAB path costs
    // an idle poll one payload.
    d.queue_rev.fetch_add(1, Ordering::Relaxed);
    // The fence travels to the caller: its save has to run under it,
    // and a refused save rolls the relocation back through it.
    Ok(fence)
}

/// SAB's `mode=queue&name=rename&value=<nzo>&value2=<name>[&value3=<pw>]`.
/// value3 is how SAB spells "set this job's password" - LunaSea's
/// set-password dialog sends the CURRENT name in value2 plus the
/// password in value3, so a same-name rename must succeed for the
/// password half to land. Queued jobs only, like SAB.
pub(crate) fn rename_arm(
    d: &Arc<Daemon>,
    params: &std::collections::HashMap<String, String>,
) -> Value {
    let value = params.get("value").cloned().unwrap_or_default();
    let hit_id = |id: &str| value.split(',').any(|v| v.trim() == id);
    // A rename with no new name is a REFUSAL, not a rename to nothing.
    // `value2` was read with `unwrap_or("")` until 31 Aug 2026 and the
    // empty string went all the way through: live-confirmed twice on a
    // real daemon, `mode=queue&name=rename&value=<id>` with `value2`
    // absent, and again with it present and empty, each answering
    // `{"status": true}` and leaving the job called `unnamed`. The job's
    // name is the only handle the user, the dashboard and an *arr have
    // on the row, so this is a destroyed label under a success. SAB
    // refuses both with `_MSG_NO_VALUE2` and touches nothing; the
    // wording is SAB's so a client that surfaces the string says what
    // SAB would say.
    let newname = params
        .get("value2")
        .map(String::as_str)
        .map(str::trim)
        .unwrap_or("");
    if newname.is_empty() {
        return json!({"status": false, "error": "expects two parameters"});
    }
    let pw = params
        .get("value3")
        .map(String::as_str)
        .filter(|p| !p.is_empty());
    let targets: Vec<Arc<Mutex<Job>>> = d
        .queue
        .lock_ok()
        .iter()
        .filter(|j| hit_id(&j.lock_ok().nzo_id))
        .cloned()
        .collect();
    let mut fences = Vec::new();
    let mut renamed: Vec<(Arc<Mutex<Job>>, String, Option<String>)> = Vec::new();
    let mut refused: Option<&'static str> = None;
    for j in &targets {
        let (old_name, old_pw) = {
            let g = j.lock_ok();
            (g.name.clone(), g.password.clone())
        };
        match rename_queued(d, j, newname) {
            Ok(fence) => {
                if let Some(pw) = pw {
                    j.lock_ok().password = Some(pw.to_string());
                }
                fences.push(fence);
                renamed.push((j.clone(), old_name, old_pw));
            }
            Err(e) => refused = Some(e),
        }
    }
    if fences.is_empty() {
        // Say why when there is a reason to say: a rename refused
        // because another request is moving the job is worth a retry,
        // and a bare false read as "no such job".
        return match refused {
            Some(e) => json!({"status": false, "error": e}),
            None => json!({"status": false}),
        };
    }
    // Saved with every fence still held, and its verdict checked: a
    // refused store rolls the whole edit back - label, password, record
    // and moved bytes - before the fences lift, so nothing can start
    // against a half-undone rename (review C10).
    if d.save_queue() {
        json!({"status": true})
    } else {
        for (j, old_name, old_pw) in renamed {
            let mut g = j.lock_ok();
            g.name = old_name;
            g.password = old_pw;
        }
        for f in fences {
            f.rollback();
        }
        json!({
            "status": false,
            "error": "the rename could not be written to the queue store - it was \
                      undone. Check free space and write permission on the data \
                      folder",
        })
    }
}

/// SAB's `mode=queue&name=change_complete_action&value=<action>`.
/// The machine actions (shutdown_pc, hibernate_pc, standby_pc,
/// shutdown_program) have no machinery here. "none" clears a thing
/// that is already clear - success. For the rest the honest answer is
/// a refusal: answering true while executing nothing would strand a
/// user waiting on a shutdown that never comes.
pub(crate) fn complete_action_arm(params: &std::collections::HashMap<String, String>) -> Value {
    let v = params.get("value").map(String::as_str).unwrap_or("none");
    if v == "none" || v.is_empty() {
        json!({"status": true})
    } else {
        json!({"status": false,
               "error": "queue-complete actions are not supported here"})
    }
}

/// SAB's `mode=queue&name=sort&sort=<key>&dir=<asc|desc>`.
pub(crate) fn sort_arm(
    d: &Arc<Daemon>,
    params: &std::collections::HashMap<String, String>,
) -> Value {
    let key = params.get("sort").map(String::as_str).unwrap_or("");
    let asc = params.get("dir").map(String::as_str) != Some("desc");
    // A refusal SAYS SOMETHING, the rule the two delete arms already
    // carry at length. SAB's own arm splits the two ways this can fail
    // and only one of them is the caller's typo: no `sort=` at all is
    // `_MSG_NO_VALUE2`, while a key it does not know is accepted and
    // sorts nothing. `sort_queue` is stricter on the second - false for
    // a key neither client defines, so a typo is visible - and both
    // answered a bare `{"status": false}` with nothing to print.
    if key.is_empty() {
        return json!({"status": false, "error": "expects two parameters"});
    }
    let ok = sort_queue(d, key, asc);
    if ok {
        json!({"status": true})
    } else {
        json!({"status": false,
               "error": format!("`{key}` is not a sort key this queue understands")})
    }
}

/// Sort the whole queue by one key. Serves SAB's
/// `mode=queue&name=sort&sort=<key>&dir=<asc|desc>` (keys avg_age,
/// name, size) and NZBGet's `editqueue GroupSort` (name, size, left,
/// priority, category, age - sent as "<key>+"/"<key>-"). False for a
/// key neither client defines, so a typo is visible instead of a
/// silent success over an unsorted queue.
pub(crate) fn sort_queue(d: &Arc<Daemon>, key: &str, asc: bool) -> bool {
    #[expect(clippy::type_complexity)]
    let keyfn: Box<dyn Fn(&Job) -> (i64, String)> = match key {
        "name" => Box::new(|g| (0, g.name.to_lowercase())),
        "size" | "mb" => Box::new(|g| (g.total_bytes as i64, String::new())),
        "left" | "mbleft" => Box::new(|g| {
            (
                g.total_bytes.saturating_sub(g.downloaded_bytes) as i64,
                String::new(),
            )
        }),
        "priority" => Box::new(|g| (g.priority as i64, String::new())),
        "category" | "cat" => Box::new(|g| (0, g.category.to_lowercase())),
        // SAB's avg_age sorts oldest-post-first; the add time is the
        // closest thing a one-pass queue records per job.
        "avg_age" | "age" => Box::new(|g| (g.queued_unix.unwrap_or(0), String::new())),
        _ => return false,
    };
    let mut q = d.queue.lock_ok();
    let mut v: Vec<_> = q.drain(..).collect();
    v.sort_by_cached_key(|j| {
        let g = j.lock_ok();
        keyfn(&g)
    });
    if !asc {
        v.reverse();
    }
    *q = v.into();
    drop(q);
    d.save_queue();
    true
}

// Clippy's `items_after_test_module` wants this last in the file; it is.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::test_daemon;

    /// A rename moves `queue_rev`, on BOTH front doors.
    ///
    /// The name rides the revisioned queue payload and, since N12, is an
    /// input to the cached owned-title set that the Affinity sort and
    /// the index eviction pass both read. `rename_arm` (SAB) ends with a
    /// `save_queue` that bumps; `rename_by_ids` (NZBGet's GroupSetName)
    /// does not itself (its store is `jr_editqueue`'s tail save), so the
    /// bump belongs to `rename_queued` or the two doors disagree about
    /// whether a rename happened.
    #[test]
    fn a_rename_moves_the_queue_revision() {
        let dir = std::env::temp_dir().join(format!("nzbfast-renrev-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let d = test_daemon(&dir);
        let job = Arc::new(Mutex::new(
            job_from_json(&json!({
                "nzo_id": "SABnzbd_nzo_r1", "name": "Before.Rename",
                "nzb_path": "/tmp/x.nzb", "out_dir": crate::naming::out_dir(&d).join("Before.Rename"),
                "state": "Queued",
            }))
            .expect("job_from_json"),
        ));
        d.queue.lock_ok().push_back(job.clone());

        let rev = d.queue_rev.load(Ordering::Relaxed);
        rename_queued(&d, &job, "After.Rename").expect("rename a queued job");
        assert_eq!(job.lock_ok().name, "After.Rename");
        assert!(
            d.queue_rev.load(Ordering::Relaxed) > rev,
            "the rename has to move the revision the payload and the \
             owned-key cache are gated on"
        );

        // ...and a REFUSED rename must not: the payload is unchanged, so
        // a bump there would re-send it to every idle tab for nothing.
        job.lock_ok().state = JobState::Downloading;
        let rev = d.queue_rev.load(Ordering::Relaxed);
        assert!(
            rename_queued(&d, &job, "Too.Late").is_err(),
            "a started job cannot be renamed"
        );
        assert_eq!(job.lock_ok().name, "After.Rename");
        assert_eq!(d.queue_rev.load(Ordering::Relaxed), rev);

        drop(d);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
