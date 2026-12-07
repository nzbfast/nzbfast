use super::*;

/// Test seam: the JSON-RPC delete arm trips it once its rows have left
/// the queue and before their durable replacements are written - the
/// window a save landing in the middle publishes absence from. First
/// barrier says the window is open, second says the test has staged its
/// save and releases it. Same two-stage shape as
/// `daemon_park::PARK_GEN_BARRIER`, and keyed the same way - by the
/// owning daemon's spool path - so a delete verb belonging to some
/// other test can never wander into a two-party barrier that is not its
/// own. Unkeyed, a stranger is a third waiter and the parallel bin run
/// hangs instead of failing.
#[cfg(test)]
pub(crate) static DELETE_PREWRITE_BARRIER: Mutex<
    Option<(String, Arc<std::sync::Barrier>, Arc<std::sync::Barrier>)>,
> = Mutex::new(None);

/// The conditions worth interrupting someone about, in SAB's warning
/// shape (a client renders these verbatim).
///
/// `mode=warnings` was a permanent empty list, so the states a user most
/// needs to see were invisible in every remote app: nothing downloads
/// and nothing says why. Each entry here is a condition that is
/// currently true and currently stopping or degrading work - not a log
/// tail, and not history. Nothing that resolves itself is listed, or the
/// pane becomes noise nobody reads.
/// `hide_job_names`: the caller holds the ADD-ONLY key. The tier is
/// documented as giving "paused/warning/disk numbers" while queue
/// contents stay full-key, and the password-waiting warnings name up
/// to five queued releases - so they are counted but not named.
///
/// `free`: bytes free on the output disk, passed in rather than read
/// here. §91 - `mode=status` reports that number as `diskspace1` in the
/// same body as these warnings, and a second statvfs of its own could
/// put "Queue held: 1.2 GB free is below the 5.0 GB minimum" beside a
/// `diskspace1` saying there is plenty. One reading, one answer.
pub(super) fn sab_warnings(
    d: &Daemon,
    cfg_path: &std::path::Path,
    hide_job_names: bool,
    free: Option<u64>,
) -> Vec<Value> {
    let mut out: Vec<String> = Vec::new();

    // Nothing can download at all. This is the first-run state, and the
    // one most likely to be met by someone who has just wired up Sonarr.
    // An unreadable config counts the same as an empty one here: either
    // way there is nothing to download from.
    let cfg = nzbkit::config::Config::load(cfg_path).ok();
    let servers = cfg.as_ref().map(|c| c.servers.len()).unwrap_or(0);
    if servers == 0 {
        out.push("No Usenet server is configured - add one in Settings before downloading".into());
    }

    // A prepaid block that has run out. This meets the pane's rule on
    // every clause: it is true now, it degrades work now, and it does
    // not resolve itself - the user has to go and buy more data.
    //
    // Until 27 Aug 2026 the ONLY place an exhausted block was visible
    // was a colour on the Settings server list, which is a page you
    // have to already suspect something to open. The runner drops the
    // host out of the pool at job start (`reset_hub_for_job`) and logs
    // one line under target "block"; nothing reached the user. So "why
    // was only one of my three providers used" and "why did this fail
    // on a post my fill server has" both had the same invisible answer.
    // Design: research/BLOCK-ACCOUNT-ECONOMICS-2026-08-27.md.
    //
    // Exhausted ONLY, deliberately, and not the 85% mark the Settings
    // list already colours: an almost-spent block is not stopping or
    // degrading anything yet, and a pane that lists what MIGHT bite is
    // the noise this one is documented to refuse. The early warning
    // wants a different surface (see the design's stage 2).
    //
    // Named hosts: `hide_job_names` fences RELEASE names, which is what
    // its own comment says and what the password warnings below count
    // rather than name. A server hostname the caller configured is not
    // that class, and a warning that will not say which account ran out
    // cannot be acted on.
    for s in cfg.as_ref().map(|c| c.servers.as_slice()).unwrap_or(&[]) {
        if !s.enabled {
            continue;
        }
        let Some(total) = s.block_bytes.filter(|b| *b > 0) else {
            continue;
        };
        // Per ACCOUNT, never per host: two accounts on one hostname
        // are an ordinary shape and only one of them may have run out.
        if d.block_spent(&s.account_key()) < total {
            continue;
        }
        out.push(format!(
            "{} has used all {:.0} GB of the block you bought, so it is \
             not being used for downloads. Top the account up, then press \
             Block refilled on that server in Settings.",
            s.host,
            total as f64 / 1e9,
        ));
    }

    // The queue is held by the low-disk guard: it re-checks every five
    // seconds and will not start anything until there is room.
    let min = d.min_free.load(Ordering::Relaxed);
    if min > 0
        && let Some(free) = free
        && free < min
    {
        out.push(format!(
            "Queue held: {:.1} GB free is below the {:.1} GB minimum",
            free as f64 / 1e9,
            min as f64 / 1e9
        ));
    }

    // The queue is no longer reaching disk. Every add is still accepted
    // and everything still downloads, so nothing else anywhere reports
    // this - and a restart then comes back to whatever the last save
    // that landed held. It belongs here on the same terms as the two
    // above: it is true now, it degrades work now, and it does not
    // resolve itself - a full disk, a read-only spool or a failing
    // volume is something the user has to go and fix. The next save
    // that lands clears it (`Daemon::save_failed_at`).
    let failed_at = d.save_failed_at.load(Ordering::Relaxed);
    if failed_at > 0 {
        out.push(format!(
            "The queue could not be saved at {} - added or changed jobs will be \
             lost if nzbfast restarts. Check free space and permissions on the \
             .spool folder.",
            crate::logging::stamp_for_report(failed_at as i64)
        ));
    }

    // A store that is there and could not be READ when the daemon
    // started. Same terms as the line above: it is true now, it does not
    // resolve itself (the file's owner or mode is wrong, or the volume
    // is failing), and nothing else reports it - the daemon runs on,
    // with an empty queue or history, refusing only the rewrite that
    // would replace the unread rows. The remedy is the user's.
    for (flag, which) in [
        (&d.queue_store_unreadable, "queue"),
        (&d.history_store_unreadable, "history"),
    ] {
        if flag.load(Ordering::Relaxed) {
            out.push(format!(
                "The saved {which} in the .spool folder exists but could not be read \
                 when nzbfast started, so it is running without it and will not \
                 overwrite it. Fix the file's permissions and restart nzbfast."
            ));
        }
    }

    // Jobs that have stopped and will not move without the user. A
    // password prompt is invisible to an *arr, which just sees a job
    // that never finishes.
    let waiting: Vec<String> = d
        .queue
        .lock_ok()
        .iter()
        .filter_map(|j| {
            let g = j.lock_ok();
            g.password_required.then(|| g.name.clone())
        })
        .collect();
    if hide_job_names {
        if !waiting.is_empty() {
            out.push(format!(
                "{} download(s) need a password to unpack",
                waiting.len()
            ));
        }
    } else {
        for name in waiting.iter().take(5) {
            out.push(format!("{name} needs a password to unpack"));
        }
    }
    if !hide_job_names && waiting.len() > 5 {
        out.push(format!(
            "...and {} more waiting for a password",
            waiting.len() - 5
        ));
    }

    // `origin` is the fourth key SAB's GUIHandler writes on EVERY entry
    // (`SABnzbd.py`, unchanged in 4.5.0, 5.1.2 and develop, read
    // 30 Aug 2026: type/text/time/origin), and we sent three - which is
    // GH #69's absent-key half applied to this payload. SAB's value is
    // the emitting `file.py` plus a line number; ours names the daemon
    // subsystem that decided the condition, because these entries are
    // COMPUTED states rather than captured log records and there is no
    // one source line to point at.
    out.into_iter()
        .map(|text| {
            json!({"type": "WARNING", "text": text, "time": epoch_secs(), "origin": "nzbfast"})
        })
        .collect()
}

/// Escape for XML - and DROP what XML 1.0 cannot carry at all.
///
/// A C0 control byte reaching an attribute or element makes the whole
/// document not well-formed, so one hostile or merely malformed article
/// poisons every search that pages over its row: the `poster` field is
/// the raw OVER `From:` header, kept verbatim, and the API facades are
/// uncurated by design so no junk filter drops it. Escaping is not an
/// option - `&#1;` is equally illegal and expat/libxml2 reject it - and
/// emitting one would break nzbfast's own quick-xml reader, which
/// hard-errors on InvalidCharRef. Dropping is the only representable
/// answer. `char` already excludes surrogates, so the XML 1.0 `Char`
/// production reduces to: keep tab/LF/CR, drop the rest below U+0020,
/// drop the two permanently-unassigned noncharacters.
#[cfg(feature = "indexer")]
pub(super) fn esc_xml(s: &str) -> String {
    let clean: String = s.chars().filter(|&c| xml_char_ok(c)).collect();
    clean
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Is `c` representable in an XML 1.0 document at all? See [`esc_xml`].
/// Not `indexer`-gated: the SABnzbd `output=xml` writer uses it too.
pub(super) fn xml_char_ok(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r') || (c >= ' ' && c != '\u{FFFE}' && c != '\u{FFFF}')
}

/// Newznab category for a result row. The stored classification decides
/// (so the id we report is the same one `cat=` filtered on); rows the
/// backfill has not reached carry no kind, and fall back to the stem:
/// episode marker → TV, year marker → Movies, else Other. Reuses the
/// M14f parser.
#[cfg(feature = "indexer")]
pub(super) fn newznab_category(kind: &str, stem: &str) -> u32 {
    if let Some(cat) = cat_for_kind(kind) {
        return cat;
    }
    // A custom category: labelled Other, though `cat=8000` (which
    // filters on kind='other' in SQL) will not select it.
    if !kind.is_empty() {
        return 8000;
    }
    match dupe_key(stem) {
        Some(k) if k.rsplit('/').next().is_some_and(|m| m.starts_with('s')) => 5000,
        Some(_) => 2000,
        None => 8000,
    }
}

/// Scheme + authority to build client-facing links from.
///
/// Behind a reverse proxy the `Host` header names the proxy and the TLS
/// was terminated there, so a plain `http://{Host}` link is mixed
/// content that Prowlarr and Sonarr refuse to fetch - the one thing an
/// HTTPS deployment cannot work around from its side. `X-Forwarded-Host`
/// wins over `Host`, `X-Forwarded-Proto` picks the scheme, and each is
/// a comma list when the request crossed more than one hop, of which the
/// first entry is the client-facing one. An unrecognised scheme falls
/// back rather than being echoed into a URL.
///
/// Not indexer-gated: playback/stream capability URLs (mobile contract,
/// m3u handoffs) need the same client-facing authority in every build,
/// or a TLS reverse proxy gets loopback links and permanent tokens ride
/// cleartext http.
///
/// Without `X-Forwarded-Proto` the fallback is what THIS listener bound
/// with (`Daemon::scheme`), not a hardcoded `http`. A direct native-TLS
/// request has no proxy to correct the scheme for it, so the old default
/// handed Prowlarr, Sonarr and every player an `http://` link to a socket
/// that only speaks TLS.
pub fn public_base(req: &tiny_http::Request, d: &Daemon) -> String {
    let hdr = |name: &'static str| {
        req.headers()
            .iter()
            .find(|h| h.field.equiv(name))
            .map(|h| h.value.as_str().to_string())
    };
    public_base_from(
        hdr("X-Forwarded-Host"),
        hdr("Host"),
        hdr("X-Forwarded-Proto"),
        scheme(d),
        d.port,
    )
}

/// The header arithmetic behind [`public_base`], split off the request so
/// it is testable without a socket - a native-TLS listener is otherwise
/// only reachable through a whole daemon with a certificate on disk.
fn public_base_from(
    xf_host: Option<String>,
    host: Option<String>,
    xf_proto: Option<String>,
    own_scheme: &str,
    port: u16,
) -> String {
    let first = |v: String| v.split(',').next().unwrap_or("").trim().to_string();
    let host = xf_host
        .map(first)
        .filter(|h| !h.is_empty())
        .or(host)
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| format!("127.0.0.1:{port}"));
    let scheme = xf_proto
        .map(first)
        .filter(|s| s == "http" || s == "https")
        .unwrap_or_else(|| own_scheme.to_string());
    format!("{scheme}://{host}")
}

#[cfg(test)]
#[path = "sabcompat_public_base_tests.rs"]
mod public_base_tests;

#[cfg(feature = "indexer")]
mod newznab;
#[cfg(feature = "indexer")]
pub use newznab::newznab_xml;

/// A newznab error body. The spec puts these on HTTP 200 with the code
/// in the payload, which is what every client parses.
#[cfg(feature = "indexer")]
pub(super) fn newznab_error(code: u32, desc: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<error code=\"{code}\" description=\"{}\"/>",
        esc_xml(desc)
    )
}

/// RFC 2822-ish date from a unix timestamp (what RSS pubDate wants).
#[cfg(feature = "indexer")]
pub(super) fn httpdate(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    let (y, m, day) = civil_from_days(days);
    const WD: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MO: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} +0000",
        WD[days.rem_euclid(7) as usize],
        day,
        MO[(m - 1) as usize],
        y,
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

/// SAB accepts the priority as a number OR a word - the *arrs send
/// numbers, but nzb360-class clients send the token. An unknown string
/// used to fall through to the -100 "not given" sentinel and silently
/// become Normal.
pub(crate) fn parse_priority_token(v: &str) -> Option<i32> {
    if let Ok(n) = v.parse() {
        return Some(n);
    }
    match v.to_ascii_lowercase().as_str() {
        "force" => Some(2),
        "high" => Some(1),
        "normal" => Some(0),
        "low" => Some(-1),
        "paused" => Some(-2),
        _ => None,
    }
}

pub(super) fn param_priority(params: &std::collections::HashMap<String, String>) -> i32 {
    params
        .get("priority")
        .and_then(|v| parse_priority_token(v))
        .unwrap_or(-100)
}

/// The active download's counters as `(decoded, declared total, left)`,
/// taken under the ONE lock their writer sets all of them in (tasks.rs,
/// "Claim the shared progress counters for THIS job").
///
/// §91: bare loads straddle that lock section, so a reader can pair the
/// finishing job's `progress` with the next job's freshly stored
/// `active_total`. That is the pipeline card's download lane reading
/// "40.0 / 2.0 GB" - the bar clamps at 100%, which is exactly why the
/// wrong pair went unnoticed, but the note beside it does not - and an
/// NZBGet `Remaining` that saturates to zero next to a `Downloaded` for
/// a job that had only just started.
///
/// `left` prefers the published fetch plan (UX §15): declared bytes
/// against declared bytes, so the fraction reaches exactly 100% at
/// net-drain. The subtraction is the fallback. Unlike `queue_json`'s
/// `active_left` this asks no question about ownership - the callers
/// here report the daemon's active download as a whole, not one row.
pub(super) fn active_counters(d: &Daemon) -> (u64, u64, u64) {
    let _owner = d.active_dl.lock_ok();
    let done = d.progress.load(Ordering::Relaxed);
    let total = d.active_total.load(Ordering::Relaxed);
    let left = d
        .hub
        .fetch_left()
        .map(|(_, _, left)| left)
        .unwrap_or_else(|| total.saturating_sub(done));
    (done, total, left)
}

/// The scheduler-hold banner facts. `a`/`b` shipped first and stay,
/// because the dashboard reads them - but a caller cannot tell which is
/// which, and the pair means different things per reason: name them.
/// Both numbers are gigabytes, except the §129 postproc backpressure
/// pair, which is a count and its bound.
fn hold_json(k: &str, a: f64, b: f64) -> Value {
    let mut o = serde_json::Map::new();
    o.insert("kind".into(), json!(k));
    o.insert("reason".into(), json!(k));
    o.insert("a".into(), json!(a));
    o.insert("b".into(), json!(b));
    match k {
        "disk" => {
            o.insert("free_gb".into(), json!(a));
            o.insert("min_free_gb".into(), json!(b));
        }
        "postproc" => {
            o.insert("finishing".into(), json!(a));
            o.insert("bound".into(), json!(b));
        }
        // TODO §154: the only hold with no numbers behind it - there is
        // no threshold to report, just the absence of a server. `a`/`b`
        // stay in the object (both zero) because the shape is the
        // contract; nothing else is added, and in particular NOT the
        // quota pair the fallthrough arm below would have named them.
        "noservers" => {}
        _ => {
            o.insert("spent_gb".into(), json!(a));
            o.insert("cap_gb".into(), json!(b));
        }
    }
    Value::Object(o)
}

/// Unix seconds when downloading is expected to resume by itself.
/// Null unless something has actually promised a time: a timed pause
/// (its own deadline, to the second - `pause_int` rounds up to whole
/// minutes and would say "1m left" for four seconds) or a schedule
/// with a Resume entry ahead of it.
fn resume_at(d: &Daemon, paused_now: bool, pause_source: &str) -> Option<i64> {
    if !paused_now {
        None
    } else if let Some(left) = d
        .pause_until
        .lock_ok()
        .map(|t| t.saturating_duration_since(Instant::now()).as_secs().max(1))
    {
        Some(job::unix_now() + left as i64)
    } else if pause_source == "schedule" {
        let entries = d.schedule.lock_ok().clone();
        next_resume_in(&entries, local_minute_of_week())
            .map(|mins| job::unix_now() + i64::from(mins) * 60)
    } else {
        None
    }
}

/// Watch-folder rejects: shown in the Queue card with a Delete button
/// (mode=watch_failed_delete). Sorted for a stable render. Built
/// outside json! - the macro can't parse a typed let binding.
fn watch_failed_json(d: &Daemon) -> Vec<Value> {
    let wf = d.watch_failed.lock_ok();
    let mut v: Vec<_> = wf
        .iter()
        .map(|(p, (_, _, err, id))| {
            (
                p.file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_string(),
                err.clone(),
                id.clone(),
                // What Delete addresses. Two watch folders can hold
                // rejected files of the same NAME, and the basename
                // then names neither of them (review sweep 2,
                // 3 Aug L1).
                crate::watchfail::watch_fail_id(p),
            )
        })
        .collect();
    v.sort();
    v.into_iter()
        .map(|(name, error, nzo_id, wf_id)| {
            // The strip used to render one sentence for all six of
            // these, four of which are successes with an unfinished
            // file beside them. `kind` is the token it switches on
            // and `ingested` is the half that decides whether Delete
            // is safe here - both derived by the classifier that
            // lives beside the strings that produced them.
            let kind = crate::watchfail::watch_fail_kind(&error);
            json!({"name": name, "error": error, "kind": kind,
                   "ingested": crate::watchfail::watch_fail_ingested(kind),
                   // The queue or history record that made this file
                   // redundant, for the states that have one.
                   "nzo_id": nzo_id,
                   // The handle Delete sends back.
                   "id": wf_id})
        })
        .collect()
}

/// The queue payload's notice rings, built outside the `json!` literal.
///
/// Two lists that share one job - telling the user about something that
/// happened while nobody was looking - and one shape: a ring the dashboard
/// drains. Split out of `queue_json` for the size gate (TODO 106); they
/// touch nothing else in that function, which is why they are the cut.
///
/// Not one of them is toast-once any more. Each describes a STATE the
/// user can still act on, so the page keeps it on screen until they do:
/// files still sitting in the watch folder, a deleted record's folder
/// still on disk, history rows that kept their original labels.
///
/// §129 1b(b) emptied this struct of the other sort: a moment that is
/// OVER belongs on the sequence-cursored event ring (`life_emit`), not in
/// a bounded array the client has to diff against a seen-set of its own.
/// `giveup_tripped` went first, then `watch_picked`, `auto_retried` and
/// `watch_upgraded`.
struct QueueNotices {
    watch_failed: Vec<Value>,
    delete_kept: Vec<Value>,
    hist_upgraded: Value,
}

fn queue_notices(d: &Daemon) -> QueueNotices {
    let watch_failed = watch_failed_json(d);
    // Deletes that removed the record but not the files. NOT a
    // toast-once ring like the four above: those narrate a moment that
    // is over, this one describes a folder that is still there, so the
    // page keeps it until the user dismisses it
    // (mode=delete_kept_dismiss).
    let delete_kept: Vec<Value> = d
        .delete_kept
        .lock_ok()
        .iter()
        .map(|n| {
            // `retry` rather than the path itself: what the page needs
            // to know is whether the button can be offered at all, and
            // a spool path is not a thing to put in front of a person.
            // `pending` (F15): the Trash call TIMED OUT rather than
            // refused, so the move may still finish and the page must
            // not say the files are staying. Derived from the stored
            // reason rather than stored beside it, so a notice restored
            // from an older version's file gets the right sentence too.
            json!({"name": n.name, "path": n.path, "why": n.why, "at": n.at,
                   "retry": !n.nzb.is_empty(),
                   "pending": crate::smart::kept_reason_may_still_finish(&n.why)})
        })
        .collect();
    // §188: the one-time strip after a history re-derivation. Same
    // "kept until dismissed" contract as delete_kept above and for a
    // related reason - it reports a state the user can still act on
    // (rows that kept their original labels), not a moment that passed.
    // Null when there is nothing owed, which is every run but the first
    // after an upgrade that changed something.
    let hist_upgraded = crate::histmigrate::hist_notice(d)
        .map(|n| json!({"corrected": n.corrected, "kept": n.kept, "at": n.at}))
        .unwrap_or(Value::Null);
    QueueNotices {
        watch_failed,
        delete_kept,
        hist_upgraded,
    }
}

/// The once-per-payload snapshot every queue row is built against.
///
/// A struct rather than a dozen arguments, and read ONCE for the whole
/// body rather than per row: that is the §91 contract these fields carry.
/// Pairing one row with a fresh read of any of them is the bug that shipped
/// the finishing job's ~98% bar onto the next job's row. Handing every row
/// the same values makes "one instant" true by construction, because
/// nothing downstream is able to re-read.
struct SlotCtx {
    /// The running job's live archive shape (owner, tag), straight off its
    /// extractor; the latched `archive_shape` answers for every other row.
    live_shape: Option<(String, String)>,
    /// The owner tag of a download blocked on a password right now.
    pw_wanted: Option<String>,
    /// §77: whether the health sink is switched on at all.
    health_defer: bool,
    /// §282 item 12: the held alternates, read once before the queue
    /// lock - see `PreLock::alt_held`.
    alt_held: Vec<crate::altcand::HeldSpare>,
    /// §282 item 20: `alt_auto_search`, read once per payload like
    /// everything else here. It decides what a row with nothing held
    /// means, not what it may do - see `altcand::offer_json`.
    alt_auto_search: bool,
    /// Free bytes on the output disk, for the per-row unpack-space check.
    free_now: Option<u64>,
    /// Wall-clock seconds, for deriving each row's absolute `time_added`
    /// from its monotonic `queued_at` (issue #34).
    now_unix: u64,
    /// Each job on the wire at its OWN rate over the ~5 s window, for a
    /// row's `timeleft` and `job_bps`. Never the whole-line figure: a row
    /// divides its own bytes-left by its own rate (see `JobRates`).
    job_rates: JobRates,
    /// Prefetch sidecar state (owner, bytes), matched per row.
    sc: Option<(String, u64)>,
    /// The pipeline's own activity token per job, plus the three reads the
    /// fetching refinement needs: the hub owner, an open stall episode, and
    /// the per-server pool view.
    activity_map: std::collections::HashMap<String, &'static str>,
    /// TODO 205: the disk-unpack ladder's live counters per job, so a
    /// row that says "unpacking" can say how much of it is left.
    unpack_map: std::collections::HashMap<String, Arc<crate::unpackprog::UnpackProgress>>,
    /// The same question one stage earlier: a row that says "repairing"
    /// can now say WHICH of the repair's four phases is running and how
    /// far through it is. The queue row read `Repairing, 100%, timeleft
    /// 0:00:00` for the whole of a fold before this, which is the
    /// static-word failure `unpack_map` above exists to fix for the
    /// unpack ladder - and the reason the daemon capped what it would
    /// even start (`serve/mod.rs`). See
    /// `nzbfast_core::repairprog`.
    repair_map: std::collections::HashMap<String, Arc<crate::streamhub::SideCancel>>,
    active_id: Option<String>,
    stall: Option<(String, Instant)>,
    pool_view: Vec<(String, usize, u64)>,
    /// Servers granting no sessions right now, longest outage first.
    /// Read here so a stalled row can say WHICH provider it is waiting
    /// on instead of only how long it has been waiting.
    outages: Vec<ServerOutage>,
    /// The post-processing script ladder as `(category -> script,
    /// global script)`, snapshotted here for the same reason everything
    /// else is: the row reports which script it will run (L4) and must
    /// not reach back into the daemon under the queue lock to find out.
    cat_scripts: std::collections::HashMap<String, String>,
    global_script: Vec<PathBuf>,
    /// TODO 309(b): what pausing each job on the wire would cost, and
    /// which row each answer is. See `PreLock::pause_cost`.
    pause_cost: Vec<(String, crate::requeue::RequeueCost)>,
}

/// One SABnzbd queue slot, built from the row's own state and the payload
/// snapshot beside it.
///
/// Split out of `queue_json` for the size gate (TODO 106): the row is a
/// self-contained subject - it reads no daemon state of its own, only the
/// `SlotCtx` its caller took once before the queue lock and the numbers
/// that caller already derived under this slot's lock. Everything that has
/// to be one instant stays one instant, because nothing here can re-read.
fn slot_json(
    ctx: &SlotCtx,
    i: usize,
    j: &Job,
    phase: Option<&'static str>,
    live: bool,
    pct: u64,
    left: u64,
) -> Value {
    let SlotCtx {
        live_shape,
        pw_wanted,
        health_defer,
        alt_held,
        alt_auto_search,
        free_now,
        now_unix,
        job_rates,
        sc,
        activity_map,
        unpack_map,
        repair_map,
        active_id,
        stall,
        pool_view,
        outages,
        cat_scripts,
        global_script,
        pause_cost,
    } = ctx;
    let mbleft = left as f64 / API_MB;
    // Only a job actually on the wire has a rate to divide by, and the
    // rate is ITS OWN: this used to be the whole line's, which adds the
    // successor's bytes to a job draining behind it, so a job crawling
    // at 1.7 MB/s beside a successor at 110 MB/s said "3 seconds left"
    // for as long as the crawl lasted (21 Sep 2026). `None` is a job on
    // neither slot - a queued row, or one that changed slots between the
    // rate read and this row's - and answers the same 0:00:00 a stall
    // does.
    let job_bps = if live && phase.is_none() {
        job_rates.of(&j.nzo_id)
    } else {
        None
    };
    let timeleft = match job_bps {
        Some(bps) if bps > 1.0 => sab_timeleft(left as f64 / bps),
        _ => "0:00:00".to_string(),
    };
    // Live shape for the job that is actually downloading; the
    // latched one otherwise (a queued job that already ran once,
    // or a paused one).
    let shape = live_shape
        .as_ref()
        .filter(|(owner, _)| *owner == j.nzo_id)
        .map(|(_, tag)| tag.clone())
        .unwrap_or_else(|| j.archive_shape.clone());
    // "What is happening right now" for this row: a token the
    // dashboard maps to an i18n phrase, an optional server-name
    // detail (language-neutral by construction), and for an open
    // stall episode the seconds since bytes last moved.
    let (activity, activity_detail, activity_secs) =
        slot_activity(j, activity_map, active_id, stall, pool_view, outages);
    // Unpack-space preflight: a shape whose volumes land on disk
    // and unpack after the download needs room for the archive
    // parts PLUS the extracted payload - roughly twice the set -
    // and a disk that fits only the volumes fails at the very
    // end, after every byte was spent. Warn the moment the shape
    // is known instead. Bytes still short, not a boolean, so the
    // row can say how much to free. `mixed-pass` overshoots (only
    // part of it materializes) - an amber warning that is
    // sometimes cautious beats a failure at 96%.
    let space_short = free_now
        .filter(|_| shape_unpacks_on_disk(&shape) && j.state != JobState::Completed)
        .and_then(|free| {
            // Volumes already fetched sit on the disk and are
            // subtracted from `free` by their existence, so what
            // is still owed is the unfetched remainder plus the
            // whole extracted payload (approximated by the set
            // size - archives on Usenet are near-incompressible
            // media).
            // The same remainder the row reports - a job whose
            // volumes are already down and unpacking still needs
            // room for the payload, but not for bytes it has.
            // An encrypted set is counted a copy higher still:
            // see `unpack_space_needed`.
            let needed = unpack_space_needed(left, j.total_bytes, &shape);
            needed.checked_sub(free).filter(|s| *s > 0)
        })
        .unwrap_or(0);
    // SAB's `labels` for this row - see the key below for what each word
    // means and why the hold lives here rather than in `priority`. Built
    // out here rather than inline: `json!` reads a braced expression as a
    // nested OBJECT, so the block form does not compile inside it.
    let labels = {
        let mut l: Vec<Value> = Vec::new();
        if j.paused && j.priority == crate::job::DUPE_PRIORITY {
            l.push(json!(if j.held_for.is_empty() {
                "DUPLICATE"
            } else {
                "ALTERNATIVE"
            }));
        }
        Value::Array(l)
    };
    json!({
        "nzo_id": j.nzo_id,
        "filename": j.name,
        // Ours, not SAB's: the *arrs ignore unknown keys, and
        // "why is this here / where is its NZB" was unanswerable
        // from the UI.
        "origin": j.origin,
        "nzb_path": j.nzb_path.to_string_lossy(),
        "cat": if j.category.is_empty() { "*" } else { &j.category },
        "status": match j.state {
            // A pause-suspended job reads Paused the moment the
            // user hits pause - not Downloading until the
            // pipeline finishes unwinding and parks it.
            JobState::Downloading if j.suspended => "Paused",
            // The post-network tail, by the phase the pipeline
            // says it is in. Same reasoning as `Moving` below:
            // the record has no state for any of this (it says
            // Downloading from the first article to the last
            // extracted byte), and calling a verify pass a
            // download meant a row that sat at "100%, 0 MB/s"
            // for minutes with nothing to distinguish it from a
            // pool that had died. These are SABnzbd's own state
            // words, so the *arrs already read them as "busy,
            // keep waiting".
            JobState::Downloading if phase.is_some() => phase.unwrap_or("Downloading"),
            JobState::Downloading => "Downloading",
            // §129: SAB's own stage words; "Moving" for the
            // finalize window - no new compat vocabulary.
            JobState::Finishing => phase.unwrap_or("Moving"),
            _ if j.paused => "Paused",
            // `Completed` is set when the NETWORK leg ends, well
            // before repair hand-off, unlock, rename and the move
            // to the destination. Reporting that tail as "Queued"
            // at 0% made a job that had just shown 100% appear to
            // regress and sit stuck - a 90 GB move to a NAS reads
            // as ten minutes of "Queued 0%", and users delete it
            // mid-move. SAB reports the tail as its own states,
            // which the *arrs know to keep waiting through.
            JobState::Completed => "Moving",
            _ => "Queued",
        },
        // Ours, not SAB's (additive): the dashboard's state
        // word; `status` keeps SAB vocabulary for the *arrs.
        "finishing": j.state == JobState::Finishing,
        "index": i,
        "percentage": format!("{pct}"),
        "mb": format!("{:.2}", j.total_bytes as f64 / API_MB),
        "mbleft": format!("{mbleft:.2}"),
        "timeleft": timeleft,
        // Ours, not SAB's (additive; the *arrs ignore unknown keys):
        // THIS row's own rate in bytes/sec over the same ~5 s window
        // the top-level `speed` uses for the whole line, which is the
        // divisor `timeleft` above and the dashboard's row ETA use.
        // A number, 0 for a job on the wire that is stalled or has no
        // second sample yet; null for a row that is not on the wire at
        // all (queued, or in its post-network tail), which has no rate
        // of its own - the dashboard estimates those from the line.
        "job_bps": job_bps.map(|b| b.max(0.0).round() as u64),
        // --- SABnzbd `build_queue` slot parity (issue #34) ---
        // Every key below is in real SAB's queue slot and was
        // missing from ours. A remote that deserializes the
        // slot into a declared type gets a null where it
        // expects a value and stops before it renders
        // anything - which is the shape #34 reported, with
        // mode=addfile (no slot parsing) working throughout.
        // Names and formats mirror sabnzbd/api.py build_queue.
        "size": sab_units_b(j.total_bytes as f64),
        "sizeleft": sab_units_b(left as f64),
        // SAB's post-processing level for the job as a
        // string; `sab_pp` is what the add asked for, and 3
        // (repair + unpack + delete) is what one-pass does
        // when nothing named a level.
        "unpackopts": j.sab_pp.unwrap_or(3).to_string(),
        // The script this job will actually run, by basename - the
        // override, else the category's, else the global one. See
        // `sab_script_name`; the raw override alone told every client
        // "None" for the ordinary category/global case.
        "script": sab_script_name(
            &j.script_override,
            cat_scripts.get(&j.category).map(String::as_str).unwrap_or(""),
            global_script,
        ),
        // Always empty, deliberately: M24's contract is that
        // the password itself never leaves the daemon, only
        // the facts about it (`has_password` above). SAB puts
        // the value here; we put what SAB puts when there is
        // none, and a client reads "no password" rather than
        // failing to find the key at all.
        "password": "",
        // SAB's per-job label list, and since 31 Aug 2026 the place
        // this facade says a job is HELD - see `priority` below, which
        // is where that state used to ride.
        //
        // `DUPLICATE` is an ordinary duplicate hold; `ALTERNATIVE` is
        // SAB's word for a spare parked behind a named job and promoted
        // if that job fails, which is what a non-empty `held_for`
        // means here (SAB spells the pair DUPLICATE /
        // DUPLICATE_ALTERNATIVE and puts them in exactly these two
        // labels). SAB TRANSLATES its labels; ours are English, which
        // is what a SAB client matching on the word sees from an
        // English SAB, and the dashboard renders its own sentence off
        // the same fact rather than off this string.
        //
        // The other five SAB emits are not produced here yet:
        // ENCRYPTED, TOO LARGE, INCOMPLETE, UNWANTED and the two timed
        // ones (`WAIT n sec`, `PROPAGATING n min`). An empty list stays
        // what a job with none gets.
        "labels": labels,
        // Average article age. We do not carry the post dates
        // on the queue record, and "-" is SAB's own value for
        // a job whose age it does not know.
        "avg_age": "-",
        // Unix seconds this job was added. Derived from the
        // record's monotonic `queued_at` against the one
        // `now_unix` read at the top of this payload, and from
        // the persisted `queued_unix` when that Instant is gone
        // - it is process-local AND consumed at pick, so this
        // answered null both for every job that had started and
        // for the whole queue after a restart, and SAB's own
        // field is always a number (M10, 10 Aug sweep).
        "time_added": j.queued_at
            .map(|t| now_unix.saturating_sub(t.elapsed().as_secs()))
            .or_else(|| j.queued_unix.map(|t| t.max(0) as u64))
            .unwrap_or(0),
        // Bytes the post is short. One-pass decides that at
        // verify time, not while the queue row is live, so
        // this is SAB's healthy-job value until it does.
        "mbmissing": "0.00",
        // SAB's direct-unpack progress line. One-pass unpacks
        // in stream rather than as a separate direct-unpack
        // pass, so there is no such line: null, which is what
        // SAB sends with the feature off.
        "direct_unpack": Value::Null,
        // Ours, not SAB's, like `origin`: the active row's
        // "what is happening right now" sub-line. Empty when
        // there is nothing to say (queued, paused).
        "activity": activity,
        "activity_detail": activity_detail,
        "activity_secs": activity_secs,
        // TODO 205: and, while the DISK unpack ladder runs, how far
        // through it this row is. Absent on every other row and on
        // every other stage - the page falls back to the bare
        // "unpacking" phrase it has always shown. `volumes` is the
        // count that landed on disk (issue #47 asked for it by name);
        // `total` is 0 until the first volume set has been parsed, so
        // the page has a shape for "the count is known, the bytes are
        // not" as well as one for both.
        // TODO 101: `eating` says this ladder is deleting each volume
        // as it finishes with it, and `eaten`/`eaten_bytes` are what it
        // has actually freed. False and 0 on every ordinary unpack,
        // which the page reads as "say nothing about it" - so the row
        // gains a clause only on the mode that earned one.
        "unpack": unpack_map.get(&j.nzo_id).map(|p| {
            let (eaten, eaten_bytes) = p.eaten();
            json!({
                "volumes": p.volumes(),
                "done": p.done(),
                "total": p.total(),
                "eating": p.eating(),
                "eaten": eaten,
                "eaten_bytes": eaten_bytes,
            })
        }).unwrap_or(Value::Null),
        // ...and, while a REPAIR is inside the engine, which of its
        // four phases is running and how far through the whole repair
        // it is.
        //
        // OURS, NOT SAB'S, like `activity`, `origin` and `unpack`
        // beside it: a real SABnzbd queue slot carries no such key, and
        // the post-processing options a client reads are `unpackopts`
        // above. An OBJECT for that reason as much as for the fields -
        // nothing could mistake it for the boolean flag its name might
        // suggest.
        //
        // Present exactly while an engine repair is running under this
        // job - which since 12 Sep 2026 includes a stage whose
        // `activity` is `extracting`, not only `repairing`: the nested
        // extraction ladder's per-level PAR2 pass carries a control
        // too, and it runs inside the unpack tail. The page draws the
        // four phases only under `case 'repairing'`, so on such a row
        // this object is published and undrawn; the argument for
        // leaving it that way is on `unpack::nested_par2_repair`.
        // Absent for the stretches of a `repairing` section that are
        // NOT an engine repair, chiefly the recovery-volume
        // side-fetches, where the page keeps the bare word it always
        // showed. `pct` is the whole repair banded across the four
        // phases (the band is `nzbfast_core::repairprog`'s decision,
        // taken to match `parfast`'s so the two products cannot
        // disagree about what 60% means); `done`/`total` are the
        // current phase's own, in that phase's own units.
        //
        // `bar()` and not `phase()` beside `permille()`: the two are
        // one word and reading them apart is two loads of a value that
        // moves between them, which on a poll landing on the end of an
        // engine call draws `write` at 0.0% (`repairprog::
        // RepairProgress::bar` carries the measurement).
        "repair": repair_map
            .get(&j.nzo_id)
            .map(|c| c.repair_progress())
            .and_then(|p| p.bar().map(|(ph, pm)| json!({
                "phase": ph,
                "pct": pm as f64 / 10.0,
                "done": p.done(),
                "total": p.total(),
            })))
            .unwrap_or(Value::Null),
        // SAB's INTERFACE_PRIORITIES vocabulary and NOTHING ELSE:
        // Force, Repair, High, Normal, Low. `sab_priority_name` maps our
        // held-duplicate sentinel out of it; the hold itself is in
        // `labels` above.
        //
        // WHY THAT MATTERS, and it is SAB's own design rather than a
        // guess about clients. `NzbObject.set_priority` answers a
        // state-setting priority by applying the STATE and then calling
        // `set_stateless_priority`, whose docstring says it is "for jobs
        // to fall back to after their priority was set to PAUSED or
        // DUP" - so a real SAB never publishes a priority that is
        // secretly a state, and its five interface words are the whole
        // set a client can be written against. We published `Duplicate`
        // there, live on an ordinary duplicate-held row, which is a
        // sixth word for anything deserializing this field into a
        // declared type. That is the failure mode GH #69 reported on
        // `mode=server_stats` and the one the queue and history bodies
        // were audited for on 31 Aug 2026 - and `tests/daemon_facade`'s
        // key-and-type census cannot see it, because a wrong string is
        // still a string.
        "priority": sab_priority_name(j),
        // Truth-audit I: the canonical name an oracle gave this
        // release, on the QUEUE row and not just in history. A
        // retried obfuscated job already knew its own name - it
        // survives the retry on the record - and still went back
        // to showing a hash for the whole of its second
        // download. Additive keys the *arrs ignore; the
        // dashboard runs them through the same identName() the
        // history row uses.
        "identity_name": j.identity_name,
        "identity_src": j.identity_src,
        "arr_title": j.arr_title,
        // ...and which Smart Folder rule chose this job's
        // category, so a download that landed somewhere
        // unexpected can say who sent it there. Empty when no
        // rule matched.
        "smart_rule": j.smart_rule,
        "duplicate_key": j.dupe_key.as_deref().unwrap_or(""),
        // Ours: the row this one was held behind as a duplicate, or "".
        // It outlives the hold. A copy released with download-anyway is
        // Force and unpaused - `labels` above no longer says DUPLICATE -
        // but still knows what it was a copy of, and that is the fact
        // the page needs to offer the way BACK to the hold next to "stop
        // forcing" (priority -3 on such a row is the hold again, see
        // `apply_priority`). An id, so nothing about the original leaks
        // beyond what the queue already lists.
        "held_for": j.held_for,
        // §129 2b: the SAB pp level the add requested (null =
        // none named) and the job's script= override - the
        // drawer shows the one-pass mapping instead of the
        // params silently vanishing.
        "sab_pp": j.sab_pp,
        "script_override": j.script_override,
        // M24, ours like `origin`: the queue drawer's password
        // control shows whether one is already attached. The
        // value itself never leaves the daemon - history's
        // has_password contract.
        "has_password": j.password.is_some(),
        // ...and whether the RUNNING download is blocked on one
        // right now (the "ask at once" prompt trigger, and a 🔑
        // badge in every mode).
        "password_needed": pw_wanted.as_deref() == Some(j.nzo_id.as_str()),
        "deferred": j.deferred,
        "defer_reason": j.defer_reason,
        // TODO 309(b): what pausing THIS row would cost its next run,
        // published so the dashboard can warn before the click rather
        // than after it. Null on every row but the ones on the wire -
        // the active job and, during a hand-over, the predecessor still
        // draining behind it - and on those too until each has moved
        // enough bytes for either arm to be able to fire
        // (`Daemon::pause_cost`). `deferred` and
        // `defer_reason` above are the same fact after the machine chose
        // it; this is the same fact before the PERSON does.
        "pause_cost": pause_cost
            .iter()
            .find(|(id, _)| *id == j.nzo_id)
            .map(|(_, c)| c.wire_json())
            .unwrap_or(Value::Null),
        // When the watchdog last benched it, and how many times. Both
        // additive and ours, like `deferred` above - SAB has no such
        // field and the *arrs ignore what they don't know.
        //
        // The stamp is the point. `deferred` is scheduling state that a
        // later run does NOT clear, so the reason beside it can be an
        // hour old with nothing saying so, and a queue row that renders
        // it as a bare badge is making an undated claim. 0 means never
        // deferred (and a queue restored from a store written before
        // this field existed reads 0 too, which renders as the
        // date-less form rather than as "just now").
        "defer_at": j.defer_at,
        // The count is the evidence for the thing the row was failing
        // to say at all: a job that has been picked up and set aside
        // three times has been TRIED three times. Live 25 Aug 2026 the
        // engine deferred four jobs in twenty minutes, each with a
        // precise reason in the log, and every one of them rendered as
        // an untouched "Queued 0%".
        "defer_count": j.defer_count,
        // TODO §77 pre-flight verdict, ours like `origin` and
        // `deferred` beside it - SAB has no such field and the
        // *arrs ignore what they don't know. Null until the
        // prober has sampled the job (and forever if the
        // operator turned it off), which renders no badge.
        //
        // `sunk` is the verdict's only scheduling consequence,
        // resolved here rather than in the client: whether the
        // optional auto-defer is actually holding THIS job
        // behind healthier ones depends on the live setting and
        // on the job's own priority, and a queue row that has
        // to explain why it is not starting must not have to
        // guess at either.
        "health": j.health.as_ref().map(|h| {
            let mut v = crate::health::health_json(h);
            if let Some(o) = v.as_object_mut() {
                o.insert(
                    "sunk".into(),
                    json!(*health_defer && j.priority < 2 && h.sinks()),
                );
            }
            v
        }),
        // §282 item 14: what this row replaced and why, on the QUEUE row
        // and not only in history. The reader this exists for is
        // watching an unfamiliar release name download RIGHT NOW - by
        // the time the record reaches history the question has already
        // been asked. Ours, like `alt_offer` below it; empty on every
        // row that replaced nothing.
        "alt_from_name": j.alt_from_name,
        "alt_why": j.alt_why,
        "alt_to_name": j.alt_to_name,
        // §282 item 12: the switch this row offers, or null - which is
        // every row on every ordinary queue. Present only once something
        // has CONCLUDED the job cannot finish, and it carries the reason
        // as a token plus the daemon's own sentence for it, so a verdict
        // the dashboard has no translation for yet still reads. The
        // spares are the rows a click can actually promote; an empty
        // list is still an offer, because the notice is the half that
        // was missing.
        //
        // Nothing here starts, stops or fails anything: the switch is
        // `mode=alt_switch` and it happens on a click.
        "alt_offer": crate::altcand::offer_json(j, alt_held, *alt_auto_search),
        "zip_packed": j.zip_packed,
        "archive_shape": shape,
        // Ours, like the keys around it: bytes the output disk
        // is short of what this set's download + unpack will
        // take. 0 = fine (or the shape one-passes and needs no
        // headroom). Advisory - nothing is held back by it.
        "space_short": space_short,
        // §76. Ours, not SAB's, like the keys above it: what the
        // main video's own header says it is, and anything the
        // name claims that those bytes deny. Null until the
        // prober has an answer.
        "media": j.media,
        // TODO 304 stage 2, ours like `deferred` and `alt_offer` above:
        // banked / fetching / retired, or null on every ordinary row.
        // Until this key existed a banked row was a paused row at 100%
        // and a background fetch was "Downloading", so no client - ours
        // or anyone's - could tell the four states apart. See
        // `serve::insurance::slot_payload`.
        "insurance": crate::insurance::slot_payload(j),
        "prefetching": sc.as_ref().is_some_and(|(id, _)| *id == j.nzo_id),
        "prefetched_mb": sc
            .as_ref()
            .filter(|(id, _)| *id == j.nzo_id)
            .map(|(_, b)| format!("{:.2}", *b as f64 / API_MB))
            .unwrap_or_default(),
    })
}

/// The "what is happening right now" triple for one queue slot: the
/// activity token, its server-name detail and the stall seconds.
///
/// Split out of `slot_json` for the size gate, verbatim: it reads only the
/// row and the `SlotCtx` fields it is handed, and `slot_json` reads its
/// product as the one tuple below.
fn slot_activity(
    j: &Job,
    activity_map: &std::collections::HashMap<String, &'static str>,
    active_id: &Option<String>,
    stall: &Option<(String, Instant)>,
    pool_view: &[(String, usize, u64)],
    outages: &[ServerOutage],
) -> (&'static str, String, Option<u64>) {
    let (activity, activity_detail, activity_secs) = match j.state {
        // The whole post-network tail: repair hand-off, unlock,
        // rename, the move to the destination.
        JobState::Completed => ("finalizing", String::new(), None),
        // §129: the activity map still carries the REAL stage.
        JobState::Finishing => (
            activity_map.get(&j.nzo_id).copied().unwrap_or("finalizing"),
            String::new(),
            None,
        ),
        JobState::Downloading if !j.suspended => {
            let tok = activity_map.get(&j.nzo_id).copied().unwrap_or("fetching");
            if tok == "fetching" && active_id.as_deref() == Some(j.nzo_id.as_str()) {
                let connected: usize = pool_view.iter().map(|(_, c, _)| *c).sum();
                let bytes: u64 = pool_view.iter().map(|(_, _, b)| *b).sum();
                let joined = |v: &[&str]| match v.len() {
                    0 => String::new(),
                    1 => v[0].to_string(),
                    n => format!("{} +{}", v[0], n - 1),
                };
                // A provider that has been granting NO sessions for the
                // whole window outranks "no data for Ns": both describe
                // the same flatline, but only this one says whose it is
                // and what to do about it. Gated on the stall episode
                // deliberately - a dead BACKUP while the job downloads
                // fine at full speed is a fact for the Providers card,
                // not an alarm on a row that is working. (Soak, 12 Aug
                // 2026: two jobs sat 25 minutes at zero bytes behind a
                // capped Giganews account and the row said nothing but
                // "no data for Ns" the whole time.)
                let stalled = stall.as_ref().filter(|(sid, _)| *sid == j.nzo_id);
                if let Some((tok, o)) = row_outage(stalled.is_some(), outages) {
                    (tok, o.host.clone(), Some(o.secs))
                } else if let Some((_, since)) = stalled {
                    ("waiting", String::new(), Some(since.elapsed().as_secs()))
                } else if !pool_view.is_empty() && connected == 0 {
                    let all: Vec<&str> = pool_view.iter().map(|(h, _, _)| h.as_str()).collect();
                    // Bytes already moved means the connections
                    // dropped mid-run; none yet means first dial.
                    let tok = if bytes > 0 {
                        "reconnecting"
                    } else {
                        "connecting"
                    };
                    (tok, joined(&all), None)
                } else {
                    let up: Vec<&str> = pool_view
                        .iter()
                        .filter(|(_, c, _)| *c > 0)
                        .map(|(h, _, _)| h.as_str())
                        .collect();
                    ("fetching", joined(&up), None)
                }
            } else {
                (tok, String::new(), None)
            }
        }
        _ => ("", String::new(), None),
    };
    (activity, activity_detail, activity_secs)
}

// `output=xml`, a child module: see sabcompat/xmlout.rs. SAB's
// `XmlOutputFactory` ported, plus the mode->keyword table that decides
// each document's outer element. Public because the branch that picks
// between the two serializations lives at `serve/http.rs`'s single
// `req.respond`, not in here.
mod xmlout;
pub use xmlout::{sab_xml_body, sab_xml_keyword};

// The SAB value formats, a child module: see sabcompat/units.rs.
mod units;
use units::sab_priority_name;
pub(super) use units::{pause_int, sab_age, sab_elapsed, sab_timeleft};

// The pre-queue-lock reads, a child module: see sabcompat/prelock.rs.
mod prelock;
use prelock::{PreLock, prelock_reads};

// The queue walk itself, a child module: see sabcompat/walk.rs.
mod walk;
use walk::{QueueView, QueueWalk, queue_walk};

// The GroupDelete arm of `jr_editqueue`, a child module: see
// sabcompat/editqueue_delete.rs.
mod editqueue_delete;
use editqueue_delete::group_delete;

pub fn queue_json(d: &Daemon, params: &std::collections::HashMap<String, String>) -> Value {
    // Everything read BEFORE the queue lock: see prelock_reads. The
    // destructure keeps every downstream read on the inline names. This
    // call must stay ABOVE `let q` - that ordering is the issue #38
    // deadlock, not a style note.
    let PreLock {
        live_shape,
        pw_wanted,
        health_defer,
        alt_held,
        alt_auto_search,
        disk_now,
        free_now,
        now_unix,
        hold,
        hold_quota_spent,
        sc,
        prefetch_bps,
        activity_map,
        unpack_map,
        repair_map,
        active_id,
        stall,
        pool_view,
        outages,
        pause_cost,
    } = prelock_reads(d);
    // BEFORE the queue lock below, which is held across the whole body:
    // this takes the queue lock itself, and a second acquisition on this
    // thread would deadlock the poll.
    let pause_exempt = d.pause_exempt();
    let q = d.queue.lock_ok();
    // Live speed over a ~5 s rolling window (see current_speed_bps): a
    // whole-job average hid stalls; idle or a fresh window reports 0,
    // never `bytes / ~zero elapsed`.
    let speed_bps = d.current_speed_bps();
    // ...and each job on the wire at its own rate, for the rows. The
    // header's `speed` / `timeleft` stay on the whole line above: the
    // line is what the header is about, and a row is about its own job.
    let job_rates = d.job_rates();
    let (peak_bps, peak_src, line_hint) = d.link_peak.chart(d.line_speed.load(Ordering::Relaxed));
    // SAB's queue call takes the same category filter as history (the
    // *arrs pass category=<their cat> when one is configured).
    // `cat` FIRST, then `category` - SAB reads
    // `kwargs.get("cat") or kwargs.get("category")` and the *arrs send
    // whichever their client library spells. See the twin in
    // `HistQuery::from_params` for what reading only one of them cost.
    let cat_filter = params
        .get("cat")
        .or_else(|| params.get("category"))
        .filter(|c| !c.is_empty() && *c != "*");
    let ids = nzo_ids_param(params);
    // SAB's `search=` on the queue read (GitHub #97): the dashboard's
    // queue search box, and any SAB client that sends it. Applied at
    // the walk like `cat`, so it reaches rows far past the window.
    let search = search_needle(params);
    // Whole-queue bytes still to fetch, for the top-level sizeleft /
    // timeleft SAB carries. Accumulated INSIDE the slot walk below, from
    // the very number each row reports, so the header and its rows are
    // the same arithmetic on the same instant by construction.
    //
    // §91: it used to be its own walk over the same queue, ahead of the
    // rows. That took a second lock on every job and re-read the live
    // counters, so the header summed one instant and the rows rendered
    // another - "a total against its parts", and the comment right here
    // already declared the two must agree. It also applied a subtly
    // different rule: the header called a SUSPENDED job in its tail
    // finished (0 left) while its row, which excludes suspended jobs
    // from the tail, reported the whole set still to fetch. One walk
    // ends both. That walk is `queue_walk` below, a child module since
    // since the B5 queue-window work - it returns the page and every
    // total in one `QueueWalk`.
    //
    // B5 (20 Aug perf audit): the window the caller asked for, taken
    // here and PASSED
    // INTO the walk. It used to be applied after the fact, by trimming a
    // vector every row of which had already been built - so a dashboard
    // poll on a 15k queue rendered 15k slot bodies to throw all but its
    // page away, with the queue lock held for the whole of it, once a
    // second. Echoed back in the header below the way SAB does.
    let window = window_of(params);
    let (win_start, win_limit) = window;
    // Ours, not SAB's, and off unless a client asks for it by name: a
    // row whose job is in a live pipeline state rides the page wherever
    // it sits in the queue. `pick_job` runs Force and High ahead of
    // queue order, and skips paused, held and deferred rows wherever
    // they sit (a priority WRITE moves its row now - see
    // `reposition_for_priority` - but a pick does not), so
    // what is on the wire can be row 9000 of 15000 - and a client that
    // pages from the top would then draw "what is running" off a page
    // with nothing running in it. The dashboard sends this; no SAB
    // client does, so no SAB client's paging changes shape.
    let pin_live = params.get("pin_live").is_some_and(|v| v == "1");
    // The snapshot every row below is built against - see `SlotCtx`. Each
    // field is moved from the read above it, in the order it was taken, so
    // building it changes nothing about WHEN anything was sampled;
    // `free_now` and `speed_bps` are Copy and the header still reads them
    // (`speed_bps` is not in the ctx at all: the rows take `job_rates`).
    let ctx = SlotCtx {
        live_shape,
        pw_wanted,
        health_defer,
        alt_held,
        alt_auto_search,
        free_now,
        now_unix,
        job_rates,
        sc,
        activity_map,
        unpack_map,
        repair_map,
        active_id,
        stall,
        pool_view,
        outages,
        cat_scripts: d
            .cat_meta
            .lock_ok()
            .iter()
            .filter(|(_, m)| !m.script.is_empty())
            .map(|(name, m)| (name.clone(), m.script.clone()))
            .collect(),
        global_script: d.scripts.lock_ok().clone(),
        pause_cost,
    };
    let walk = queue_walk(
        d,
        &q,
        &ctx,
        &QueueView {
            cat_filter,
            ids: ids.as_ref(),
            window,
            pin_live,
            search: search.as_deref(),
        },
    );
    let QueueWalk {
        slots,
        matched: n,
        remaining_bytes,
        total_bytes_all,
        runnable_bytes,
        need_bytes,
    } = walk;
    // Everything in the queue, before the caller's category / nzo_ids
    // filter - SAB's `noofslots_total` beside the filtered `noofslots`.
    let total_slots = q.len();
    // SAB's percentage-of-line-speed cap, as a string beside the
    // absolute one. "0" when nothing is capped, or when the line speed
    // is unknown and a percentage of it would mean nothing.
    let speedlimit_pct = {
        let line = d.line_speed.load(Ordering::Relaxed);
        let abs = d.hub.rate.get();
        if line > 0 && abs > 0 {
            format!("{}", (abs as f64 * 100.0 / line as f64).round() as u64)
        } else {
            "0".to_string()
        }
    };
    // What is left of the quota, in SAB's units: the cap less what the
    // period has actually cost. `quota_spent` is the download runner's
    // republished ledger total, so this falls as the bytes arrive; the
    // queue hold (GB, and set only once the quota already holds the
    // queue) is the fallback for the tick before the runner has
    // published anything (L5, 10 Aug sweep).
    let left_quota = {
        let cap = d.quota.load(Ordering::Relaxed) as f64;
        let spent = (d.quota_spent.load(Ordering::Relaxed) as f64)
            .max(hold_quota_spent.unwrap_or(0.0) * 1e9);
        sab_units_b((cap - spent).max(0.0))
    };
    // Minutes until a timed pause auto-resumes (SAB's pause_int).
    // SAB's `pause_int`, through the ONE helper. This used to be a
    // second copy of that arithmetic right here, published as bare
    // whole minutes, and the copy is what let the two answers differ
    // in FORMAT for as long as they did - `mode=status` and the
    // playback body already went through the helper.
    let pause_int = pause_int(d);
    // Who paused, and when the queue comes back.
    //
    // The offline mechanism's own pause is named here rather than
    // stored: `paused_by_offline` is already the state that decides
    // whether coming back online may resume, and a second copy of it
    // could only ever disagree with it.
    // §129 1b(b)'s BELT, and it is here rather than at a tenth pause
    // door on purpose. `announce_pause` is idempotent - it emits only
    // when the flag differs from what was last announced - so calling
    // it on every queue poll can neither double-fire nor race the nine
    // doors that call it themselves. What it buys is that a writer
    // added later, by someone who never read this file, costs one poll
    // of lateness instead of the chime. Before any of the loads below,
    // so `paused_now` and the event cannot disagree about this tick.
    crate::announce_pause(d);
    let paused_now = d.paused.load(Ordering::Relaxed);
    let pause_source = crate::pause_source_now(d);
    let resume_at = resume_at(d, paused_now, pause_source);
    // Who chose the speed cap now in force. The auto governor moves the
    // number every second, so it names itself here rather than writing
    // "auto" over the operator's stored source on every step.
    let limit_source = if d.auto_speed.load(Ordering::Relaxed) {
        "auto"
    } else {
        *d.limit_source.lock_ok()
    };
    let notices = queue_notices(d);
    json!({"queue": {
        // §91: `paused_now` above, not a fresh load - this flag, the
        // `pause_source` / `resume_at` pair derived from it and the
        // `status` word at the bottom of this body are one answer to one
        // question, and three separate loads of the atomic could ship
        // `"paused": false` beside `"status": "Paused"` and a null
        // source. The dashboard draws the button off one and the state
        // line off the other.
        "paused": paused_now,
        // Deliberately NOT folded into "paused": the dashboard polls this
        // and has to show which of the two states it is in. They look the
        // same from the queue's point of view and mean different things -
        // paused keeps indexing and keeps the account occupied, offline
        // does neither - so a single flag would leave the user unable to
        // tell why nothing is downloading.
        "offline": d.offline.load(Ordering::Relaxed),
        "pause_int": pause_int,
        // Ours: who paused ("user"|"schedule"|"offline"), when it comes
        // back on its own (unix seconds, null when nothing promised a
        // time), and who set the speed cap ("user"|"schedule"|"api"|
        // "auto"). All three are presentation - the *arrs ignore them.
        "pause_source": if paused_now { json!(pause_source) } else { Value::Null },
        // Ours: the jobs a queue pause is NOT stopping - Force priority
        // runs through one (SAB semantics), and a header that says
        // `paused` over a transfer at line rate reads as a pause that
        // did nothing. Ids of the jobs on the wire despite the pause;
        // empty whenever the queue is not paused. The *arrs ignore it,
        // and it is derived from `paused_now`'s own tick, so the two
        // cannot disagree about whether a pause is in force.
        "pause_exempt": if paused_now { json!(pause_exempt) } else { json!([]) },
        "resume_at": resume_at,
        "limit_source": limit_source,
        // What is armed to happen when the queue runs dry, and the
        // seconds left if a sleep or shutdown has already been
        // announced. Here rather than in get_config for the same reason
        // as `password_prompt` above it: the countdown banner and its
        // cancel button are drawn off the queue poll, and get_config is
        // only fetched when the settings view is open.
        "finish_action": crate::finish_action::payload(d),
        // Update banner state: the dashboard already polls the queue
        // every second, so the chip appears without a dedicated poll.
        "update_version": d
            .update_manifest
            .lock_ok()
            .as_ref()
            .and_then(|m| m.get("version").cloned())
            .unwrap_or(Value::Null),
        // Notify-only since 1.0.5: the update chip always links to the
        // download page; no install offered anywhere.
        "bundled": bundled_install(),
        // In a container the download page is the wrong advice - the
        // image is the update channel. The dashboard shows the container
        // recipe instead when this is set.
        "container": container_install(),
        // Same reason, different recipe: a Flatpak owns the files it
        // installed and `flatpak update` is its channel, so the download
        // page is a dead end here too. Kept as its own flag rather than
        // folded into `container` - the container recipe is all compose
        // files and Watchtower, which is wrong advice inside a Flatpak.
        "flatpak": flatpak_install(),
        // The launcher owns the port: the settings field is disabled and
        // says where to change it instead (see `port_locked`).
        "port_locked": d.port_locked,
        // Keyless state, for the dashboard's open-API notice. Telling an
        // unauthenticated caller "there is no key here" leaks nothing:
        // when it is true every endpoint is already answering them, and
        // when it is false this response needed a key to reach.
        //
        // The opt-in half matters as much as the flag. An operator who
        // set NZBFAST_OPEN=1 chose this, usually behind another auth
        // layer, and nagging them forever would teach everyone to ignore
        // the notice - including the people who did not choose it.
        // What the dashboard should do when an archive wants a password
        // (now|done|never). Rides the queue payload the page already
        // polls every second - the prompt decision is made there, and
        // get_config is only fetched when the settings view opens.
        "password_prompt": d.password_prompt.lock_ok().clone(),
        // §73 phase 2, and here for the same reason as the two around
        // it: the row drawers decide whether to offer the verify panel
        // and the in-page player, and they are drawn off the queue poll
        // rather than off get_config (only fetched with the settings
        // view). off | metadata-only | full.
        "preview": preview_mode(d),
        // TODO 101, and here for the same reason: the disk-full drawer
        // has to decide whether to offer "extract in place", and it is
        // drawn off the queue poll rather than off get_config (which is
        // only fetched when the settings view opens).
        "unpack_eat_volumes": d.unpack_eat_volumes.lock_ok().clone(),
        "open_api": d.apikey.lock_ok().is_none(),
        "open_optin": std::env::var("NZBFAST_OPEN").is_ok_and(|v| v == "1"),
        // §91: `free_now` from the top of this function, not a second
        // statvfs. The per-slot `space_short` warnings are computed
        // against that reading, so a fresh one here could put "this job
        // is 5 GB short" in the same body as a headline free-space
        // figure that says there is room - the row and the header
        // disagreeing about the one disk they both describe.
        "diskspace1": format!("{:.2}", free_now.unwrap_or(0) as f64 / 1e9),
        // Ours: {kind:"disk"|"quota", a, b} while the scheduler holds
        // the queue (a/b are free/floor or spent/cap, in GB). Null when
        // downloads can start. The *arrs ignore unknown keys.
        "hold": hold, "storage_pause": crate::slowstore::payload(d),
        // TODO 304 stage 2, and here for the same reason as
        // `password_prompt` / `preview` / `unpack_eat_volumes` above: the
        // row drawer decides whether to OFFER the per-row insure control,
        // and it is drawn off the queue poll rather than off get_config,
        // which is only fetched when the settings view opens. 0 = the
        // feature is off, and the control then says so rather than
        // offering a switch that spends a budget of nothing.
        "insurance_cap_gb": d.insurance_cap_gb.load(Ordering::Relaxed),
        // A STRING, as SAB sends it and as our own mode=status already
        // did - the two disagreed on type for the same field name.
        "speedlimit_abs": d.hub.rate.get().to_string(),
        // The configured line speed, bytes/sec, 0 when unset. Ours: the
        // header's limit menu offers percentage presets only once this
        // is known, because `apply_setting("speedlimit")` REFUSES a bare
        // percentage without it - a menu entry that can only error is
        // worse than no menu entry.
        "line_speed": d.line_speed.load(Ordering::Relaxed),
        // §125: the graph's 100% anchor - learned peak bytes/sec (0 =
        // unknown); source "measured" or "line" (see linkpeak.rs).
        "link_peak": peak_bps, "link_peak_src": peak_src,
        "link_line_hint": line_hint,
        // §129 4b: the layer that owns the current shortfall, with the
        // numbers that convicted it - or null when no job is on the
        // wire. Tokens only; the dashboard owns the words.
        "whyslow": d.whyslow.payload(d),
        "auto_speed": d.auto_speed.load(Ordering::Relaxed),
        "watch_failed": notices.watch_failed,
        "delete_kept": notices.delete_kept,
        "hist_upgraded": notices.hist_upgraded,
        // Already exactly the window the caller asked for - applied
        // inside the walk above, where the rows outside it are never
        // built. Direct id selection bypasses the window entirely (SAB
        // semantics; see nzo_ids_param), which the walk honours too.
        "slots": slots,
        "speed": sab_units(speed_bps),
        // SAB's own `"%.2f" % (bps / KIBI)`: two decimals, and KIBI
        // rather than 1000 - this divided by 1e3 and printed no
        // decimals, so it read 2.4% high and lost every rate under
        // 1 KB/s to "0".
        "kbpersec": format!("{:.2}", speed_bps / 1024.0),
        // Ours, not SAB's, and deliberately BESIDE `kbpersec` rather
        // than folded into it: the idle-server early start is a second
        // pipeline on the same line, and the dashboard draws it as its
        // own series on the throughput chart. Folding it in would move
        // the number every *arr and phone remote reads as "the download
        // rate" of the job they asked about. 0 with no early start
        // running. The row it belongs to is the one carrying
        // `prefetching`.
        "prefetch_bps": prefetch_bps,
        // SAB's own suffix convention: to_units(bytes) + "B".
        "sizeleft": sab_units_b(remaining_bytes as f64),
        // ETA from the RUNNABLE remainder, not the total: `sizeleft`
        // keeps promising the whole backlog, but a paused or
        // duplicate-held job contributes size and no time (walk.rs
        // computes `runnable_bytes` for exactly this), and dividing
        // the total by the line speed put a header ETA on the queue
        // that never converged while the active job downloaded.
        "timeleft": if speed_bps > 1.0 && runnable_bytes > 0 {
            sab_timeleft(runnable_bytes as f64 / speed_bps)
        } else {
            "0:00:00".to_string()
        },
        "noofslots": n,
        "status": if paused_now {
            "Paused"
        } else if n == 0 {
            "Idle"
        } else {
            "Downloading"
        },
        // --- SABnzbd `build_header` parity (issue #34) ---------------
        //
        // Real SAB starts its queue body with build_header(), and every
        // key below is in it and was missing from ours. It matters
        // because a phone remote reads the header out of the queue and
        // history bodies rather than calling mode=version for it: SAB
        // 2.0 trimmed these same fields, NZB360's history stopped
        // working, and SAB's own fix was to put `version` back
        // (sabnzbd/sabnzbd#872). #34 is that shape again - queue and
        // history both stuck at "Connecting" on a daemon where
        // mode=addfile, which reads no header, worked fine.
        //
        // Mirrors sabnzbd/api.py build_header() key for key. Where a
        // number is genuinely ours we send ours; where the concept does
        // not exist in a one-pass downloader we send what SAB sends
        // when the feature is off, and say so at the key.
        "version": SAB_VERSION,
        "paused_all": paused_now,
        // We download and complete under one tree, so both of SAB's
        // disks are the same filesystem, measured once above.
        "diskspace2": format!("{:.2}", free_now.unwrap_or(0) as f64 / 1e9),
        "diskspace1_norm": sab_units(free_now.unwrap_or(0) as f64),
        "diskspace2_norm": sab_units(free_now.unwrap_or(0) as f64),
        "diskspacetotal1": format!("{:.2}", disk_now.map(|(_, t)| t).unwrap_or(0) as f64 / 1e9),
        "diskspacetotal2": format!("{:.2}", disk_now.map(|(_, t)| t).unwrap_or(0) as f64 / 1e9),
        // SAB's percentage-of-line-speed cap, as a string beside the
        // absolute one. 0 when nothing is capped, or when the line
        // speed is unknown and a percentage has no meaning.
        "speedlimit": speedlimit_pct,
        // Count of warnings in SAB's GUI log. nzbfast keeps no such
        // log: `mode=warnings` derives its list from conditions that
        // are true right now, and deriving them here would put a
        // config-file read on a once-a-second poll. "0" is what SAB
        // sends when nothing has been logged; clients that want the
        // list already call mode=warnings or mode=status for it.
        "have_warnings": "0",
        // No queue-complete action exists here, which is what null
        // means in SAB too.
        "finishaction": Value::Null,
        // The download quota, in SAB's units. `left_quota` is the
        // remainder the scheduler's own hold knows about: the hold
        // carries (spent, cap) in GB while a spent quota is holding
        // the queue, and nothing is spent from this facade's point of
        // view until it does.
        "quota": sab_units_b(d.quota.load(Ordering::Relaxed) as f64),
        "have_quota": d.quota.load(Ordering::Relaxed) > 0,
        "left_quota": left_quota,
        // One-pass decodes straight into the output file and holds no
        // article cache, so SAB's cache pair is zero by construction.
        "cache_art": "0",
        "cache_size": "0 B",
        // The queue totals SAB puts beside `sizeleft` / `timeleft`,
        // from the one walk above.
        "mb": format!("{:.2}", total_bytes_all as f64 / API_MB),
        "mbleft": format!("{:.2}", remaining_bytes as f64 / API_MB),
        // Ours, not SAB's (additive, B5). Both are whole-queue facts
        // that a paged client cannot recover from the rows it was sent:
        // `mbleft_runnable` is the part of `mbleft` the line will
        // actually work through (Downloading + Queued rows only), which
        // is the header ETA's numerator, and `space_need_bytes` is what
        // the whole queue will ask of the download disk before it is
        // done, summed from each row's own unpack forecast.
        "mbleft_runnable": format!("{:.2}", runnable_bytes as f64 / API_MB),
        "space_need_bytes": need_bytes,
        "size": sab_units_b(total_bytes_all as f64),
        "noofslots_total": total_slots,
        // The window this body answered for, echoed back as SAB does.
        "start": win_start,
        "limit": win_limit,
        "finish": win_start.saturating_add(win_limit),
    }})
}

// ---------------------------------------------------------------------------
// M21: NZBGet JSON-RPC facade (remote-app compatibility)
// ---------------------------------------------------------------------------

/// Minimal standard-alphabet base64 decode (NZBGet `append` payloads).
pub(super) fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\r' | b'\n' | b' ' | b'\t' => continue,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// "SABnzbd_nzo_nzbfast42" → 42 (NZBGet uses integer NZBIDs).
pub(super) fn nzo_int(nzo: &str) -> i64 {
    nzo.chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .chars()
        .rev()
        .collect::<String>()
        .parse()
        .unwrap_or(0)
}

pub(super) fn lohi(bytes: u64) -> (u32, u32) {
    ((bytes & 0xFFFF_FFFF) as u32, (bytes >> 32) as u32)
}

pub(super) fn size_fields(prefix: &str, bytes: u64) -> serde_json::Map<String, Value> {
    let (lo, hi) = lohi(bytes);
    let mut m = serde_json::Map::new();
    m.insert(format!("{prefix}SizeLo"), json!(lo));
    m.insert(format!("{prefix}SizeHi"), json!(hi));
    m.insert(format!("{prefix}SizeMB"), json!(bytes / API_MB_U));
    m
}

/// NZBGet-shaped post-processing parameter list for a job
/// ([{Name, Value}] - the *arrs match their downloads by the `drone`
/// entry they appended with).
pub(super) fn pp_params_json(g: &Job) -> Value {
    Value::Array(
        g.pp_params
            .iter()
            .map(|(n, v)| json!({"Name": n, "Value": v}))
            .collect(),
    )
}

/// The rest of NZBGet's per-NZB field set (its `AppendNzbInfoFields`,
/// which `listgroups` and `history` both carry), for whatever the
/// caller has not already filled. Issue #118: NZBClient on iOS decodes
/// these rows strictly and rejected the whole reply over the keys this
/// facade never sent. Values a builder set win - this only fills gaps,
/// with the honest empty answer where nzbfast keeps no such number
/// (article counts, per-server stats, script results).
pub(super) fn nzbinfo_gaps(o: &mut serde_json::Map<String, Value>, g: &Job) {
    let id = nzo_int(&g.nzo_id);
    let dir = g.out_dir.to_string_lossy().into_owned();
    let nzb_file = g
        .nzb_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let (dlo, dhi) = lohi(g.downloaded_bytes);
    let fill = [
        ("NZBID", json!(id)),
        ("NZBName", json!(g.name)),
        ("NZBNicename", json!(g.name)),
        ("Kind", json!("NZB")),
        ("URL", json!("")),
        ("NZBFilename", json!(nzb_file)),
        ("DestDir", json!(dir)),
        ("FinalDir", json!(dir)),
        ("Category", json!(g.category)),
        ("ParStatus", json!("NONE")),
        ("ExParStatus", json!("NONE")),
        ("UnpackStatus", json!("NONE")),
        ("MoveStatus", json!("NONE")),
        ("ScriptStatus", json!("NONE")),
        ("DeleteStatus", json!("NONE")),
        ("MarkStatus", json!("NONE")),
        ("UrlStatus", json!("NONE")),
        ("FileCount", json!(0)),
        ("MinPostTime", json!(0)),
        ("MaxPostTime", json!(0)),
        ("TotalArticles", json!(0)),
        ("SuccessArticles", json!(0)),
        ("FailedArticles", json!(0)),
        ("Deleted", json!(!g.delete_status.is_empty())),
        ("DownloadedSizeLo", json!(dlo)),
        ("DownloadedSizeHi", json!(dhi)),
        ("DownloadedSizeMB", json!(g.downloaded_bytes / API_MB_U)),
        ("DownloadTimeSec", json!(g.elapsed_secs as u64)),
        ("ExtraParBlocks", json!(0)),
        ("DupeKey", json!(g.dupe_key.clone().unwrap_or_default())),
        ("DupeScore", json!(0)),
        ("DupeMode", json!("SCORE")),
        ("ScriptStatuses", json!([])),
        ("ServerStats", json!([])),
        ("Health", json!(1000)),
        ("CriticalHealth", json!(900)),
        ("PostTotalTimeSec", json!(0)),
        ("ParTimeSec", json!(0)),
        ("RepairTimeSec", json!(0)),
        ("UnpackTimeSec", json!(0)),
        ("MessageCount", json!(0)),
    ];
    for (k, v) in fill {
        o.entry(k).or_insert(v);
    }
    o.entry("Parameters").or_insert_with(|| pp_params_json(g));
}

fn jr_status(d: &Arc<Daemon>) -> Value {
    let unix_now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    };
    {
        let rate = d.current_speed_bps() as u64;
        let (disk_free, disk_total) = disk_stat_walk(&crate::naming::out_dir(d)).unwrap_or((0, 0));
        let paused = d.paused.load(Ordering::Relaxed);
        // §91: progress is sampled AFTER the disk walk above (which
        // can take milliseconds) and right beside the queue scan, so
        // "Downloaded"/"Remaining" describe the same instant as the
        // rest of the answer - not a snapshot from before the walk.
        // ...and each job is tested and read under ONE lock. Taking it
        // twice let a slot that flipped Queued -> Downloading in between
        // contribute its WHOLE size here and its remainder again through
        // `active_remaining` below - the same job counted twice in one
        // total.
        let queued_remaining: u64 = d
            .queue
            .lock_ok()
            .iter()
            .filter_map(|j| {
                let g = j.lock_ok();
                (g.state == JobState::Queued).then_some(g.total_bytes)
            })
            .sum();
        // `Downloaded` stays the decoded volume this session moved,
        // which is what it has always meant; the two were never required
        // to sum. See `active_counters` for the pairing.
        let (done, _, active_remaining) = active_counters(d);
        let remaining = active_remaining + queued_remaining;
        let mut o = serde_json::Map::new();
        for (k, v) in size_fields("Remaining", remaining) {
            o.insert(k, v);
        }
        for (k, v) in size_fields("Downloaded", done) {
            o.insert(k, v);
        }
        // NZBGet's disk fields do NOT carry "Size" in the name.
        let (dlo, dhi) = lohi(disk_free);
        o.insert("FreeDiskSpaceLo".into(), json!(dlo));
        o.insert("FreeDiskSpaceHi".into(), json!(dhi));
        o.insert("FreeDiskSpaceMB".into(), json!(disk_free / API_MB_U));
        let (tlo, thi) = lohi(disk_total);
        o.insert("TotalDiskSpaceLo".into(), json!(tlo));
        o.insert("TotalDiskSpaceHi".into(), json!(thi));
        o.insert("TotalDiskSpaceMB".into(), json!(disk_total / API_MB_U));
        // Issue #118: every field NZBGet's own `status` carries, because
        // a client with a strict decoder (NZBClient on iOS) rejects the
        // whole reply over one missing key. There is one download
        // directory, so the "Inter" (intermediate dir) pair repeats the
        // disk above; there is no forced queue, no article cache, no
        // quota and no per-day/month counter, so those read zero.
        let (ilo, ihi) = lohi(disk_free);
        o.insert("FreeInterDiskSpaceLo".into(), json!(ilo));
        o.insert("FreeInterDiskSpaceHi".into(), json!(ihi));
        o.insert("FreeInterDiskSpaceMB".into(), json!(disk_free / API_MB_U));
        o.insert("TotalInterDiskSpaceLo".into(), json!(tlo));
        o.insert("TotalInterDiskSpaceHi".into(), json!(thi));
        o.insert("TotalInterDiskSpaceMB".into(), json!(disk_total / API_MB_U));
        for prefix in ["Forced", "Month", "Day"] {
            o.extend(size_fields(prefix, 0));
        }
        let (rlo, rhi) = lohi(rate);
        o.extend([
            ("ArticleCacheLo".to_string(), json!(0)),
            ("ArticleCacheHi".to_string(), json!(0)),
            ("ArticleCacheMB".to_string(), json!(0)),
            ("DownloadRateLo".to_string(), json!(rlo)),
            ("DownloadRateHi".to_string(), json!(rhi)),
            ("AverageDownloadRateLo".to_string(), json!(rlo)),
            ("AverageDownloadRateHi".to_string(), json!(rhi)),
            ("ServerPaused".to_string(), json!(paused)),
            ("QuotaReached".to_string(), json!(false)),
            ("ResumeTime".to_string(), json!(0)),
        ]);
        o.extend([
            ("DownloadRate".to_string(), json!(rate)),
            ("AverageDownloadRate".to_string(), json!(rate)),
            (
                "DownloadLimit".to_string(),
                json!(d.speed_ceiling.load(Ordering::Relaxed)),
            ),
            ("DownloadPaused".to_string(), json!(paused)),
            ("Download2Paused".to_string(), json!(paused)),
            ("PostPaused".to_string(), json!(false)),
            ("ScanPaused".to_string(), json!(false)),
            ("ServerStandBy".to_string(), json!(rate == 0)),
            ("ServerTime".to_string(), json!(unix_now())),
            (
                "UpTimeSec".to_string(),
                json!(d.boot_at.elapsed().as_secs()),
            ),
            ("DownloadTimeSec".to_string(), json!(0)),
            (
                "ThreadCount".to_string(),
                json!(d.connections.load(Ordering::Relaxed)),
            ),
            ("ParJobCount".to_string(), json!(0)),
            ("PostJobCount".to_string(), json!(0)),
            ("UrlCount".to_string(), json!(0)),
            ("FeedActive".to_string(), json!(false)),
            ("QueueScriptCount".to_string(), json!(0)),
            ("NewsServers".to_string(), json!([])),
        ]);
        Value::Object(o)
    }
}

/// A queue row's NZBGet group `Status` word.
///
/// NZBGet's own post-processing states for the tail, the counterpart
/// of the SAB queue's Verifying/Repairing/Extracting - a client that
/// knows this protocol knows to keep waiting through them. Without them
/// a finishing job fell back to QUEUED, which reads as "not started"
/// for work that is nearly done.
///
/// One function because two replies ask it: `listgroups` prints the
/// word, and `postqueue` (sabcompat/nzbget_lists.rs) lists exactly the
/// rows whose word is a post-processing one - so a job is in NZBGet's
/// post queue here if and only if its group says it is.
pub(super) fn nzbget_group_status(
    phase: Option<&str>,
    downloading: bool,
    state: JobState,
    paused: bool,
) -> &'static str {
    match phase {
        Some("Verifying") => "VERIFYING_SOURCES",
        Some("Repairing") => "REPAIRING",
        Some("Extracting") => "UNPACKING",
        Some(_) => "MOVING",
        None if downloading => "DOWNLOADING",
        // §129 Finishing with no phase word left is the finalize/move
        // window - same NZBGet vocabulary as the Completed mover arm.
        None if matches!(state, JobState::Completed | JobState::Finishing) => "MOVING",
        None if paused => "PAUSED",
        None => "QUEUED",
    }
}

fn jr_listgroups(d: &Arc<Daemon>) -> Value {
    {
        // The early start's banked bytes, read BEFORE the queue lock -
        // the sidecar mutex under the queue lock is the issue #38
        // ordering, and `prelock_reads` takes it in the same place for
        // the same reason. The SAB queue counts these bytes against the
        // row (see `slot_progress`), and the comment two screens down
        // already says the two compat surfaces must not disagree about
        // the same job's percentage.
        let sc = d
            .sidecar
            .lock_ok()
            .as_ref()
            .map(|s| (s.nzo_id.clone(), s.progress.load(Ordering::Relaxed)));
        let groups: Vec<(String, PathBuf, serde_json::Map<String, Value>)> = d
            .queue
            .lock_ok()
            .iter()
            .map(|j| {
                let g = j.lock_ok();
                // The same pairing the SAB queue does, and for the
                // same reasons - this facade had the identical
                // defect. Every `Downloading` group read the shared
                // counters, so while job N finished its disk tail
                // (still Downloading, by state) an NZBGet client saw
                // N's group reporting job N+1's bytes.
                //
                // §91: sampled under this group's lock, after its
                // state was read, so (Status, Downloaded) is one
                // instant - a snapshot from before the queue walk
                // could pair the previous job's progress with a
                // group that started downloading mid-walk.
                let phase = (matches!(g.state, JobState::Downloading | JobState::Finishing)
                    && !g.suspended)
                    .then(|| d.tail_phase(&g.nzo_id))
                    .flatten();
                let tail = phase.is_some();
                // The same pairing the SAB queue's active_left takes -
                // the two compat surfaces must not disagree about the
                // same job's percentage.
                let live = (g.state == JobState::Downloading)
                    .then(|| {
                        d.wire_counters(&g.nzo_id)
                            .map(|(done, total, _)| (done, total))
                    })
                    .flatten();
                // On the wire right now, as opposed to merely still
                // holding a queue slot: NZBGet has no state for the
                // tail either, and `ActiveDownloads` below claiming
                // this job's connections while another download
                // actually holds them is the same untruth.
                let downloading = live.is_some() && !tail;
                let (_, rem) = slot_progress(
                    g.state,
                    live,
                    tail,
                    g.total_bytes,
                    g.downloaded_bytes,
                    sc.as_ref()
                        .filter(|(id, _)| *id == g.nzo_id)
                        .map_or(0, |(_, b)| *b),
                );
                let dl = g.total_bytes.saturating_sub(rem);
                let mut o = serde_json::Map::new();
                for (k, v) in size_fields("File", g.total_bytes) {
                    o.insert(k, v);
                }
                for (k, v) in size_fields("Remaining", rem) {
                    o.insert(k, v);
                }
                for (k, v) in size_fields("Downloaded", dl) {
                    o.insert(k, v);
                }
                for (k, v) in size_fields("Paused", 0) {
                    o.insert(k, v);
                }
                o.extend([
                    ("NZBID".to_string(), json!(nzo_int(&g.nzo_id))),
                    ("NZBName".to_string(), json!(g.name)),
                    ("NZBNicename".to_string(), json!(g.name)),
                    ("Kind".to_string(), json!("NZB")),
                    (
                        "Status".to_string(),
                        json!(nzbget_group_status(phase, downloading, g.state, g.paused)),
                    ),
                    ("Category".to_string(), json!(g.category)),
                    ("Priority".to_string(), json!(g.priority * 50)),
                    ("MaxPriority".to_string(), json!(g.priority * 50)),
                    ("MinPostTime".to_string(), json!(0)),
                    ("MaxPostTime".to_string(), json!(0)),
                    (
                        "ActiveDownloads".to_string(),
                        json!(if downloading {
                            d.connections.load(Ordering::Relaxed)
                        } else {
                            0
                        }),
                    ),
                    ("Health".to_string(), json!(1000)),
                    ("CriticalHealth".to_string(), json!(900)),
                    ("DupeMode".to_string(), json!("SCORE")),
                    ("DupeScore".to_string(), json!(0)),
                    (
                        "DupeKey".to_string(),
                        json!(g.dupe_key.clone().unwrap_or_default()),
                    ),
                    ("MessageCount".to_string(), json!(0)),
                    ("RemainingParCount".to_string(), json!(0)),
                    ("Parameters".to_string(), pp_params_json(&g)),
                    ("PostInfoText".to_string(), json!("")),
                    ("PostStageProgress".to_string(), json!(0)),
                    ("PostStageTimeSec".to_string(), json!(0)),
                    ("MinPriority".to_string(), json!(g.priority * 50)),
                    ("Log".to_string(), json!([])),
                ]);
                nzbinfo_gaps(&mut o, &g);
                (g.nzo_id.clone(), g.nzb_path.clone(), o)
            })
            .collect();
        // The file half - FirstID/LastID in `listfiles`' id namespace
        // and the real file counts (TODO 358 sweep E1) - read with the
        // queue lock RELEASED: the listing takes the hub's tables and
        // may read a spool, and `listing_with` locks the queue itself.
        let groups: Vec<Value> = groups
            .into_iter()
            .map(|(nzo_id, nzb_path, mut o)| {
                let (first, last, count, remaining) =
                    nzbget_lists::group_file_ids(d, &nzo_id, nzb_path);
                o.insert("FirstID".into(), json!(first));
                o.insert("LastID".into(), json!(last));
                o.insert("FileCount".into(), json!(count));
                o.insert("RemainingFileCount".into(), json!(remaining));
                Value::Object(o)
            })
            .collect();
        json!(groups)
    }
}

/// NZBGet's `history(bool hidden)`. `hidden = true` asks for the rows
/// `HistoryDelete` marked hidden IN ADDITION to the live ones, which is
/// how NZBGet's own client shows a "hidden" history view; the default
/// listing omits them.
///
/// Neither Sonarr nor Radarr ever passes the flag - their proxies call
/// `history` with no params - so nothing an *arr does depends on this
/// arm. It exists because the verb that produces a hidden row is
/// otherwise a row nothing in this dialect can ever list again, which
/// would make "hidden" indistinguishable from "erased" from the outside.
fn jr_history(d: &Arc<Daemon>, params: &[Value]) -> Value {
    // FIRST POSITIONAL, per the NZBGet signature, and absent means
    // false - a client that sends no params gets the live listing.
    let with_hidden = params.first().and_then(Value::as_bool).unwrap_or(false);
    let unix_now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    };
    {
        let entries: Vec<Value> = d
            .history
            .lock_ok()
            .iter()
            .rev()
            .filter(|j| with_hidden || !j.lock_ok().hidden)
            .map(|j| {
                let g = j.lock_ok();
                // M5: a row a delete verb filed here is not a download
                // verdict - NZBGet spells it DELETED/<why>, and the
                // *arrs read that as "removed", not "failed".
                let (status, par_status, unpack_status) = if g.delete_status.is_empty() {
                    let (s, p, u) = nzbget_status(&g);
                    (s.to_string(), p, u)
                } else {
                    (format!("DELETED/{}", g.delete_status), "NONE", "NONE")
                };
                // Prefer the wall clock: `finished_at` is monotonic
                // and process-local, so after a restart it was None
                // and every row reported an age of zero - a week of
                // history all "finished seconds ago", re-sorted
                // wrongly and re-notified as new on every restart.
                let ago = g
                    .finished_unix
                    .map(|t| (unix_now() - t).max(0))
                    .or_else(|| g.finished_at.map(|t| t.elapsed().as_secs() as i64))
                    .unwrap_or(0);
                let mut o = serde_json::Map::new();
                for (k, v) in size_fields("File", g.total_bytes) {
                    o.insert(k, v);
                }
                o.extend([
                    ("NZBID".to_string(), json!(nzo_int(&g.nzo_id))),
                    ("Name".to_string(), json!(g.name)),
                    ("NZBName".to_string(), json!(g.name)),
                    ("NZBNicename".to_string(), json!(g.name)),
                    ("Kind".to_string(), json!("NZB")),
                    ("Status".to_string(), json!(status)),
                    ("ParStatus".to_string(), json!(par_status)),
                    ("UnpackStatus".to_string(), json!(unpack_status)),
                    ("ScriptStatus".to_string(), json!("NONE")),
                    // Absent = deserialized as "" by the *arrs, which is
                    // outside their {SUCCESS, NONE} success set → every
                    // finished item shows Warning. NONE = "no move ran".
                    ("MoveStatus".to_string(), json!("NONE")),
                    (
                        "DeleteStatus".to_string(),
                        json!(if g.delete_status.is_empty() {
                            "NONE"
                        } else {
                            g.delete_status.as_str()
                        }),
                    ),
                    ("MarkStatus".to_string(), json!("NONE")),
                    ("UrlStatus".to_string(), json!("NONE")),
                    ("Category".to_string(), json!(g.category)),
                    ("HistoryTime".to_string(), json!(unix_now() - ago)),
                    ("DestDir".to_string(), json!(g.out_dir.to_string_lossy())),
                    ("FinalDir".to_string(), json!(g.out_dir.to_string_lossy())),
                    (
                        "DownloadedSizeMB".to_string(),
                        json!(g.downloaded_bytes / API_MB_U),
                    ),
                    ("DownloadTimeSec".to_string(), json!(g.elapsed_secs as u64)),
                    ("PostTotalTimeSec".to_string(), json!(0)),
                    ("ParTimeSec".to_string(), json!(0)),
                    ("RepairTimeSec".to_string(), json!(0)),
                    ("UnpackTimeSec".to_string(), json!(0)),
                    ("MessageCount".to_string(), json!(0)),
                    ("Health".to_string(), json!(1000)),
                    ("CriticalHealth".to_string(), json!(900)),
                    ("Parameters".to_string(), pp_params_json(&g)),
                    ("ID".to_string(), json!(nzo_int(&g.nzo_id))),
                    ("RemainingFileCount".to_string(), json!(0)),
                    ("RetryData".to_string(), json!(false)),
                    ("Log".to_string(), json!([])),
                ]);
                nzbinfo_gaps(&mut o, &g);
                Value::Object(o)
            })
            .collect();
        json!(entries)
    }
}

fn jr_append(d: &Arc<Daemon>, params: &[Value], ua_hdr: &str) -> Value {
    {
        // v13+ order: [NZBFilename, Content(b64), Category, Priority,
        // AddToTop, AddPaused, DupeKey, DupeScore, DupeMode].
        // Legacy:   [NZBFilename, Category, Priority, AddToTop, Content].
        let strs: Vec<&str> = params.iter().filter_map(Value::as_str).collect();
        let name = strs.first().copied().unwrap_or("remote.nzb");
        // A URL Content is taken wherever it sits, BEFORE the longest-
        // string reading: that reading is tuned for a base64 body, which
        // is always the longest string in the call, and a short NZB link
        // is not - a v13+ DupeKey longer than the URL won, failed both
        // the URL test and base64, and the add answered 0 (Gemini 14 Oct
        // sweep M16). No base64 body can start with `http://` (`:` is
        // not in the alphabet), and no Category or DupeKey does either.
        let content = strs
            .iter()
            .skip(1)
            .copied()
            .find(|s| {
                let t = s.trim_start();
                t.starts_with("http://") || t.starts_with("https://")
            })
            .or_else(|| strs.iter().skip(1).max_by_key(|s| s.len()).copied())
            .unwrap_or_default();
        let category = strs
            .iter()
            .skip(1)
            .find(|s| s.len() < 64 && !s.contains('='))
            .copied()
            .unwrap_or("");
        let prio_ng = params.iter().filter_map(Value::as_i64).next().unwrap_or(0);
        let mut priority = if prio_ng >= 900 {
            2
        } else if prio_ng > 0 {
            1
        } else if prio_ng < 0 {
            -1
        } else {
            0
        };
        // AddPaused was accepted and thrown away: Radarr on the nzbget
        // client type with "Add Paused" enabled got an immediate full
        // download, which is the opposite of what the user asked for
        // and can matter on a metered line.
        //
        // The v13+ order carries two booleans, AddToTop then
        // AddPaused; the legacy shape has only AddToTop. So a lone
        // boolean is never a pause, and the second one is. -2 is
        // already the internal "add paused" priority (see the
        // `paused:` field in enqueue), which is also how the SAB
        // facade spells it, so both front doors agree.
        let bools: Vec<bool> = params.iter().filter_map(Value::as_bool).collect();
        let add_to_top = bools.first().copied().unwrap_or(false);
        if bools.len() >= 2 && bools[1] {
            priority = -2;
        }
        // v13+ trailing PPParameters. Two wire shapes exist:
        // [{Name, Value}, …] (nzbget docs) and a flat alternating
        // ["name", "value", …] (what Sonarr/Radarr actually send).
        // The *arrs tag every add with a `drone` GUID here and match
        // queue/history items ONLY by it, so both must parse.
        let pp: Vec<(String, String)> = params
            .iter()
            .rev()
            .find_map(Value::as_array)
            .map(|a| {
                if a.iter().all(Value::is_string) {
                    a.chunks(2)
                        .filter_map(|c| {
                            Some((
                                c.first()?.as_str()?.to_string(),
                                c.get(1)?.as_str()?.to_string(),
                            ))
                        })
                        .collect()
                } else {
                    a.iter()
                        .filter_map(|p| {
                            let name = p.get("Name")?.as_str()?.to_string();
                            let value = match p.get("Value")? {
                                Value::String(s) => s.clone(),
                                other => other.to_string(),
                            };
                            Some((name, value))
                        })
                        .collect()
                }
            })
            .unwrap_or_default();
        // What the call asked for beyond the add itself, applied to the
        // job it made. SHARED by the URL arm and the base64 arm: the URL
        // arm used to return straight after its enqueue, so a URL add
        // lost its PPParameters - the *arrs' `drone` tag included, which
        // is the only key they match a queue item by - and its AddToTop
        // (Gemini 14 Oct sweep M16).
        //
        // The PPParameters are NOT applied here any more: they ride into
        // the add as `AddExtras` and are on the row when it is built. A
        // scan of the live queue after the add cannot find a job that a
        // pre-queue reject or `dupe_action = "fail"` filed straight to
        // history, so that Failed record lost its `drone` tag - the one
        // key an *arr matches a failed grab by (Codex 22 Oct sweep F4).
        let extras = || AddExtras {
            pp_params: pp.clone(),
            ..AddExtras::default()
        };
        let after_enqueue = |nzo: &str| {
            // AddToTop was parsed and discarded alongside
            // AddPaused. Moving the job to the head of the
            // queue is what the flag means; priority ordering
            // still applies on top of it, as it does for any
            // other job.
            if add_to_top {
                let mut q = d.queue.lock_ok();
                if let Some(i) = q.iter().position(|j| j.lock_ok().nzo_id == nzo)
                    && let Some(j) = q.remove(i)
                {
                    q.push_front(j);
                }
            }
            if add_to_top {
                d.save_queue();
            }
            nzbfast_daemon::giveup::spawn_arr_title_lookup(d, nzo, &api_origin(ua_hdr, "arr"));
        };
        // NZBGet also accepts a URL as the Content and fetches it
        // itself; LunaSea's add-by-URL sends exactly that, with an
        // empty NZBFileName, so the base64-only reading below answered
        // 0 - "failed" - for every URL add (§18). The category
        // heuristic above is tuned for base64 bodies (a short URL
        // would itself pass the length test and be taken for a
        // category), so this arm reads the v13+ positional Category
        // instead of `category`.
        let trimmed = content.trim();
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            // v13+ puts Category at [2]; the LEGACY order
            // [NZBFilename, Category, Priority, AddToTop, Content] puts
            // it at [1] and an integer Priority at [2], so reading [2]
            // alone dropped every legacy URL add's category (AIU-06).
            // [1] is the Content in the v13+ order, hence the filter.
            let cat = params
                .get(2)
                .and_then(Value::as_str)
                .or_else(|| {
                    params
                        .get(1)
                        .and_then(Value::as_str)
                        .filter(|s| *s != content)
                })
                .unwrap_or("");
            return match fetch_url(trimmed) {
                Ok(f) => {
                    // An explicit NZBFilename wins; otherwise name from
                    // the fetch (Content-Disposition first), the same
                    // ladder mode=addurl walks - naming from the URL
                    // alone titles indexer grabs with an id hash.
                    let jobname = Some(name)
                        .filter(|n| !n.trim().is_empty())
                        .map(str::to_string)
                        .or_else(|| name_from_fetch(&f, trimmed))
                        .unwrap_or_else(|| "download.nzb".to_string());
                    match d.enqueue_fetched_with(
                        &f,
                        &jobname,
                        cat,
                        priority,
                        None,
                        None,
                        0,
                        &api_origin(ua_hdr, "arr"),
                        DupeExempt::Nobody,
                        extras(),
                    ) {
                        Ok(Enqueued { nzo_id: nzo, .. }) => {
                            after_enqueue(&nzo);
                            json!(nzo_int(&nzo))
                        }
                        Err(e) => {
                            // `fetch_url`'s errors are formatted "{url}:
                            // ..." and an NZB link routinely carries the
                            // indexer's apikey in its query string. The
                            // log ring is not private - logtee mirrors it
                            // into mode=log, the JSON-RPC log methods and
                            // `docker logs` - so it goes through the same
                            // redaction every sibling path uses.
                            warn!(
                                target: "jsonrpc",
                                "append url: {}",
                                super::indexers::redact_url_creds(&e.to_string())
                            );
                            json!(0)
                        }
                    }
                }
                Err(e) => {
                    warn!(
                        target: "jsonrpc",
                        "append url: {}",
                        super::indexers::redact_url_creds(&e.to_string())
                    );
                    json!(0)
                }
            };
        }
        match b64_decode(content).filter(|b| !b.is_empty()) {
            None => json!(0),
            Some(bytes) => match d.enqueue_as_with(
                None,
                &bytes,
                name,
                category,
                priority,
                None,
                None,
                &api_origin(ua_hdr, "arr"),
                DupeExempt::Nobody,
                None,
                extras(),
            ) {
                Ok(Enqueued { nzo_id: nzo, .. }) => {
                    after_enqueue(&nzo);
                    json!(nzo_int(&nzo))
                }
                Err(e) => {
                    warn!(target: "jsonrpc", "append: {e}");
                    json!(0)
                }
            },
        }
    }
}

/// The `Param` of an `editqueue` call, as text.
///
/// NZBGet spells this slot two ways - `[Command, Param, IDs]` since v13,
/// and `[Command, Offset, Text, IDs]` before it - and every subcommand
/// that wants a NUMBER (`GroupMoveOffset`, `GroupSetPriority`) parses
/// this string back to an integer, so the two shapes have to arrive here
/// as one.
///
/// Reading it as `find_map(Value::as_str)` alone was wrong in both
/// shapes, and silently: JSON-RPC clients send a numeric argument as a
/// JSON NUMBER, which is not a string, so the search ran past it, found
/// nothing else (the trailing IDs are an array), and handed back `""`.
/// `"".parse::<i64>().unwrap_or(0)` is 0 - a move of no places, and
/// `nzbget_priority(0)` is Normal - so an offset the user asked for was
/// dropped and a priority write landed on the wrong rung, both answering
/// `true`. The legacy four-element shape fails the same way from the
/// other side: its `Offset` sits at index 1 as a number while `Text` at
/// index 2 is the empty string, so the string search found the EMPTY one
/// and `GroupMoveOffset` moved nothing there either.
///
/// So: a non-empty string wins where there is one (that is `Text`, which
/// is what `GroupSetName` and `GroupSetParameter` mean), and otherwise
/// the first number after the command is rendered. Booleans and objects
/// are not part of this API and stay unread.
fn editqueue_param(params: &[Value]) -> String {
    if let Some(s) = params
        .iter()
        .skip(1)
        .find_map(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return s.to_string();
    }
    params
        .iter()
        .skip(1)
        .find_map(|p| p.as_number().map(std::string::ToString::to_string))
        .unwrap_or_default()
}

fn jr_editqueue(d: &Arc<Daemon>, params: &[Value], rpc_error: &mut Option<String>) -> Value {
    {
        // [Command, Param, IDs] (v13+) or [Command, Offset, Text, IDs].
        let cmd = params.first().and_then(Value::as_str).unwrap_or("");
        let ids: Vec<i64> = params
            .iter()
            .rev()
            .find_map(|p| p.as_array())
            .map(|a| a.iter().filter_map(Value::as_i64).collect())
            .unwrap_or_default();
        let param_str = editqueue_param(params);
        let mut ok = false;
        match cmd {
            // Body in api/remote.rs, with the tail-guard, suspend and
            // idle-announce rationale on it (review sweeps 3 + 14 Aug).
            "GroupPause" | "GroupResume" => {
                ok = super::api::remote::pause_by_ids(d, &ids, cmd == "GroupPause");
            }
            "GroupDelete" | "GroupDupeDelete" | "GroupFinalDelete" | "GroupParkDelete" => {
                ok = group_delete(d, cmd, &ids, rpc_error);
            }
            "GroupMoveTop" | "GroupMoveBottom" => {
                let mut q = d.queue.lock_ok();
                let (mut hit, rest): (VecDeque<_>, VecDeque<_>) = q
                    .drain(..)
                    .partition(|j| ids.contains(&nzo_int(&j.lock_ok().nzo_id)));
                ok = !hit.is_empty();
                if cmd == "GroupMoveTop" {
                    // A manual move to the top reasserts the user's
                    // order, exactly as SAB's `switch` arm says: a
                    // watchdog deferral sorts a job LAST whatever its
                    // position (`pick_job`'s key), so without this the
                    // move answered true and changed nothing (Gemini
                    // 14 Oct sweep L6). The health verdict stays; only
                    // §77's advisory sink is waived. Priority is NOT
                    // promoted: NZBGet's own GroupMoveTop orders within
                    // priority, and that is the contract this facade
                    // speaks.
                    for j in &hit {
                        let mut g = j.lock_ok();
                        g.deferred = false;
                        if let Some(h) = g.health.as_mut() {
                            h.waived = true;
                        }
                    }
                    hit.extend(rest);
                    *q = hit;
                } else {
                    let mut rest = rest;
                    rest.extend(hit.drain(..));
                    *q = rest;
                }
            }
            // The four editqueue subcommands LunaSea sends that the
            // *arrs never do; their bodies live in api/remote.rs (§18).
            "GroupMoveOffset" => {
                ok = super::api::remote::move_by_offset(
                    d,
                    &ids,
                    param_str.trim().parse::<i64>().unwrap_or(0),
                );
            }
            "GroupSetName" => {
                ok = super::api::remote::rename_by_ids(d, &ids, param_str.trim());
            }
            "GroupSetParameter" => {
                ok = super::api::remote::set_parameter(d, &ids, &param_str);
            }
            // NZBGet spells the sort "<key>+"/"<key>-"; the shared
            // helper also serves SAB's queue&name=sort.
            "GroupSort" => {
                let t = param_str.trim();
                let (key, asc) = match t.strip_suffix(['+', '-']) {
                    Some(k) => (k, t.ends_with('+')),
                    None => (t, true),
                };
                ok = super::api::remote::sort_queue(d, key, asc);
            }
            "GroupSetCategory" | "GroupApplyCategory" => {
                // Untrusted category must never escape out_root at
                // completion (tv_organize joins it onto the root). Force
                // a single contained path component, like enqueue and
                // history set_cat - this was the one write path skipping
                // sanitize, allowing "../../.." traversal via editqueue.
                let cat = if param_str.trim().is_empty() {
                    String::new()
                } else {
                    nzbkit::disk::sanitize_filename(param_str.trim())
                };
                // Through the same queued-recategorize transaction as
                // the SAB change_cat arm (review sweep 3 Aug M9):
                // category controls filesystem routing, so writing the
                // label without re-deriving out_dir under add_lock left
                // the record saying movies while the job downloaded
                // into the old tv directory - and relabelled active
                // jobs the SAB side refuses.
                let targets: Vec<(Arc<Mutex<Job>>, String)> = d
                    .queue
                    .lock_ok()
                    .iter()
                    .filter_map(|j| {
                        let g = j.lock_ok();
                        (ids.contains(&nzo_int(&g.nzo_id)) && g.state == JobState::Queued)
                            .then(|| (j.clone(), g.category.clone()))
                    })
                    .collect();
                let mut fences = Vec::new();
                for (job, current) in targets {
                    if current == cat {
                        ok = true; // already there: don't re-derive
                        continue;
                    }
                    // register_cat happens inside, and only for a cat
                    // that actually landed - matching the SAB
                    // precedent (unregistered ids must not grow the
                    // persisted category list).
                    if let Ok(f) = super::api::queue::requeue_category(
                        d,
                        &job,
                        super::api::queue::Refile::Cat(&cat),
                    ) {
                        fences.push(f);
                        ok = true;
                    }
                }
                // Persisted HERE, with every fence still held, not left
                // to the tail save below: a refused store has to roll
                // the moved trees back under the fences, and by the
                // tail they are gone (review C10).
                if !fences.is_empty() && !super::api::queue::persist_relocations(d, fences) {
                    ok = false;
                    *rpc_error = Some(
                        "the recategorize could not be written to the queue store - \
                         it was undone"
                            .into(),
                    );
                }
            }
            "GroupSetPriority" => {
                // The SAB facade has had this since M26 and this side
                // never did, so which of the two client types the user
                // picked in Sonarr decided whether priority worked at
                // all - and an unknown command answered `false`, which
                // is also what "no such job" answers.
                let prio = nzbget_priority(param_str.trim().parse::<i64>().unwrap_or(0));
                // Through the shared transition, not a bare write
                // (review sweep 2, 3 Aug M4). This copy cleared the
                // watchdog deferral but not the duplicate hold, so
                // raising a held duplicate to Normal or Force
                // answered success while `pick_job` - which skips a
                // paused job whatever its priority - went on
                // skipping it forever. That hold is precisely what
                // the UI tells the user to raise the priority to
                // release.
                let mut q = d.queue.lock_ok();
                // Same two passes as the SAB facade's priority arm: the
                // repositioning reorders the deque, so it runs after
                // the pass that finds and writes the targets.
                let mut moved: Vec<String> = Vec::new();
                for j in q.iter() {
                    let mut g = j.lock_ok();
                    if ids.contains(&nzo_int(&g.nzo_id))
                        && super::api::queue::apply_priority(d, &mut g, prio)
                    {
                        ok = true;
                        moved.push(g.nzo_id.clone());
                    }
                }
                for id in &moved {
                    super::api::queue::reposition_for_priority(&mut q, id);
                }
                // The wind-down takes the queue lock, so the write's own
                // hold ends first - see `wind_down_after_priority`.
                drop(q);
                super::api::queue::wind_down_after_priority(d, &moved);
            }
            "HistoryDelete" | "HistoryFinalDelete" => {
                // NOT SYNONYMS, and this arm treated them as one until
                // 4 Sep 2026. NZBGet documents `HistoryDelete` as "hide
                // history items (mark as hidden)" - the row survives for
                // the duplicate check and is listed by `history(true)` -
                // and `HistoryFinalDelete` as the erase. Sonarr's
                // `NzbgetProxy.RemoveItem` sends the FORMER, and its
                // "Remove completed downloads" fires it after every
                // import, so every release an *arr imported left our
                // history for good: `dupe_collision` and
                // `owned_dupe_keys` read Completed history rows, so a
                // re-grab of the identical release was not held and the
                // wall lost its "you have this" badge. See `Job::hidden`
                // for the asymmetry that fixes it. Neither verb has ever
                // touched the download's own files, on either side.
                let erase = cmd == "HistoryFinalDelete";
                let mut h = d.history.lock_ok();
                // Parity with the SAB/API delete (review sweep 3 Aug
                // M10): a record whose files are mid-move
                // (recategorize) or mid-unlock (password finalizing)
                // is being worked on disk right now, and removing it
                // leaves the payload at a destination no surviving
                // record names. Refuse the whole request, checked
                // under the history lock like the SAB side.
                let busy = {
                    let m = d.moving.lock_ok();
                    h.iter().any(|j| {
                        let g = j.lock_ok();
                        ids.contains(&nzo_int(&g.nzo_id)) && (m.contains(&g.nzo_id) || g.finalizing)
                    })
                };
                if busy {
                    // BOTH verbs, unchanged: a record whose files are
                    // mid-move is being worked on disk right now, and
                    // hiding it takes the row out of every view the user
                    // could watch that work from. The refusal is the
                    // same statement for either spelling.
                    *rpc_error = Some(
                        "files are being moved or unlocked right now - \
                             try again when it settles"
                            .into(),
                    );
                } else if !erase {
                    // The HIDE. Nothing is destroyed and nothing leaves
                    // the list: the row keeps its place, its dupe key,
                    // its spooled `.nzb` (which the Redownload arm below
                    // needs) and its early-published copies. Only the
                    // display filter in `history_page` changes what it
                    // does with it.
                    let hidden: Vec<Arc<Mutex<Job>>> = h
                        .iter()
                        .filter(|j| {
                            let mut g = j.lock_ok();
                            // Already hidden is not a fault and not a
                            // write: an *arr that repeats its cleanup
                            // must not cost a store line per poll.
                            let hit = ids.contains(&nzo_int(&g.nzo_id)) && !g.hidden;
                            if hit {
                                g.hidden = true;
                            }
                            hit
                        })
                        .cloned()
                        .collect();
                    // `true` for an id that was already hidden, exactly
                    // as NZBGet answers a second hide - the state the
                    // caller asked for is the state it has.
                    ok = h
                        .iter()
                        .any(|j| ids.contains(&nzo_int(&j.lock_ok().nzo_id)));
                    drop(h);
                    // Through the same seam a state change takes, so the
                    // hide survives a restart - a hide that did not would
                    // put every imported release back in the *arr's face
                    // at the next start.
                    if !publish_hides(&hidden, |j| {
                        d.history_publish_change(j, "hiding the history record")
                    }) {
                        *rpc_error = Some(
                            "the history store could not be written, so the \
                             records it refused were left as they were - check \
                             the permissions on the data folder"
                                .into(),
                        );
                        ok = false;
                    }
                } else {
                    let before = h.len();
                    let mut gone: Vec<String> = Vec::new();
                    // The releases this verb removes for good. Parity
                    // with the REST delete and with `editqueue_delete`,
                    // both of which stamp `note_releases_deleted`; this
                    // arm never did, so the "you deleted this recently,
                    // so the re-add is the download you asked for" mark
                    // (`dupe.rs`) was unreachable through the NZBGet
                    // door and an *arr's delete-then-re-grab was held as
                    // a duplicate of the copy the user had just thrown
                    // away.
                    let mut deleted_names: Vec<String> = Vec::new();
                    // Where each row sat, so a store that refuses the
                    // tombstone can have every one of them back exactly
                    // as the request found it (P2-1); see
                    // `Daemon::history_restore`.
                    let mut removed: Vec<(usize, Arc<Mutex<Job>>)> = Vec::new();
                    let mut at = 0usize;
                    h.retain(|j| {
                        let mut g = j.lock_ok();
                        let hit = ids.contains(&nzo_int(&g.nzo_id));
                        if hit {
                            // A parked move_pending row may still have
                            // its Arc in the mover's queue; the popped
                            // Arc must find nothing to do for a record
                            // that no longer exists.
                            g.tombstone = true;
                            gone.push(g.nzo_id.clone());
                            // The REST delete's other statement, which
                            // this door never made - see below.
                            deleted_names.push(g.name.clone());
                            drop(g);
                            removed.push((at, j.clone()));
                        } else {
                            at += 1;
                        }
                        !hit
                    });
                    ok = h.len() < before;
                    drop(h);
                    // NOTHING THIS DELETE DESTROYS MAY GO BEFORE THE
                    // TOMBSTONE IS DURABLE, and until 26 Aug 2026 both
                    // halves did: the spool copy was unlinked inside the
                    // retain above and the early copies right after it,
                    // while the tombstone came last and its answer was
                    // dropped. `history_replay` drops a row only when it
                    // finds a `"deleted": true` line, so a store that
                    // refused that append (0444, or owned by a uid this
                    // daemon no longer runs as - one `sudo nzbfast` is
                    // enough) resurrected the record at the next start
                    // with its retry `.nzb` and its published copies
                    // already destroyed, under a `true` this handler had
                    // already answered (P2-1).
                    if d.history_tombstone(&gone) {
                        // §296 (sweep S9): destination copies of a job
                        // whose move never settled. With the record gone
                        // this list is the only thing that names those
                        // files. Same take the REST history delete makes;
                        // this facade is the hand-copy that did not,
                        // exactly as it once was for `drop_spool`.
                        let mut early_gone: Vec<crate::earlyfile::EarlyCopy> = Vec::new();
                        for (_, j) in &removed {
                            let mut g = j.lock_ok();
                            early_gone.extend(d.early_take(&mut g));
                            // Record deleted for good - drop its spooled
                            // .nzb. Through `drop_spool` rather than a
                            // swallowed `remove_file` (review sweep F-05):
                            // the row IS gone durably by the time this
                            // runs, so a copy whose unlink is REFUSED is
                            // a file under the adoptable name that no
                            // record names, and `recover_orphaned_spool`
                            // downloads the deleted release again at the
                            // next start.
                            drop_spool(&g.nzb_path);
                        }
                        crate::earlyfile::early_unlink(&early_gone);
                        // After the removal rather than inside it, and
                        // only once it is durable - the same placement
                        // the REST arm gives it: this is the client's
                        // statement that it no longer has these
                        // releases, and it touches nothing the removal
                        // touches. Not stamped by the HIDE above, which
                        // is the opposite statement: a hidden row is one
                        // we still have.
                        d.note_releases_deleted(&deleted_names);
                    } else {
                        for (_, j) in &removed {
                            j.lock_ok().tombstone = false;
                        }
                        d.history_restore(removed);
                        *rpc_error = Some(
                            "the history store could not be written, so the \
                             records were left exactly as they were - check \
                             the permissions on the data folder"
                                .into(),
                        );
                        ok = false;
                    }
                }
            }
            cmd @ ("HistoryRedownload" | "HistoryReturn" | "HistoryRetry") => {
                // NZBGet's HistoryRedownload downloads a record again,
                // a completed one included; Retry and Return re-run a
                // failed one, and `retry` refuses a completed record
                // (20 Nov 2026 sweep, daemon-state-2).
                let redownload = cmd == "HistoryRedownload";
                let jobs: Vec<String> = d
                    .history
                    .lock_ok()
                    .iter()
                    .filter(|j| ids.contains(&nzo_int(&j.lock_ok().nzo_id)))
                    .map(|j| j.lock_ok().nzo_id.clone())
                    .collect();
                for nzo in jobs {
                    ok |= if redownload {
                        d.redownload(&nzo)
                    } else {
                        d.retry(&nzo)
                    };
                }
            }
            other => {
                // `false` was also the answer for "no such job", so a
                // client could not tell a command we do not implement
                // from one that simply matched nothing.
                *rpc_error = Some(format!("unsupported editqueue command {other:?}"));
            }
        }
        // Load-bearing for every arm that mutates without a store of
        // its own (priority, pause, parameters). `GroupSetName` and
        // `GroupApplyCategory` no longer ride it alone: their shared
        // `requeue_category` re-points `out_dir` and can have MOVED the
        // partial download, so each persists inside its own arm with
        // the relocation fences still held and rolls back on a refused
        // store (review C10) - this tail save is their belt. One save,
        // not one per arm, so editing N jobs is one rewrite of a
        // queue.json that reaches 14,500 rows. Pinned by
        // `remote_compat.rs`.
        if rpc_error.is_none() {
            d.save_queue();
        }
        json!(ok)
    }
}

fn jr_config(d: &Arc<Daemon>, _rpc_error: &mut Option<String>) -> Value {
    {
        // The *arrs' Test() validates their configured category against
        // CategoryN.Name entries and sanity-checks KeepHistory, so the
        // config dump must carry both or the nzbget client type fails
        // with "Category does not exist".
        //
        // KeepHistory is DELIBERATELY a non-zero literal, and must
        // stay one. We keep history indefinitely, which NZBGet spells
        // `0` - but Sonarr and Radarr reject a client reporting 0
        // ("KeepHistory should be greater than 0", their guard against
        // a downloader that forgets a job before they can import it),
        // and again above 25000. So the honest number is the one value
        // they refuse. 7 says "history sticks around for a while",
        // which is true, and the SAB facade's own
        // `history_retention_option: "all"` is the accurate answer for
        // the clients that ask in that dialect.
        let mut cfg = vec![
            json!({"Name": "ControlPort", "Value": d.port.to_string()}),
            json!({"Name": "DestDir", "Value": crate::naming::out_dir(d).to_string_lossy()}),
            json!({"Name": "AppVersion", "Value": "21.0"}),
            json!({"Name": "KeepHistory", "Value": "7"}),
        ];
        // `client_cats`, not `d.cats` (AIU-06): the custom categories are
        // categories a client may pick, and `d.cats` learns one only once
        // a job has run under it, so an *arr's Test() against a freshly
        // made custom category failed its category check.
        for (i, c) in crate::api::config::client_cats(d)
            .iter()
            .filter(|c| *c != "*")
            .enumerate()
        {
            let n = i + 1;
            cfg.push(json!({"Name": format!("Category{n}.Name"), "Value": c}));
            cfg.push(json!({
                "Name": format!("Category{n}.DestDir"),
                "Value": crate::naming::out_dir(d).join(c).to_string_lossy(),
            }));
        }
        json!(cfg)
    }
}

pub fn handle_jsonrpc(
    d: &Arc<Daemon>,
    mut req: tiny_http::Request,
    apikey: Option<&str>,
    nzbkey: Option<&str>,
    // NZBGet's `/<user>:<pass>/jsonrpc` URL credential, already
    // percent-decoded by the router. LunaSea sends ONLY this form -
    // no Authorization header - so it stands in for the Basic
    // password everywhere below (§18).
    path_pw: Option<&str>,
) {
    // Basic auth: the password must match a configured key. Gate on ANY
    // configured key - the old code only checked `apikey`, so an install
    // with only the add-only nzbkey set (apikey None) skipped auth entirely
    // and ran full-control editqueue/append unauthenticated. Accept either
    // key here (the nzbkey is then held to the add-only tier below - this
    // is NOT /stream's rule, which takes the full key only); the surface
    // is only fully open when NEITHER is set.
    let keys: Vec<&str> = [apikey, nzbkey].into_iter().flatten().collect();
    // Which remote-control app is talking to us, for an appended job's
    // origin. Read before the body is, since that consumes the reader.
    let ua_hdr = req
        .headers()
        .iter()
        .find(|h| h.field.equiv("User-Agent"))
        .map(|h| h.value.as_str().to_string())
        .unwrap_or_default();
    // Tier tracking: the facade is FULL only for the primary apikey (or a
    // keyless/open install). A caller presenting the add-only nzbkey gets
    // the same restricted surface as the /api add-only tier - otherwise
    // /jsonrpc is a side door around it, escalating an add-only key to
    // editqueue/pause/rate/config (GroupFinalDelete wipes the queue).
    // The tier itself is decided ONLY by the post-body snapshot below;
    // this pre-body pass exists to reject an unauthenticated caller
    // before we read a 256 MiB body for them.
    let full_auth;
    // AIU-01: a keyless install is open only while no dashboard login is
    // configured. With one, the empty key list matches nothing below, so
    // the caller gets the ordinary 401 - NZBGet's Basic auth has no
    // session to present, and "no key" must not read as "no lock".
    if !keys.is_empty() || nzbfast_daemon::websession::login_on(d) {
        // auth_credentials, not strip_prefix("Basic "): the scheme token
        // is case-insensitive per RFC 7235 (review sweep 12 Aug F18).
        let cred_pw = auth_credentials(&req, "basic")
            .and_then(|b| b64_decode(&b))
            .and_then(|raw| String::from_utf8(raw).ok())
            .and_then(|cred| cred.split_once(':').map(|(_, p)| p.to_string()))
            .or_else(|| path_pw.map(str::to_string));
        // ct_eq, matching every other auth comparison in this file (/api,
        // /stream, /getnzb, /newznab). This facade was the one that stayed on
        // `==`, which short-circuits on the first differing byte.
        let matched = cred_pw
            .as_deref()
            .is_some_and(|p| keys.iter().any(|k| ct_eq(p, k)));
        if !matched {
            if d.note_auth_failure(peer_ip(&req), "basic auth") {
                let _ = req.respond(
                    tiny_http::Response::from_string("too many bad keys").with_status_code(429),
                );
                return;
            }
            let _ = req.respond(
                tiny_http::Response::from_string("Unauthorized")
                    .with_status_code(401)
                    .with_header(
                        tiny_http::Header::from_bytes(
                            &b"WWW-Authenticate"[..],
                            &b"Basic realm=\"nzbfast\""[..],
                        )
                        .unwrap(),
                    ),
            );
            return;
        }
    }
    // NZBGet's append carries the whole NZB base64-encoded in the params,
    // so this one needs a big-file cap, not a JSON-sized one.
    // The hold keeps the budget reservation alive through the parse and
    // dispatch below, not just the read - see [`BodyHold`].
    // Credentialed: an unauthenticated caller was refused above, before
    // any of its body was read.
    let (raw, _body_hold) = read_body_capped_hold(req.as_reader(), 256 << 20, true);
    // Re-decide against the key as of NOW, not as of the request line.
    // That body is client-paced: a caller authenticated with key A can
    // stream whitespace, wait out a rotation to key B, and only then
    // finish a destructive editqueue - executing on a credential the
    // owner has already revoked. `/api` re-reads after its body for
    // exactly this reason, and the manual promises rotation takes
    // effect immediately. The tier is re-derived too, so a key demoted
    // from full to add-only mid-body cannot keep its old reach.
    //
    // UNCONDITIONAL, including the empty-to-non-empty transition (review
    // sweep 3 Aug H4): this used to run only when the request-START key
    // list was non-empty, so an install that was open when the request
    // line arrived kept full_auth=true even if the owner set the very
    // first key while the body was stalled - the anonymous request then
    // completed as full admin against a now-keyed daemon.
    {
        let now_apikey = d.apikey.lock_ok().clone();
        let now_nzbkey = d.nzbkey.lock_ok().clone();
        let now_keys: Vec<&str> = [now_apikey.as_deref(), now_nzbkey.as_deref()]
            .into_iter()
            .flatten()
            .collect();
        // auth_credentials, not strip_prefix("Basic "): the scheme token
        // is case-insensitive per RFC 7235 (review sweep 12 Aug F18).
        let cred_pw = auth_credentials(&req, "basic")
            .and_then(|b| b64_decode(&b))
            .and_then(|raw| String::from_utf8(raw).ok())
            .and_then(|cred| cred.split_once(':').map(|(_, p)| p.to_string()))
            .or_else(|| path_pw.map(str::to_string));
        // Still open right now: no key exists, so the surface stays
        // open exactly as it was at the request line - unless a login
        // is configured (AIU-01), when the empty list below refuses.
        if now_keys.is_empty() && !nzbfast_daemon::websession::login_on(d) {
            full_auth = true;
        } else {
            let still_ok = cred_pw
                .as_deref()
                .is_some_and(|p| now_keys.iter().any(|k| ct_eq(p, k)));
            if !still_ok {
                let _ = req.respond(
                    tiny_http::Response::from_string("Unauthorized")
                        .with_status_code(401)
                        .with_header(
                            tiny_http::Header::from_bytes(
                                &b"WWW-Authenticate"[..],
                                &b"Basic realm=\"nzbfast\""[..],
                            )
                            .unwrap(),
                        ),
                );
                return;
            }
            full_auth = now_apikey
                .as_deref()
                .is_some_and(|ak| cred_pw.as_deref().is_some_and(|p| ct_eq(p, ak)));
        }
    }
    let body: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    // Method from the body, or from a GET /jsonrpc/<method> path. The
    // path may carry a leading `/<user>:<pass>` credential segment, so
    // the method is whatever FOLLOWS the "jsonrpc" segment rather than
    // a fixed position from the front.
    let method = body
        .get("method")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| {
            let mut seg = req.url().split('/').skip_while(|s| *s != "jsonrpc");
            seg.next(); // the "jsonrpc" segment itself
            seg.next()
                .map(|m| m.split('?').next().unwrap_or(m).to_string())
        })
        .unwrap_or_default()
        .to_ascii_lowercase();
    let params = body
        .get("params")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let id = body.get("id").cloned().unwrap_or(json!(1));

    // Add-only tier (nzbkey): mirror the /api add_only allowlist. Only
    // adding a job and the harmless read methods a client polls after an
    // append are permitted; anything that mutates the queue/config/rate is
    // full-key only. Keep this list tight - it is the security boundary.
    const ADD_ONLY_JSONRPC: &[&str] = &["append", "version", "status"];
    if !full_auth && !ADD_ONLY_JSONRPC.contains(&method.as_str()) {
        let _ = req.respond(
            tiny_http::Response::from_string(
                "Forbidden: this method requires the full API key, not the add-only key",
            )
            .with_status_code(403),
        );
        return;
    }

    let unix_now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    };
    // Set by any arm that cannot honour the call; turns the reply into a
    // JSON-RPC error instead of a result.
    let mut rpc_error: Option<String> = None;
    let result: Value = match method.as_str() {
        "version" => json!("21.0"),
        "status" => jr_status(d),
        "listgroups" => jr_listgroups(d),
        "history" => jr_history(d, &params),
        "pausedownload" | "pausedownload2" => {
            timed_pause(d, 0, true); // remote-app pause winds down gracefully
            json!(true)
        }
        "resumedownload" | "resumedownload2" => {
            set_paused_cancel_timer(d, false);
            persist_pause(d);
            json!(true)
        }
        // NZBGet's "resume in N seconds". LunaSea's pause-for dialog is
        // pausedownload followed by this, so without it the app pauses
        // the queue and then reports the whole operation as failed -
        // leaving the user paused with no timer they asked for (§18).
        // The timer only fires if no manual pause/resume lands in
        // between, same as SAB's set_pause.
        "scheduleresume" => {
            let secs = params.first().and_then(Value::as_u64).unwrap_or(0);
            arm_pause_timer(d, std::time::Duration::from_secs(secs));
            // The deadline has to reach the store too: `pausedownload`
            // above persisted `paused: true` with no `pause_until_unix`,
            // so a restart before N seconds would restore an INDEFINITE
            // pause that never auto-resumes (review C14).
            persist_pause(d);
            json!(true)
        }
        "rate" => {
            // NZBGet rate is KB/s; 0 = unlimited.
            let kb = params.first().and_then(Value::as_u64).unwrap_or(0);
            d.set_speed_ceiling_from(kb.saturating_mul(1024), "api");
            json!(true)
        }
        "append" => jr_append(d, &params, &ua_hdr),
        "editqueue" => jr_editqueue(d, &params, &mut rpc_error),
        // TODO 358 item 4: these three answered `[]` until 9 Nov 2026.
        // The bodies, the field sets (recorded from NZBGet 26.3 itself)
        // and what each one zero-fills are in sabcompat/nzbget_lists.rs,
        // including why `listfiles` now mints the integer file ids it
        // used to refuse to.
        "listfiles" => nzbget_lists::jr_listfiles(d, &params),
        "postqueue" => nzbget_lists::jr_postqueue(d, &params),
        // We have one pause, covering the whole pipeline - there is no
        // separate post-processing or scan queue to hold. Answering true
        // is honest for a caller asking us to stop doing that work.
        "pausepost" | "resumepost" | "pausescan" | "resumescan" => json!(true),
        "servervolumes" => nzbget_lists::jr_servervolumes(d),
        "log" | "loadlog" => {
            let n = params.get(1).and_then(Value::as_u64).unwrap_or(100) as usize;
            // §163 item 5: scrubbed on the way out. This tail used to go
            // into the response verbatim, which made it the one door
            // every credential that reached the ring by some path we did
            // not guard could leave by - and it is a door remote apps
            // call over the network.
            let lines = super::logscrub::LogScrub::new(d).tail(nzbkit::logtee::tail(n.min(1000)));
            let now = unix_now();
            let entries: Vec<Value> = lines
                .iter()
                .enumerate()
                .map(|(i, l)| json!({"ID": i as u64 + 1, "Kind": "INFO", "Time": now, "Text": l}))
                .collect();
            json!(entries)
        }
        "writelog" | "scanupdate" | "resetservervolume" => json!(true),
        "config" | "loadconfig" => jr_config(d, &mut rpc_error),
        other => {
            // A null result is indistinguishable from "succeeded, nothing
            // to report", so an unimplemented method looked like a
            // working one that had no answer. JSON-RPC has a code for
            // this and NZBGet itself uses it.
            // ...and logged, naming the app: a remote client that
            // fails against this facade (issue #118) is diagnosed from
            // the user's log, and the method it wanted is the finding.
            warn!(target: "jsonrpc", "no such method {other:?} (client {ua_hdr:?})");
            rpc_error = Some(format!("no such method {other:?}"));
            Value::Null
        }
    };
    let resp = match rpc_error {
        Some(message) => json!({
            "version": "1.1",
            "result": Value::Null,
            "error": {"name": "JSONRPCError", "code": -32601, "message": message},
            "id": id,
        }),
        None => json!({"version": "1.1", "result": result, "error": Value::Null, "id": id}),
    };
    let _ = req.respond(json_resp(resp));
}

/// Publish each newly hidden record; on the first refusal, take the flag
/// back off that record and every one not yet published, and answer
/// false.
///
/// Refused means the store took neither the append nor the atomic
/// rewrite, so that flag is true in memory and nowhere else - put it
/// back rather than answer `true` for a change a restart undoes. The
/// records published BEFORE the refusal stay hidden: their store line
/// says hidden, and clearing them in memory too (which this did until
/// the 9 Nov 2026 bug sweep) left memory saying visible while the store
/// said hidden, so they vanished again at the next restart. Every
/// record ends with memory and store agreeing.
fn publish_hides(
    hidden: &[Arc<Mutex<Job>>],
    mut publish: impl FnMut(&Arc<Mutex<Job>>) -> nzbfast_daemon::histstore::HistWrite,
) -> bool {
    for (i, j) in hidden.iter().enumerate() {
        if publish(j) == nzbfast_daemon::histstore::HistWrite::Refused {
            for j in &hidden[i..] {
                j.lock_ok().hidden = false;
            }
            return false;
        }
    }
    true
}

#[cfg(test)]
mod editqueue_param_tests;

#[cfg(test)]
mod nzbget_fields_tests;

mod nzbget_lists;

#[cfg(test)]
mod nzbget_lists_tests;

#[cfg(test)]
mod append_url_tests;

#[cfg(test)]
mod tail_truth_tests;

#[cfg(test)]
mod unforce_tests;

#[cfg(test)]
mod delete_durability_tests;

// The other half of the NZBGet delete pair: `HistoryDelete` HIDES.
// Nothing in it needs a mode bit or a read-only directory, so it is not
// unix-gated like the two modules below.
#[cfg(test)]
mod history_hidden_tests;

// Unix-gated at the declaration: its one test forces the unlink
// refusal with a read-only directory, which Windows mode bits do not
// express - on Windows the file's import and fixture are dead code and
// windows-clippy's -D warnings reds on them.
#[cfg(all(test, unix))]
mod history_custody_tests;

// Unix-gated at the declaration for the same reason as the module
// above: its one test forces the save refusal with a read-only spool
// directory, which Windows mode bits do not express.
#[cfg(all(test, unix))]
mod save_warning_tests;

// NOT unix-gated, unlike the two modules above: nothing in it needs a
// mode bit, so gating it would only hide it from windows-clippy.
#[cfg(test)]
mod block_warning_tests;

// `slot_progress` moved DOWN into `nzbfast_daemon::sabvocab` when the
// daemon layer became its own crate. It is pure - a `JobState` and two
// byte counters in, a percentage and a remainder out - and what it
// decides is a DAEMON-layer question that this facade only prints, so
// five daemon-layer test files assert on it. Reached here as a bare
// name through serve's root `use sabvocab::*;` and NOT re-exported, for
// the reason `sabcompat/units.rs` gives about the two `sab_units`.
