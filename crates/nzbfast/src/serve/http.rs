//! The HTTP surface (TODO 106 phase 2.3, cut C): the 8-worker pool
//! over the shared `nzbfast_http` server and the whole request router.
//! Body is a verbatim move from serve(); see
//! research/SEAM-TABLE-serve-fns-2026-08-05.md.

use super::*;

/// The FULL API key only - the add-only NZB key does not open this door.
///
/// The playback family (`/stream`, `/m3u`, `/watch`, `/preview/probe`)
/// hands out the user's finished media, and `/stream` against a
/// never-fetched library entry additionally force-starts the job: a
/// queue mutation past a user pause. `/jobnzb` already refuses the
/// add-only credential on the narrower ground that "a job's spool says
/// what this user downloads", and serving the bytes is strictly more
/// than reading the spool - so accepting the nzbkey here let a
/// credential that ships to browser push extensions walk the entire
/// library, `nzo_id`s being a plain incrementing counter.
///
/// Same three arms as `route_jobnzb`: a keyless install stays open, a
/// configured apikey must match, and an install with ONLY an nzbkey
/// (the lockout state) opens nothing. Players are unaffected - they
/// carry the per-job `?t=` stream token, which is checked separately.
///
/// `login` is `websession::login_on`: a keyless install with a dashboard
/// login configured is NOT open (AIU-01). The owner who set a password
/// asked for this daemon to be closed, and the keyless arm used to hand
/// every non-page door - `/api`, `/jsonrpc`, `/newznab`, `/m3u` - to
/// anybody who could reach the port while only the pages redirected to
/// the sign-in form.
fn full_key_ok(
    given: Option<&str>,
    apikey: &Option<String>,
    nzbkey: &Option<String>,
    login: bool,
) -> bool {
    match (apikey, nzbkey) {
        (None, None) => !login,
        (Some(k), _) => given.is_some_and(|g| ct_eq(g, k)),
        (None, Some(_)) => false,
    }
}

/// The session id this request presented, if any. `None` on every
/// keyless-browser caller, which is every *arr and every phone remote.
fn session_id(req: &nzbfast_http::Request, d: &Daemon) -> Option<String> {
    nzbfast_daemon::websession::cookie_value(
        req,
        &nzbfast_daemon::websession::session_cookie(d.port),
    )
}

/// TODO 19: a READ door's gate - the full key, or a live dashboard
/// session.
///
/// The session half asks for no CSRF token, and that is a decision
/// rather than an omission. These doors are loaded by the BROWSER
/// directly - `/preview/media` is the `src` of a `<video>`, which cannot
/// carry a custom header at all - so demanding one would mean the player
/// does not play. What it costs is nothing a cross-site page can spend:
/// the request is a read, nothing behind it mutates, and the answer is
/// unreadable to the page that caused it because we never send
/// `Access-Control-Allow-Credentials`, so no `fetch` with credentials
/// ever gets a body.
///
/// The two GET doors that DO mutate - `/stream`'s library trigger, which
/// force-starts a parked job past a user pause, and `/watch`, which
/// enqueues - are deliberately NOT on this path and stay key-or-token.
fn read_door_ok(
    req: &nzbfast_http::Request,
    d: &Arc<Daemon>,
    given: Option<&str>,
    apikey: &Option<String>,
    nzbkey: &Option<String>,
) -> bool {
    full_key_ok(
        given,
        apikey,
        nzbkey,
        nzbfast_daemon::websession::login_on(d),
    ) || d.sessions.is_live(session_id(req, d).as_deref())
}

/// Is this `Range` value one `/preview/media` must refuse with a 416?
///
/// Only a `bytes=` range can be. RFC 9110 section 14.2 requires an
/// origin server to IGNORE a range unit it does not understand, so a
/// `Range: seconds=0-10` from an exotic player or an intermediary falls
/// through to the ordinary 200 rather than taking the 416 arm. That is
/// the rule `nzbfast-daemon`'s other byte server already states at
/// `stream::byte_range`'s `RangeVerdict::Ignore`; the two byte-serving
/// paths agreed about `bytes=` and disagreed about everything else.
///
/// Within `bytes=`, the refusal is unchanged: `bytes=0-` is the whole
/// resource and a 200 satisfies it, and every other spelling (Safari's
/// `bytes=0-1` probe above all) is refused. The unit is compared
/// case-insensitively because a range unit is a token, which widens
/// what is REFUSED rather than what is served.
fn preview_range_unhonourable(value: &str) -> bool {
    let v = value.trim();
    let Some(rest) = v
        .get(..6)
        .filter(|p| p.eq_ignore_ascii_case("bytes="))
        .map(|_| &v[6..])
    else {
        return false;
    };
    rest.trim() != "0-"
}

fn route_stream(req: nzbfast_http::Request, d: &Arc<Daemon>, path: &str, query: &str) {
    // M11: progressive playback of the active download's media
    // file; M14i: /stream/<nzo_id> fetches a parked library job
    // on demand. Own thread - a stream can outlive many API polls.
    //
    // Who may read, in two tiers:
    //
    // - An install with NO dashboard login keeps byte-serving of the
    //   active download open (media players don't do API keys). The
    //   M14i library trigger - a state mutation, force-starting a
    //   parked job past a user pause - and a finished download's bytes
    //   still need the API key or the per-job `?t=` token the
    //   authenticated handoffs (/m3u, .strm, the dashboard player)
    //   embed.
    // - An install WITH a login (`websession::login_on`; 30 Nov 2026
    //   sweep question Q2, the owner's ruling) is closed here too:
    //   every request needs the full key, that job's `?t=` token or a
    //   live dashboard session before anything is read or a thread is
    //   taken. It used to be open on the keyless footing, so anybody
    //   on the LAN could play the download in front of an owner who
    //   had asked for the daemon to be closed. Every in-app producer
    //   of a per-job /stream URL already carries the token; the bare
    //   `/stream` spelling names no job and has no token to carry, so
    //   it takes the key or a session - which is why the empty-id
    //   `/m3u` playlist hands out the ACTIVE job's tokened URL on a
    //   login install instead of the bare one (`m3u_target`).
    let want = path
        .strip_prefix("/stream/")
        .map(|s| s.trim_matches('/').to_string())
        .filter(|s| !s.is_empty());
    let mut sp = parse_query(query);
    if let Some(k) = header_apikey(&req) {
        sp.entry("apikey".to_string()).or_insert(k);
    }
    let given = sp.get("apikey").map(String::as_str);
    let key_ok = {
        let a = d.apikey.lock_ok().clone();
        let n = d.nzbkey.lock_ok().clone();
        full_key_ok(given, &a, &n, nzbfast_daemon::websession::login_on(d))
    };
    let token_ok = want
        .as_deref()
        .zip(sp.get("t").map(String::as_str))
        .is_some_and(|(id, t)| ct_eq(t, &d.stream_token(id)));
    let authed = key_ok || token_ok;
    // Per request, never per byte: at most one cookie lookup, and only
    // on a login install whose caller brought no key or token.
    if !stream_login_gate_ok(nzbfast_daemon::websession::login_on(d), authed, || {
        d.sessions.is_live(session_id(&req, d).as_deref())
    }) {
        let blocked = d.note_auth_failure(peer_ip(&req), "stream signed out");
        let _ = req.respond(if blocked {
            nzbfast_http::Response::from_string("too many bad keys").with_status_code(429)
        } else {
            nzbfast_http::Response::from_string(STREAM_SIGNED_OUT).with_status_code(401)
        });
        return;
    }
    let d = d.clone();
    // Cap concurrent /stream worker threads. Each dedicates an OS
    // thread + open FD + socket and can block for minutes on an
    // uncovered span, and byte-serving is unauthenticated on a
    // keyless install - so an unbounded spawn is a trivial resource-
    // exhaustion DoS (open thousands of connections, exhaust
    // threads/FDs). 64 is far above any real household (a handful
    // of simultaneous previews); past it we shed load with 503.
    static STREAM_THREADS: AtomicUsize = AtomicUsize::new(0);
    const MAX_STREAM_THREADS: usize = 64;
    if STREAM_THREADS.fetch_add(1, Ordering::AcqRel) >= MAX_STREAM_THREADS {
        STREAM_THREADS.fetch_sub(1, Ordering::AcqRel);
        let _ = req.respond(
            nzbfast_http::Response::from_string("too many concurrent streams")
                .with_status_code(503),
        );
        return;
    }
    // Decrement on exit, including a panic in stream_request - and a
    // thread the OS refused to create (`spawn_capped`).
    spawn_capped(&STREAM_THREADS, "http-stream", req, move |req| {
        stream_request(d, req, want, authed);
    });
}

/// What `/stream` answers a caller the sign-in gate refuses. Distinct
/// from the finished-download refusal in `stream/admit.rs`, so a test
/// (and a user reading a player's error) can tell which gate spoke.
const STREAM_SIGNED_OUT: &str = "this daemon has a sign-in: playback needs an apikey, a stream token (?t=) or a signed-in browser";

/// May this `/stream` request pass the sign-in gate?
///
/// `login` is `websession::login_on`; `authed` is the full key or the
/// requested job's `?t=` token, both already compared in constant time
/// by the caller; `session` is asked only when neither answered, so a
/// player holding a token never pays for the cookie lookup. With no
/// login configured this is always `true`: those installs are unchanged,
/// and the per-arm gates inside `stream_request` still apply.
fn stream_login_gate_ok(login: bool, authed: bool, session: impl FnOnce() -> bool) -> bool {
    !login || authed || session()
}

/// The one `/stream` URL a `/m3u` playlist hands to a player, or `None`
/// when there is nothing it could honestly point at.
///
/// A named job always gets `/stream/<id>?t=<token>`. The EMPTY id is the
/// "whatever is downloading now" playlist, and that one depends on the
/// install:
///
/// - No dashboard login: the bare `/stream`, exactly as before. The live
///   download is open to a keyless player there, and the bare spelling
///   follows the queue on to the next job.
/// - A login (30 Nov 2026 sweep Q2): the bare `/stream` is refused to a
///   player with no credential, and every refusal counts toward the
///   auth limiter's lockout, so handing it out would buy the player a
///   401 and then a 429. The playlist resolves the job the hub serves
///   (`active_stream`) at mint time instead and hands out that job's
///   tokened URL, the same shape as the per-id arm. Never the API key:
///   a player logs the URL it is given (TODO 61d). With nothing active
///   there is nothing to play, so it says so rather than mint a URL the
///   gate would refuse.
fn m3u_target(
    base: &str,
    id: &str,
    login: bool,
    active: Option<&str>,
    token: impl Fn(&str) -> String,
) -> Option<String> {
    let tokened = |job: &str| format!("{base}/stream/{job}?t={}", token(job));
    if !id.is_empty() {
        Some(tokened(id))
    } else if !login {
        Some(format!("{base}/stream"))
    } else {
        active.filter(|a| !a.is_empty()).map(tokened)
    }
}

/// Run `handle(req)` on a thread of its own under `counter`, a cap the
/// caller has already counted this request into.
///
/// 18 Nov 2026 sweep B147: the three capped routes (`/stream`,
/// `/preview/probe`, `/preview/media`) used `std::thread::spawn`, which
/// PANICS when the OS refuses a thread (a container pids limit, an
/// exhausted 32-bit address space). That unwound the HTTP worker for the
/// life of the process, and the counter's guard lived inside the closure
/// that never ran, so its slot leaked: eight such refusals ended the HTTP
/// surface, and a cap's worth made the route answer 503 forever after the
/// pressure passed. Here the guard is built BEFORE the spawn and moved
/// in, so a dropped closure still gives the slot back, and the request
/// comes back out to be answered 503 rather than reset.
fn spawn_capped(
    counter: &'static AtomicUsize,
    name: &str,
    req: nzbfast_http::Request,
    handle: impl FnOnce(nzbfast_http::Request) + Send + 'static,
) {
    let refused = spawn_capped_with(counter, name, req, handle, |b, job| b.spawn(job).map(drop));
    if let Some(req) = refused {
        let _ = req.respond(
            nzbfast_http::Response::from_string("busy - try again")
                .with_status_code(503)
                .with_header(
                    nzbfast_http::Header::from_bytes(&b"Retry-After"[..], &b"2"[..])
                        .expect("static header"),
                ),
        );
    }
}

/// [`spawn_capped`] with the spawner injected, so a test can make the OS
/// refuse. Answers the request back when no thread could be made.
fn spawn_capped_with<S>(
    counter: &'static AtomicUsize,
    name: &str,
    req: nzbfast_http::Request,
    handle: impl FnOnce(nzbfast_http::Request) + Send + 'static,
    spawn: S,
) -> Option<nzbfast_http::Request>
where
    S: FnOnce(std::thread::Builder, Box<dyn FnOnce() + Send>) -> std::io::Result<()>,
{
    struct CapGuard(&'static AtomicUsize);
    impl Drop for CapGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }
    let guard = CapGuard(counter);
    let slot = Arc::new(Mutex::new(Some(req)));
    let inner = slot.clone();
    let job: Box<dyn FnOnce() + Send> = Box::new(move || {
        let _g = guard;
        let req = inner.lock_ok().take();
        if let Some(req) = req {
            handle(req);
        }
    });
    match spawn(std::thread::Builder::new().name(name.to_string()), job) {
        Ok(()) => None,
        Err(e) => {
            warn!(target: "http", "could not start a {name} thread: {e}");
            slot.lock_ok().take()
        }
    }
}

fn route_preview_probe(req: nzbfast_http::Request, d: &Arc<Daemon>, id: &str, query: &str) {
    // §73 phase 1: what the downloading file IS -
    // container, tracks, codecs, languages, HDR - so the
    // dashboard can say "this is the right file" (or the
    // wrong one) before the download finishes.
    //
    // Same auth as /stream: the FULL key (never the add-only
    // nzbkey - `read_door_ok`), a live dashboard session, or the
    // per-job token the player handoffs already embed. This
    // reads only container headers and never blocks, so
    // unlike /stream it cannot sit on a thread for
    // minutes - but it does open a file and do disk I/O,
    // so it takes its own smaller cap.
    let id = id.trim_matches('/').to_string();
    if id.is_empty() {
        let _ = req
            .respond(nzbfast_http::Response::from_string("nzo_id required").with_status_code(404));
        return;
    }
    let mut sp = parse_query(query);
    if let Some(k) = header_apikey(&req) {
        sp.entry("apikey".to_string()).or_insert(k);
    }
    let given = sp.get("apikey").map(String::as_str);
    let key_ok = {
        let a = d.apikey.lock_ok().clone();
        let n = d.nzbkey.lock_ok().clone();
        read_door_ok(&req, d, given, &a, &n)
    };
    let token_ok = sp.get("t").is_some_and(|t| ct_eq(t, &d.stream_token(&id)));
    if !(key_ok || token_ok) {
        let blocked = d.note_auth_failure(peer_ip(&req), "preview probe");
        let _ = req.respond(if blocked {
            nzbfast_http::Response::from_string("too many bad keys").with_status_code(429)
        } else {
            nzbfast_http::Response::from_string(
                "inspecting a download needs an apikey or stream token (?t=)",
            )
            .with_status_code(401)
        });
        return;
    }
    // §73 phase 2: the setting gates the ENDPOINT, not just the panel.
    // "off" means no half-downloaded file is opened and parsed for
    // anyone - a user who turns the feature off has turned it off, not
    // hidden it. Checked after auth so an unauthenticated caller learns
    // nothing about this install's settings.
    if preview_mode(d) == "off" {
        let _ = req.respond(
            json_resp(serde_json::json!({"error": "preview is off"})).with_status_code(403),
        );
        return;
    }
    static PROBE_THREADS: AtomicUsize = AtomicUsize::new(0);
    const MAX_PROBE_THREADS: usize = 8;
    if PROBE_THREADS.fetch_add(1, Ordering::AcqRel) >= MAX_PROBE_THREADS {
        PROBE_THREADS.fetch_sub(1, Ordering::AcqRel);
        // JSON, not plain text: the dashboard's `probeFetch` parses every
        // refusal body, and a bare "busy" landed there as `{}` - read as
        // "no video file to read here" and settled, never polled again.
        // `pending` is the key it already keeps asking about, and the cap
        // is exactly that kind of transient.
        let _ = req.respond(
            json_resp(serde_json::json!({"error": "busy", "pending": true}))
                .with_status_code(503)
                .with_header(
                    nzbfast_http::Header::from_bytes(&b"Retry-After"[..], &b"2"[..]).unwrap(),
                ),
        );
        return;
    }
    let d = d.clone();
    spawn_capped(&PROBE_THREADS, "http-probe", req, move |req| {
        preview_probe_request(d, req, id);
    });
}

/// `GET /preview/media/{nzo_id}` - §73 phase 3: the same file, rewrapped
/// into fragmented MP4 so a browser that will not open the container can
/// still play what is inside it.
///
/// Same auth as the probe, and then one gate more. The `preview` setting
/// stops this at `metadata-only` as well as at `off`: the panel's job is
/// to say what a file IS, and a user who chose that and not "full" has
/// chosen not to have a player - the setting means what it says at both
/// values, not just the one that turns everything off.
///
/// Its own thread and its own cap. Unlike the probe, one of these holds
/// a socket for as long as somebody is watching, so it is sized like the
/// `/stream` family rather than like an API poll - but lower, because a
/// remux session also holds an open fragment in memory.
fn route_preview_media(req: nzbfast_http::Request, d: &Arc<Daemon>, id: &str, query: &str) {
    let id = id.trim_matches('/').to_string();
    if id.is_empty() {
        let _ = req
            .respond(nzbfast_http::Response::from_string("nzo_id required").with_status_code(404));
        return;
    }
    let mut sp = parse_query(query);
    if let Some(k) = header_apikey(&req) {
        sp.entry("apikey".to_string()).or_insert(k);
    }
    let given = sp.get("apikey").map(String::as_str);
    let key_ok = {
        let a = d.apikey.lock_ok().clone();
        let n = d.nzbkey.lock_ok().clone();
        read_door_ok(&req, d, given, &a, &n)
    };
    let token_ok = sp.get("t").is_some_and(|t| ct_eq(t, &d.stream_token(&id)));
    if !(key_ok || token_ok) {
        let blocked = d.note_auth_failure(peer_ip(&req), "preview media");
        let _ = req.respond(if blocked {
            nzbfast_http::Response::from_string("too many bad keys").with_status_code(429)
        } else {
            nzbfast_http::Response::from_string(
                "previewing a download needs an apikey or stream token (?t=)",
            )
            .with_status_code(401)
        });
        return;
    }
    // Checked after auth, so an unauthenticated caller learns nothing
    // about this install's settings.
    let mode = preview_mode(d);
    if mode != "full" {
        let _ = req.respond(
            json_resp(serde_json::json!({
                "error": "preview player is off",
                "preview": mode,
            }))
            .with_status_code(403),
        );
        return;
    }
    // A range this response cannot honour is refused HERE - before a
    // thread is spawned and before a byte of remuxing - because
    // ignoring it is ruinous, not merely untidy.
    //
    // Safari's media loader (AppleCoreMedia) opens every file with
    // `Range: bytes=0-1`, a two-byte probe whose `206` + `Content-Range`
    // is how it learns the resource length. A produced stream has no
    // length and no ranges, and `Accept-Ranges: none` says so - but
    // IGNORING the header (which RFC 9110 permits, and which this
    // endpoint used to do) means answering a two-byte probe with the
    // entire file. Measured on 11 Aug 2026 against a 2.5 GB episode:
    // Safari never learned a length, discarded everything, and retried
    // every ~4 seconds - 99 probes and 123.7 GB transferred in six
    // minutes, remuxing from scratch each time, for a black screen.
    //
    // `bytes=0-` is the whole resource and a 200 does satisfy it. That
    // is what Chromium sends before playing this happily, so its path
    // is deliberately untouched.
    //
    // A unit that is not `bytes` is a different matter and is IGNORED,
    // which `preview_range_unhonourable` documents at the site.
    if let Some(r) = req
        .headers()
        .iter()
        .find(|h| h.field.equiv("Range"))
        .map(|h| h.value.as_str().trim().to_string())
        && preview_range_unhonourable(&r)
    {
        let _ = req.respond(
            json_resp(serde_json::json!({
                "error": "range_unavailable",
                "hint": "this response is produced as it is read, so it has no byte ranges; \
                         request it without a Range header, or seek with start_ms",
                "range": r,
            }))
            .with_status_code(416)
            .with_header(
                nzbfast_http::Header::from_bytes(&b"Accept-Ranges"[..], &b"none"[..]).unwrap(),
            ),
        );
        return;
    }
    static REMUX_THREADS: AtomicUsize = AtomicUsize::new(0);
    const MAX_REMUX_THREADS: usize = 16;
    if REMUX_THREADS.fetch_add(1, Ordering::AcqRel) >= MAX_REMUX_THREADS {
        REMUX_THREADS.fetch_sub(1, Ordering::AcqRel);
        let _ = req.respond(
            nzbfast_http::Response::from_string("too many concurrent previews")
                .with_status_code(503)
                .with_header(
                    nzbfast_http::Header::from_bytes(&b"Retry-After"[..], &b"2"[..]).unwrap(),
                ),
        );
        return;
    }
    let d = d.clone();
    let query = query.to_string();
    // Decrement on exit, including a panic in the handler.
    spawn_capped(&REMUX_THREADS, "http-remux", req, move |req| {
        preview_media_request(d, req, id, query);
    });
}

/// The bytes for the lazy thumbnail `thumb` (the art-dir name) of the
/// poster `src`: the cached file when there is a usable one, otherwise a
/// fresh one generated from the poster and cached for next time.
///
/// api-http-5 (20 Nov 2026 sweep): this used to `fs::write` the cache
/// straight over the live name with the result discarded, and to serve
/// whatever `fs::read` found there. A full disk (or a kill between the
/// truncate and the write) left a 0-byte `thumb_` file that every later
/// request then answered as a 200 `image/jpeg` with a 7-day cache, so the
/// wall's fall-back to the full poster on a 404 never fired. Now the
/// cache is published by `maint::publish_art` - staged under a dotted
/// name and renamed into place, so the live name only ever holds a
/// complete write, and a failed one is removed rather than kept - and an
/// EMPTY cached file (one an older build left) counts as a miss and is
/// regenerated over. A torn NON-empty file an older build left is not
/// detected here: telling one from a good JPEG means decoding it on every
/// hit, and the atomic publish stops new ones being made.
#[cfg(feature = "indexer")]
fn cached_thumb(art_root: &std::path::Path, thumb: &str, src: &str) -> Option<Vec<u8>> {
    if let Some(b) = std::fs::read(art_root.join(thumb))
        .ok()
        .filter(|b| !b.is_empty())
    {
        return Some(b);
    }
    let t = make_thumb(&std::fs::read(art_root.join(src)).ok()?)?;
    if t.is_empty() {
        return None;
    }
    // Best effort: a failed publish leaves nothing under either name, so
    // the next request simply generates again; this one still answers
    // the bytes it has.
    let _ = nzbfast_daemon::maint::publish_art(art_root, thumb, &t);
    Some(t)
}

#[cfg(feature = "indexer")]
fn route_art(req: nzbfast_http::Request, d: &Arc<Daemon>, f: &str) {
    // M13: cached TMDB posters/backdrops. Names are our own
    // sanitized art_name() output - refuse anything else. A
    // "thumb_" request also joins the source name it strips
    // to, so both components go through the check.
    let safe = art_name_ok(f)
        && match f.strip_prefix("thumb_") {
            Some(src) => art_name_ok(src),
            None => true,
        };
    // M28: "thumb_<name>" is a lazy server-side thumbnail -
    // generated from the full poster on first request, then
    // cached on disk like any other art file. The grid loads
    // ~20 KB thumbs instead of the original (≤4 MB) JPEGs.
    let art_root = d.spool.join("art");
    let bytes = if !safe {
        None
    } else if let Some(src) = f.strip_prefix("thumb_") {
        cached_thumb(&art_root, f, src)
    } else {
        std::fs::read(art_root.join(f)).ok()
    };
    match bytes {
        Some(bytes) => {
            let _ = req.respond(
                nzbfast_http::Response::from_data(bytes)
                    .with_header(
                        nzbfast_http::Header::from_bytes(&b"Content-Type"[..], &b"image/jpeg"[..])
                            .unwrap(),
                    )
                    .with_header(
                        nzbfast_http::Header::from_bytes(
                            &b"Cache-Control"[..],
                            &b"max-age=604800"[..],
                        )
                        .unwrap(),
                    ),
            );
        }
        None => {
            let _ = req.respond(nzbfast_http::Response::from_string("").with_status_code(404));
        }
    }
}

fn route_m3u(req: nzbfast_http::Request, d: &Arc<Daemon>, id: &str, query: &str) {
    // M11: player handoff - a one-line playlist pointing at the
    // stream; the OS opens it in the default player (VLC/IINA/
    // Infuse), which then speaks HTTP ranges to /stream. The
    // playlist embeds the per-job stream token (that's what
    // lets the keyless player start a parked library job), so
    // minting one requires the FULL key or a dashboard session -
    // never the add-only nzbkey (`read_door_ok`); the wall's ▶ Play
    // passes ?apikey= - or that job's own token, which mints
    // nothing new. Keyless installs stay open, as ever.
    let id = id.trim_matches('/');
    let mut sp = parse_query(query);
    if let Some(k) = header_apikey(&req) {
        sp.entry("apikey".to_string()).or_insert(k);
    }
    let given = sp.get("apikey").map(String::as_str);
    let key_ok = {
        let a = d.apikey.lock_ok().clone();
        let n = d.nzbkey.lock_ok().clone();
        read_door_ok(&req, d, given, &a, &n)
    };
    // The job's OWN `?t=` capability token authenticates here as well as
    // the full key, and widens nothing: the whole answer is a
    // `/stream/<id>?t=` line bearing that same token, so a caller who can
    // present it already holds everything the playlist would hand back.
    // What it buys is the one thing the key cannot - `nzbfast stream`
    // gives this URL to a media player as ARGV, where every other local
    // account can read it (`/proc/<pid>/cmdline`, `ps`, WMI). That is the
    // disclosure TODO 23 low1 closed on the browser launch and left open
    // on the player launch, so the stream=1 add now answers with a
    // tokened `m3u` link and no credential travels as an argument at all.
    //
    // An EMPTY id is the "whatever is downloading now" playlist: not a
    // job, no per-job token, so MINTING it stays full-key (or session).
    // What it hands out on a login install is `m3u_target`'s question.
    //
    // REACHED AS `/m3u` and `/m3u/` both. The router trims one trailing
    // slash before matching, so `/m3u/` arrives as `/m3u`; until the final
    // pre-release test (30 Nov 2026) only the `/m3u/` prefix arm existed,
    // both plain spellings fell through to the 404 at the foot of the
    // loop, and the empty id was reachable only as `/m3u//` - which left
    // `m3u_target`'s login arm dead to every real client. Both spellings
    // now land here with an empty id, under the same auth as below.
    let token_ok = !id.is_empty() && sp.get("t").is_some_and(|t| ct_eq(t, &d.stream_token(id)));
    if !(key_ok || token_ok) {
        let blocked = d.note_auth_failure(peer_ip(&req), "m3u/watch");
        let _ = req.respond(if blocked {
            nzbfast_http::Response::from_string("too many bad keys").with_status_code(429)
        } else {
            nzbfast_http::Response::from_string("apikey required").with_status_code(401)
        });
        return;
    }
    // Scheme AND authority from `public_base`, not a bare Host with
    // `http://` welded on: this playlist is handed to VLC/IINA/Infuse,
    // which has no way to guess that the listener it came from speaks
    // TLS. Behind a proxy the forwarded headers still win, and a direct
    // native-TLS daemon now names its own https instead of pointing the
    // player at plaintext on a socket that will reset it.
    let base = public_base(&req, d);
    // Cloned out from under its lock before anything else is asked:
    // `hub_run_still_queued` records the deadlock the other order built.
    let active = d.active_stream.lock_ok().clone();
    let Some(target) = m3u_target(
        &base,
        id,
        nzbfast_daemon::websession::login_on(d),
        active.as_deref(),
        |job| d.stream_token(job),
    ) else {
        let _ = req
            .respond(nzbfast_http::Response::from_string("no active media").with_status_code(404));
        return;
    };
    let _ = req.respond(
        nzbfast_http::Response::from_string(format!("#EXTM3U\n{target}\n"))
            .with_header(
                nzbfast_http::Header::from_bytes(&b"Content-Type"[..], &b"audio/x-mpegurl"[..])
                    .unwrap(),
            )
            .with_header(
                nzbfast_http::Header::from_bytes(
                    &b"Content-Disposition"[..],
                    &b"attachment; filename=\"nzbfast.m3u\""[..],
                )
                .unwrap(),
            ),
    );
}

/// `GET /metrics`: the Prometheus scrape.
///
/// AUTH IS A READ DOOR BY DEFAULT, with `metrics_open` to lift it, and
/// both halves of that were a decision rather than a default.
///
/// A read door is `read_door_ok`: the full API key, OR a live dashboard
/// session cookie, which asks for no CSRF token. So an operator who has
/// turned on the login form has given every logged-in browser this
/// scrape as well; the key is what a HEADLESS caller needs, not what
/// every caller needs. Do not read "the API key" here as the whole
/// rule - `/jobnzb` takes the same session, and `Sessions::is_live`'s
/// own doc enumerates a shorter list of takers than it has.
///
/// Behind a credential at all, because the body is a read of this
/// daemon's state - queue depth, provider hostnames, memory - and every
/// other read of that state on this port already needs one. Prometheus
/// can send the key: a scrape config takes `authorization` or a
/// `params:` entry, and `?apikey=` and the `X-Api-Key` header both work
/// here, the same two spellings the rest of the API takes.
///
/// What a cross-site page cannot do with that session is read the
/// answer: `Access-Control-Allow-Credentials` is never sent, so a
/// credentialed `fetch` never gets a body. That is the argument
/// `read_door_ok` makes at length.
///
/// And a switch to open it, because the CONVENTION is an
/// unauthenticated scrape and there are real installs where the key is
/// the wrong tool - a scrape config in a shared repository has nowhere
/// tidy to keep a secret, and an exporter on a private network has
/// already been isolated by the network. An operator in that position
/// should not have to choose between scraping and having an API key at
/// all. What opening it publishes is written at `Daemon::metrics_open`
/// and in the manual: no job names and no paths, but each configured
/// provider's HOSTNAME as a label.
///
/// A keyless install stays open either way, which is not this route
/// being lax - it is `full_key_ok`'s first arm, still reached through
/// `read_door_ok`, and on such an install every other endpoint is
/// already answering the same caller.
///
/// GET only. A scrape is a read, and a POST that answered would be a
/// route a browser form could reach cross-origin.
fn route_metrics(req: nzbfast_http::Request, d: &Arc<Daemon>, query: &str) {
    if req.method() != &nzbfast_http::Method::Get {
        let _ =
            req.respond(nzbfast_http::Response::from_string("GET required").with_status_code(405));
        return;
    }
    let open = d.metrics_open.load(Ordering::Relaxed);
    let ok = open || {
        let mut sp = parse_query(query);
        if let Some(k) = header_apikey(&req) {
            sp.entry("apikey".to_string()).or_insert(k);
        }
        let given = sp.get("apikey").map(String::as_str);
        let a = d.apikey.lock_ok().clone();
        let n = d.nzbkey.lock_ok().clone();
        read_door_ok(&req, d, given, &a, &n)
    };
    if !ok {
        // Counted into the same bad-key ladder as every other
        // credentialed route: a scraper misconfigured with the wrong key
        // retries forever, which is exactly the shape the ladder exists
        // to damp, and leaving this route out of it would give a guesser
        // one door with no rate limit on it.
        let blocked = d.note_auth_failure(peer_ip(&req), "metrics");
        let _ = req.respond(if blocked {
            nzbfast_http::Response::from_string("too many bad keys").with_status_code(429)
        } else {
            nzbfast_http::Response::from_string("apikey required").with_status_code(401)
        });
        return;
    }
    // Built by hand rather than through `respond_page`, and the reason
    // is the ETag that helper attaches: a scraper sending
    // `If-None-Match` would be answered 304 with no body, and a metrics
    // series that stops moving is a monitoring failure that looks like a
    // quiet system. It cannot happen today - `uptime_seconds` changes on
    // every scrape, so the hash never repeats - but a body whose
    // freshness is an accident of one gauge is not a contract. The gzip
    // goes with it: this body is a few kilobytes, against a scrape every
    // fifteen seconds on a local network.
    let body = metrics::render(d);
    let mut resp = nzbfast_http::Response::from_string(body).with_header(
        nzbfast_http::Header::from_bytes(
            &b"Content-Type"[..],
            metrics::METRICS_CONTENT_TYPE.as_bytes(),
        )
        .expect("static content type header"),
    );
    if let Ok(h) = nzbfast_http::Header::from_bytes(&b"Cache-Control"[..], &b"no-store"[..]) {
        resp.add_header(h);
    }
    let _ = req.respond(resp);
}

fn route_watch(req: nzbfast_http::Request, d: &Arc<Daemon>, query: &str) {
    // One-link streaming: GET /watch?url=<nzb-url> enqueues at
    // Force priority and redirects to the .m3u - bookmark it,
    // paste it in a player, or wire it into an indexer's
    // "open with". The FULL key only - never the add-only nzbkey,
    // and no dashboard session either, because this enqueues (see
    // `read_door_ok`); keyless installs stay open.
    let mut sp = parse_query(query);
    if let Some(k) = header_apikey(&req) {
        sp.entry("apikey".to_string()).or_insert(k);
    }
    let given = sp.get("apikey").map(String::as_str);
    let ok = {
        let a = d.apikey.lock_ok().clone();
        let n = d.nzbkey.lock_ok().clone();
        full_key_ok(given, &a, &n, nzbfast_daemon::websession::login_on(d))
    };
    if !ok {
        let blocked = d.note_auth_failure(peer_ip(&req), "m3u/watch");
        let _ = req.respond(if blocked {
            nzbfast_http::Response::from_string("too many bad keys").with_status_code(429)
        } else {
            nzbfast_http::Response::from_string("apikey required").with_status_code(401)
        });
        return;
    }
    let Some(url) = sp.get("url").filter(|u| !u.is_empty()).cloned() else {
        let _ =
            req.respond(nzbfast_http::Response::from_string("missing url=").with_status_code(400));
        return;
    };
    // Same naming ladder as addurl (issue #26): an explicit name wins,
    // then the fetched Content-Disposition filename, then the URL tail.
    let explicit = sp
        .get("name")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let resp = match fetch_url(&url).and_then(|f| {
        let name = explicit
            .clone()
            .or_else(|| name_from_fetch(&f, &url))
            .unwrap_or_else(|| "watch.nzb".to_string());
        d.enqueue_fetched(&f, &name, "", 2, None, None, 0, "url", DupeExempt::Nobody)
    }) {
        Ok(Enqueued { nzo_id: id, .. }) => {
            // Reflect the key into the redirect ONLY when it really
            // is a configured key. On a keyless install `ok` above
            // is true for ANY `apikey=` value, and this value went
            // verbatim into a `Location:` header - the HTTP server
            // validates header values with `AsciiString::from_ascii`
            // and CR/LF are ASCII, so `apikey=%0d%0aHTTP/1.1 200...`
            // wrote a second, attacker-controlled response onto the
            // daemon's own origin (response splitting), and a
            // non-ASCII byte made the `from_bytes(..).unwrap()`
            // below panic, permanently killing one of the four HTTP
            // workers. A configured key is echoed back unchanged;
            // anything else is dropped.
            let key_q = given
                .filter(|g| {
                    let a = d.apikey.lock_ok().clone();
                    let n = d.nzbkey.lock_ok().clone();
                    a.as_deref().is_some_and(|k| ct_eq(g, k))
                        || n.as_deref().is_some_and(|k| ct_eq(g, k))
                })
                // Belt and braces: a key set through mode=config is
                // not charset-validated, so keep the header to a
                // charset that cannot carry a delimiter at all.
                .filter(|g| {
                    g.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                })
                .map(|k| format!("?apikey={k}"))
                .unwrap_or_default();
            // A get-NZB link carries the indexer credential in
            // its query (`apikey=`, `api_key=`, `r=`, …), and
            // this line lands in stdout, container logs and the
            // in-UI log viewer. Same treatment the failure-link
            // and RSS-origin paths already give a remote URL.
            info!(target: "watch", "{} → {id} (streaming)", redact_url_creds(&url));
            nzbfast_http::Response::from_string("")
                .with_status_code(303)
                .with_header(
                    nzbfast_http::Header::from_bytes(
                        &b"Location"[..],
                        format!("/m3u/{id}{key_q}").into_bytes(),
                    )
                    .unwrap(),
                )
        }
        Err(e) => {
            nzbfast_http::Response::from_string(format!("watch failed: {e}")).with_status_code(502)
        }
    };
    let _ = req.respond(resp);
}

#[cfg(feature = "indexer")]
fn route_getnzb(
    req: nzbfast_http::Request,
    d: &Arc<Daemon>,
    rest: &str,
    nz_authed: &impl Fn() -> bool,
) {
    // TODO 19: or a signed-in dashboard. This is an ordinary `<a href>`
    // in the page, which cannot carry a header, and it is a read - see
    // [`read_door_ok`] for the full argument.
    if !(nz_authed() || d.sessions.is_live(session_id(&req, d).as_deref())) {
        let blocked = d.note_auth_failure(peer_ip(&req), "getnzb");
        let _ = req.respond(if blocked {
            nzbfast_http::Response::from_string("too many bad keys").with_status_code(429)
        } else {
            nzbfast_http::Response::from_string("bad apikey").with_status_code(401)
        });
        return;
    }
    let id: i64 = rest.trim_end_matches(".nzb").parse().unwrap_or(-1);
    let r = d.with_index_read(|ix| ix.make_nzb(id).ok());
    match r {
        Some(xml) => {
            // M34: pulling the NZB is the strongest "I want
            // this" signal there is - the size cap protects
            // it for the next OPENED_PROTECT_DAYS days.
            d.touch_opened_release(id);
            let _ = req.respond(
                nzbfast_http::Response::from_string(xml)
                    .with_header(
                        nzbfast_http::Header::from_bytes(
                            &b"Content-Type"[..],
                            &b"application/x-nzb"[..],
                        )
                        .unwrap(),
                    )
                    .with_header(
                        nzbfast_http::Header::from_bytes(
                            &b"Content-Disposition"[..],
                            format!("attachment; filename=\"{id}.nzb\"").into_bytes(),
                        )
                        .unwrap(),
                    ),
            );
        }
        None => {
            let _ =
                req.respond(nzbfast_http::Response::from_string("not found").with_status_code(404));
        }
    }
}

fn route_jobnzb(
    req: nzbfast_http::Request,
    d: &Arc<Daemon>,
    rest: &str,
    params: &std::collections::HashMap<String, String>,
    cur_apikey: &Option<String>,
    cur_nzbkey: &Option<String>,
) {
    let given = params.get("apikey").map(String::as_str);
    // TODO 19 adds the second arm: a signed-in dashboard, for the same
    // reason `route_getnzb` above takes one - the drawer's "Download
    // .nzb" is a link, which cannot carry a header, and this is a read.
    let full_ok = match (&cur_apikey, &cur_nzbkey) {
        // AIU-01: keyless is open only while no login form is configured.
        (None, None) => !nzbfast_daemon::websession::login_on(d),
        (Some(k), _) => given.is_some_and(|g| ct_eq(g, k)),
        (None, Some(_)) => false,
    } || d.sessions.is_live(session_id(&req, d).as_deref());
    if !full_ok {
        let blocked = d.note_auth_failure(peer_ip(&req), "jobnzb");
        let _ = req.respond(if blocked {
            nzbfast_http::Response::from_string("too many bad keys").with_status_code(429)
        } else {
            nzbfast_http::Response::from_string("bad apikey").with_status_code(401)
        });
        return;
    }
    let id = rest.trim_end_matches(".nzb");
    let rec = {
        let pick = |j: &Arc<Mutex<Job>>| {
            let g = j.lock_ok();
            (g.nzo_id == id).then(|| (g.name.clone(), g.nzb_path.clone()))
        };
        let q = d.queue.lock_ok().iter().find_map(pick);
        q.or_else(|| d.history.lock_ok().iter().find_map(pick))
    };
    match rec.and_then(|(name, p)| std::fs::read(p).ok().map(|b| (name, b))) {
        Some((name, bytes)) => {
            // The name is the poster's text: keep it a
            // single header-safe token so it cannot
            // smuggle a quote or CR/LF into the header.
            //
            // ASCII-only, and that is load-bearing rather
            // than tidiness: the HTTP server header values are
            // `AsciiString`, so `Header::from_bytes` REFUSES
            // any byte >= 0x80 and the `.unwrap()` below
            // panics. `sanitize_filename` maps separators and
            // control chars and passes everything else
            // through, so an accented or CJK release name -
            // "Amélie.2001.1080p" - reached it intact and
            // killed this worker thread for the life of the
            // process. There is no catch_unwind around the
            // worker loop, so a handful of such clicks take
            // the whole HTTP surface down until a restart.
            let fname: String = nzbkit::disk::sanitize_filename(&name)
                .chars()
                .map(|c| if c.is_ascii() { c } else { '_' })
                .filter(|c| !c.is_control() && *c != '"')
                .collect();
            // Every char can legitimately filter out (a name
            // that was entirely non-ASCII collapses to
            // underscores, but a name of only quotes does
            // not), and an empty filename is a malformed
            // header rather than a panic - still worth not
            // emitting.
            let fname = if fname.trim().is_empty() {
                "download".to_string()
            } else {
                fname
            };
            let _ = req.respond(
                nzbfast_http::Response::from_data(bytes)
                    .with_header(
                        nzbfast_http::Header::from_bytes(
                            &b"Content-Type"[..],
                            &b"application/x-nzb"[..],
                        )
                        .unwrap(),
                    )
                    .with_header(
                        nzbfast_http::Header::from_bytes(
                            &b"Content-Disposition"[..],
                            format!("attachment; filename=\"{fname}.nzb\"").into_bytes(),
                        )
                        .unwrap(),
                    ),
            );
        }
        None => {
            let _ =
                req.respond(nzbfast_http::Response::from_string("not found").with_status_code(404));
        }
    }
}

/// TODO 19 (public request #4): the login page, the sign-in POST and the
/// sign-out POST.
///
/// `dashboard`-gated with the rest of the browser-facing surface: a slim
/// build carries no page to sign in to, and the 404 at the foot of the
/// router is the honest answer there (the same argument `/config/
/// categories` and the manual routes already make).
///
/// With no login form configured this route exists but has nothing to
/// do: it redirects to `/`. That is deliberate rather than a 404 - a
/// bookmark to `/login` made while a password was set must not become a
/// dead link when the owner removes it.
#[cfg(feature = "dashboard")]
fn route_login(req: nzbfast_http::Request, d: &Arc<Daemon>) {
    let post = req.method() == &nzbfast_http::Method::Post;
    let on = nzbfast_daemon::websession::login_on(d);
    if !post {
        // Already signed in, or there is nothing to sign in to: go to
        // the dashboard rather than presenting a form that would either
        // do nothing or be answered by a cookie the browser already has.
        if !on || d.sessions.is_live(session_id(&req, d).as_deref()) {
            return redirect_to(req, "/");
        }
        return respond_shell(req, d, Shell::Login);
    }
    // From here down it is the sign-in itself. Same-site only, for the
    // reason `same_site_only` states: a cross-site form must not be able
    // to drive this, and no non-browser client signs in with a form.
    if api::config::same_site_only(&req).is_err() {
        let _ = req.respond(
            json_resp(json!({"status": false, "error": "login.crosssite"})).with_status_code(403),
        );
        return;
    }
    if !on {
        let _ = req.respond(
            json_resp(json!({"status": false, "error": "login.off"})).with_status_code(404),
        );
        return;
    }
    // A credential form is kilobytes at most. The cap is the point: this
    // is an UNAUTHENTICATED body read, and the /api pre-drain's 256 MiB
    // would be a free memory sink on the one route that has no key in
    // front of it.
    //
    // ...and the read takes a slot of the same pre-credential pool /api's
    // key-in-body reads use (DT-28). The cap bounds the MEMORY; it never
    // bounded how many WORKERS such reads hold, so eight peers trickling
    // a credential form pinned the whole pool and the dashboard, the
    // *arrs and the tray all stopped getting answers. A caller turned
    // away gets the same `login.busy` 503 the verification cap answers
    // with, which the login page already retries.
    //
    // UNLESS the body is already in memory (18 Nov 2026 sweep B140).
    // The pool is shared with /api's key-in-body reads, so four slow
    // uncredentialed /api uploads held it full and every sign-in was
    // refused `login.busy` for as long as they dripped. A credential form
    // is a few hundred bytes, and the HTTP server reads a body of at most
    // 1 KiB before any worker sees the request
    // (`body_is_buffered`) - so reading it here costs
    // this worker no wait at all, and it needs no slot. Only a body that
    // is still on the wire (larger, chunked, or held behind
    // `Expect: 100-continue`) takes one, and the login page sends none
    // of those.
    let preauth_slot = if req.body_is_buffered() {
        None
    } else {
        let Some(slot) = PREAUTH_POOL.try_take(PREAUTH_BODY_READERS) else {
            let mut resp =
                json_resp(json!({"status": false, "error": "login.busy"})).with_status_code(503);
            if let Ok(h) = nzbfast_http::Header::from_bytes(&b"Retry-After"[..], &b"1"[..]) {
                resp.add_header(h);
            }
            let _ = req.respond(resp);
            return;
        };
        Some(slot)
    };
    let mut req = req;
    // Uncredentialed by definition: this is the form that mints one.
    let (raw, _hold) = read_body_capped_hold(req.as_reader(), 4096, false);
    // The slot bounds the READ only. Held through the verification below
    // it turned a flood from the owner's own address into a lockout: the
    // pool stayed full for every ~16 ms check, and the verification cap
    // that is designed to let the owner in never got to run.
    drop(preauth_slot);
    let fields: std::collections::HashMap<String, String> = std::str::from_utf8(&raw)
        .map(|s| parse_form_body(s).into_iter().collect())
        .unwrap_or_default();
    let user = fields.get("username").map(String::as_str).unwrap_or("");
    let pass = fields.get("password").map(String::as_str).unwrap_or("");
    let want_user = d.web_username.lock_ok().clone().unwrap_or_default();
    let want_hash = d.web_password.lock_ok().clone().unwrap_or_default();
    // BOTH halves are checked, and the password verification runs even
    // when the name is already wrong. Short-circuiting would make a
    // wrong username answer in microseconds and a wrong password answer
    // in the ~50 ms Argon2id costs, which is a timing oracle for "does
    // this account exist" on a box published to the internet - the
    // deployment this whole item is for.
    let name_ok = ct_eq(user, &want_user);
    // Open question 3 of research/LOGIN-RATE-LIMIT-MEASURED-2026-09-20.md,
    // taken on 21 Sep 2026. The verification is 19 MiB and
    // ~16 ms on the shared worker pool for an UNAUTHENTICATED caller, so
    // at most `VERIFY_PERMITS` of them run at once; a POST that cannot
    // get a permit inside `VERIFY_WAIT` is answered 503 with
    // `Retry-After` rather than made to wait.
    //
    // THE PROPERTY THIS KEEPS, which is the whole reason the cap is a
    // short WAIT and not a window: a correct credential is never
    // refused, from any address, in any state, except for the
    // milliseconds a permit takes to free. A 503 says "ask me again" and
    // the login page does; the password is not read, not counted into
    // the ladder below, and nothing about this caller is remembered past
    // the end of the request. That is what makes this safe behind a
    // reverse proxy, where every client shares one address and any
    // limiter with a window would hold the owner out of their own
    // dashboard.
    let pass_ok = match nzbfast_daemon::websession::verify_password_capped(pass, &want_hash) {
        nzbfast_daemon::websession::VerifyOutcome::Checked(ok) => ok,
        nzbfast_daemon::websession::VerifyOutcome::Busy => {
            let mut resp =
                json_resp(json!({"status": false, "error": "login.busy"})).with_status_code(503);
            if let Ok(h) = nzbfast_http::Header::from_bytes(&b"Retry-After"[..], &b"1"[..]) {
                resp.add_header(h);
            }
            let _ = req.respond(resp);
            return;
        }
    };
    if !(name_ok && pass_ok) {
        // The same bad-credential ladder every other door is counted
        // into. It matters more here than anywhere else: a password is
        // guessable in a way a 192-bit key is not.
        let blocked = d.note_auth_failure(peer_ip(&req), "login");
        let _ = req.respond(
            json_resp(json!({
                "status": false,
                // ONE message for both halves. Saying which was wrong
                // tells a guesser that the username is right, which
                // halves the work for nothing the owner needs.
                "error": if blocked { "login.blocked" } else { "login.bad" },
            }))
            .with_status_code(if blocked { 429 } else { 401 }),
        );
        return;
    }
    let Some((id, csrf)) = d.sessions.create() else {
        let _ = req.respond(
            json_resp(json!({"status": false, "error": "login.nornd"})).with_status_code(500),
        );
        return;
    };
    info!(target: "auth", "dashboard sign-in for {user}");
    // `Secure` follows the CLIENT-facing scheme, not ours: behind a TLS
    // reverse proxy - the deployment this item is for - we are spoken to
    // over plain http and the browser is not.
    let secure = public_base(&req, d).starts_with("https:");
    let mut resp = json_resp(json!({"status": true, "csrf": csrf}));
    for c in nzbfast_daemon::websession::login_cookies(d.port, &id, &csrf, secure) {
        if let Ok(h) = nzbfast_http::Header::from_bytes(&b"Set-Cookie"[..], c.into_bytes()) {
            resp.add_header(h);
        }
    }
    let _ = req.respond(resp);
}

/// Sign this browser out: drop the server-side session and clear both
/// cookies.
///
/// POST and same-site only. It needs no CSRF TOKEN, and that is a
/// judgement rather than an oversight: the worst a forged sign-out can
/// do is make the owner sign in again, and requiring the token would
/// mean a page that has somehow lost it - a stale tab, a cleared
/// companion cookie - has no way to sign out at all, which is the
/// failure that actually hurts.
#[cfg(feature = "dashboard")]
fn route_logout(req: nzbfast_http::Request, d: &Arc<Daemon>) {
    if req.method() != &nzbfast_http::Method::Post {
        let _ =
            req.respond(nzbfast_http::Response::from_string("POST required").with_status_code(405));
        return;
    }
    if api::config::same_site_only(&req).is_err() {
        let _ = req.respond(
            json_resp(json!({"status": false, "error": "login.crosssite"})).with_status_code(403),
        );
        return;
    }
    d.sessions.drop_one(session_id(&req, d).as_deref());
    let mut resp = json_resp(json!({"status": true}));
    for c in nzbfast_daemon::websession::logout_cookies(d.port) {
        if let Ok(h) = nzbfast_http::Header::from_bytes(&b"Set-Cookie"[..], c.into_bytes()) {
            resp.add_header(h);
        }
    }
    let _ = req.respond(resp);
}

/// A 302 to `where_to`. 302 and not 301 for the reason the
/// `/config/categories` arm gives: a permanent redirect is cached by the
/// browser forever, and whether a login form stands in front of the
/// dashboard is a SETTING, which can be turned off ten seconds later.
#[cfg(feature = "dashboard")]
fn redirect_to(req: nzbfast_http::Request, where_to: &str) {
    let mut resp = nzbfast_http::Response::from_string("").with_status_code(302);
    if let Ok(h) = nzbfast_http::Header::from_bytes(&b"Location"[..], where_to.as_bytes()) {
        resp.add_header(h);
    }
    // A redirect that a browser caches is a redirect the owner cannot
    // undo by changing the setting.
    if let Ok(h) = nzbfast_http::Header::from_bytes(&b"Cache-Control"[..], &b"no-store"[..]) {
        resp.add_header(h);
    }
    let _ = req.respond(resp);
}

/// How many /api bodies may be read at once BEFORE their caller has
/// shown any credential (bug sweep 9 Nov 2026, section C).
///
/// SAB parity forces that read: NZBDonkey and NZB Unity send
/// `apikey` as a form field with nothing in the query, so the body has to
/// be read to find the key (see the router's note above `handle_api`).
/// The body budget bounds the MEMORY such reads hold, and the HTTP server's
/// rate floor (8 KiB/s after a 30 s grace, an hour at most) bounds how
/// slow one may be - but nothing bounded how many WORKERS they hold, so
/// eight peers each trickling 8 KiB/s pinned all eight and the dashboard,
/// the *arrs and the tray all stopped getting answers, with no key
/// needed. Half the pool is the ceiling: a caller whose credential is in
/// the query, in a signed-in session, or on a keyless install never
/// queues here, so the other half always stays free for them. Nor does a
/// sign-in whose form is already in memory (`route_login`, B140) - the
/// caller with no credential yet, whom a full pool used to lock out. A fifth
/// concurrent key-in-body upload is refused at once rather than parked,
/// because a parked request holds its worker exactly as the read did.
const PREAUTH_BODY_READERS: usize = 4;

/// A counted slot under [`PREAUTH_BODY_READERS`]: held for the length of
/// the read and released on drop, whichever way the handler leaves.
struct PreauthPool(std::sync::atomic::AtomicUsize);
struct PreauthSlot(&'static PreauthPool);
impl PreauthPool {
    fn try_take(&'static self, max: usize) -> Option<PreauthSlot> {
        use std::sync::atomic::Ordering;
        self.0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < max).then_some(n + 1)
            })
            .ok()
            .map(|_| PreauthSlot(self))
    }
}
impl Drop for PreauthSlot {
    fn drop(&mut self) {
        self.0.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}
static PREAUTH_POOL: PreauthPool = PreauthPool(std::sync::atomic::AtomicUsize::new(0));

/// Has this request already shown a credential the body cannot change?
/// The query wins over a form field (`params.entry(..).or_insert`), so a
/// valid key there is final, as are a keyless install and a signed-in
/// session (cookie, CSRF token and same-site, the checks the full
/// decision below makes). Only for the gate above - authorisation is
/// still decided after the body, against the key as of the decision.
fn credentialed_before_body(
    req: &nzbfast_http::Request,
    d: &Daemon,
    params: &std::collections::HashMap<String, String>,
) -> bool {
    let apikey = d.apikey.lock_ok().clone();
    let nzbkey = d.nzbkey.lock_ok().clone();
    // AIU-01: a keyless install is open only while no login form is
    // configured; with one, a signed-in session is the credential.
    if apikey.is_none() && nzbkey.is_none() && !nzbfast_daemon::websession::login_on(d) {
        return true;
    }
    let given = params.get("apikey").map(String::as_str);
    let key_ok = |k: &Option<String>| {
        k.as_deref()
            .is_some_and(|k| given.is_some_and(|g| ct_eq(g, k)))
    };
    if key_ok(&apikey) || key_ok(&nzbkey) {
        return true;
    }
    matches!(
        d.sessions.check(
            session_id(req, d).as_deref(),
            nzbfast_daemon::websession::csrf_header(req).as_deref(),
        ),
        nzbfast_daemon::websession::SessionCheck::Ok
    ) && api::config::same_site_only(req).is_ok()
}

/// The §141 CORS headers for an `/api` request, with the wildcard
/// withheld while the install is open to anyone (api-http-2): no API
/// key, no NZB key and no dashboard login means the request is authorised
/// only by being keyless, and `*` would let any page read the answer.
/// See [`cors_allow_for`].
fn api_cors(d: &Daemon, req: &nzbfast_http::Request, preflight: bool) -> Vec<nzbfast_http::Header> {
    let keyless_open = api_keyless_open(d);
    let allow = d.cors_origin.lock_ok().clone();
    cors_headers(
        cors_allow_for(&allow, keyless_open),
        origin_hdr(req).as_deref(),
        preflight,
    )
}

/// Whether `/api` is open to any caller right now: no API key, no NZB
/// key and no dashboard login. The same predicate as the `(None, None)
/// => !login_on(d)` arm that makes `full` true in `handle_api`, split
/// out so a test can pin the wiring and not only `cors_allow_for`.
fn api_keyless_open(d: &Daemon) -> bool {
    // One lock at a time: a `&&` chain would keep each guard alive to
    // the end of the statement and nest them.
    let no_apikey = d.apikey.lock_ok().is_none();
    let no_nzbkey = d.nzbkey.lock_ok().is_none();
    no_apikey && no_nzbkey && !nzbfast_daemon::websession::login_on(d)
}

fn handle_api(
    req: nzbfast_http::Request,
    d: &Arc<Daemon>,
    cfg_path: &std::path::Path,
    params: std::collections::HashMap<String, String>,
) {
    let mut req = req;
    let mut params = params;
    // §141 (issue #33): decided before anything is read (for the early
    // 503 below), re-decided after the body against the keys as of the
    // decision, and applied to BOTH later exits. The refusal needs it as
    // much as the answer does - without the header on the 403 a browser
    // extension cannot read the "API Key Incorrect" body either, so a
    // mistyped key presents as an unreachable daemon instead of a bad key.
    let cors = api_cors(d, &req, false);
    let mut api_body: Option<Vec<u8>> = None;
    // Keeps the body-budget reservation alive for as long as
    // `api_body` (and the parse of it) is - see [`BodyHold`].
    let mut _api_body_hold: Option<BodyHold> = None;
    if req.method() == &nzbfast_http::Method::Post {
        let ctype = req
            .headers()
            .iter()
            .find(|h| h.field.equiv("Content-Type"))
            .map(|h| h.value.as_str().to_string())
            .unwrap_or_default();
        // Media types are case-insensitive (RFC 9110), so the
        // comparisons below are made against a lowercased copy.
        let ctype_lc = ctype.to_ascii_lowercase();
        // Decided BEFORE the body is read, because the read
        // is what an unauthenticated caller gets to trigger
        // here (SAB parity: the key may be a form field, so
        // the body has to be parsed to find it), and a
        // nonsense boundary must not get that far.
        let boundary = multipart_boundary(&ctype);
        // The only content type that still changes anything:
        // a form body's fields are MERGED into `params`
        // (SAB parity - the key may be one of them). JSON
        // and untyped bodies are read and handed straight
        // to the handler.
        let form_body = ctype_lc.starts_with("application/x-www-form-urlencoded");
        // The endpoint's OWN limit, decided before the read
        // (review sweep 2, 3 Aug M1). This buffer used to be
        // capped at a flat 256 MiB and every handler applied
        // its real limit - 8 MiB for a config import, 1 MiB
        // for a server save or a wall fix - only in the
        // fallback branch that ran when the pre-read had NOT
        // happened. Once the pre-read covers everything that
        // branch is dead, so the cap has to be right here or
        // it is nowhere: a nominal 1 MiB endpoint would
        // otherwise receive and parse 256 MiB, and the body
        // budget deliberately lets its oldest live holder
        // reach the per-request cap, so it cannot stand in
        // for the limit either.
        //
        // `mode` from the QUERY only - the body has not been
        // read yet, and a mode arriving as a form field is
        // precisely the SAB-parity addfile shape, which
        // needs the ceiling anyway.
        let cap = match params.get("mode").map(String::as_str) {
            Some(m) => api_body_cap(m),
            None if boundary.is_some() || form_body => API_BODY_MAX,
            // No mode in the query and not a form: nothing
            // can dispatch, so nothing needs a large body.
            None => API_BODY_DEFAULT,
        };
        // Held until the body is read and parsed; see PREAUTH_BODY_READERS.
        // The same answer classes the body's share of the memory pool
        // (18 Nov 2026 sweep, B102; see `BodyBudget::grow`).
        let credentialed = credentialed_before_body(&req, d, &params);
        let _preauth_slot = if credentialed {
            None
        } else {
            match PREAUTH_POOL.try_take(PREAUTH_BODY_READERS) {
                Some(slot) => Some(slot),
                None => {
                    let _ = req.respond(with_cors(
                        json_resp(json!({
                            "status": false,
                            "error": "too many uploads without an API key at once - try again",
                        }))
                        .with_status_code(503)
                        .with_header(
                            nzbfast_http::Header::from_bytes(&b"Retry-After"[..], &b"5"[..])
                                .expect("static header"),
                        ),
                        cors,
                    ));
                    return;
                }
            }
        };
        {
            let (raw, hold) = read_body_capped_hold(req.as_reader(), cap, credentialed);
            _api_body_hold = Some(hold);
            match &boundary {
                Some(b) => {
                    for (k, v) in multipart_fields(&raw, b) {
                        params.entry(k).or_insert(v);
                    }
                }
                None if form_body => {
                    if let Ok(s) = std::str::from_utf8(&raw) {
                        // Bounded: this runs pre-auth on a body
                        // of up to 256 MiB, exactly like the
                        // multipart arm above.
                        for (k, v) in parse_form_body(s) {
                            params.entry(k).or_insert(v);
                        }
                    }
                }
                // A JSON body, or one that named no type at
                // all: nothing to merge into `params`, but it
                // is read all the same so the handler never
                // has to.
                None => {}
            }
            api_body = Some(raw);
        }
    }
    // Re-read the pair AFTER the body, not at the top of the
    // request. That body is client-paced, so the snapshot taken
    // before it can be arbitrarily stale by the time it is used:
    // a caller who starts a form POST under the old key, stalls,
    // and finishes after the owner rotates was still authorised -
    // and `apikey_show` / `config name=apikey` then handed them
    // the NEW key, undoing the rotation. Decide against the key
    // as of the DECISION. Shadowed rather than mutated so the
    // earlier `nz_authed` / `handle_jsonrpc` uses, which both
    // returned before this point, are untouched.
    let cur_apikey = d.apikey.lock_ok().clone();
    let cur_nzbkey = d.nzbkey.lock_ok().clone();
    // Same staleness argument for the CORS answer (api-http-2): whether
    // the install is keyless-open is decided as of the decision too.
    let cors = api_cors(d, &req, false);
    let mode = params.get("mode").cloned().unwrap_or_default();
    // Two-tier keys (SABnzbd model): the full API key unlocks
    // everything; the NZB key can only add jobs.
    let given = params.get("apikey").map(String::as_str);
    let full = match (&cur_apikey, &cur_nzbkey) {
        // Fully open ONLY when NEITHER key is configured - matches
        // the /stream, /m3u, /newznab pattern. The old `match
        // &cur_apikey { None => true }` made `full` unconditionally
        // true whenever no full key was set, silently voiding the
        // nzbkey as a credential and leaving the whole API (queue
        // delete, config writes, shutdown) open to any LAN host.
        // And only while no dashboard login is configured (AIU-01):
        // with one, a keyless install's credential is the session
        // folded in below, never "nothing at all".
        (None, None) => !nzbfast_daemon::websession::login_on(d),
        (Some(k), _) => given.is_some_and(|g| ct_eq(g, k)),
        (None, Some(_)) => false,
    };
    // TODO 19 (public request #4): the dashboard's own session, which is
    // how the page authenticates once a login form is configured and the
    // user has signed in. It stands in for the FULL key - the dashboard
    // is the full-control surface - and it is the one credential here
    // that the browser sends on its own, so it carries the CSRF
    // machinery the key never needed:
    //
    //   * `same_site_only`, the check the credential-mutation routes
    //     already use, so a cross-site form or navigation is refused
    //     even when the cookie rides along; and
    //   * the session's own CSRF token in `X-CSRF-Token`, compared
    //     against the SERVER's record of it. A page on another origin
    //     cannot read the companion cookie and cannot set the header, so
    //     it cannot produce this, and a `<img src=".../api?mode=
    //     shutdown">` on a page the owner visits gets nothing.
    //
    // Applied to every mode and not just the mutating ones, deliberately:
    // a list of "which modes change something" is a second copy of the
    // dispatch table and would be wrong the first time a mode is added.
    // The dashboard sends the header on every call, so the strict rule
    // costs it nothing, and a caller with no cookie never reaches here.
    //
    // `SessionCheck::NoCsrf` contributes nothing - the cookie proves
    // nothing without its token, which is the CSRF shape itself. It does
    // not REFUSE the request either, because a caller may have sent a
    // valid key alongside a stale cookie (a dashboard tab open across a
    // sign-out is exactly that), and `full` is already true in that
    // case. What it cannot do is authenticate on its own: with no key
    // the request lands on the ordinary "API Key Required" refusal
    // below, which is the honest answer - it presented no credential
    // this daemon accepts.
    //
    // FOLDED IN HERE and not further down, which is the one placement
    // detail that matters: `via_add_only` below is `!full && ...`, so a
    // session decided AFTER it would leave a request that is fully
    // authorised also flagged as the add-only tier, and the handlers
    // that read that flag would withhold `complete_dir` and the password
    // warnings from somebody who has signed in. Deciding it here also
    // means a signed-in browser disarms the first-run handoff token, on
    // the same reasoning the key does: whoever sent this is demonstrably
    // already in.
    let session = match d.sessions.check(
        session_id(&req, d).as_deref(),
        nzbfast_daemon::websession::csrf_header(&req).as_deref(),
    ) {
        nzbfast_daemon::websession::SessionCheck::Ok => api::config::same_site_only(&req).is_ok(),
        nzbfast_daemon::websession::SessionCheck::NoCsrf => false,
        nzbfast_daemon::websession::SessionCheck::None => false,
    };
    let full = full || session;
    // Whoever sent this already holds the key, so the first-run token
    // stops being worth one (`disarm_handoff_in`). A relaxed load on
    // every run that armed nothing.
    if full && cur_apikey.is_some() {
        note_full_key_request();
    }
    // SABnzbd's nzb_key stops at addfile/addurl/version, which
    // fails every push extension's "test connection" button:
    // NZB Donkey probes mode=status, NZB Unity probes
    // mode=fullstatus, and both fetch get_cats for their
    // category dropdown - so an add-only key looked broken in
    // the very tools it exists for. Allow those three reads: a
    // version string, paused/warning/disk numbers and the
    // category names give no control, and this key can already
    // inject arbitrary downloads. Queue/history contents,
    // config and every mutation stay full-key.
    let add_only = matches!(
        mode.as_str(),
        "addfile" | "addurl" | "version" | "status" | "fullstatus" | "get_cats"
    );
    // SABnzbd answers `mode=version` with no key at all, and two
    // of our own probes rely on that: the container HEALTHCHECK
    // curls it keyless from loopback every 30s, and the tray/.app
    // identify a daemon with a keyless `mode=version&hs=` probe.
    // Requiring a key here meant every keyed Docker install
    // logged "[auth] rejected key for api from 127.0.0.1" once a
    // minute forever - its own healthcheck - which users read as
    // the API being broken. Keyless ONLY: a key that was
    // presented and is wrong is still rejected, so a
    // misconfigured *arr fails its connection test instead of
    // turning green on the version call. The keyless body leaks
    // nothing the keyless refusal did not already carry (both
    // answer `nzbfast` plus the hs proof).
    let version_probe = mode == "version" && given.is_none();
    // Bootstrap the FIRST full API key when none is configured yet.
    // With only the add-only NZB key set, `config` needs `full` (which
    // the NZB key cannot grant), so an admin who set the NZB key first
    // would be permanently locked out of ever setting an API key from
    // the UI. Allow EXACTLY the first `config name=apikey` write, proven
    // by presenting the valid NZB key. Loopback source address is NOT a
    // credential: a browser request from any website still connects to
    // 127.0.0.1 from a loopback address, so trusting the source address
    // let a malicious page install its own full key via a cross-site GET
    // (<img src=".../api?mode=config&name=apikey&value=attacker">). The
    // admin who set the NZB key knows it and can present it here; a
    // remote page cannot. Once an apikey exists this path is dead (apikey
    // is Some => `full` is required to change it), so the NZB key stays
    // strictly add-only in the configured steady state.
    let bootstrap_apikey = cur_apikey.is_none()
        && mode == "config"
        && params.get("name").map(String::as_str) == Some("apikey")
        && cur_nzbkey
            .as_deref()
            .is_some_and(|k| given.is_some_and(|g| ct_eq(g, k)));
    // Authorized by the ADD-ONLY key rather than the full one.
    // The allowlist's contract is explicit that "queue/history
    // contents, config and every mutation stay full-key", and
    // two of the allowed reads quietly broke it: `status` and
    // `fullstatus` carry `complete_dir`, and their warnings
    // list names up to five queued releases waiting on a
    // password. Handlers need to know which credential got
    // them here to keep that promise - and `full` first, so a
    // real API key is never demoted by the mode it happens to
    // be calling.
    let via_add_only = !full
        && add_only
        && cur_nzbkey
            .as_deref()
            .is_some_and(|k| given.is_some_and(|g| ct_eq(g, k)));
    let authed = full || version_probe || via_add_only || bootstrap_apikey;
    if !authed {
        // Accounted like every other credentialed door (/m3u, /watch,
        // /newznab, /getnzb, /stream, /jsonrpc all do this): the key
        // is 192 bits so brute force is not the worry, but this is the
        // busiest endpoint and a key-spraying host was leaving no
        // trace on it at all. Rate-limiting decisions stay with
        // `note_auth_failure`; the answer below is unchanged.
        // Say WHICH failure this was: a Reddit-grade log excerpt
        // of bare "rejected key for api" lines cannot be
        // diagnosed, and "no key sent" vs "wrong key" is exactly
        // the fork a support answer needs.
        let _ = d.note_auth_failure(
            peer_ip(&req),
            if given.is_none() {
                "api (no key sent)"
            } else {
                "api (wrong key)"
            },
        );
        // Exact SAB phrases - the *arrs substring-match these to
        // tell "wrong key" from "no key" in their Test() dialog.
        //
        // ...except the one refusal no key can answer: a keyless
        // install whose dashboard login is on (AIU-01). There is no key
        // to ask for, so the page must be told to sign in instead - it
        // otherwise opened its "paste the API key" prompt for an
        // install that has none, straight after the owner set the
        // password.
        let keyless = cur_apikey.is_none() && d.nzbkey.lock_ok().is_none();
        let msg = if given.is_none() && keyless && nzbfast_daemon::websession::login_on(d) {
            "Login Required"
        } else if given.is_none() {
            "API Key Required"
        } else {
            "API Key Incorrect"
        };
        // ...and our own marker beside them, because the phrases
        // alone are SABnzbd's. The tray and the .app probe a port
        // WITHOUT a key (sending it would hand the key, and with it
        // mode=server_secret, to whatever bound the port first), so
        // a refusal is all they get to identify us by - and a match
        // means attach-and-never-kill. `nzbfast` is the same field
        // the version body carries, so both wrappers already accept
        // it and neither can mistake a real SABnzbd for us.
        // ...and, when the caller sent a challenge, the proof that
        // we hold the token in runtime.json. This is the reply a
        // wrapper's probe actually gets (it deliberately carries no
        // key), so the proof has to ride the REFUSAL, not the
        // authenticated version body. Nothing here leaks: the
        // answer is a hash, and a caller that cannot read the token
        // file cannot check or forge it.
        let mut refusal = json!({
            "status": false,
            "error": msg,
            "nzbfast": env!("CARGO_PKG_VERSION"),
        });
        if let Some(proof) = launcher_proof(&d.launcher_token, params.get("hs").map(String::as_str))
        {
            refusal["hs_proof"] = json!(proof);
        }
        // 403 like SABnzbd (interface.py sets it on every
        // check_apikey failure). The 200 we used to send made
        // NZB Unity's connection test report SUCCESS on a
        // wrong key - it only fails on a non-2xx or non-JSON
        // answer - and then every real call fell over. The
        // body is unchanged: the *arrs and the wrapper probes
        // read the phrases and the hs proof from it, not the
        // status line.
        // The refusal honours `output=xml` too, and has to: SAB's
        // `check_apikey` goes through the same `report()`, so an XML
        // client that gets XML for every good call and JSON for a bad
        // key throws in exactly the place its error handling runs. The
        // extras above (`nzbfast`, `hs_proof`) ride inside `<result>`
        // beside SAB's two keys; the wrapper probes send no `output`
        // and keep the JSON body they parse.
        let refusal = if params.get("output").map(String::as_str) == Some("xml") {
            xml_resp(sab_xml_body(&mode, &refusal))
        } else {
            json_resp(refusal)
        };
        let _ = req.respond(with_cors(refusal.with_status_code(403), cors));
        return;
    }
    if full
        && mode == "dashboard"
        && params.get("stream").map(String::as_str) == Some("1")
        && req.method() == &nzbfast_http::Method::Get
    {
        let given = given.map(str::to_string);
        let sid = session_id(&req, d);
        let csrf = nzbfast_daemon::websession::csrf_header(&req);
        let same_site = api::config::same_site_only(&req).is_ok();
        // The same two credentials as above, re-read for every event.
        let authorised = move |d: &Daemon| {
            let apikey = d.apikey.lock_ok().clone();
            let nzbkey = d.nzbkey.lock_ok().clone();
            let login = nzbfast_daemon::websession::login_on(d);
            full_key_ok(given.as_deref(), &apikey, &nzbkey, login)
                || (same_site
                    && matches!(
                        d.sessions.check(sid.as_deref(), csrf.as_deref()),
                        nzbfast_daemon::websession::SessionCheck::Ok
                    ))
        };
        super::events::stream_dashboard(req, d, cfg_path.to_path_buf(), params, cors, authorised);
        return;
    }
    // For stream-mode adds: absolute player-handoff links need the
    // host the CLIENT used to reach us.
    let host_hdr = req
        .headers()
        .iter()
        .find(|h| h.field.equiv("Host"))
        .map(|h| h.value.as_str().to_string())
        .unwrap_or_else(|| format!("127.0.0.1:{}", d.port));
    // Which automation is talking to us, for the job's origin.
    let ua_hdr = req
        .headers()
        .iter()
        .find(|h| h.field.equiv("User-Agent"))
        .map(|h| h.value.as_str().to_string())
        .unwrap_or_default();
    // Client-facing scheme+authority for handed-off links (stream/m3u):
    // forwarded headers win over the raw Host so a reverse-proxied
    // HTTPS deployment gets links its players can actually reach.
    let base = public_base(&req, d);
    let ctx = api::ApiCtx {
        cfg_path,
        host_hdr: &host_hdr,
        base: &base,
        ua_hdr: &ua_hdr,
        bootstrap_apikey,
        via_add_only,
    };
    let body = api::dispatch(d, &mut req, &params, &mode, &ctx, &mut api_body)
        .unwrap_or_else(|| json!({"status": false, "error": format!("unimplemented mode {mode}")}));
    // `output=xml`: audit row 7. SAB's `report()` honours it on every
    // mode and answers `text/xml`; we read the parameter nowhere, so an
    // XML client got a JSON body with a JSON content type and threw at
    // parse time. The branch is HERE, at the one `respond` every mode
    // funnels through, so no arm has to know about it and the JSON path
    // is byte-identical for every caller that does not ask - the
    // comparison is `== "xml"`, exactly SAB's, so `output=json` and an
    // absent `output` both take the old line untouched.
    let _ = req.respond(with_cors(
        if params.get("output").map(String::as_str) == Some("xml") {
            xml_resp(sab_xml_body(&mode, &body))
        } else {
            json_resp(body)
        },
        cors,
    ));
}

/// `POST /handoff` behind the pre-credential pool (DT-28).
///
/// The token body is read before any credential, so the read takes a
/// [`PREAUTH_POOL`] slot - but only when it is worth reading at all. A
/// request from off the box, or on a run with no live token, is refused by
/// `route_handoff` without its body being read, and must not occupy a slot
/// while it is.
fn route_handoff_bounded(req: nzbfast_http::Request, d: &Arc<Daemon>) {
    let _preauth_slot =
        if nzbfast_daemon::bootstrap::handoff_worth_reading(req.remote_addr().copied()) {
            match PREAUTH_POOL.try_take(PREAUTH_BODY_READERS) {
                Some(slot) => Some(slot),
                None => {
                    let _ = req.respond(
                        json_resp(json!({"status": false, "error": "busy - try again"}))
                            .with_status_code(503)
                            .with_header(
                                nzbfast_http::Header::from_bytes(&b"Retry-After"[..], &b"1"[..])
                                    .expect("static header"),
                            ),
                    );
                    return;
                }
            }
        } else {
            None
        };
    route_handoff(req, d);
}

/// Has an embedded stop (`super::request_stop`) been asked for since this
/// run's workers took `stop_baseline`?
fn stopping(stop_baseline: u64) -> bool {
    super::STOP_EPOCH.load(std::sync::atomic::Ordering::SeqCst) > stop_baseline
}

/// The embedded-stop check every HTTP worker makes on each REQUEST, not
/// only on its idle tick (18 Nov 2026 sweep B142). Checked only on the
/// tick, a worker fed a request at least every tick - a host polling "is
/// the old engine down yet?" - never saw the stop, so it kept the port and
/// the previous run's daemon alive for as long as the poll went on, and
/// `nzbfast_stop` waited out its whole runtime-shutdown budget for it. The
/// listener closes only when the LAST worker drops its server handle.
/// `None` means the request was answered 503 `Connection: close` and the
/// worker must leave.
fn refuse_if_stopping(
    req: nzbfast_http::Request,
    stop_baseline: u64,
) -> Option<nzbfast_http::Request> {
    if !stopping(stop_baseline) {
        return Some(req);
    }
    let mut resp = nzbfast_http::Response::from_string("stopping").with_status_code(503);
    if let Ok(h) = nzbfast_http::Header::from_bytes(&b"Connection"[..], &b"close"[..]) {
        resp.add_header(h);
    }
    let _ = req.respond(resp);
    None
}

/// One browser icon or the web manifest.
#[cfg(feature = "dashboard")]
fn respond_icon(req: nzbfast_http::Request, body: Vec<u8>, mime: &str) {
    // These carry no validator at all, only a freshness window - so under
    // the dev override a re-exported icon or an edited manifest would sit
    // in the browser cache for a day. Dev mode says no-cache instead;
    // every ordinary run keeps the day: immutable content, but a daemon
    // upgrade can change the artwork, and a day is long enough to keep the
    // tab strip quiet and short enough to pick that up.
    let cache = match devweb::dev_web_dir().is_some() {
        true => "no-cache",
        false => "max-age=86400",
    };
    let mut resp = nzbfast_http::Response::from_data(body);
    for (field, value) in [("Content-Type", mime), ("Cache-Control", cache)] {
        if let Ok(h) = nzbfast_http::Header::from_bytes(field, value) {
            resp.add_header(h);
        }
    }
    let _ = req.respond(resp);
}

pub(super) fn spawn_http_workers(
    server: nzbfast_http::Server,
    daemon: Arc<Daemon>,
    config: PathBuf,
) {
    // A small worker pool over the shared server (its `recv` is
    // thread-safe): slow handlers - sysbench (~30-60 s), server_test (12 s),
    // addurl fetches, large index searches - must not freeze queue/stats
    // polling, or the dashboard appears to hang while they run. Eight, not
    // four: with 4, one dashboard tab's repeating index_stats poll queued
    // behind a long-held index lock wedged every worker within a minute
    // (28 Jul hang). index_stats no longer blocks, but other index reads
    // (wall2, search) still can - the extra headroom keeps / and the queue
    // endpoints answering while they wait.
    let server = std::sync::Arc::new(server);
    for _ in 0..8 {
        let server = server.clone();
        let d = daemon.clone();
        let cfg_path = config.clone();
        tokio::task::spawn_blocking(move || {
            // Snapshot this run's stop baseline at spawn: the epoch is
            // monotonic, so a stop for THIS run stays visible even after
            // an embedded host re-arms and starts the next run while
            // these workers are still winding up.
            let stop_baseline = super::STOP_BASELINE.load(std::sync::atomic::Ordering::SeqCst);
            loop {
                // The socket has been listening since partway through
                // startup (see the bind note beside spool_dir), and
                // the HTTP server has been parsing into its queue
                // since then. This is the first line that ANSWERS anything,
                // so it must stay below first_run_apikey - as must the bind
                // itself.
                let req = match server.recv_timeout(super::HTTP_IDLE_TICK) {
                    Ok(Some(r)) => r,
                    // Timed out: check for an embedded stop (see
                    // `super::request_stop`), then back to waiting.
                    Ok(None) if stopping(stop_baseline) => break,
                    Ok(None) => continue,
                    Err(_) => break,
                };
                // ...and on every request too (B142, `refuse_if_stopping`).
                let Some(req) = refuse_if_stopping(req, stop_baseline) else {
                    break;
                };
                let url = req.url().to_string();
                let (path, query) = url.split_once('?').unwrap_or((url.as_str(), ""));
                // SABnzbd answers `/api/` exactly as it answers `/api`, and
                // clients written against "the SABnzbd API" lean on that:
                // Homepage's sabnzbd widget builds its URL with the slash and
                // got a flat 404 from us (issue #22), which reads as "this
                // API is broken" rather than "this API is picky". The same
                // miss hit /newznab/api/, i.e. an *arr pointing an indexer
                // here. Normalize ONE trailing slash for route matching.
                // "/" must survive the trim - trimmed to "" it would
                // match no arm at all. It is the dashboard shell only
                // when `dashboard` is on (TODO 281 IO3b made that a
                // droppable feature); in the slim build it falls through
                // to the 404 at the foot of this loop, which is still an
                // answer and not a panic. Every sub-path arm below
                // already trims its own remainder, so this only ever
                // reaches the exact-match arms.
                let path = match path.strip_suffix('/') {
                    Some("") | None => path,
                    Some(trimmed) => trimmed,
                };
                // TODO 281 IO3b: the whole browser-facing surface -
                // this shell, the stylesheet, the catalogues, the manuals
                // and the favicons - is `dashboard`-gated. Without it an
                // unknown path falls through to the 404 at the foot of
                // this loop, which is the honest answer for a build that
                // carries no page: there is no hidden door to find.
                // TODO 19 (public request #4): the login form, ahead of
                // the shell so a sign-in page is reachable without one.
                #[cfg(feature = "dashboard")]
                if path == "/login" {
                    route_login(req, &d);
                    continue;
                }
                #[cfg(feature = "dashboard")]
                if path == "/logout" {
                    route_logout(req, &d);
                    continue;
                }
                #[cfg(feature = "dashboard")]
                if path == "/" || path == "/index.html" {
                    // TODO 19: with a login form configured and no live
                    // session, the shell is not served at all. Sending
                    // 1.2 MB of page that will then have every one of
                    // its calls refused is worse than a redirect in
                    // every way - it is slower, it shows the reader a
                    // broken dashboard, and it hands an unauthenticated
                    // visitor the whole UI to read. The WALL takes the
                    // same treatment below.
                    if nzbfast_daemon::websession::login_on(&d)
                        && !d.sessions.is_live(session_id(&req, &d).as_deref())
                    {
                        redirect_to(req, "/login");
                        continue;
                    }
                    // The daemon state the page needs BEFORE its first
                    // paint - locale, indexer switches - is stamped in by
                    // `ShellKey`, which owns every such input and is the
                    // key the built page is cached under, so a
                    // revalidation answers 304 without rebuilding 1.2 MB.
                    // Cache-Control stays no-cache (a stale cached page
                    // keeps polling with old JS).
                    respond_shell(req, &d, Shell::Dashboard);
                    continue;
                }
                // The user's own stylesheet (TODO §140 / issue #31), read
                // from the config folder per request - see `user_css` for
                // why this one asset is not embedded. Unauthenticated like
                // the icons and the page that links it: same origin, same
                // reachability, and the content is the user's own CSS.
                // Missing file = an empty 200, so a browser console stays
                // clean for the 99% who never wrote one.
                #[cfg(feature = "dashboard")]
                if path == "/custom.css" {
                    respond_page(req, user_css(&d.cfg_path), "text/css; charset=utf-8");
                    continue;
                }
                // The SABnzbd settings page an *arr sends the user to
                // when its download-client Test refuses a category.
                //
                // That refusal is entirely the CLIENT's: its message, its
                // error code, and an `infoLink` it builds from OUR host
                // and port - `http://<host>:<port>/config/categories/`,
                // because it believes it is talking to SABnzbd, which
                // really does serve that path. Measured 31 Aug 2026
                // during the *arr certification round: we answered 404,
                // so the one user who is already stuck, on the first
                // button they ever press, was handed a link that goes
                // nowhere. Two clients hit it out of the box - Whisparr
                // v3 ships category `whisparr` and Readarr ships
                // `Readarr`, neither in DEFAULT_CATS.
                //
                // Deliberately ONE route and not a `/config/*` tree: the
                // rest of that surface is a SABnzbd page layout we do not
                // emulate, and a redirect for a path no client ever sends
                // is a door with nothing behind it. The trailing slash
                // the client actually sends is handled by the normalizer
                // above, so both spellings arrive here as
                // `/config/categories`.
                //
                // Unauthenticated, like the shell it points at: nothing
                // follows this link but a human in a browser, it carries
                // no content of its own, and a 403 here would put a
                // refusal in front of somebody whose whole problem is
                // that they cannot find the settings page. 302 rather
                // than 301 - a permanent redirect is cached by the
                // browser forever, and where this lands is a property of
                // the dashboard, not of the protocol.
                //
                // `dashboard`-gated with the rest of the browser-facing
                // surface (TODO 281 IO3b): with no page embedded there is
                // nowhere to send anyone, and the 404 at the foot of this
                // loop is the honest answer for that build.
                #[cfg(feature = "dashboard")]
                if path == "/config/categories" {
                    let _ = req.respond(
                        nzbfast_http::Response::from_string("")
                            .with_status_code(302)
                            .with_header(
                                nzbfast_http::Header::from_bytes(
                                    &b"Location"[..],
                                    // The Categories card's own deep link
                                    // (`data-sk="categories"` in
                                    // web/dashboard.html): #settings/<key>
                                    // selects the group, scrolls the card
                                    // into view and flashes it, which is
                                    // the row the client's message is
                                    // talking about.
                                    &b"/#settings/categories"[..],
                                )
                                .unwrap(),
                            ),
                    );
                    continue;
                }
                // The one-time credential handoff for the browser this
                // daemon opened for itself: the launch URL carries a
                // token, not the API key, so the key never lands in a
                // child process's argv where a local neighbour can read
                // it. See `route_handoff` for why an unauthenticated
                // route is the right shape here, and why every run that
                // armed no handoff simply refuses.
                if path == "/handoff" {
                    route_handoff_bounded(req, &d);
                    continue;
                }
                // §5 i18n catalogues (key→string JSON, embedded like the HTML).
                #[cfg(feature = "dashboard")]
                if let Some(lang) = path
                    .strip_prefix("/i18n/")
                    .and_then(|f| f.strip_suffix(".json"))
                {
                    match i18n_catalog(lang) {
                        // DEV-ONLY: a catalogue read from disk cannot go
                        // through `respond_static`, whose ETag was
                        // computed by build.rs over the EMBEDDED bytes -
                        // it would pin the old strings behind a stale
                        // validator, which is the one failure this
                        // override must not have. `respond_page` hashes
                        // what it is about to send. Reached only for a
                        // tag this match has already recognised.
                        Some(cat) => match devweb::i18n_json(lang) {
                            Some(disk) => respond_page(req, disk, "application/json"),
                            None => respond_static(req, cat, "application/json"),
                        },
                        // English is the source language: it lives inline
                        // in the pages, so its catalogue is the empty
                        // object and is not worth a gzip member.
                        None if lang == "en" => {
                            respond_page(req, "{}".to_string(), "application/json");
                        }
                        None => {
                            let _ = req.respond(
                                nzbfast_http::Response::from_string("{}").with_status_code(404),
                            );
                        }
                    }
                    continue;
                }
                // Browser icons and the web manifest, embedded like the pages.
                // Unauthenticated on purpose: a browser fetches a favicon and a
                // manifest without our session, and they carry nothing private.
                #[cfg(feature = "dashboard")]
                if let Some((body, mime)) = web_icon(path) {
                    respond_icon(req, body.into_owned(), mime);
                    continue;
                }
                if path == "/stream" || path.starts_with("/stream/") {
                    route_stream(req, &d, path, query);
                    continue;
                }
                // The Prometheus scrape. Ahead of the API dispatcher and
                // not an arm of it: it answers text, takes no `mode=`,
                // and is a GET or nothing.
                if path == "/metrics" {
                    route_metrics(req, &d, query);
                    continue;
                }
                if let Some(id) = path.strip_prefix("/preview/probe/") {
                    route_preview_probe(req, &d, id, query);
                    continue;
                }
                if let Some(id) = path.strip_prefix("/preview/media/") {
                    route_preview_media(req, &d, id, query);
                    continue;
                }
                #[cfg(feature = "dashboard")]
                if path == "/manual" || path == "/manual/" || path.starts_with("/manual/") {
                    // The full user manual, embedded like the dashboard so
                    // every install carries its own docs. §5 i18n: /manual/<lang>
                    // serves the translated manual; /manual stays English (each
                    // page carries the EN·FR·DE·IT·ES·NL switcher). A UI locale
                    // without a translated manual yet (Tier 1b: pt/sv/da/nb/…)
                    // falls back to English so the dashboard's 📖 pill - which
                    // links /manual/<active locale> - never 404s.
                    let page = match path.trim_start_matches("/manual").trim_matches('/') {
                        "" => Some(MANUAL_EN),
                        lang => manual_i18n(lang)
                            .or_else(|| UI_LOCALES.contains(&lang).then_some(MANUAL_EN)),
                    };
                    let Some(page) = page else {
                        let _ = req.respond(
                            nzbfast_http::Response::from_string("not found").with_status_code(404),
                        );
                        continue;
                    };
                    // Compressed and hashed at build time (the design
                    // tokens are folded in there too), so this is a
                    // header read and a write.
                    respond_static(req, page, "text/html");
                    continue;
                }
                #[cfg(feature = "indexer")]
                if path == "/wall" || path == "/wall/" {
                    // M13: the poster wall, stamped and cached exactly as
                    // the dashboard above - login gate included (TODO 19).
                    if nzbfast_daemon::websession::login_on(&d)
                        && !d.sessions.is_live(session_id(&req, &d).as_deref())
                    {
                        redirect_to(req, "/login");
                        continue;
                    }
                    respond_shell(req, &d, Shell::Wall);
                    continue;
                }
                #[cfg(feature = "indexer")]
                if let Some(f) = path.strip_prefix("/art/") {
                    // THE SAME LOGIN GATE /wall IS BEHIND, since
                    // read-only sweep finding 11 (21 Sep 2026). This
                    // route matches ABOVE the API-key parse and checked
                    // nothing, so with a key configured and login on,
                    // `GET /art/m_the_matrix_1999.jpg` still answered
                    // the JPEG or a 404 - a title oracle over a private
                    // wall, from an unauthenticated client. The session
                    // cookie is the right door rather than the key: an
                    // `<img>` cannot send `X-Api-Key`, and the wall's
                    // own grid is same-origin so it sends the cookie
                    // already. 404 and not a redirect - an image request
                    // has nowhere to follow one to, and a 404 leaks
                    // less than a 403.
                    if nzbfast_daemon::websession::login_on(&d)
                        && !d.sessions.is_live(session_id(&req, &d).as_deref())
                    {
                        let _ = req.respond(
                            nzbfast_http::Response::from_string("not found").with_status_code(404),
                        );
                        continue;
                    }
                    route_art(req, &d, f);
                    continue;
                }
                // `/m3u` (and `/m3u/`): the empty id, "REACHED AS" in `route_m3u`.
                let m3u_id = path
                    .strip_prefix("/m3u/")
                    .or((path == "/m3u").then_some(""));
                if let Some(id) = m3u_id {
                    route_m3u(req, &d, id, query);
                    continue;
                }
                if path == "/watch" {
                    route_watch(req, &d, query);
                    continue;
                }
                // §141 (issue #33): the CORS preflight for the
                // SAB-compatible API, answered ABOVE the key check on
                // purpose. A browser sends OPTIONS before the
                // extension's real request whenever it carries an
                // X-Api-Key or a JSON body, and it sends it WITHOUT
                // credentials - so a 403 here means Firefox never sends
                // the real request at all and the header on the real
                // response is never reached. 204 with no body: a
                // preflight answer carries permissions, not content.
                if path == "/api" && req.method() == &nzbfast_http::Method::Options {
                    // Through `api_cors`, so a keyless-open install
                    // grants no wildcard preflight either (api-http-2).
                    let hdrs = api_cors(&d, &req, true);
                    let _ = req.respond(with_cors(nzbfast_http::Response::empty(204), hdrs));
                    continue;
                }
                let mut params = parse_query(query);
                // Header key fills a MISSING apikey only, so the precedence
                // is query > header > POST body (the body merge below also
                // never overwrites) - an explicit URL key always wins.
                if let Some(k) = header_apikey(&req) {
                    params.entry("apikey".to_string()).or_insert(k);
                }
                // M12 newznab facade: Sonarr/Radarr point an indexer at us.
                // `/api?t=...` (their convention) or the explicit /newznab/api;
                // the `t` param disambiguates from the SABnzbd facade's `mode`.
                #[cfg(feature = "indexer")]
                let is_newznab =
                    path == "/newznab/api" || (path == "/api" && params.contains_key("t"));
                // Keys are live settings (rotatable from the dashboard) -
                // read the current pair once per request.
                let cur_apikey = d.apikey.lock_ok().clone();
                let cur_nzbkey = d.nzbkey.lock_ok().clone();
                #[cfg(feature = "indexer")]
                let nz_authed = || {
                    let given = params.get("apikey").map(String::as_str);
                    match (&cur_apikey, &cur_nzbkey) {
                        // AIU-01: not open once a login is configured.
                        (None, None) => !nzbfast_daemon::websession::login_on(&d),
                        (a, n) => {
                            a.as_deref()
                                .is_some_and(|k| given.is_some_and(|g| ct_eq(g, k)))
                                || n.as_deref()
                                    .is_some_and(|k| given.is_some_and(|g| ct_eq(g, k)))
                        }
                    }
                };
                #[cfg(feature = "indexer")]
                if is_newznab {
                    if !nz_authed() {
                        let blocked = d.note_auth_failure(peer_ip(&req), "newznab");
                        let _ = req.respond(if blocked {
                        nzbfast_http::Response::from_string("too many bad keys")
                            .with_status_code(429)
                    } else {
                        nzbfast_http::Response::from_string(
                            r#"<?xml version="1.0"?><error code="100" description="Incorrect user credentials"/>"#,
                        )
                        .with_status_code(401)
                    });
                        continue;
                    }
                    let base = public_base(&req, &d);
                    let key = params.get("apikey").cloned().unwrap_or_default();
                    let xml = newznab_xml(&d, &params, &base, &key);
                    let _ = req.respond(
                        nzbfast_http::Response::from_string(xml).with_header(
                            nzbfast_http::Header::from_bytes(
                                &b"Content-Type"[..],
                                &b"application/rss+xml; charset=utf-8"[..],
                            )
                            .unwrap(),
                        ),
                    );
                    continue;
                }
                #[cfg(feature = "indexer")]
                if let Some(rest) = path.strip_prefix("/getnzb/") {
                    route_getnzb(req, &d, rest, &nz_authed);
                    continue;
                }
                // A job's own spooled .nzb back out - the queue/history
                // drawer's "Download .nzb". Works for EVERY origin,
                // including jobs whose watch-folder original is long
                // gone; nzbfast keeps a spool copy for the job's whole
                // life (a cleared/deleted record removes it, hence the
                // 404 arm). FULL key only, unlike /getnzb above: the
                // add-only nzbkey may pull index-built NZBs, but a
                // job's spool says what this user downloads, which is
                // exactly what an add-only credential must not read.
                if let Some(rest) = path.strip_prefix("/jobnzb/") {
                    route_jobnzb(req, &d, rest, &params, &cur_apikey, &cur_nzbkey);
                    continue;
                }
                // M21: NZBGet JSON-RPC facade - remote-control apps built for
                // NZBGet (LunaSea, NZBDonkey, …) work unmodified. Auth is
                // HTTP Basic (any username, password = an API key) OR
                // NZBGet's own URL form `/<user>:<pass>/jsonrpc`, which is
                // the only shape LunaSea ever sends (§18): it builds the
                // credentials into the path and sets no Authorization
                // header, so a daemon without this route answers 404 and
                // the app reports the server as unreachable.
                let jr_path_pw = jsonrpc_path_password(path);
                if path == "/jsonrpc" || path.starts_with("/jsonrpc/") || jr_path_pw.is_some() {
                    handle_jsonrpc(
                        &d,
                        req,
                        cur_apikey.as_deref(),
                        cur_nzbkey.as_deref(),
                        jr_path_pw.as_deref(),
                    );
                    continue;
                }
                if path != "/api" {
                    let _ = req.respond(
                        nzbfast_http::Response::from_string("nzbfast").with_status_code(404),
                    );
                    continue;
                }
                // SABnzbd merges GET and POST parameters; the browser addons
                // (NZBDonkey, NZB Unity) rely on that and send mode/apikey/cat
                // as POST form fields with nothing in the query string - so a
                // key that authenticates against SAB never reached our
                // query-only parse and was rejected ("[auth] rejected key for
                // api"). Read the body ONCE here and merge any form fields in
                // (query wins); the addfile/wall_art arms consume the file
                // part from this same buffer. This does buffer a capped body
                // before auth - SAB parity, loopback-bound by default, and the
                // auth-fail limiter still counts the failure afterwards.
                //
                // EVERY post, whatever it calls itself (review sweep 2, 3 Aug
                // H1). The read used to happen only for three recognized
                // content types, and a handler whose body was not pre-read
                // fell back to reading the socket itself - AFTER dispatch,
                // which is after the authorization decision. So a caller
                // holding key A could send `?mode=server_save&apikey=A` with
                // NO Content-Type at all, stall the body, wait for the owner
                // to rotate A to B, and then complete the destructive write
                // under the revoked key. `Application/JSON` was a second way
                // in: media types are case-insensitive and the classifier
                // was not. Making the read unconditional retires the
                // fallback entirely, so no handler can reach the socket
                // after auth - see the `unwrap_or_default()` in each of
                // them.
                handle_api(req, &d, &cfg_path, params);
            }
        });
    }
}

/// Tests for the pure request-parsing helpers this router leans on.
/// They live in serve/mod.rs; this module is a descendant, so the
/// private items are in scope through the glob import above.
#[cfg(test)]
mod tests {
    use super::*;

    /// B147 (18 Nov 2026 sweep): a thread the OS refuses must give its
    /// cap slot back and hand the request back to be answered - it used to
    /// panic the worker and leak the slot for the life of the process.
    #[test]
    fn a_refused_thread_returns_the_slot_and_the_request() {
        use std::sync::atomic::AtomicBool;
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        COUNT.fetch_add(1, Ordering::AcqRel);
        let ran = Arc::new(AtomicBool::new(false));
        let r2 = ran.clone();
        let back = spawn_capped_with(
            &COUNT,
            "test",
            nzbfast_http::TestRequest::new().into(),
            move |_| r2.store(true, Ordering::SeqCst),
            |_, _job| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "no threads",
                ))
            },
        );
        assert!(back.is_some(), "the request must come back to be answered");
        assert_eq!(COUNT.load(Ordering::Acquire), 0, "the cap slot leaked");
        assert!(!ran.load(Ordering::SeqCst));
        // Control: a spawner that works runs the handler, and the slot is
        // given back when it ends - not before.
        COUNT.fetch_add(1, Ordering::AcqRel);
        let r3 = ran.clone();
        let back = spawn_capped_with(
            &COUNT,
            "test",
            nzbfast_http::TestRequest::new().into(),
            move |_| {
                assert_eq!(COUNT.load(Ordering::Acquire), 1, "held while running");
                r3.store(true, Ordering::SeqCst);
            },
            |b, job| b.spawn(job).map(|h| h.join().expect("handler")),
        );
        assert!(back.is_none());
        assert!(ran.load(Ordering::SeqCst));
        assert_eq!(COUNT.load(Ordering::Acquire), 0);
    }

    /// RFC 9110 section 14.2: a range unit this endpoint does not
    /// understand is IGNORED, never refused with a 416. The `bytes=`
    /// refusals (Safari's `bytes=0-1` probe) are unchanged.
    #[test]
    fn an_unknown_range_unit_is_ignored_not_refused() {
        // Not `bytes`: ignored, so the ordinary 200 path runs.
        assert!(!preview_range_unhonourable("seconds=0-10"));
        assert!(!preview_range_unhonourable("items=0-5"));
        assert!(!preview_range_unhonourable("nonsense"));
        assert!(!preview_range_unhonourable(""));
        // `bytes=0-` is the whole resource and a 200 satisfies it.
        assert!(!preview_range_unhonourable("bytes=0-"));
        assert!(!preview_range_unhonourable("  bytes= 0-  "));
        // Every other `bytes=` spelling is still refused.
        assert!(preview_range_unhonourable("bytes=0-1"));
        assert!(preview_range_unhonourable("bytes=100-200"));
        assert!(preview_range_unhonourable("bytes=-500"));
        // The unit is a token, so the refusal is case-insensitive.
        assert!(preview_range_unhonourable("BYTES=0-1"));
        assert!(!preview_range_unhonourable("Bytes=0-"));
    }

    #[test]
    fn parse_query_decodes_values_and_last_key_wins() {
        let p = parse_query("a=1&b=hello%20world&c=x%2Fy&d=a+b");
        assert_eq!(p["a"], "1");
        assert_eq!(p["b"], "hello world");
        assert_eq!(p["c"], "x/y");
        assert_eq!(p["d"], "a b");
        // A valueless key has no '=' and is dropped, not kept empty.
        let p = parse_query("bare&k=v");
        assert!(!p.contains_key("bare"));
        assert_eq!(p["k"], "v");
        // Repeated keys: the map keeps the last occurrence.
        assert_eq!(parse_query("a=1&a=2")["a"], "2");
        // Empty query: empty map.
        assert!(parse_query("").is_empty());
        // The KEY is not decoded - only the value is.
        let p = parse_query("a%20b=c");
        assert!(p.contains_key("a%20b"));
    }

    #[test]
    fn parse_form_body_is_bounded() {
        // Ordinary fields decode like the query parser, kept in order.
        let f = parse_form_body("a=1&b=x%20y&a=2");
        assert_eq!(
            f,
            vec![
                ("a".to_string(), "1".to_string()),
                ("b".to_string(), "x y".to_string()),
                ("a".to_string(), "2".to_string()),
            ]
        );
        // Pairs without '=', empty keys, oversized keys and oversized
        // values are all skipped rather than kept.
        let big_key = "k".repeat(257);
        let big_val = "v".repeat(4097);
        let body = format!("bare&=v&{big_key}=v&ok=1&k={big_val}");
        assert_eq!(
            parse_form_body(&body),
            vec![("ok".to_string(), "1".to_string())]
        );
        // The field count is capped at 256 whatever the caller sent.
        let flood: String = (0..1000).map(|i| format!("f{i}=v&")).collect();
        assert_eq!(parse_form_body(&flood).len(), 256);
    }

    /// The parameter-separator shapes the mod.rs boundary test does not
    /// cover: a trailing parameter after the boundary, quoted and not.
    #[test]
    fn multipart_boundary_stops_at_the_parameter_separator() {
        assert_eq!(
            multipart_boundary("multipart/form-data; boundary=\"----abc\"; charset=UTF-8"),
            Some("----abc".to_string())
        );
        assert_eq!(
            multipart_boundary("multipart/form-data; boundary=----abc; charset=UTF-8"),
            Some("----abc".to_string())
        );
        assert_eq!(multipart_boundary("text/plain; charset=UTF-8"), None);
    }

    /// Only the modes that legitimately carry bulk get more than the
    /// default; everything else is at the 1 MiB floor.
    #[test]
    fn api_body_caps_by_mode() {
        assert_eq!(api_body_cap("addfile"), API_BODY_MAX);
        assert_eq!(api_body_cap("addfile"), 256 << 20);
        // Same payload as addfile - a whole NZB, bare or multipart - so
        // the same ceiling. On the default it truncated at 1 MiB and
        // then reported a valid NZB as invalid, while addfile took the
        // identical bytes.
        assert_eq!(api_body_cap("nzb_preview"), API_BODY_MAX);
        assert_eq!(api_body_cap("backup_import"), 8 << 20);
        assert_eq!(api_body_cap("wall_art"), 10 << 20);
        assert_eq!(api_body_cap("queue"), API_BODY_DEFAULT);
        assert_eq!(api_body_cap(""), 1 << 20);
    }

    /// Uncredentialed body reads hold at most their share of the worker
    /// pool, and a slot comes back when its holder goes, however it goes
    /// (bug sweep 9 Nov 2026, section C).
    #[test]
    fn preauth_body_readers_are_capped_and_released() {
        static POOL: PreauthPool = PreauthPool(std::sync::atomic::AtomicUsize::new(0));
        let held: Vec<_> = (0..PREAUTH_BODY_READERS)
            .map(|_| POOL.try_take(PREAUTH_BODY_READERS).expect("under the cap"))
            .collect();
        assert!(
            POOL.try_take(PREAUTH_BODY_READERS).is_none(),
            "one past the cap is refused"
        );
        drop(held);
        assert!(
            POOL.try_take(PREAUTH_BODY_READERS).is_some(),
            "drop releases"
        );
    }

    /// The header names and values, spelled out.
    fn cors(allow: &str, origin: Option<&str>, preflight: bool) -> Vec<(String, String)> {
        cors_headers(allow, origin, preflight)
            .iter()
            .map(|h| (h.field.as_str().as_str().to_string(), h.value.to_string()))
            .collect()
    }

    fn value_of(hs: &[(String, String)], name: &str) -> Option<String> {
        hs.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    }

    /// §141 (issue #33). The default is SABnzbd's, and it is the same
    /// answer whether or not the caller named an origin - `curl` gets it
    /// too, which is how the reporter checked SAB in the first place.
    #[test]
    fn cors_default_is_the_wildcard_sabnzbd_sends() {
        for origin in [None, Some("moz-extension://abc")] {
            let h = cors(CORS_DEFAULT, origin, false);
            assert_eq!(
                value_of(&h, "Access-Control-Allow-Origin"),
                Some("*".to_string())
            );
            // One answer for everyone: nothing varies by Origin.
            assert_eq!(value_of(&h, "Vary"), None);
            // Illegal beside `*`, and pointless for a key that travels
            // in the request rather than in a cookie.
            assert_eq!(value_of(&h, "Access-Control-Allow-Credentials"), None);
        }
    }

    /// Empty is off: the state the daemon shipped in before §141, kept
    /// reachable for anyone who wants it.
    #[test]
    fn an_empty_cors_origin_sends_nothing_at_all() {
        assert!(cors("", Some("https://a.example"), false).is_empty());
        assert!(cors("   ", Some("https://a.example"), true).is_empty());
    }

    /// A list answers the caller's own origin, by the CONFIGURED
    /// spelling - never by echoing the request's bytes back into a
    /// response header - and always with `Vary: Origin`.
    #[test]
    fn a_restricted_cors_origin_answers_only_its_own_list() {
        let allow = "https://a.example, https://b.example:8080";
        for o in ["https://a.example", "https://b.example:8080"] {
            let h = cors(allow, Some(o), false);
            assert_eq!(
                value_of(&h, "Access-Control-Allow-Origin"),
                Some(o.to_string())
            );
            assert_eq!(value_of(&h, "Vary"), Some("Origin".to_string()));
        }
        // A stranger, a caller with no Origin at all, and a prefix of a
        // listed origin all get no permission - but the answer still
        // varies by Origin, so a cache cannot hand one to the other.
        for o in [
            Some("https://evil.example"),
            None,
            Some("https://a.example.evil.net"),
            Some("https://a.example:443"),
        ] {
            let h = cors(allow, o, false);
            assert_eq!(value_of(&h, "Access-Control-Allow-Origin"), None, "{o:?}");
            assert_eq!(value_of(&h, "Vary"), Some("Origin".to_string()), "{o:?}");
        }
        // Scheme and host are case-insensitive (RFC 6454); what goes out
        // is still the configured spelling.
        let h = cors(allow, Some("HTTPS://A.EXAMPLE"), false);
        assert_eq!(
            value_of(&h, "Access-Control-Allow-Origin"),
            Some("https://a.example".to_string())
        );
    }

    /// api-http-5 (20 Nov 2026 sweep): an empty cached `thumb_` file (a
    /// full disk mid-write, or a kill between truncate and write, under
    /// the old direct `fs::write`) used to be served forever as a 200
    /// image. It must count as a miss, be regenerated from the poster,
    /// and be replaced on disk by a complete file with no staging file
    /// left behind.
    #[cfg(feature = "indexer")]
    #[test]
    fn an_empty_cached_thumb_is_a_miss_and_is_replaced() {
        let dir = std::env::temp_dir().join(format!(
            "nzbfast-thumb-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|t| t.subsec_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        // A real (tiny) image, so `make_thumb` can decode it; at this
        // width it passes the source bytes through unchanged.
        let mut poster = Vec::new();
        image::DynamicImage::new_rgb8(4, 6)
            .write_to(
                &mut std::io::Cursor::new(&mut poster),
                image::ImageFormat::Png,
            )
            .unwrap();
        std::fs::write(dir.join("p.jpg"), &poster).unwrap();
        std::fs::write(dir.join("thumb_p.jpg"), b"").unwrap();

        let got = cached_thumb(&dir, "thumb_p.jpg", "p.jpg").expect("regenerated");
        assert!(!got.is_empty(), "an empty cached thumb was served");
        assert_eq!(got, poster);
        assert_eq!(std::fs::read(dir.join("thumb_p.jpg")).unwrap(), poster);
        let left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with('.'))
            .collect();
        assert!(left.is_empty(), "staging left behind: {left:?}");
        // A good cached file is served as-is, without touching the poster.
        std::fs::remove_file(dir.join("p.jpg")).unwrap();
        assert_eq!(
            cached_thumb(&dir, "thumb_p.jpg", "p.jpg").as_deref(),
            Some(&poster[..])
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// api-http-2 (20 Nov 2026 sweep): on a keyless install with no
    /// login every caller is fully authorised by sending nothing, so the
    /// default wildcard would let any web page READ the whole API
    /// (`server_secret`, `backup_export`) cross-origin. Withheld there,
    /// on the answer AND the preflight; a keyed install is untouched, and
    /// an explicit origin list is still honoured on a keyless one.
    /// api-http-2 wiring: each of the three terms in `api_keyless_open`
    /// on its own closes the install, so dropping any one of them (the
    /// login term in particular) would hand `*` back to a locked install's
    /// neighbour - or withhold it from a keyed one.
    #[test]
    fn api_keyless_open_needs_no_apikey_no_nzbkey_and_no_login() {
        let dir = std::env::temp_dir().join(format!("nzbfast-apicors-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let d = nzbfast_daemon::testutil::test_daemon(&dir);
        let reset = |d: &Daemon| {
            *d.apikey.lock_ok() = None;
            *d.nzbkey.lock_ok() = None;
            *d.web_username.lock_ok() = None;
            *d.web_password.lock_ok() = None;
        };
        reset(&d);
        assert!(api_keyless_open(&d), "nothing set is open");
        *d.apikey.lock_ok() = Some("k".into());
        assert!(!api_keyless_open(&d), "an API key closes it");
        reset(&d);
        *d.nzbkey.lock_ok() = Some("n".into());
        assert!(!api_keyless_open(&d), "an NZB key closes it");
        reset(&d);
        *d.web_username.lock_ok() = Some("u".into());
        *d.web_password.lock_ok() = Some("p".into());
        assert!(!api_keyless_open(&d), "a dashboard login closes it");
        drop(d);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_keyless_open_install_gets_no_wildcard_cors() {
        for pre in [false, true] {
            let open = cors(
                cors_allow_for(CORS_DEFAULT, true),
                Some("https://evil.example"),
                pre,
            );
            assert_eq!(
                value_of(&open, "Access-Control-Allow-Origin"),
                None,
                "keyless-open, preflight={pre}"
            );
            let keyed = cors(
                cors_allow_for(CORS_DEFAULT, false),
                Some("https://evil.example"),
                pre,
            );
            assert_eq!(
                value_of(&keyed, "Access-Control-Allow-Origin"),
                Some("*".to_string()),
                "keyed, preflight={pre}"
            );
        }
        // Whitespace around the wildcard is still the wildcard.
        assert_eq!(cors_allow_for(" * ", true), "");
        let listed = cors(
            cors_allow_for("moz-extension://abc", true),
            Some("moz-extension://abc"),
            false,
        );
        assert_eq!(
            value_of(&listed, "Access-Control-Allow-Origin"),
            Some("moz-extension://abc".to_string())
        );
    }

    /// The preflight trio rides OPTIONS only. Without an answer here
    /// Firefox never sends the real request, so the header on the real
    /// response would never be reached.
    #[test]
    fn only_the_preflight_carries_methods_and_headers() {
        let plain = cors(CORS_DEFAULT, None, false);
        for h in [
            "Access-Control-Allow-Methods",
            "Access-Control-Allow-Headers",
            "Access-Control-Max-Age",
        ] {
            assert_eq!(value_of(&plain, h), None, "{h} on a plain answer");
        }
        let pre = cors(CORS_DEFAULT, None, true);
        let methods = value_of(&pre, "Access-Control-Allow-Methods").unwrap();
        assert!(
            methods.contains("GET") && methods.contains("POST"),
            "{methods}"
        );
        let allowed = value_of(&pre, "Access-Control-Allow-Headers")
            .unwrap()
            .to_ascii_lowercase();
        for h in ["x-api-key", "authorization", "content-type"] {
            assert!(allowed.contains(h), "{h} missing from {allowed}");
        }
        assert!(value_of(&pre, "Access-Control-Max-Age").is_some());
    }

    #[test]
    fn ct_eq_compares_whole_strings() {
        assert!(ct_eq("secret", "secret"));
        assert!(ct_eq("", ""));
        assert!(!ct_eq("secret", "secreT"));
        assert!(!ct_eq("secret", "secre"));
        assert!(!ct_eq("", "x"));
    }

    /// Q2 (30 Nov 2026 sweep): `/stream`'s sign-in gate. No login is
    /// always open (unchanged installs); a login wants the key or token,
    /// else a live session - and the session lookup is never paid for by
    /// a caller that already brought a key or token.
    #[test]
    fn stream_login_gate_opens_only_on_key_token_or_session() {
        let never = || -> bool { panic!("the session was asked for needlessly") };
        assert!(stream_login_gate_ok(false, false, never));
        assert!(stream_login_gate_ok(false, true, never));
        assert!(stream_login_gate_ok(true, true, never));
        assert!(stream_login_gate_ok(true, false, || true));
        assert!(!stream_login_gate_ok(true, false, || false));
    }

    /// Q2 follow-up: on a login install the empty-id `/m3u` playlist must
    /// not hand a player the bare `/stream` the sign-in gate refuses. It
    /// resolves the active job and carries that job's token, never the
    /// key; with nothing active it hands out nothing. No login is
    /// unchanged.
    #[test]
    fn m3u_target_tokens_the_empty_id_playlist_on_a_login_install() {
        let tok = |job: &str| format!("tok-{job}");
        let b = "http://h:6789";
        // Unchanged: no login, the bare playlist follows whatever is live.
        assert_eq!(
            m3u_target(b, "", false, Some("nzo_1"), tok).as_deref(),
            Some("http://h:6789/stream")
        );
        // A named job is tokened on either kind of install.
        for login in [false, true] {
            assert_eq!(
                m3u_target(b, "nzo_2", login, Some("nzo_1"), tok).as_deref(),
                Some("http://h:6789/stream/nzo_2?t=tok-nzo_2")
            );
        }
        // Login: the active job's tokened URL, not the bare route.
        assert_eq!(
            m3u_target(b, "", true, Some("nzo_1"), tok).as_deref(),
            Some("http://h:6789/stream/nzo_1?t=tok-nzo_1")
        );
        // Login and nothing active: no URL the gate would refuse.
        assert_eq!(m3u_target(b, "", true, None, tok), None);
        assert_eq!(m3u_target(b, "", true, Some(""), tok), None);
    }

    /// No token, no answer - and the nonce is charset- and length-gated
    /// before anything is hashed.
    #[test]
    fn launcher_proof_refuses_without_a_token() {
        assert_eq!(launcher_proof("", Some("abcdefgh")), None);
        assert_eq!(launcher_proof("tok", None), None);
        // Too short, too long, or non-alphanumeric: refused.
        assert_eq!(launcher_proof("tok", Some("abc")), None);
        assert_eq!(launcher_proof("tok", Some(&"a".repeat(129))), None);
        assert_eq!(launcher_proof("tok", Some("abcd-efgh")), None);
        // The answer is sha256(token ":" nonce), hex-encoded.
        let expect = {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(b"tok:abcdefgh");
            hex::encode(h.finalize())
        };
        assert_eq!(launcher_proof("tok", Some("abcdefgh")), Some(expect));
    }

    /// TODO 23 low1: the API key must never reach the browser child's
    /// argv. It used to, as `?apikey=` in the launch URL, which on Linux
    /// put it in a world-readable `/proc/<pid>/cmdline`.
    ///
    /// Asserted against the argv the spawn really uses, on every element
    /// including the program name, because the leak was one `format!`
    /// away from looking correct.
    #[test]
    fn the_browser_argv_never_carries_the_api_key() {
        const KEY: &str = "1f8b0e5c2d4a6b8c0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b";
        let slot = std::sync::Mutex::new(None);
        let (prog, args) = dashboard_argv_in(&slot, 6789, false, Some(KEY));
        assert!(!prog.contains(KEY), "{prog}");
        for a in &args {
            assert!(!a.contains(KEY), "key in argv: {a}");
        }
        // What DID go out is a handoff token, and it redeems for the key.
        let url = args.last().expect("a url");
        let token = url
            .split_once("?handoff=")
            .map(|(_, t)| t.to_string())
            .unwrap_or_else(|| panic!("no handoff token in {url}"));
        assert!(!token.is_empty() && token != KEY);
        assert_eq!(redeem_handoff_in(&slot, &token), Redeem::Key(KEY.into()));
    }

    /// One exchange, and only for the token that was armed. A miss must
    /// not burn the hit: any local process could otherwise disarm the
    /// launch in flight by posting one byte.
    #[test]
    fn a_handoff_is_redeemable_once_and_a_miss_does_not_burn_it() {
        let slot = std::sync::Mutex::new(None);
        assert_eq!(
            redeem_handoff_in(&slot, "anything"),
            Redeem::Refused,
            "nothing armed"
        );
        let token = arm_handoff_in(&slot, "the-key").expect("armed");
        assert_eq!(redeem_handoff_in(&slot, "wrong"), Redeem::Refused);
        assert_eq!(redeem_handoff_in(&slot, ""), Redeem::Refused);
        assert_eq!(
            redeem_handoff_in(&slot, &token),
            Redeem::Key("the-key".into())
        );
    }

    /// The second presentation of the RIGHT token is not "nothing
    /// armed": the slot remembers the token it traded, so a replay is
    /// told apart from a miss. Exactly one of the two presenters was the
    /// browser this daemon spawned, and `route_handoff` rotates the key
    /// on this answer. A wrong token after the trade is still a plain
    /// refusal, and still burns nothing: the mark survives it.
    #[test]
    fn a_second_redeem_with_the_right_token_is_a_replay() {
        let slot = std::sync::Mutex::new(None);
        let token = arm_handoff_in(&slot, "the-key").expect("armed");
        assert_eq!(
            redeem_handoff_in(&slot, &token),
            Redeem::Key("the-key".into())
        );
        assert_eq!(redeem_handoff_in(&slot, "wrong"), Redeem::Refused);
        assert_eq!(redeem_handoff_in(&slot, &token), Redeem::Replay, "replayed");
        // And again: the mark is not consumed by being seen.
        assert_eq!(redeem_handoff_in(&slot, &token), Redeem::Replay);
        // What the slot keeps is a hash, never the key, so a replay is
        // never a second copy of the credential.
        assert!(slot.lock_ok().as_ref().is_some_and(|h| h.holds_no_key()));
    }

    /// A request that authenticates with the full key proves its sender
    /// already has what the token was minted to deliver, so the token
    /// stops being worth a key. The mark stays: a later presentation is
    /// a replay, not a miss. And a slot that was already traded is left
    /// alone, because in the sequence where a reader traded first, that
    /// reader's own authenticated requests must not erase the evidence
    /// the browser's late arrival is judged against.
    #[test]
    fn a_full_key_request_disarms_an_armed_handoff_but_keeps_the_mark() {
        let slot = std::sync::Mutex::new(None);
        disarm_handoff_in(&slot);
        assert!(slot.lock_ok().is_none(), "nothing to disarm");
        let token = arm_handoff_in(&slot, "the-key").expect("armed");
        disarm_handoff_in(&slot);
        assert_eq!(redeem_handoff_in(&slot, &token), Redeem::Replay);
        assert_eq!(redeem_handoff_in(&slot, "wrong"), Redeem::Refused);
        // Traded first, then an authenticated request, then the token
        // again: still a replay.
        let slot = std::sync::Mutex::new(None);
        let token = arm_handoff_in(&slot, "k2").expect("armed");
        assert_eq!(redeem_handoff_in(&slot, &token), Redeem::Key("k2".into()));
        disarm_handoff_in(&slot);
        assert_eq!(redeem_handoff_in(&slot, &token), Redeem::Replay);
    }

    /// F-09: the handoff token only ever exists in the argv of a browser
    /// this daemon spawned on this machine, so a redeemer from anywhere
    /// else is by construction not that browser. On a `--bind 0.0.0.0`
    /// install the door is otherwise network-reachable.
    ///
    /// The refusal comes BEFORE the redeem, so the remote attempt must
    /// not burn the token: the local browser arriving second still gets
    /// its key. The loopback presenters here are real sockets this
    /// process opened to itself, so the account lookup runs for real and
    /// finds our own uid (or, on a platform with no arm, nothing).
    #[test]
    fn a_handoff_is_redeemable_only_from_this_machine() {
        let slot = std::sync::Mutex::new(None);
        let token = arm_handoff_in(&slot, "the-key").expect("armed");
        let lan: std::net::SocketAddr = "192.168.1.44:41000".parse().unwrap();
        let wan: std::net::SocketAddr = "203.0.113.7:41000".parse().unwrap();
        assert_eq!(
            redeem_handoff_from(&slot, Some(lan), 6789, &token),
            Redeem::Refused
        );
        assert_eq!(
            redeem_handoff_from(&slot, Some(wan), 6789, &token),
            Redeem::Refused
        );
        // No address at all is not evidence of locality either.
        assert_eq!(
            redeem_handoff_from(&slot, None, 6789, &token),
            Redeem::Refused
        );
        // None of that burned it, and the loopback caller still trades.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let _c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (_s, lo) = l.accept().unwrap();
        assert_eq!(
            redeem_handoff_from(&slot, Some(lo), port, &token),
            Redeem::Key("the-key".into())
        );
        // A remote presenter of a spent token is refused, not told it
        // was spent: the replay answer is for this machine only too.
        assert_eq!(
            redeem_handoff_from(&slot, Some(lan), 6789, &token),
            Redeem::Refused
        );
        // IPv6 loopback is this machine too, and one use is still one use.
        let slot = std::sync::Mutex::new(None);
        let token = arm_handoff_in(&slot, "k6").expect("armed");
        let l6 = std::net::TcpListener::bind("[::1]:0").unwrap();
        let port6 = l6.local_addr().unwrap().port();
        let _c6 = std::net::TcpStream::connect(("::1", port6)).unwrap();
        let (_s6, lo6) = l6.accept().unwrap();
        assert_eq!(
            redeem_handoff_from(&slot, Some(lo6), port6, &token),
            Redeem::Key("k6".into())
        );
        assert_eq!(
            redeem_handoff_from(&slot, Some(lo6), port6, &token),
            Redeem::Replay
        );
    }

    /// The residual the replay mark could not reach: an argv reader in
    /// ANOTHER local account that trades first on a launch where the
    /// browser never arrives. Loopback is every local account's, so the
    /// kernel is asked who owns the presenting socket, and a socket of
    /// another account is refused outright - before the key is taken,
    /// so the browser still trades after it, and without the slot
    /// forgetting anything, so the late browser is a `Key` and not a
    /// `Replay`. A foreign presenter of an already-spent token is still
    /// `Foreign`, not `Replay`: it never held the key, so there is
    /// nothing to rotate. And the lookup is never made for a wrong
    /// token, so a spray cannot make the daemon walk the table.
    #[test]
    fn a_presenter_from_another_local_account_is_refused_without_burning_the_token() {
        use super::super::peeracct::PeerAccount;
        let asked = std::cell::Cell::new(0);
        let other = || {
            asked.set(asked.get() + 1);
            PeerAccount::Other("uid 1001".into())
        };
        let slot = std::sync::Mutex::new(None);
        let token = arm_handoff_in(&slot, "the-key").expect("armed");
        assert_eq!(
            redeem_handoff_as(&slot, "wrong", other),
            Redeem::Refused,
            "a miss is refused before anyone is asked"
        );
        assert_eq!(asked.get(), 0);
        assert_eq!(
            redeem_handoff_as(&slot, &token, other),
            Redeem::Foreign("uid 1001".into())
        );
        assert_eq!(asked.get(), 1);
        assert!(
            slot.lock_ok().as_ref().is_some_and(|h| !h.holds_no_key()),
            "the foreign presenter burned nothing"
        );
        // The browser, arriving after the reader: a Key, not a Replay.
        assert_eq!(
            redeem_handoff_as(&slot, &token, || PeerAccount::Ours),
            Redeem::Key("the-key".into())
        );
        // The reader again, now that it is spent: still Foreign, and the
        // replay answer (which rotates the key) is not given to it.
        assert_eq!(
            redeem_handoff_as(&slot, &token, other),
            Redeem::Foreign("uid 1001".into())
        );
        // Our own account presenting twice is the replay it always was.
        assert_eq!(
            redeem_handoff_as(&slot, &token, || PeerAccount::Ours),
            Redeem::Replay
        );
        // A box where the owner cannot be read keeps the old rule: the
        // token trades, once.
        let slot = std::sync::Mutex::new(None);
        let token = arm_handoff_in(&slot, "k2").expect("armed");
        assert_eq!(
            redeem_handoff_as(&slot, &token, || PeerAccount::Unknown),
            Redeem::Key("k2".into())
        );
        assert_eq!(
            redeem_handoff_as(&slot, &token, || PeerAccount::Unknown),
            Redeem::Replay
        );
    }

    /// No key to hand over (every run after the first) means no token
    /// and a plain URL - not an empty `?handoff=`, which would send the
    /// page off to trade a token that was never minted.
    #[test]
    fn a_keyless_launch_opens_a_plain_url() {
        let slot = std::sync::Mutex::new(None);
        let (_, args) = dashboard_argv_in(&slot, 6789, true, None);
        let url = args.last().expect("a url");
        assert_eq!(url, "https://localhost:6789/");
        assert!(slot.lock_ok().is_none(), "nothing armed");
    }

    /// DT-28: `/handoff` is worth reading only from loopback and only while
    /// a token is live; everything else is refused before its body is read,
    /// so an off-box peer cannot hold a worker on a request that was always
    /// going to be refused.
    #[test]
    fn a_handoff_body_is_read_only_when_it_could_redeem() {
        let lo: std::net::SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let lo6: std::net::SocketAddr = "[::ffff:127.0.0.1]:50000".parse().unwrap();
        let lan: std::net::SocketAddr = "192.168.1.20:50000".parse().unwrap();
        let slot = std::sync::Mutex::new(None);
        // Nothing armed: no peer is worth a read.
        assert!(!handoff_worth_reading_in(&slot, Some(lo)));
        let token = arm_handoff_in(&slot, "k").expect("armed");
        assert!(handoff_worth_reading_in(&slot, Some(lo)));
        assert!(handoff_worth_reading_in(&slot, Some(lo6)));
        assert!(!handoff_worth_reading_in(&slot, Some(lan)), "off the box");
        assert!(!handoff_worth_reading_in(&slot, None), "no peer address");
        // A spent token is still read: its second presentation is the
        // Replay that rotates the key.
        assert_eq!(
            redeem_handoff_as(&slot, &token, || super::super::peeracct::PeerAccount::Ours),
            Redeem::Key("k".into())
        );
        assert!(handoff_worth_reading_in(&slot, Some(lo)));
    }

    /// AIU-01: the keyless arm of every credentialed door is open only
    /// while no dashboard login is configured.
    #[test]
    fn a_keyless_door_is_closed_once_a_login_is_configured() {
        // Open with no login; closed with one.
        assert!(full_key_ok(None, &None, &None, false));
        assert!(!full_key_ok(None, &None, &None, true));
        assert!(!full_key_ok(Some("anything"), &None, &None, true));
        // A configured key is unaffected by the login either way.
        let k = Some("fullkey".to_string());
        assert!(full_key_ok(Some("fullkey"), &k, &None, true));
        assert!(!full_key_ok(None, &k, &None, false));
    }

    /// AIU-01 end to end over a real socket: a keyless install that has a
    /// dashboard login answers `/api`, `/jsonrpc`, `/jobnzb` and `/m3u`
    /// with a refusal to a caller with no session, where the same daemon
    /// with the login removed stays open (the control arm).
    #[test]
    fn a_keyless_install_with_a_login_refuses_the_api_doors() {
        use std::io::{Read, Write};
        let dir = std::env::temp_dir().join(format!("nzbfast-aiu01-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let d = nzbfast_daemon::testutil::test_daemon(&dir);
        *d.apikey.lock_ok() = None;
        *d.nzbkey.lock_ok() = None;
        let server = nzbfast_http::Server::http("127.0.0.1:0").expect("bind");
        let port = server.server_addr().to_ip().expect("ip").port();
        // The workers loop until the process-wide stop epoch moves, which a
        // test must not touch, so the runtime is shut down WITHOUT waiting
        // for them - on the way out of a failed assertion too, where an
        // ordinary drop would park the test forever on the blocking pool.
        struct Rt(Option<tokio::runtime::Runtime>);
        impl Drop for Rt {
            fn drop(&mut self) {
                if let Some(rt) = self.0.take() {
                    rt.shutdown_background();
                }
            }
        }
        let rt = Rt(Some(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .expect("runtime"),
        ));
        {
            let _g = rt.0.as_ref().expect("runtime").enter();
            spawn_http_workers(server, d.clone(), dir.join("nzbfast.toml"));
        }
        let fetch = |line: &str, body: Option<&str>| -> (u16, String) {
            let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
            s.set_read_timeout(Some(std::time::Duration::from_secs(30)))
                .expect("timeout");
            let mut r = format!("{line} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n");
            match body {
                Some(b) => r.push_str(&format!(
                    "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}",
                    b.len()
                )),
                None => r.push_str("\r\n"),
            }
            s.write_all(r.as_bytes()).expect("write");
            let mut out = Vec::new();
            let _ = s.read_to_end(&mut out);
            let text = String::from_utf8_lossy(&out).into_owned();
            let head = text.lines().next().unwrap_or("").to_string();
            let code = head
                .split(' ')
                .nth(1)
                .and_then(|c| c.parse().ok())
                .unwrap_or(0);
            (code, text)
        };
        let status = |line: &str, body: Option<&str>| -> u16 {
            let (code, text) = fetch(line, body);
            // `/api` refuses SABnzbd-shaped: "API Key Required" under a
            // 403 (or a 200 for some clients). Every refusal reads as 401.
            if code == 403
                || (code == 200
                    && (text.contains("API Key Required") || text.contains("Login Required")))
            {
                return 401;
            }
            code
        };
        let rpc = r#"{"method":"status","params":[]}"#;
        // Control: no login, the keyless install is open.
        assert_eq!(status("GET /api?mode=queue&output=json", None), 200);
        assert_eq!(status("POST /jsonrpc", Some(rpc)), 200);
        // The empty-id playlist is ROUTED under both spellings (the
        // router trims one trailing slash first, which once sent both to
        // the 404 at the foot of the loop): open here, refused below.
        assert_eq!(status("GET /m3u/", None), 200);
        assert_eq!(status("GET /m3u", None), 200);
        // Configure the login, as the settings setter stores it.
        *d.web_username.lock_ok() = Some("owner".into());
        *d.web_password.lock_ok() =
            Some(nzbfast_daemon::websession::hash_password("correct horse").expect("hash"));
        assert!(nzbfast_daemon::websession::login_on(&d));
        assert_eq!(status("GET /api?mode=queue&output=json", None), 401);
        assert_eq!(status("GET /api?mode=get_config&output=json", None), 401);
        assert_eq!(status("POST /jsonrpc", Some(rpc)), 401);
        assert_eq!(status("GET /jobnzb/SABnzbd_nzo_1", None), 401);
        assert_eq!(status("GET /m3u/SABnzbd_nzo_1", None), 401);
        assert_eq!(status("GET /m3u/", None), 401);
        assert_eq!(status("GET /m3u", None), 401);
        // ...and `/api` says WHICH door: there is no key to ask for, so
        // the page is told to sign in rather than to paste a key (the
        // dashboard opened its key prompt on a keyless install, the
        // moment the owner saved the password).
        let (_, text) = fetch("GET /api?mode=get_config&output=json", None);
        assert!(text.contains("Login Required"), "{text}");
        assert!(!text.contains("API Key Required"), "{text}");
        drop(rt);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
