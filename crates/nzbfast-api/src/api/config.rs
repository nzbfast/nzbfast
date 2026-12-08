use super::super::*;
use super::ApiCtx;

fn m_backup_export(
    _d: &Arc<Daemon>,
    _req: &mut nzbfast_http::Request,
    _params: &std::collections::HashMap<String, String>,
    ctx: &ApiCtx<'_>,
    _api_body: &mut Option<Vec<u8>>,
) -> Option<Value> {
    Some({
        // AIU-04: the config member must be the config, or the export
        // must say it is not. A SABnzbd `.ini` (a supported runtime
        // config) or a JSON file that no longer parses used to come back
        // as `{}` under a 200 - a backup with no servers in it, and one
        // that a later import writes OVER the destination's servers. A
        // config file that does not exist at all is still `{}`: that is
        // what the source install had.
        if is_ini_path(ctx.cfg_path) {
            return Some(json!({
                "status": false,
                "error": format!(
                    "{} is a SABnzbd ini, which a settings backup cannot carry - \
                     copy that file alongside the backup, or point --config at a \
                     JSON config",
                    ctx.cfg_path.display()
                ),
            }));
        }
        let config = match std::fs::read(ctx.cfg_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => json!({}),
            Err(e) => {
                return Some(json!({
                    "status": false,
                    "error": format!("could not read {}: {e}", ctx.cfg_path.display()),
                }));
            }
            Ok(b) => match serde_json::from_slice::<Value>(&b) {
                Ok(v) => v,
                Err(e) => {
                    return Some(json!({
                        "status": false,
                        "error": format!(
                            "{} is not valid JSON ({e}) - nothing was exported",
                            ctx.cfg_path.display()
                        ),
                    }));
                }
            },
        };
        // The two sibling members get the same three-way split as the
        // config above (bug sweep 18 Nov 2026, F11). They used to share
        // one `.ok()` reader, so a settings.json that no longer parsed
        // exported as `{}` and a restore wrote that `{}` over a healthy
        // destination's settings; an apikey file that could not be READ
        // exported as `null`, which import reads as "the source was
        // keyless" and answers by deleting the destination's key. Only a
        // file that does not exist is a fact about the source install -
        // a read error or unparsable contents make the backup
        // incomplete, and an incomplete backup is refused here rather
        // than handed out to become a destructive restore later.
        let settings_path = ctx.cfg_path.with_file_name("settings.json");
        let settings = match std::fs::read(&settings_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => json!({}),
            Err(e) => {
                return Some(json!({
                    "status": false,
                    "error": format!(
                        "could not read {}: {e} - nothing was exported",
                        settings_path.display()
                    ),
                }));
            }
            // Not an object is the same refusal: settings.json is a map,
            // and import skips a non-object member, so exporting one
            // would be a backup that silently restores nothing.
            Ok(b) => match serde_json::from_slice::<Value>(&b) {
                Ok(v) if v.is_object() => v,
                Ok(_) => {
                    return Some(json!({
                        "status": false,
                        "error": format!(
                            "{} is not a JSON object - nothing was exported",
                            settings_path.display()
                        ),
                    }));
                }
                Err(e) => {
                    return Some(json!({
                        "status": false,
                        "error": format!(
                            "{} is not valid JSON ({e}) - nothing was exported",
                            settings_path.display()
                        ),
                    }));
                }
            },
        };
        let keyfile = ctx.cfg_path.with_file_name("apikey");
        let apikey_file = match std::fs::read_to_string(&keyfile) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                return Some(json!({
                    "status": false,
                    "error": format!(
                        "could not read {}: {e} - nothing was exported",
                        keyfile.display()
                    ),
                }));
            }
            Ok(s) => Some(s.trim().to_string()).filter(|s| !s.is_empty()),
        };
        info!(target: "config", "settings backup exported to an authenticated caller");
        json!({
            "status": true,
            "backup": {
                "nzbfast_backup": 1,
                "version": env!("CARGO_PKG_VERSION"),
                "config": config,
                "settings": settings,
                "apikey_file": apikey_file,
            }
        })
    })
}

/// A `.ini` config is SABnzbd's format - the same predicate
/// `Config::load` picks its parser by.
fn is_ini_path(p: &std::path::Path) -> bool {
    p.extension().is_some_and(|e| e.eq_ignore_ascii_case("ini"))
}

fn m_backup_import(
    _d: &Arc<Daemon>,
    req: &mut nzbfast_http::Request,
    _params: &std::collections::HashMap<String, String>,
    ctx: &ApiCtx<'_>,
    api_body: &mut Option<Vec<u8>>,
) -> Option<Value> {
    Some({
        if req.method() != &nzbfast_http::Method::Post {
            json!({"status": false, "error": "POST required"})
        } else if let Err(e) = same_site_only(req) {
            // The bundle carries `apikey_file`, so this writes the same
            // credential `mode=config&name=apikey` does and needs the
            // same gate: on a keyless install a cross-site
            // `enctype="text/plain"` form can POST a body that parses as
            // a backup and install an attacker's key (bug sweep 9 Nov
            // 2026). Callers with no `Sec-Fetch-*`/`Origin` are not
            // browsers and keep working.
            json!({"status": false, "error": e})
        } else {
            let raw = api_body.take().unwrap_or_default();
            let parsed = serde_json::from_slice::<Value>(&raw).ok();
            let bundle = parsed.as_ref().and_then(|v| {
                if v.get("nzbfast_backup").is_some() {
                    Some(v)
                } else {
                    v.get("backup")
                        .filter(|b| b.get("nzbfast_backup").is_some())
                }
            });
            match bundle {
                None => json!({
                    "status": false,
                    "error": "not an nzbfast backup file",
                }),
                // AIU-04: a `.ini` config is SABnzbd's, read by nzbfast
                // and never written (`setup::write_servers` refuses the
                // same thing). Writing the bundle's JSON over it broke
                // the next start (`Config::load` picks the ini parser
                // from the extension and finds no servers) and the
                // user's SABnzbd install with it. Refused before
                // anything is written, so the answer stays all-old.
                Some(b)
                    if is_ini_path(ctx.cfg_path)
                        && b.get("config").is_some_and(Value::is_object) =>
                {
                    json!({
                        "status": false,
                        "error": format!(
                            "{} is a SABnzbd ini, which nzbfast reads but cannot \
                             write - nothing was imported; point --config at a JSON \
                             config to restore this backup",
                            ctx.cfg_path.display()
                        ),
                    })
                }
                Some(b) => {
                    // The same lock every server edit holds across its
                    // read and write (AIU-04): an import racing a server
                    // save must not have its config member renamed over
                    // by an array that save read before it.
                    let _cfg = crate::setup::config_write_lock();
                    // Per-file atomicity is not bundle atomicity (review
                    // C18): a later member's refusal must not leave a
                    // hybrid of old and imported startup state. Hold the
                    // current bytes of all three members BEFORE the
                    // first write; on any refusal every member is put
                    // back, so the answer is all-old or all-imported. A
                    // member that does not exist is held as None and
                    // restored by removal.
                    let settings_path = ctx.cfg_path.with_file_name("settings.json");
                    let keyfile = ctx.cfg_path.with_file_name("apikey");
                    let mut held: Vec<(std::path::PathBuf, Option<Vec<u8>>)> = Vec::new();
                    for p in [
                        ctx.cfg_path.to_path_buf(),
                        settings_path.clone(),
                        keyfile.clone(),
                    ] {
                        match std::fs::read(&p) {
                            Ok(bytes) => held.push((p, Some(bytes))),
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                held.push((p, None))
                            }
                            // A member this handler cannot even READ is
                            // one it could not put back, so refuse the
                            // whole import before anything is written.
                            Err(e) => {
                                return Some(json!({
                                    "status": false,
                                    "error": format!(
                                        "could not read the current {} to hold for \
                                         rollback: {e} - nothing was imported",
                                        p.display()
                                    ),
                                }));
                            }
                        }
                    }
                    let mut failed: Vec<String> = Vec::new();
                    let mut write_store = |path: &std::path::Path, v: &Value| {
                        let text = serde_json::to_string_pretty(v).unwrap_or_default();
                        if crate::persist::write_atomic(path, text.as_bytes()).is_err() {
                            failed.push(path.display().to_string());
                        }
                    };
                    if let Some(cfg) = b.get("config").filter(|v| v.is_object()) {
                        write_store(ctx.cfg_path, cfg);
                    }
                    if let Some(s) = b.get("settings").filter(|v| v.is_object()) {
                        write_store(&settings_path, s);
                    }
                    // An explicit null is a fact, not a gap: the export
                    // writes `apikey_file: null` when the source install
                    // is keyless, so restoring it onto a KEYED
                    // destination has to remove that key. Leaving the
                    // sibling file behind meant the old key came back at
                    // the next restart (startup reads the keyfile), which
                    // is not "this install now matches the backup".
                    // A backup with no `apikey_file` member at all is
                    // from before the field existed and says nothing -
                    // that one is left alone.
                    match b.get("apikey_file") {
                        Some(Value::String(k)) if !k.trim().is_empty() => {
                            if crate::persist::write_atomic(&keyfile, k.trim().as_bytes()).is_err()
                            {
                                failed.push("apikey".into());
                            }
                        }
                        Some(_) => {
                            if let Err(e) = std::fs::remove_file(&keyfile)
                                && e.kind() != std::io::ErrorKind::NotFound
                            {
                                failed.push("apikey".into());
                            }
                        }
                        None => {}
                    }
                    if failed.is_empty() {
                        info!(target: "config", "settings backup restored - restart to apply");
                        json!({"status": true, "restart_required": true})
                    } else {
                        // Put every member back the way it was held -
                        // rewriting an unwritten member with its own
                        // bytes is a no-op, so no per-member bookkeeping
                        // is owed. Best-effort: a rollback that also
                        // fails is named beside the original refusal
                        // rather than hidden under it.
                        let mut stuck: Vec<String> = Vec::new();
                        for (p, bytes) in &held {
                            let ok = match bytes {
                                Some(b) => crate::persist::write_atomic(p, b).is_ok(),
                                None => match std::fs::remove_file(p) {
                                    Ok(()) => true,
                                    Err(e) => e.kind() == std::io::ErrorKind::NotFound,
                                },
                            };
                            if !ok {
                                stuck.push(p.display().to_string());
                            }
                        }
                        json!({
                            "status": false,
                            "error": if stuck.is_empty() {
                                format!(
                                    "could not write: {} - the previous settings were \
                                     put back and nothing was imported",
                                    failed.join(", ")
                                )
                            } else {
                                format!(
                                    "could not write: {} - and could not restore: {}. \
                                     Check those files before restarting",
                                    failed.join(", "),
                                    stuck.join(", ")
                                )
                            },
                        })
                    }
                }
            }
        }
    })
}

fn m_apikey_show(
    d: &Arc<Daemon>,
    _req: &mut nzbfast_http::Request,
    _params: &std::collections::HashMap<String, String>,
    _ctx: &ApiCtx<'_>,
    _api_body: &mut Option<Vec<u8>>,
) -> Option<Value> {
    Some({
        let k = d.apikey.lock_ok().clone();
        info!(target: "config", "apikey revealed to an authenticated caller");
        json!({
            "status": true,
            // Null, not "", so the UI can tell "no key set on
            // this install" from "a key that is empty".
            "apikey": k,
            "nzbkey": d.nzbkey.lock_ok().clone(),
        })
    })
}

// Lives here rather than beside `cat_list` in daemon.rs because both
// callers are in this file - which is reason enough on its own. It also
// had nowhere to go at the time: daemon.rs was on TODO 106's burn-down
// list with no room left. That half expired: the 31 Aug 2026
// recalibration and then the 1 Sep 2026 split left it 1,252 clear,
// measured that day. So a later lane moving this back beside
// `cat_list` is arguing about co-location, not about the gate.
/// Every category a client may be configured against: the filing
/// list plus each user category's slug (TODO 46).
///
/// The two lists were disjoint until now, which is what made "Your
/// categories" and "Categories" read as the same feature twice while
/// only one of them reached Sonarr: a user category classified the
/// wall and the index, and then an *arr configured against it met
/// "Category does not exist". The slug is what is offered, not the
/// display name, because the slug is the category's stable identity
/// (renaming the display name deliberately keeps it) and is by
/// construction a single legal path component.
///
/// Deliberately NOT folded into [`Daemon::cat_list`]: that is the
/// `categories` setting's round-trip value, and `register_cat` writes
/// it back to settings.json. A slug leaking in there would become a
/// filing category of its own and outlive the user category it came
/// from, which is a silent edit of a setting nobody touched.
pub fn client_cats(d: &Daemon) -> std::collections::BTreeSet<String> {
    // Cloned and dropped before the second lock: these two are only
    // ever taken together here, and a held pair is a lock-order edge
    // that every future caller would have to know about.
    let mut set = d.cats.lock_ok().clone();
    for c in d.custom_categories.read_ok().iter() {
        if !c.slug.is_empty() {
            set.insert(c.slug.clone());
        }
    }
    set
}

fn m_get_config(
    d: &Arc<Daemon>,
    _req: &mut nzbfast_http::Request,
    _params: &std::collections::HashMap<String, String>,
    ctx: &ApiCtx<'_>,
    _api_body: &mut Option<Vec<u8>>,
) -> Option<Value> {
    Some({
        // §129 2b: real values, not the static placeholders this used
        // to answer with. pp stays "" - repair+unpack are integral to
        // the one-pass download, so there is no per-category pp level
        // to report (decision 5's documented mapping).
        let cats: Vec<Value> = {
            let meta = d.cat_meta.lock_ok();
            // client_cats, not `cats`: a user category (TODO 24D) is a
            // category an *arr may be configured against too.
            client_cats(d)
                .iter()
                .enumerate()
                .map(|(i, c)| {
                    let m = meta.get(c).cloned().unwrap_or_default();
                    json!({
                        "name": c,
                        // SAB's `ConfigCat.get_dict` writes seven keys on
                        // every category and we wrote five: `order` and
                        // `newzbin` were absent outright, which is GH #69's
                        // absent-key half in the payload the *arrs and
                        // every remote app read to fill a dropdown.
                        // Identical in 4.5.0, 5.1.2 and develop (read
                        // 30 Aug 2026). `order` is the position in the list
                        // we just handed over, which is what SAB's is;
                        // `newzbin` is a dead Newzbin-era tag list SAB still
                        // serializes as a string, so the honest value is
                        // empty rather than absent.
                        "order": i,
                        "newzbin": "",
                        "dir": if !m.dir.is_empty() {
                            m.dir
                        } else if c == "*" {
                            String::new()
                        } else {
                            c.clone()
                        },
                        "priority": m.priority.unwrap_or(-100),
                        "pp": "",
                        "script": if m.script.is_empty() { "None".to_string() } else { m.script },
                    })
                })
                .collect()
        };
        // Usenet servers with SECRETS MASKED: the UI only ever
        // learns whether a password exists, never its value.
        let servers: Vec<Value> = nzbkit::config::Config::load(ctx.cfg_path)
            .map(|c| {
                c.servers
                    .iter()
                    .map(|s| {
                        // What the unset idle-release fields
                        // resolve to right now, so the UI can
                        // show the effective policy without
                        // duplicating the rule.
                        let rel = s.idle_release_policy();
                        // One reading of this server's block, computed
                        // once for the three fields below.
                        let standing = d.block_standing(s);
                        // TODO 313 item 8: what the standing warm
                        // reserve is ACTUALLY holding on this account,
                        // which is a request bounded by the gap under
                        // the account's cap and not the configured
                        // number. Published beside the configured one
                        // for the same reason `idle_release_effective`
                        // is published beside the raw fields above: a
                        // setting quietly different from what somebody
                        // typed is how they lose an evening
                        // (`nzbfast-redeploy-resets-server-enables`).
                        //
                        // `None` until the reserve's first tick, or on
                        // an install that has never had a pool, and the
                        // echo says so rather than reporting a zero that
                        // reads like "your reserve is not working".
                        let res = d
                            .hub
                            .warm_reserve
                            .get()
                            .and_then(|r| r.status_for(s));
                        json!({
                            "host": s.host,
                            "port": s.port,
                            "tls": s.tls,
                            // The computed backbone key (oracle alias map),
                            // so the Servers card can warn when two
                            // configured servers are the same network under
                            // different brands. Derived from the host, no
                            // secret in it.
                            "backbone": nzbkit::oracle::backbone_of(&s.host),
                            "username": s.username.clone().unwrap_or_default(),
                            "has_password": s.password.is_some(),
                            "connections": s.connections,
                            // Echoed because the editor round-trips the
                            // whole form: unechoed, the box loaded
                            // unticked on a pinned server and the next
                            // Save silently dropped the pin. Found while
                            // adding block_account beside it, which
                            // would have inherited the same hole.
                            "pin_connections": s.pin_connections,
                            "level": s.level,
                            "group": s.group.clone().unwrap_or_default(),
                            "retention_days": s.retention_days,
                            "block_bytes": s.block_bytes.unwrap_or(0),
                            "block_account": s.block_account,
                            "block_used": standing.spent,
                            // What is LEFT, and which band that puts the
                            // account in - both from our own accounting,
                            // and both the DAEMON's answer, so the page
                            // never re-derives the 85% threshold beside
                            // it. Zero and "ok" on a server with no
                            // block, which is what `block_bytes: 0`
                            // means (an unlimited plan has nothing to
                            // run out of) and is why the UI gates the
                            // whole readout on `block_bytes > 0`.
                            "block_left": standing.left,
                            "block_band": standing.band_word(),
                            "enabled": s.enabled,
                            "warm_pool": s.warm_pool,
                            "idle_release_secs": s.idle_release_secs,
                            "idle_keep": s.idle_keep,
                            "max_source_ips": s.max_source_ips,
                            // M32 route controls. The SOCKS spec is one
                            // stored string that may end in a proxy
                            // password, so it is echoed in the three
                            // parts the editor shows, and the password is
                            // masked like every other secret here.
                            "bind_ip": s.bind_ip.clone().unwrap_or_default(),
                            // §291. Always echoed as one of the three
                            // names, never absent: the editor round-trips
                            // the whole form, and a blank <select> would
                            // save "auto" over whatever was stored. It
                            // also shows a hand-edited typo for what it
                            // is, since the loader reads an unknown value
                            // as auto and this reports what took effect.
                            "address_family": s.address_family.as_str(),
                            // §291. Blank when unset, which is what the
                            // editor's empty box means and what the save
                            // path reads as "check the dialled host".
                            "tls_hostname": s.tls_hostname.clone().unwrap_or_default(),
                            "socks5": super::super::servers::socks5_addr(s.socks5.as_deref()),
                            "socks5_user": super::super::servers::socks5_creds(s.socks5.as_deref()).0,
                            "has_socks5_pass":
                                !super::super::servers::socks5_creds(s.socks5.as_deref()).1.is_empty(),
                            // TODO 358 item 14: the HTTP CONNECT proxy,
                            // same one-string shape and the same three-way
                            // echo with the password masked.
                            "http_proxy": super::super::servers::socks5_addr(s.http_proxy.as_deref()),
                            "http_proxy_user":
                                super::super::servers::socks5_creds(s.http_proxy.as_deref()).0,
                            "has_http_proxy_pass":
                                !super::super::servers::socks5_creds(s.http_proxy.as_deref()).1.is_empty(),
                            // TODO 358 item 14: the kill switch's verdict
                            // on `bind_ip` RIGHT NOW, read from the
                            // interface table at render time so the
                            // server card says so between jobs too, when
                            // no dial has happened to fail. The dial's own
                            // sentence, or null when it would not refuse.
                            "bind_ip_down": nzbkit::nntp::route::bind_ip_down(s.bind_ip.as_deref())
                                .map(|d| d.to_string()),
                            // TODO 313 item 8. Config-file only in this
                            // lane, deliberately: a setting is three
                            // places plus 27 i18n catalogues and 16
                            // manuals, and the knob waits for demand
                            // (the `postproc_jobs` precedent). The echo
                            // is not a control - it is the diagnostic
                            // the item requires.
                            "warm_reserve": s.warm_reserve.unwrap_or(0),
                            "warm_reserve_effective": res.as_ref().map(|r| json!({
                                "held": r.effective,
                                "parked": r.parked,
                                "note": r.note.as_str(),
                            })),
                            "idle_release_effective": {
                                "secs": rel.after.map(|d| d.as_secs()).unwrap_or(0),
                                "keep": rel.keep,
                                "tight_ips": s.source_ips_are_tight(),
                            },
                            // Lifetime article completion% from
                            // the reliability ledger (null until
                            // a job has finished on this host).
                            // PER HOST, deliberately, where the block
                            // meter beside it is per account: two rows
                            // on one hostname therefore print the SAME
                            // figure, and that is the truth rather than
                            // the aliasing `block_spent` had. Article
                            // availability is a property of the
                            // BACKBONE - the two accounts are asking one
                            // provider for one spool - so splitting it
                            // would only halve the sample and make both
                            // answers noisier.
                            "completion_pct": d.reliability(&s.host).map(|(t, m)| {
                                100.0 * (t.saturating_sub(m)) as f64 / t as f64
                            }),
                            // Article tries behind completion_pct: the UI gates
                            // the "poor completion" verdict on sample size, and
                            // uses each server's share of tries to tell a primary
                            // (asked for ~everything) from a fill (only asked for
                            // the gaps others 430'd - low completion is by design).
                            "tried": d.reliability(&s.host).map(|(t, _)| t),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        // Restart-pending: for settings that only take effect on
        // restart, report the value SAVED to settings.json when it
        // differs from the value the daemon is running now. The UI
        // shows the live value in the field plus a "→ X after
        // restart" note, so a saved-but-not-yet-applied change is
        // never invisible. (Live settings can't diverge like this;
        // mem_limit already surfaces its saved value directly.)
        //
        // mem_limit stays out of this on purpose and cannot simply join
        // it: `mem_limit` and `mem_budget_total` are DIFFERENT
        // QUANTITIES rather than one quantity in two states - 0 means
        // "size it from this machine's RAM", which has no figure to put
        // in the field at all - so the live-in-field, saved-in-note
        // shape the rows above use does not fit it. It is the mirror
        // image instead: the field carries the SAVED figure and the row
        // renders `mem_budget_total` beside it as the figure in force
        // now (`s_mem_inforce` in web/dashboard.html). Until 17 Sep 2026
        // that second half did not exist and the running budget was on
        // no surface at all.
        let staged = load_settings(&d.settings_path);
        let mut pending = serde_json::Map::new();
        let active_port = json!(d.port);
        if let Some(v) = staged.get("port")
            && v != &active_port
        {
            pending.insert("port".into(), v.clone());
        }
        // §193 c: the listener address is bind-time in exactly the same
        // way. Compared against the string THIS run bound with, so a
        // saved 127.0.0.1 against a daemon serving 0.0.0.0 shows as
        // pending rather than reading back as already applied.
        for (k, active) in [
            ("bind", d.bind.clone()),
            // §129 2a: the TLS pair is bind-time too. A cleared value ("")
            // pending against a serving pair matters as much as a set one.
            ("tls_cert", crate::settings::path_str(&d.tls_cert)),
            ("tls_key", crate::settings::path_str(&d.tls_key)),
        ] {
            if let Some(v) = staged.get(k)
                && v != &json!(active)
            {
                pending.insert(k.into(), v.clone());
            }
        }
        #[cfg(feature = "indexer")]
        {
            let active_db = json!(d.index_db.to_string_lossy());
            if let Some(v) = staged.get("index_db")
                && v != &active_db
            {
                pending.insert("index_db".into(), v.clone());
            }
        }
        // The settings block itself: every row of the table
        // that exposes a value, plus the three the table
        // declares but leaves to us because they are built
        // from what we just computed above.
        let mut nzbfast = config_block(&ConfigCtx {
            d,
            cfg_path: ctx.cfg_path,
        });
        // First-run signal: the dashboard shows a welcome card
        // until a server exists.
        nzbfast.insert("servers_configured".into(), json!(!servers.is_empty()));
        // §129 4c: the SECOND first-run signal. A configured server is
        // not a working install - between the two comes a dashboard of
        // cards that can only read zero, and the question the user
        // actually has ("how do I start a download?") is answered
        // nowhere on it. See `jobs_ever` for why this cannot simply ask
        // whether the queue is empty.
        nzbfast.insert("jobs_ever".into(), json!(d.jobs_ever()));
        nzbfast.insert("servers".into(), json!(servers));
        nzbfast.insert("pending".into(), Value::Object(pending));
        json!({
            "config": {
                // The sorting/retention block is what Sonarr/Radarr
                // Test() probes: all sorting off (an EMPTY *_categories
                // list means "applies to every category", so the enable
                // flags must be 0) and history kept forever.
                "misc": {"complete_dir": crate::naming::out_dir(d).to_string_lossy(),
                         "enable_tv_sorting": 0, "tv_categories": [],
                         "enable_movie_sorting": 0, "movie_categories": [],
                         "enable_date_sorting": 0, "date_categories": [],
                         "pre_check": 0, "history_retention": "",
                         "history_retention_option": "all",
                         "history_retention_number": 0},
                "sorters": [],
                "categories": cats,
                "servers": [],
                // Everything the settings UI edits, in one
                // block. Values reflect the LIVE daemon state,
                // and every key in it comes from the settings
                // table - see `config_block`.
                "nzbfast": Value::Object(nzbfast),
            }
        })
    })
}

fn m_get_scripts(
    d: &Arc<Daemon>,
    _req: &mut nzbfast_http::Request,
    _params: &std::collections::HashMap<String, String>,
    _ctx: &ApiCtx<'_>,
    _api_body: &mut Option<Vec<u8>>,
) -> Option<Value> {
    Some({
        // §129 2b follow-up: the honest list is everything the daemon
        // can run for a job - global AND per-category scripts (deduped
        // by basename, the name clients send back as `script=`).
        // "None" first: SAB's null choice, and what keeps a client's
        // dropdown rendering at all.
        let mut scripts = vec![json!("None")];
        for (name, _) in d.known_scripts() {
            scripts.push(json!(name));
        }
        json!({"scripts": scripts})
    })
}

fn m_config(
    d: &Arc<Daemon>,
    req: &mut nzbfast_http::Request,
    params: &std::collections::HashMap<String, String>,
    ctx: &ApiCtx<'_>,
    api_body: &mut Option<Vec<u8>>,
) -> Option<Value> {
    Some({
        // A setting whose value is a JSON blob (watchlist,
        // feeds, notify targets, smart folders) outgrows the
        // 8 KB request line long before it outgrows anything
        // else, and the query-string form is then rejected
        // with a 414. Accept the same name/value pair in a
        // POST body; the GET form stays for the documented
        // SAB-compatible `mode=config` parity.
        let posted = if req.method() == &nzbfast_http::Method::Post {
            let raw = api_body.take().unwrap_or_default();
            serde_json::from_slice::<Value>(&raw).ok()
        } else {
            None
        };
        let from_body = |k: &str| {
            posted
                .as_ref()
                .and_then(|b| b.get(k))
                .and_then(Value::as_str)
                .map(str::to_string)
        };
        let name = from_body("name").or_else(|| params.get("name").cloned());
        let value = from_body("value").or_else(|| params.get("value").cloned());
        // The bootstrap hatch authorised exactly ONE setting, and
        // it decided that from the `name` in the QUERY string -
        // but the body wins two lines up. Without this check a
        // holder of the add-only NZB key could present
        // `?mode=config&name=apikey` to pass the gate and then
        // write `{"name":"script"}` in the body: an add-only
        // credential escalating to arbitrary config, and from
        // there to code execution, because `script` is run on the
        // job tail and `addfile` is itself add-only. Refuse with
        // the same phrase the gate uses, so nothing downstream
        // learns that the request got this far.
        if ctx.bootstrap_apikey && name.as_deref() != Some("apikey") {
            return Some(json!({
                "status": false,
                "error": "API Key Incorrect",
                "nzbfast": env!("CARGO_PKG_VERSION"),
            }));
        }
        match (name.as_deref(), value.as_deref()) {
            // The countdown banner's Cancel button. Answers whether
            // anything was actually pending, so a second click (or two
            // browser tabs racing) reports honestly rather than claiming
            // to have stopped a countdown that had already run.
            (Some("queue_finished_cancel"), _) => {
                let mut out = crate::finish_action::cancel(d);
                if let Some(o) = out.as_object_mut() {
                    o.insert("status".into(), json!(true));
                }
                out
            }
            (Some("set_pause"), Some(v)) => {
                // SAB parity: config&name=set_pause&value=<minutes>.
                timed_pause(d, v.parse().unwrap_or(0), true);
                json!({"status": true})
            }
            // The two credentials get the same anti-drive-by gate as
            // `apikey_new`/`nzbkey_new`. Writing them THROUGH `config`
            // reaches the identical `set_apikey`/`nzbkey` code with none
            // of the protection, over a plain GET - so on a keyless
            // install (`NZBFAST_OPEN=1`, or one predating first-run
            // minting) an `<img src=".../api?mode=config&name=apikey
            // &value=…">` on any page the user happens to visit installs
            // an attacker-chosen key. That is precisely the outcome
            // `credential_mutation_allowed`'s own doc describes for the
            // mint routes: "the owner is locked out of their own daemon
            // by a key nobody has" - except here the attacker knows the
            // key, so `server_secret`, `script` and `backup_export`
            // follow. The gate is a no-op for legitimate callers (curl,
            // *arr, the dashboard's own POST); only a browser navigation
            // trips it.
            // TODO 19: sign every browser out. No stored value, so it
            // does not go through `apply_and_save` - but it IS a
            // credential mutation in the sense that matters here (it can
            // lock the owner's own tab out), so it takes the same
            // same-site gate as the pair below.
            (Some("web_logout_all"), _) => match credential_write_allowed(d, req) {
                Ok(()) => {
                    d.sessions.drop_all();
                    info!(target: "config", "every dashboard session signed out");
                    json!({"status": true})
                }
                Err(e) => json!({"status": false, "error": e}),
            },
            // TODO 19 joins this arm: the dashboard login pair is a
            // credential exactly as the two keys are, and an
            // `<img src=".../api?mode=config&name=web_password&value=…">`
            // on a page the owner visits would set a password only the
            // attacker knows - the same lock-out this gate exists for,
            // and worse here because the login form is the thing the
            // owner would then be facing.
            (Some(name @ ("apikey" | "nzbkey" | "web_username" | "web_password")), Some(v)) => {
                match credential_write_allowed(d, req) {
                    Ok(()) => match apply_and_save(d, name, v) {
                        Ok((live, saved)) => {
                            info!(
                                target: "config",
                                "{name} → {}{}",
                                log_value(name, v),
                                if saved {
                                    ""
                                } else {
                                    " (NOT SAVED - reverts on restart)"
                                }
                            );
                            let _ = live;
                            json!({"status": true, "saved": saved})
                        }
                        Err(e) => json!({"status": false, "error": e}),
                    },
                    Err(e) => json!({"status": false, "error": e}),
                }
            }
            (Some(name), Some(v)) => match apply_and_save(d, name, v) {
                Ok((live, saved)) => {
                    info!(
                        target: "config",
                        "{name} → {}{}{}",
                        log_value(name, v),
                        if live { "" } else { " (applies after restart)" },
                        if saved {
                            ""
                        } else {
                            " (NOT SAVED - reverts on restart)"
                        }
                    );
                    // The path, but only when the write FAILED: "it
                    // could not be written to disk" is not actionable
                    // without knowing which disk. On the success path
                    // it would just be the daemon volunteering its
                    // filesystem layout to every API caller.
                    //
                    // #18: the save is accepted, but if it carried a
                    // rules pattern that will not compile, say so NOW -
                    // by rule name, with the engine's compile error -
                    // rather than leaving it to the row annotation the
                    // user may never scroll back to. TODO 60a rides the
                    // same field: `prefer_external_unrar` turned on with
                    // no unrar to turn it on for. Null when there is
                    // nothing to say, so every other setting's answer is
                    // unchanged.
                    json!({"status": true, "live": live, "saved": saved,
                    "warning": save_warning(name, v),
                    "path": if saved { Value::Null } else {
                        json!(d.settings_path.to_string_lossy())
                    }})
                }
                Err(e) => json!({"status": false, "error": e}),
            },
            _ => json!({"status": false, "error": "config needs name and value"}),
        }
    })
}

fn m_import_probe(
    _d: &Arc<Daemon>,
    _req: &mut nzbfast_http::Request,
    params: &std::collections::HashMap<String, String>,
    ctx: &ApiCtx<'_>,
    _api_body: &mut Option<Vec<u8>>,
) -> Option<Value> {
    Some({
        let mut cands: Vec<Value> = Vec::new();
        let mut paths: Vec<(String, PathBuf)> = Vec::new();
        let typed = params.get("value").filter(|p| !p.is_empty());
        let explicit = typed.is_some();
        if let Some(p) = typed {
            let kind = if p.ends_with(".ini") {
                "sabnzbd"
            } else {
                "nzbget"
            };
            paths.push((kind.into(), PathBuf::from(p)));
        } else {
            let near: Vec<&std::path::Path> = ctx.cfg_path.parent().into_iter().collect();
            if let Some(p) = nzbkit::config::sabnzbd_ini_path(&near) {
                paths.push(("sabnzbd".into(), p));
            }
            for p in nzbget_conf_paths() {
                paths.push(("nzbget".into(), p));
            }
        }
        // #46: with a user-typed path there is exactly one candidate, so
        // "found nothing" has two very different remedies - fix the path
        // vs accept the file really has no servers - and the UI can only
        // tell them apart if the probe says which skip fired.
        let mut miss: Option<&'static str> = None;
        for (kind, path) in paths {
            let Ok(text) = read_import_config(&path) else {
                miss.get_or_insert("unreadable");
                continue;
            };
            let servers = if kind == "sabnzbd" {
                nzbkit::config::parse_sabnzbd_ini(&text).unwrap_or_default()
            } else {
                nzbkit::config::parse_nzbget_conf(&text)
            };
            if servers.is_empty() {
                miss.get_or_insert("no_servers");
                continue;
            }
            // #17: categories come over too, and the probe says so
            // before anything is written.
            let cats = if kind == "sabnzbd" {
                nzbkit::config::parse_sabnzbd_categories(&text)
            } else {
                nzbkit::config::parse_nzbget_categories(&text)
            };
            cands.push(json!({
                "kind": kind,
                "path": path.to_string_lossy(),
                "servers": servers.iter().map(|s| json!({
                    "host": s.host,
                    "username": s.username.clone().unwrap_or_default(),
                    "connections": s.connections,
                    "level": s.level,
                })).collect::<Vec<_>>(),
                "categories": cats.cats.iter().map(|c| json!({
                    "name": c.name,
                    "dir": c.dir.clone().unwrap_or_default(),
                })).collect::<Vec<_>>(),
                "categories_dropped": cats.dropped,
            }));
        }
        json!({"status": true, "candidates": cands,
            // Only for the explicit-path form: the discovery scan skips
            // dozens of speculative locations and a reason from those
            // would be noise.
            "miss": if explicit && cands.is_empty() { json!(miss) } else { Value::Null }})
    })
}

fn m_import_apply(
    d: &Arc<Daemon>,
    _req: &mut nzbfast_http::Request,
    params: &std::collections::HashMap<String, String>,
    ctx: &ApiCtx<'_>,
    _api_body: &mut Option<Vec<u8>>,
) -> Option<Value> {
    Some({
        let path = params.get("value").cloned().unwrap_or_default();
        let kind = params.get("value2").cloned().unwrap_or_default();
        match read_import_config(std::path::Path::new(&path)) {
            Err(e) => json!({"status": false, "error": format!("{path}: {e}")}),
            Ok(text) => {
                let incoming = if kind == "sabnzbd" || path.ends_with(".ini") {
                    nzbkit::config::parse_sabnzbd_ini(&text).unwrap_or_default()
                } else {
                    nzbkit::config::parse_nzbget_conf(&text)
                };
                let _cfg = crate::setup::config_write_lock();
                let mut servers = current_servers(ctx.cfg_path);
                let have: std::collections::HashSet<(String, String)> = servers
                    .iter()
                    .map(|s| {
                        (
                            s.get("host")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_lowercase(),
                            s.get("username")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_lowercase(),
                        )
                    })
                    .collect();
                // Both competitors also name an archive-passwords
                // file (SAB `[misc] password_file`, NZBGet
                // `UnpackPassFile`). Importing their setup imports
                // that too - but only while OUR file is still
                // empty, so a list the user already curated here is
                // never abandoned by a re-import.
                // apply_and_save answers (live, saved), and `saved=false`
                // means the value works NOW and reverts at restart. The
                // import used to drop that bool at every site and report
                // plain success over an unwritable settings dir (review
                // sweep 5 Aug M7) - collect the non-durable adoptions
                // and say so in the response.
                let mut unsaved: Vec<&str> = Vec::new();
                let pw_adopted = {
                    let key_val = if kind == "sabnzbd" || path.ends_with(".ini") {
                        crate::import_sab::sab_ini_value(&text, "password_file")
                    } else {
                        crate::import_sab::nzbget_conf_value(&text, "UnpackPassFile")
                    };
                    key_val
                        .filter(|p| std::path::Path::new(p).is_file())
                        .filter(|_| d.read_unpack_passwords().is_empty())
                        .and_then(|p| match apply_and_save(d, "password_file", &p) {
                            Ok((_, saved)) => {
                                info!(target: "import", "adopted archive passwords file {p}");
                                // Still adopted - the live value is real
                                // and losing the path would be worse -
                                // but the revert-at-restart is reported.
                                if !saved {
                                    unsaved.push("password_file");
                                }
                                Some(p)
                            }
                            Err(e) => {
                                warn!(target: "import", "could not adopt passwords file {p}: {e}");
                                None
                            }
                        })
                };
                // NZBGet's DownloadRate is kilobytes/sec (NZBGet's own
                // convention, 1024-byte kilobytes - the same as its
                // FreeDiskSpaceMB field); SABnzbd has no config-file
                // equivalent (its bandwidth cap lives in the browser
                // session, not sabnzbd.ini), so this is NZBGet-only.
                // "0" is NZBGet's own "no limit" default rather than a
                // real setting somebody dialled in, and applying it
                // would silently unlimit a speed cap the user already
                // set here - so, same rule as password_file above, this
                // only ever adopts INTO an unset ceiling.
                let speedlimit_adopted = (kind == "nzbget")
                    .then(|| crate::import_sab::nzbget_conf_value(&text, "DownloadRate"))
                    .flatten()
                    .and_then(|kb| kb.parse::<u64>().ok())
                    .filter(|&kb| kb > 0)
                    .filter(|_| d.speed_ceiling.load(Ordering::Relaxed) == 0)
                    .and_then(|kb| {
                        let bytes = nzbkit::config::nzbget_rate_kb_to_bps(kb).to_string();
                        match apply_and_save(d, "speedlimit", &bytes) {
                            Ok((_, saved)) => {
                                info!(target: "import", "adopted speed limit {kb}KB/s from {path}");
                                if !saved {
                                    unsaved.push("speedlimit");
                                }
                                Some(kb)
                            }
                            Err(e) => {
                                warn!(target: "import", "could not adopt speed limit: {e}");
                                None
                            }
                        }
                    });
                // #17. Categories are not cosmetic on this side:
                // `register_cat` exists because Sonarr and Radarr
                // validate their configured category against our list
                // and REFUSE TO CONNECT when it is missing, and it only
                // runs when a job carrying that category arrives. That
                // is the wrong order for a migration - without this the
                // *arrs fail their category test from the moment the
                // servers land until someone retypes every category by
                // hand or pushes a job through.
                //
                // Merged, never replaced, matching the contract this
                // endpoint already states for servers. `merge_cat_list`
                // is the same helper `register_cat` goes through.
                let cat_report = {
                    let found = if kind == "sabnzbd" || path.ends_with(".ini") {
                        nzbkit::config::parse_sabnzbd_categories(&text)
                    } else {
                        nzbkit::config::parse_nzbget_categories(&text)
                    };
                    let names: Vec<&str> = found.cats.iter().map(|c| c.name.as_str()).collect();
                    let mut cats_added = 0;
                    if !names.is_empty() {
                        let before = d.cat_list();
                        let merged = crate::merge_cat_list(&before, &names.join(", "));
                        if merged != before {
                            match apply_and_save(d, "categories", &merged) {
                                Err(e) => {
                                    warn!(target: "import", "could not merge categories: {e}");
                                }
                                Ok((_, saved)) => {
                                    if !saved {
                                        unsaved.push("categories");
                                    }
                                    cats_added =
                                        merged.split(',').count() - before.split(',').count();
                                }
                            }
                        }
                    }
                    // Only the categories whose folder differs from
                    // what we would do anyway, and only on top of any
                    // override the user already has.
                    //
                    // Applied ONE AT A TIME, and that is the point. The
                    // paths come from the machine SAB ran on, so on a
                    // migration they routinely do not exist here - a
                    // Docker or Synology move is exactly that - and the
                    // settings arm creates each destination, so one
                    // unreachable path used to abandon every override
                    // including the ones that would have worked. Now
                    // each is tried against the accumulated list, the
                    // survivors stick, and the rest are REPORTED with
                    // the reason rather than left to a log line.
                    let mut dirs_added = 0;
                    let mut dirs_failed: Vec<Value> = Vec::new();
                    let before = crate::fmt_cat_dests(&d.move_completed_cats.read_ok());
                    let mut keep: Vec<String> = before
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect();
                    for c in &found.cats {
                        let Some(dir) = c.dir.as_ref() else { continue };
                        // Never overwrite an override the user already
                        // set for this category.
                        if keep.iter().any(|k| k.starts_with(&format!("{}=", c.name))) {
                            continue;
                        }
                        keep.push(format!("{}={dir}", c.name));
                        match apply_and_save(d, "move_completed_cats", &keep.join(", ")) {
                            Ok((_, saved)) => {
                                dirs_added += 1;
                                // The override IS live, so it stays in
                                // `keep` - popping it would desync the
                                // next apply from the daemon's state.
                                if !saved && !unsaved.contains(&"folders") {
                                    unsaved.push("folders");
                                }
                            }
                            Err(e) => {
                                keep.pop();
                                dirs_failed.push(json!({"name": c.name, "error": e}));
                            }
                        }
                    }
                    info!(
                        target: "import",
                        "{cats_added} categor(ies) and {dirs_added} folder(s) from {path}"
                    );
                    json!({"added": cats_added, "folders": dirs_added,
                               "folders_failed": dirs_failed,
                               "dropped": found.dropped})
                };
                let (mut added, mut skipped) = (0, 0);
                for s in incoming {
                    let key = (
                        s.host.to_lowercase(),
                        s.username.clone().unwrap_or_default().to_lowercase(),
                    );
                    if have.contains(&key) {
                        skipped += 1;
                        continue;
                    }
                    if let Ok(v) = serde_json::to_value(&s) {
                        servers.push(v);
                        added += 1;
                    }
                }
                // "It worked, but it is not durable": the live daemon
                // has everything, and the response says exactly what
                // reverts if the settings file stays unwritable.
                let warning = (!unsaved.is_empty()).then(|| {
                    format!(
                        "imported {} could not be written to {} - they work now \
                         but revert at the next restart",
                        unsaved.join(", "),
                        d.settings_path.display()
                    )
                });
                if added == 0 {
                    json!({"status": true, "added": 0, "skipped": skipped,
                               "password_file": pw_adopted,
                               "speedlimit_kbps": speedlimit_adopted,
                               "categories": cat_report,
                               "warning": warning})
                } else {
                    match crate::setup::write_servers(ctx.cfg_path, &servers) {
                        Ok(()) => {
                            info!(
                                target: "import",
                                "{added} server(s) from {path} ({skipped} already present)"
                            );
                            json!({"status": true, "added": added, "skipped": skipped,
                                       "password_file": pw_adopted,
                                       "speedlimit_kbps": speedlimit_adopted,
                                       "categories": cat_report,
                                       "warning": warning})
                        }
                        Err(e) => json!({"status": false, "error": e.to_string()}),
                    }
                }
            }
        }
    })
}

pub(crate) fn dispatch(
    d: &Arc<Daemon>,
    req: &mut nzbfast_http::Request,
    params: &std::collections::HashMap<String, String>,
    mode: &str,
    ctx: &ApiCtx<'_>,
    api_body: &mut Option<Vec<u8>>,
) -> Option<Value> {
    Some(match mode {
        // The whole install in one downloadable file: everything a
        // moved or lost config directory takes with it (settings.json,
        // the config file with its servers, both keys). get_config
        // masks credentials by design; this deliberately does NOT -
        // its purpose is rebuilding the install, so it carries the
        // provider passwords exactly as stored (obfuscated, not
        // encrypted) and the API key. The UI labels the file
        // accordingly.
        //
        // AUTHORISATION: full key only, same reasoning as apikey_show
        // below - this must never join add_only, and must never accept
        // the bootstrap path.
        "backup_export" => return m_backup_export(d, req, params, ctx, api_body),
        // The other half: write a backup_export bundle back over this
        // install's stores. Accepts the export exactly as downloaded
        // (the whole response) or just its inner "backup" object.
        //
        // Files only, no live apply: the point of a restore is the
        // NEXT start, and pretending to apply a whole install's
        // settings to a running daemon piecemeal is how the files and
        // the live state end up disagreeing. The response says a
        // restart is required, and the dashboard offers it - anything
        // the running daemon saves in between would overwrite the
        // restored files, so restarting promptly is the whole advice.
        // Full-key gated (never add_only): this writes the
        // post-processing script path among everything else.
        "backup_import" => return m_backup_import(d, req, params, ctx, api_body),
        // Show the caller the key they already have, so setting up
        // Sonarr later does not mean digging through %LOCALAPPDATA%
        // or the browser's URL bar. get_config deliberately masks
        // every credential, and that masking must stay: this is a
        // separate, deliberate act with its own name in the log.
        //
        // AUTHORISATION: nothing extra is needed here, and that is
        // the point worth stating. `mode` is not in the `add_only`
        // list, so reaching this line already required `full` -
        // i.e. the API key ITSELF. The add-only NZB key cannot get
        // here, which matters: it exists to let a script submit
        // NZBs without gaining control, and handing it the API key
        // would silently promote it to exactly that. Do not add
        // "apikey_show" to add_only, and do not accept the
        // bootstrap path here (it proves possession of the NZB key,
        // not the API key).
        "apikey_show" => return m_apikey_show(d, req, params, ctx, api_body),
        // Mint a replacement. Routed through the same apply_setting
        // arm as a hand-typed key so persistence, replay and the
        // masked logging are identical - a second write path for a
        // credential is how the two drift.
        "apikey_new" => match credential_mutation_allowed(req) {
            Err(why) => json!({"status": false, "error": why}),
            Ok(()) => match random_apikey() {
                // Live state, key file and settings.json in one ordered
                // transaction (see `apply_and_save`) - persisting
                // separately let two rotations leave the three
                // disagreeing, and the loser's key came back on restart.
                // Still `status: true` with the key when the write
                // failed: the daemon IS on the new key now, so a page
                // that refused to adopt it would lock itself out.
                // `saved: false` is the durability signal.
                Some(k) => match apply_and_save(d, "apikey", &k) {
                    Ok((_, saved)) => {
                        info!(target: "config", "apikey regenerated");
                        json!({ "status": true, "apikey": k, "saved": saved })
                    }
                    Err(e) => json!({ "status": false, "error": e }),
                },
                None => json!({
                    "status": false,
                    "error": "could not read OS entropy for a new key",
                }),
            },
        },
        // Mint (or rotate) the add-only NZB key. Same shape and same
        // full-key gate as apikey_new: the NZB key must not be able to
        // rotate itself, or a leaked one could lock the owner's push
        // tools out. Revealing it rides apikey_show, which already
        // returns both keys.
        "nzbkey_new" => match credential_mutation_allowed(req) {
            Err(why) => json!({"status": false, "error": why}),
            Ok(()) => match random_apikey() {
                Some(k) => match apply_and_save(d, "nzbkey", &k) {
                    Ok((_, saved)) => {
                        info!(target: "config", "nzbkey regenerated");
                        json!({ "status": true, "nzbkey": k, "saved": saved })
                    }
                    Err(e) => json!({ "status": false, "error": e }),
                },
                None => json!({
                    "status": false,
                    "error": "could not read OS entropy for a new key",
                }),
            },
        },
        "get_config" => return m_get_config(d, req, params, ctx, api_body),
        "get_cats" => {
            json!({"categories": client_cats(d).into_iter().collect::<Vec<_>>()})
        }
        // The post-processing script list a remote app fills its
        // per-job dropdown from. We run one global script, so the
        // honest answer is None plus that script if it is set -
        // an empty list makes a client show no dropdown at all.
        "get_scripts" => return m_get_scripts(d, req, params, ctx, api_body),
        // Settings UI + SAB-compatible live config. Sizes are
        // absolute only ("4M", "500K", bare bytes/sec; 0 =
        // unlimited) - no SAB-style percentage values. Every
        // successful set persists to settings.json so it also
        // applies on the next launch.
        "config" => return m_config(d, req, params, ctx, api_body),
        // Server editor (settings UI). POST bodies so credentials
        // never ride in a query string. Writes go through the
        // setup-wizard helpers → same config.local.json shape;
        // downloads load the config per job, so changes apply
        // from the next download without a restart.
        // M19: import servers from other downloaders' configs.
        // Probe well-known SABnzbd + NZBGet locations (or an
        // explicit value=<path>) and report what's importable.
        "import_probe" => return m_import_probe(d, req, params, ctx, api_body),
        // Merge one probed config's servers into ours (dupes by
        // host+username skipped; nothing existing is touched).
        "import_apply" => return m_import_apply(d, req, params, ctx, api_body),
        _ => return None,
    })
}

/// May this request ROTATE a credential?
///
/// Minting a key is the one mutation that can lock the owner OUT, which
/// makes it reachable-by-accident in a way nothing else here is. On a
/// deliberately keyless install (`NZBFAST_OPEN=1`, or a legacy one that
/// predates first-run key minting) the gateway's `(None, None) => true`
/// arm authorises everything, so a hostile page the user happens to
/// visit could navigate to `/api?mode=nzbkey_new` on their LAN address:
/// the browser sends the request, the daemon mints a key, and the
/// same-origin policy stops the page ever reading it. The install is now
/// `(None, Some(unknown))`, which is exactly the state that turns full
/// access off - the owner is locked out of their own daemon by a key
/// nobody has.
///
/// Two gates, because neither is sufficient alone:
///
/// - **POST.** Kills the drive-by NAVIGATION - an `<img>`, an iframe, a
///   redirect, a typed link. A cross-site FORM can still POST, hence:
/// - **Same-site.** `Sec-Fetch-Site` (every current browser sends it on
///   a request for an https or loopback URL - NOT for plain http to a LAN
///   address, see `credential_write_allowed`) must say the request did not come from another
///   site, and an `Origin`, when present, must match the `Host` we were
///   asked on. Both are checked only WHEN PRESENT: curl, the *arr
///   clients and every script send neither, and those callers have to
///   keep working - the point is to stop a BROWSER being used as a
///   confused deputy, not to invent an authentication scheme.
fn credential_mutation_allowed(req: &nzbfast_http::Request) -> Result<(), String> {
    if req.method() != &nzbfast_http::Method::Post {
        return Err("POST required to create a key".into());
    }
    same_site_only(req)
}

/// The gate `mode=config`'s credential arms take: [`same_site_only`],
/// plus the POST half for one narrow case it cannot see (18 Nov 2026
/// sweep B105).
///
/// A browser attaches `Sec-Fetch-Site` only to a request for a
/// potentially trustworthy URL - https, `localhost`, `127.0.0.1` - so a
/// daemon reached as `http://192.168.1.50:6789` or `http://nas:6789`
/// gets none, and a no-cors `<img>` GET carries no `Origin` either. On
/// such an install with NO key configured the request is authorised by
/// nothing, so that `<img>` on any page the owner visits passed
/// `same_site_only` and set a key or login only the attacker knew. A
/// keyed install is not exposed (the page cannot supply the key, and a
/// session needs its CSRF header), and a loopback URL is trustworthy so
/// the browser labels it. So the refusal is exactly: GET, keyless, and
/// a peer that is not loopback. The dashboard writes credentials by
/// POST, and a script on another machine can do the same.
fn credential_write_allowed(d: &Daemon, req: &nzbfast_http::Request) -> Result<(), String> {
    let keyless = d.apikey.lock_ok().is_none() && d.nzbkey.lock_ok().is_none();
    // A same-host reverse proxy (nginx on the NAS forwarding to
    // 127.0.0.1) makes every remote browser's peer loopback while the
    // browser still sends no `Sec-Fetch-*` for its plain-http URL. A
    // forwarding header is the one sign of that a request carries, and a
    // page cannot strip what the proxy adds, so its PRESENCE is read as
    // "not a local caller" - never its value, which is not a credential.
    let forwarded = req.headers().iter().any(|h| {
        h.field.equiv("Forwarded") || h.field.equiv("X-Forwarded-For") || h.field.equiv("X-Real-IP")
    });
    let loopback = !forwarded
        && req
            .remote_addr()
            .is_some_and(|a| a.ip().to_canonical().is_loopback());
    if req.method() != &nzbfast_http::Method::Post && keyless && !loopback {
        return Err("POST required to change a credential from another machine".into());
    }
    same_site_only(req)
}

/// The same-site half of `credential_mutation_allowed`, on its own.
///
/// `mode=config&name=apikey|nzbkey` writes the same two credentials as
/// the mint routes, through the same `set_apikey`/`nzbkey` code, and had
/// none of this - so on a keyless install an `<img src=".../api?mode=
/// config&name=apikey&value=…">` on any page the user visited installed
/// an attacker-chosen key and locked the owner out, with the attacker
/// holding the only credential.
///
/// It gets the same-site check but NOT the POST requirement, because
/// unlike the mint routes this one has non-browser callers that have
/// always used GET (curl, scripts, the first-run flows the
/// `firstrun_key` suite pins). Dropping the POST half costs nothing
/// here: the attack is a browser being used as a confused deputy, and
/// every current browser labels such a request `Sec-Fetch-Site:
/// cross-site` whether it came from an `<img>`, an iframe, a redirect or
/// a cross-site form, GET or POST - for a potentially trustworthy URL
/// only. Plain http to a LAN address carries no `Sec-Fetch-*` at all,
/// which `credential_write_allowed` covers for the keyless install
/// that case exposes. A caller that sends no
/// `Sec-Fetch-*`/`Origin` at all is not a browser and keeps working,
/// exactly as the mint gate already allows.
pub fn same_site_only(req: &nzbfast_http::Request) -> Result<(), String> {
    let hv = |name: &'static str| {
        req.headers()
            .iter()
            .find(|h| h.field.equiv(name))
            .map(|h| h.value.as_str().trim().to_string())
            .filter(|v| !v.is_empty())
    };
    // "none" is a user-typed URL or a bookmark; "same-origin" is our own
    // dashboard. "cross-site" and "same-site" are both somebody else's
    // page - a sibling subdomain is not this daemon.
    let site = hv("Sec-Fetch-Site").map(|s| s.to_ascii_lowercase());
    if let Some(site) = &site
        && !matches!(site.as_str(), "same-origin" | "none")
    {
        return Err("a key can only be created from nzbfast's own pages".into());
    }
    // "same-origin" is the browser's own attestation that the page and
    // the URL it asked for share an origin - the very thing the Origin
    // vs Host comparison below approximates - and no page can forge a
    // `Sec-` header. The approximation is what breaks behind a reverse
    // proxy that rewrites `Host` (drops the public port, or sends its
    // upstream address), so it is kept only for a browser that sent no
    // `Sec-Fetch-Site` at all. `X-Forwarded-Host` is deliberately NOT
    // consulted: it is an ordinary header, and trusting it here would
    // need a trusted-proxy setting (bug sweep 9 Nov 2026, A19).
    if site.as_deref() == Some("same-origin") {
        return Ok(());
    }
    // Compare HOSTS, not whole URLs: the dashboard may be reached over
    // http or https through a reverse proxy, and the scheme the browser
    // reports is not the scheme we were spoken to on.
    if let Some(origin) = hv("Origin") {
        let host_of = |s: &str| {
            s.rsplit_once("//")
                .map_or(s, |(_, rest)| rest)
                .split('/')
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase()
        };
        let asked = hv("Host").unwrap_or_default().to_ascii_lowercase();
        if host_of(&origin) != asked {
            return Err("a key can only be created from nzbfast's own pages".into());
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::testutil::test_daemon;
    use std::os::unix::fs::PermissionsExt;

    /// M7 (review sweep 5 Aug): `apply_and_save` answers (live, saved),
    /// and the SAB import dropped `saved` at every site - an unwritable
    /// settings dir imported "successfully" and then silently reverted
    /// at restart. The response must say what is live-only.
    #[test]
    fn an_import_over_an_unwritable_settings_dir_says_it_reverts() {
        let scratch = std::env::temp_dir().join(format!("nzbfast-impsave-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        let cfgdir = scratch.join("cfg");
        std::fs::create_dir_all(&cfgdir).unwrap();
        let pw = scratch.join("pw.txt");
        std::fs::write(&pw, "hunter2\n").unwrap();
        let dest = scratch.join("dest");
        std::fs::create_dir_all(&dest).unwrap();
        let ini = scratch.join("sabnzbd.ini");
        std::fs::write(
            &ini,
            format!(
                "[misc]\npassword_file = {}\n[categories]\n[[sabimports]]\n\
                 name = sabimports\ndir = {}\n",
                pw.display(),
                dest.display()
            ),
        )
        .unwrap();

        let d = test_daemon(&cfgdir);
        // The daemon's settings.json lives in cfgdir; a read-only dir
        // fails the atomic temp-file write exactly like a full disk.
        std::fs::set_permissions(&cfgdir, std::fs::Permissions::from_mode(0o555)).unwrap();

        let mut req: nzbfast_http::Request = nzbfast_http::TestRequest::new().into();
        let cfg_path = cfgdir.join("nzbfast.toml");
        let ctx = ApiCtx {
            cfg_path: &cfg_path,
            host_hdr: "",
            base: "",
            ua_hdr: "",
            bootstrap_apikey: false,
            via_add_only: false,
        };
        let mut params = std::collections::HashMap::new();
        params.insert("value".to_string(), ini.display().to_string());
        params.insert("value2".to_string(), "sabnzbd".to_string());
        let v = m_import_apply(&d, &mut req, &params, &ctx, &mut None).unwrap();

        std::fs::set_permissions(&cfgdir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _ = std::fs::remove_dir_all(&scratch);

        // Live import still worked - that nuance is deliberate...
        assert_eq!(v["status"], true, "{v}");
        assert_eq!(v["password_file"], pw.display().to_string(), "{v}");
        // ...but the response must carry the revert-at-restart warning,
        // naming what is live-only.
        let w = v["warning"].as_str().unwrap_or_default();
        assert!(w.contains("revert"), "no durability warning: {v}");
        assert!(w.contains("password_file"), "{v}");
        assert!(w.contains("categories"), "{v}");
    }

    /// B105 (18 Nov 2026 sweep): a browser sends no `Sec-Fetch-*` to a
    /// plain-http LAN address, so on a KEYLESS install an `<img>` GET of
    /// `mode=config&name=web_password&value=..` from another machine
    /// carried nothing `same_site_only` could refuse, and set a login
    /// only the attacker knew. That GET is refused now; loopback, POST
    /// and a keyed install are unchanged.
    #[test]
    fn a_keyless_credential_get_from_another_machine_is_refused() {
        let scratch = std::env::temp_dir().join(format!("nzbfast-b105-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir_all(&scratch).unwrap();
        let d = test_daemon(&scratch);
        let cfg_path = scratch.join("nzbfast.toml");
        let ctx = ApiCtx {
            cfg_path: &cfg_path,
            host_hdr: "",
            base: "",
            ua_hdr: "",
            bootstrap_apikey: false,
            via_add_only: false,
        };
        let lan: std::net::SocketAddr = "192.168.1.9:50000".parse().unwrap();
        let call =
            |method: nzbfast_http::Method, peer: Option<std::net::SocketAddr>, name: &str| {
                let mut t = nzbfast_http::TestRequest::new().with_method(method);
                if let Some(p) = peer {
                    t = t.with_remote_addr(p);
                }
                let mut req: nzbfast_http::Request = t.into();
                let mut params = std::collections::HashMap::new();
                params.insert("name".to_string(), name.to_string());
                params.insert("value".to_string(), "x".to_string());
                m_config(&d, &mut req, &params, &ctx, &mut None).unwrap()
            };
        *d.apikey.lock().unwrap() = None;
        *d.nzbkey.lock().unwrap() = None;
        for name in [
            "apikey",
            "nzbkey",
            "web_username",
            "web_password",
            "web_logout_all",
        ] {
            let v = call(nzbfast_http::Method::Get, Some(lan), name);
            assert_eq!(v["status"], false, "keyless LAN GET {name}: {v}");
            // Put the install back to keyless for the next name (a refused
            // write changed nothing, but be explicit).
            assert!(d.apikey.lock().unwrap().is_none() && d.nzbkey.lock().unwrap().is_none());
        }
        // Controls: loopback GET (the browser labels a loopback URL, and
        // the first-run flows use it) and a LAN POST both still work.
        let v = call(nzbfast_http::Method::Get, None, "web_logout_all");
        assert_eq!(v["status"], true, "loopback GET: {v}");
        // ...unless a same-host reverse proxy forwarded it: the peer is
        // loopback but the browser was not.
        {
            use std::str::FromStr;
            let mut req: nzbfast_http::Request = nzbfast_http::TestRequest::new()
                .with_header(
                    nzbfast_http::Header::from_str("X-Forwarded-For: 203.0.113.7").unwrap(),
                )
                .into();
            let mut params = std::collections::HashMap::new();
            params.insert("name".to_string(), "web_password".to_string());
            params.insert("value".to_string(), "x".to_string());
            let v = m_config(&d, &mut req, &params, &ctx, &mut None).unwrap();
            assert_eq!(v["status"], false, "proxied loopback GET: {v}");
        }
        let v = call(nzbfast_http::Method::Post, Some(lan), "web_logout_all");
        assert_eq!(v["status"], true, "LAN POST: {v}");
        // A keyed install is not exposed - the page cannot supply the
        // key - so its GET contract is untouched.
        *d.apikey.lock().unwrap() = Some("k".to_string());
        let v = call(nzbfast_http::Method::Get, Some(lan), "web_logout_all");
        assert_eq!(v["status"], true, "keyed LAN GET: {v}");
        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// A19 (bug sweep 9 Nov 2026): behind a reverse proxy that rewrites
    /// `Host`, a sign-in from the daemon's own page carried an Origin
    /// that no longer matched and was refused with a 403. The browser's
    /// `Sec-Fetch-Site: same-origin` already says what the comparison
    /// was trying to establish, so it wins; the comparison still guards a
    /// browser that sends no `Sec-Fetch-Site`, and cross-site still loses.
    #[test]
    fn same_site_trusts_the_browsers_same_origin_over_a_rewritten_host() {
        use std::str::FromStr;
        let req = |hdrs: &[(&str, &str)]| -> nzbfast_http::Request {
            let mut t = nzbfast_http::TestRequest::new().with_method(nzbfast_http::Method::Post);
            for (k, v) in hdrs {
                t = t.with_header(nzbfast_http::Header::from_str(&format!("{k}: {v}")).unwrap());
            }
            t.into()
        };
        let proxied = [
            ("Host", "example.com"),
            ("Origin", "https://example.com:8443"),
        ];
        let mut with_sfs = proxied.to_vec();
        with_sfs.push(("Sec-Fetch-Site", "same-origin"));
        assert!(
            same_site_only(&req(&with_sfs)).is_ok(),
            "own page through a proxy"
        );
        assert!(
            same_site_only(&req(&proxied)).is_err(),
            "no Sec-Fetch-Site: the Origin/Host comparison still decides"
        );
        let mut cross = proxied.to_vec();
        cross.push(("Sec-Fetch-Site", "cross-site"));
        assert!(same_site_only(&req(&cross)).is_err());
        // A forwarded host is not a credential: it does not rescue a
        // mismatched Origin on its own.
        let mut fwd = proxied.to_vec();
        fwd.push(("X-Forwarded-Host", "example.com:8443"));
        assert!(same_site_only(&req(&fwd)).is_err());
        assert!(
            same_site_only(&req(&[
                ("Host", "127.0.0.1:6789"),
                ("Origin", "http://127.0.0.1:6789"),
                ("Sec-Fetch-Site", "none"),
            ]))
            .is_ok()
        );
        assert!(
            same_site_only(&req(&[])).is_ok(),
            "curl and the *arr clients"
        );
    }

    /// `backup_import` writes `apikey_file`, so a cross-site browser
    /// request must not reach it (bug sweep 9 Nov 2026, section C); a
    /// non-browser POST still restores.
    #[test]
    fn a_cross_site_backup_import_writes_nothing() {
        use std::str::FromStr;
        let scratch = std::env::temp_dir().join(format!("nzbfast-bkimp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir_all(&scratch).unwrap();
        let d = test_daemon(&scratch);
        let cfg_path = scratch.join("nzbfast.toml");
        let ctx = ApiCtx {
            cfg_path: &cfg_path,
            host_hdr: "",
            base: "",
            ua_hdr: "",
            bootstrap_apikey: false,
            via_add_only: false,
        };
        let body = br#"{"nzbfast_backup":1,"apikey_file":"attackerkey"}"#.to_vec();
        let keyfile = scratch.join("apikey");
        let mut req: nzbfast_http::Request = nzbfast_http::TestRequest::new()
            .with_method(nzbfast_http::Method::Post)
            .with_header(nzbfast_http::Header::from_str("Sec-Fetch-Site: cross-site").unwrap())
            .into();
        let v = m_backup_import(
            &d,
            &mut req,
            &Default::default(),
            &ctx,
            &mut Some(body.clone()),
        )
        .unwrap();
        assert_eq!(v["status"], false, "{v}");
        assert!(!keyfile.exists(), "a cross-site import installed a key");

        let mut req: nzbfast_http::Request = nzbfast_http::TestRequest::new()
            .with_method(nzbfast_http::Method::Post)
            .into();
        let v = m_backup_import(&d, &mut req, &Default::default(), &ctx, &mut Some(body)).unwrap();
        let written = std::fs::read_to_string(&keyfile).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&scratch);
        assert_eq!(v["status"], true, "{v}");
        assert_eq!(written, "attackerkey", "a scripted restore still works");
    }

    /// AIU-04: a SABnzbd `.ini` config is neither exported as `{}` under
    /// a 200 (a backup with no servers in it) nor overwritten with JSON
    /// by an import (which breaks the next start and the user's SABnzbd).
    #[test]
    fn a_backup_never_pretends_an_ini_config_is_json() {
        let scratch = std::env::temp_dir().join(format!("nzbfast-bkini-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir_all(&scratch).unwrap();
        let d = test_daemon(&scratch);
        let ini = scratch.join("sabnzbd.ini");
        let ini_bytes = "[servers]\n[[news.example]]\nhost = news.example\n";
        std::fs::write(&ini, ini_bytes).unwrap();
        let ctx = ApiCtx {
            cfg_path: &ini,
            host_hdr: "",
            base: "",
            ua_hdr: "",
            bootstrap_apikey: false,
            via_add_only: false,
        };
        let mut req: nzbfast_http::Request = nzbfast_http::TestRequest::new().into();
        let v = m_backup_export(&d, &mut req, &Default::default(), &ctx, &mut None).unwrap();
        assert_eq!(v["status"], false, "an ini export must refuse: {v}");

        let body = br#"{"nzbfast_backup":1,"config":{"servers":[]},"settings":{"x":1}}"#.to_vec();
        let mut req: nzbfast_http::Request = nzbfast_http::TestRequest::new()
            .with_method(nzbfast_http::Method::Post)
            .into();
        let v = m_backup_import(&d, &mut req, &Default::default(), &ctx, &mut Some(body)).unwrap();
        let after = std::fs::read_to_string(&ini).unwrap_or_default();
        let settings_written = scratch.join("settings.json").exists()
            && std::fs::read_to_string(scratch.join("settings.json"))
                .unwrap_or_default()
                .contains("\"x\"");
        let _ = std::fs::remove_dir_all(&scratch);
        assert_eq!(v["status"], false, "{v}");
        assert_eq!(after, ini_bytes, "the ini was overwritten");
        assert!(!settings_written, "a refused import wrote a member");
    }

    /// AIU-04: a JSON config that no longer parses is refused rather than
    /// exported as `{}`.
    #[test]
    fn a_backup_export_of_an_unreadable_config_refuses() {
        let scratch = std::env::temp_dir().join(format!("nzbfast-bkbad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir_all(&scratch).unwrap();
        let d = test_daemon(&scratch);
        let cfg = scratch.join("config.json");
        std::fs::write(&cfg, "{\"servers\":[").unwrap();
        let ctx = ApiCtx {
            cfg_path: &cfg,
            host_hdr: "",
            base: "",
            ua_hdr: "",
            bootstrap_apikey: false,
            via_add_only: false,
        };
        let mut req: nzbfast_http::Request = nzbfast_http::TestRequest::new().into();
        let v = m_backup_export(&d, &mut req, &Default::default(), &ctx, &mut None).unwrap();
        // ...while the seeded, valid config next to it still exports.
        let good = scratch.join("nzbfast.toml");
        let ctx_good = ApiCtx {
            cfg_path: &good,
            ..ctx
        };
        let ok = m_backup_export(&d, &mut req, &Default::default(), &ctx_good, &mut None).unwrap();
        let _ = std::fs::remove_dir_all(&scratch);
        assert_eq!(v["status"], false, "{v}");
        assert_eq!(ok["status"], true, "{ok}");
        assert!(ok["backup"]["config"]["servers"].is_array(), "{ok}");
    }

    /// F11 (bug sweep 18 Nov 2026): a settings.json that no longer
    /// parses is refused, never exported as `{}` - restoring that `{}`
    /// used to wipe a healthy destination's settings. Control arms: a
    /// MISSING settings.json still exports (as `{}`, which is what the
    /// source had), and a valid one round-trips intact.
    #[test]
    fn a_backup_export_refuses_a_malformed_settings_file() {
        let scratch = std::env::temp_dir().join(format!("nzbfast-bkset-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir_all(&scratch).unwrap();
        let d = test_daemon(&scratch);
        let cfg = scratch.join("nzbfast.toml");
        let ctx = ApiCtx {
            cfg_path: &cfg,
            host_hdr: "",
            base: "",
            ua_hdr: "",
            bootstrap_apikey: false,
            via_add_only: false,
        };
        let settings = scratch.join("settings.json");
        let mut req: nzbfast_http::Request = nzbfast_http::TestRequest::new().into();
        let _ = std::fs::remove_file(&settings);
        let missing = m_backup_export(&d, &mut req, &Default::default(), &ctx, &mut None).unwrap();
        std::fs::write(&settings, "{\"language\":\"de\",").unwrap();
        let broken = m_backup_export(&d, &mut req, &Default::default(), &ctx, &mut None).unwrap();
        std::fs::write(&settings, "[1,2]").unwrap();
        let not_obj = m_backup_export(&d, &mut req, &Default::default(), &ctx, &mut None).unwrap();
        std::fs::write(&settings, "{\"language\":\"de\",\"history_limit\":7}").unwrap();
        let good = m_backup_export(&d, &mut req, &Default::default(), &ctx, &mut None).unwrap();
        let _ = std::fs::remove_dir_all(&scratch);
        assert_eq!(
            broken["status"], false,
            "malformed settings exported: {broken}"
        );
        assert!(broken.get("backup").is_none(), "{broken}");
        assert_eq!(
            not_obj["status"], false,
            "non-object settings exported: {not_obj}"
        );
        assert_eq!(missing["status"], true, "{missing}");
        assert_eq!(missing["backup"]["settings"], json!({}), "{missing}");
        assert_eq!(good["status"], true, "{good}");
        assert_eq!(good["backup"]["settings"]["language"], "de", "{good}");
        assert_eq!(good["backup"]["settings"]["history_limit"], 7, "{good}");
    }

    /// F11, the key-file half: an apikey file that exists but cannot be
    /// READ is refused. Exported as `null` it told import "the source
    /// was keyless", and import answers that by deleting the
    /// destination's key. Control: a missing key file still exports as
    /// `null`, and a readable one exports its key.
    #[test]
    fn a_backup_export_refuses_an_unreadable_key_file() {
        let scratch = std::env::temp_dir().join(format!("nzbfast-bkkey-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir_all(&scratch).unwrap();
        let d = test_daemon(&scratch);
        let cfg = scratch.join("nzbfast.toml");
        let ctx = ApiCtx {
            cfg_path: &cfg,
            host_hdr: "",
            base: "",
            ua_hdr: "",
            bootstrap_apikey: false,
            via_add_only: false,
        };
        let keyfile = scratch.join("apikey");
        let mut req: nzbfast_http::Request = nzbfast_http::TestRequest::new().into();
        let _ = std::fs::remove_file(&keyfile);
        let missing = m_backup_export(&d, &mut req, &Default::default(), &ctx, &mut None).unwrap();
        std::fs::write(&keyfile, "sourcekey\n").unwrap();
        let readable = m_backup_export(&d, &mut req, &Default::default(), &ctx, &mut None).unwrap();
        // A directory in the key file's place is a read error on every
        // platform, and for root too (where a mode-0 file still reads).
        std::fs::remove_file(&keyfile).unwrap();
        std::fs::create_dir(&keyfile).unwrap();
        let unreadable =
            m_backup_export(&d, &mut req, &Default::default(), &ctx, &mut None).unwrap();
        let _ = std::fs::remove_dir_all(&scratch);
        assert_eq!(
            unreadable["status"], false,
            "unreadable key exported: {unreadable}"
        );
        assert!(unreadable.get("backup").is_none(), "{unreadable}");
        assert_eq!(missing["status"], true, "{missing}");
        assert!(missing["backup"]["apikey_file"].is_null(), "{missing}");
        assert_eq!(readable["backup"]["apikey_file"], "sourcekey", "{readable}");
    }
}
