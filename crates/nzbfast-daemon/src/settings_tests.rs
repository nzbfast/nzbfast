//! Unit tests for `serve::settings` (§106 phase 3): the pure shaping
//! helpers, the settings-table invariants, and the `set_*` validators
//! driven against the in-memory Daemon fixture. No sockets, no network.

use super::super::testutil::test_daemon;
use super::*;

/// House temp-dir pattern, with Drop cleanup so a failing assertion
/// still removes the directory.
struct TmpDir(PathBuf);

impl TmpDir {
    fn new(name: &str) -> TmpDir {
        let p = std::env::temp_dir().join(format!("nzbfast-set-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TmpDir(p)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn daemon_in(name: &str) -> (TmpDir, Arc<Daemon>) {
    let t = TmpDir::new(name);
    let d = test_daemon(&t.0);
    (t, d)
}

// ---- annotate_patterns -------------------------------------------------

#[test]
fn annotate_patterns_leaves_non_arrays_alone() {
    let obj = json!({"match": "("});
    assert_eq!(annotate_patterns(obj.clone()), obj);
    assert_eq!(annotate_patterns(json!("plain")), json!("plain"));
    assert_eq!(annotate_patterns(Value::Null), Value::Null);
}

#[test]
fn annotate_patterns_flags_only_bad_rules() {
    let out = annotate_patterns(json!([
        {"match": "foo", "not_match": "bar"},
        {"match": "(", "not_match": ".*"},
        {"match": 7},
        {},
        "not an object",
    ]));
    let out = out.as_array().unwrap();
    // Ok verdicts are omitted entirely, so a clean rule is untouched.
    assert_eq!(out[0], json!({"match": "foo", "not_match": "bar"}));
    assert_eq!(out[1]["match_verdict"], json!("literal"));
    assert_eq!(out[1]["not_verdict"], json!("matches_everything"));
    // Non-string and missing patterns are treated as "", which is Ok.
    assert!(out[2].get("match_verdict").is_none());
    assert!(out[2].get("not_verdict").is_none());
    assert_eq!(out[3], json!({}));
    // A non-object entry passes through unchanged.
    assert_eq!(out[4], json!("not an object"));
}

// ---- rules_save_warning ------------------------------------------------

/// #18 save-time warning: fires only for the two rules settings, only on
/// patterns that will not compile, and never panics on the shapes the
/// API can hand it (empty clear, malformed JSON that apply already
/// rejected, non-object entries).
#[test]
fn rules_save_warning_names_the_rule_and_carries_the_engine_error() {
    let rules = r#"[{"name":"animes","match":"(unclosed"},{"match":"1080p","not_match":"[a-"}]"#;
    let w = rules_save_warning("smart_folders", rules).expect("must warn");
    assert!(w.contains("\"animes\"") && w.contains("(unclosed"), "{w}");
    assert!(w.contains("rule 2") && w.contains("[a-"), "{w}");
    assert!(
        w.contains("closing"),
        "the engine's reason must ride along: {w}"
    );

    // Valid-but-dangerous compiles say nothing at save time; the row
    // annotation carries those (a deliberate last-rule catch-all would
    // otherwise toast on every re-save).
    assert_eq!(
        rules_save_warning("smart_folders", r#"[{"match":".*"}]"#),
        None
    );
    assert_eq!(
        rules_save_warning("smart_folders", r#"[{"match":"!*"}]"#),
        None
    );
    // Nor does a wildcard pattern: it does not compile as a regex, but
    // that is the glob arm working rather than a mistake to report, and a
    // toast here would nag about a rule that does what it says (§104.2).
    assert_eq!(
        rules_save_warning(
            "smart_folders",
            r#"[{"match":"*anime*","not_match":"*.sample.*"}]"#
        ),
        None
    );
    // Only the two rules settings are judged, and junk never panics.
    assert_eq!(rules_save_warning("watchlist", rules), None);
    assert_eq!(rules_save_warning("smart_folders", ""), None);
    assert_eq!(rules_save_warning("smart_folders", "not json"), None);
    assert_eq!(
        rules_save_warning("smart_folders", r#"["not an object", 7]"#),
        None
    );
    // The custom-category editor rides the same engine.
    let cats = r#"[{"slug":"a","name":"Anime","match":"(unclosed","base":"tv"}]"#;
    let w = rules_save_warning("custom_categories", cats).expect("cats must warn");
    assert!(w.contains("\"Anime\""), "{w}");
}

// ---- prefer_external_unrar_warning -------------------------------------

/// TODO 60a: the save is ACCEPTED either way - the assertion here is
/// about what rides alongside it. Only the way ON warns, only when the
/// probe finds nothing, and only for this setting's name.
#[test]
fn prefer_external_unrar_warning_fires_only_when_turning_it_on_without_unrar() {
    let missing = || false;
    let present = || true;
    let w = prefer_external_unrar_warning_with("prefer_external_unrar", "1", missing)
        .expect("must warn");
    assert!(w.contains("unrar is not installed"), "{w}");
    // The dashboard shows this verbatim, and two suites assert a config
    // save carries no "error" - a warning that spelled the word would
    // read as a rejection to both the reader and the assert.
    assert!(!w.contains("error"), "a warning must not read as one: {w}");
    // SAB-style truthy spellings are the same save.
    assert!(prefer_external_unrar_warning_with("prefer_external_unrar", "True", missing).is_some());

    // Nothing to warn about: unrar is there, or the user is turning the
    // setting OFF, or this is some other setting entirely.
    assert_eq!(
        prefer_external_unrar_warning_with("prefer_external_unrar", "1", present),
        None
    );
    assert_eq!(
        prefer_external_unrar_warning_with("prefer_external_unrar", "0", missing),
        None
    );
    assert_eq!(
        prefer_external_unrar_warning_with("par_cleanup", "1", missing),
        None
    );
}

/// What the REAL probe can be held to on a box whose PATH is whatever
/// it is: it answers rather than panicking, it is stable across calls
/// (it stats, it does not spawn, so there is nothing to be flaky
/// about), and the OFF direction is unconditional - a box with no unrar
/// must still be able to turn the setting off in silence.
#[test]
fn unrar_probe_is_stable_and_never_warns_on_the_way_off() {
    let a = prefer_external_unrar_warning("prefer_external_unrar", "1");
    let b = prefer_external_unrar_warning("prefer_external_unrar", "1");
    assert_eq!(a, b);
    assert_eq!(
        prefer_external_unrar_warning("prefer_external_unrar", "0"),
        None
    );
}

// ---- shape_only / path_str ---------------------------------------------

#[test]
fn shape_only_counts_chars_not_bytes() {
    assert_eq!(shape_only(""), "(empty)");
    assert_eq!(shape_only("abc"), "(3 chars, not logged)");
    // 4 chars but 5 bytes: the count must be characters.
    assert_eq!(shape_only("über"), "(4 chars, not logged)");
}

#[test]
fn path_str_maps_none_to_empty() {
    assert_eq!(path_str(&None), "");
    assert_eq!(path_str(&Some(PathBuf::from("/a/b"))), "/a/b");
}

// ---- the settings table -------------------------------------------------

#[test]
fn settings_table_names_are_unique_and_nonempty() {
    let mut seen = std::collections::HashSet::new();
    for s in settings() {
        assert!(!s.name.is_empty(), "a settings row has an empty name");
        assert!(seen.insert(s.name), "duplicate settings row {:?}", s.name);
    }
    assert!(setting("history_rows").is_some());
    assert!(setting("no_such_setting_ever").is_none());
}

// ---- numeric validators -------------------------------------------------

#[test]
fn set_index_gapfill_validates_and_stores() {
    let (_t, d) = daemon_in("gapfill");
    d.index_gapfill.store(7, Ordering::Relaxed);
    let e = set_index_gapfill(&d, "index_gapfill", "x").unwrap_err();
    assert!(e.contains("not a number"), "{e}");
    let e = set_index_gapfill(&d, "index_gapfill", "101").unwrap_err();
    assert!(e.contains("0-100"), "{e}");
    assert_eq!(d.index_gapfill.load(Ordering::Relaxed), 7);
    assert_eq!(
        set_index_gapfill(&d, "index_gapfill", "50").unwrap(),
        (true, json!(50))
    );
    assert_eq!(d.index_gapfill.load(Ordering::Relaxed), 50);
}

#[test]
fn set_index_fold_secs_validates_and_stores() {
    let (_t, d) = daemon_in("fold_secs");
    d.index_fold_secs
        .store(Daemon::FOLD_SECS_DEFAULT, Ordering::Relaxed);
    let e = set_index_fold_secs(&d, "index_fold_secs", "x").unwrap_err();
    assert!(e.contains("not a number"), "{e}");
    // 0 is refused: the fold has no "off", its cursor must follow the top.
    let e = set_index_fold_secs(&d, "index_fold_secs", "0").unwrap_err();
    assert!(e.contains("seconds per fold slice"), "{e}");
    let e = set_index_fold_secs(&d, "index_fold_secs", "31").unwrap_err();
    assert!(e.contains("seconds per fold slice"), "{e}");
    assert_eq!(
        d.index_fold_secs.load(Ordering::Relaxed),
        Daemon::FOLD_SECS_DEFAULT
    );
    assert_eq!(
        set_index_fold_secs(&d, "index_fold_secs", " 10 ").unwrap(),
        (true, json!(10))
    );
    assert_eq!(d.index_fold_secs.load(Ordering::Relaxed), 10);
}

#[test]
fn set_index_probe7z_budget_validates_and_stores() {
    let (_t, d) = daemon_in("probe7z");
    d.index_probe7z_budget.store(150, Ordering::Relaxed);
    let e = set_index_probe7z_budget(&d, "index_probe7z_budget", "x").unwrap_err();
    assert!(e.contains("not a number"), "{e}");
    let e = set_index_probe7z_budget(&d, "index_probe7z_budget", "2001").unwrap_err();
    assert!(e.contains("0-2000"), "{e}");
    assert_eq!(d.index_probe7z_budget.load(Ordering::Relaxed), 150);
    assert_eq!(
        set_index_probe7z_budget(&d, "index_probe7z_budget", "0").unwrap(),
        (true, json!(0))
    );
    assert_eq!(d.index_probe7z_budget.load(Ordering::Relaxed), 0);
}

#[test]
fn set_index_nzbimport_budget_validates_and_stores() {
    let (_t, d) = daemon_in("nzbimport");
    d.index_nzbimport_budget.store(300, Ordering::Relaxed);
    let e = set_index_nzbimport_budget(&d, "index_nzbimport_budget", "x").unwrap_err();
    assert!(e.contains("not a number"), "{e}");
    let e = set_index_nzbimport_budget(&d, "index_nzbimport_budget", "2001").unwrap_err();
    assert!(e.contains("0-2000"), "{e}");
    assert_eq!(d.index_nzbimport_budget.load(Ordering::Relaxed), 300);
    assert_eq!(
        set_index_nzbimport_budget(&d, "index_nzbimport_budget", "0").unwrap(),
        (true, json!(0))
    );
    assert_eq!(d.index_nzbimport_budget.load(Ordering::Relaxed), 0);
}

#[test]
fn set_bench_interval_validates_and_stores() {
    let (_t, d) = daemon_in("bench");
    d.bench.interval.store(3, Ordering::Relaxed);
    let e = set_bench_interval(&d, "bench_interval", "x").unwrap_err();
    assert!(e.contains("not a number"), "{e}");
    let e = set_bench_interval(&d, "bench_interval", "721").unwrap_err();
    assert!(e.contains("0-720"), "{e}");
    assert_eq!(d.bench.interval.load(Ordering::Relaxed), 3);
    assert_eq!(
        set_bench_interval(&d, "bench_interval", "12").unwrap(),
        (true, json!(12))
    );
    assert_eq!(d.bench.interval.load(Ordering::Relaxed), 12);
}

#[test]
fn set_history_rows_rejects_out_of_range() {
    let (_t, d) = daemon_in("histrows");
    d.history_rows.store(30, Ordering::Relaxed);
    for bad in ["0", "201"] {
        let e = set_history_rows(&d, "history_rows", bad).unwrap_err();
        assert!(e.contains("1-200"), "{e}");
    }
    assert_eq!(d.history_rows.load(Ordering::Relaxed), 30);
    assert_eq!(
        set_history_rows(&d, "history_rows", "25").unwrap(),
        (true, json!(25))
    );
    assert_eq!(d.history_rows.load(Ordering::Relaxed), 25);
}

#[test]
fn set_out_umask_octal_range_and_empty_clear() {
    let (_t, d) = daemon_in("umask");
    d.out_umask.store(0o11, Ordering::Relaxed);
    for bad in ["9x", "1777"] {
        let e = set_out_umask(&d, "out_umask", bad).unwrap_err();
        assert!(e.contains("octal"), "{e}");
    }
    assert_eq!(d.out_umask.load(Ordering::Relaxed), 0o11);
    // Empty is the documented way back to "process umask": u32::MAX.
    assert_eq!(
        set_out_umask(&d, "out_umask", "").unwrap(),
        (true, json!(""))
    );
    assert_eq!(d.out_umask.load(Ordering::Relaxed), u32::MAX);
    assert_eq!(
        set_out_umask(&d, "out_umask", "022").unwrap(),
        (true, json!("022"))
    );
    assert_eq!(d.out_umask.load(Ordering::Relaxed), 0o22);
}

#[test]
fn set_spot_backfill_rejects_and_clamps() {
    let (_t, d) = daemon_in("spotbf");
    d.spot.backfill.store(5_000, Ordering::Relaxed);
    let e = set_spot_backfill(&d, "spot_backfill", "x").unwrap_err();
    assert!(e.contains("expected a number"), "{e}");
    assert_eq!(d.spot.backfill.load(Ordering::Relaxed), 5_000);
    assert_eq!(
        set_spot_backfill(&d, "spot_backfill", "10").unwrap(),
        (true, json!(1_000))
    );
    assert_eq!(
        set_spot_backfill(&d, "spot_backfill", "9999999").unwrap(),
        (true, json!(1_000_000))
    );
    assert_eq!(
        set_spot_backfill(&d, "spot_backfill", "50000").unwrap(),
        (true, json!(50_000))
    );
    assert_eq!(d.spot.backfill.load(Ordering::Relaxed), 50_000);
}

/// The two halves of the catalogue-breadth rung, and the asymmetry
/// between them: `spot_deepen` is a cheap OVER rate that may be 0, and
/// `spot_resolve` is the one that spends a HEAD plus BODYs per spot, so
/// it is capped two orders of magnitude lower. Neither has a floor -
/// 0 is a real answer for both, and clamping it up would make the off
/// switch silently on.
#[test]
fn the_spot_depth_settings_take_zero_and_cap_apart() {
    let (_t, d) = daemon_in("spotdepth");
    for (name, set) in [
        (
            "spot_deepen",
            &set_spot_deepen as &dyn Fn(&Arc<Daemon>, &str, &str) -> _,
        ),
        ("spot_resolve", &set_spot_resolve),
    ] {
        let e = set(&d, name, "later").unwrap_err();
        assert!(e.contains("expected a number"), "{name}: {e}");
        assert_eq!(set(&d, name, "0").unwrap(), (true, json!(0)), "{name} off");
    }
    assert_eq!(d.spot.deepen.load(Ordering::Relaxed), 0);
    assert_eq!(d.spot.resolve.load(Ordering::Relaxed), 0);

    assert_eq!(
        set_spot_deepen(&d, "spot_deepen", "99999999").unwrap(),
        (true, json!(1_000_000)),
        "the history rate is capped at one pass' worth of OVER"
    );
    assert_eq!(
        set_spot_resolve(&d, "spot_resolve", "99999999").unwrap(),
        (true, json!(1_000)),
        "the fetch budget is capped far lower - it costs articles"
    );
    assert_eq!(
        set_spot_deepen(&d, "spot_deepen", "20000").unwrap(),
        (true, json!(20_000))
    );
    assert_eq!(d.spot.deepen.load(Ordering::Relaxed), 20_000);
}

// ---- word-list validators -----------------------------------------------

#[test]
fn set_verify_mode_moves_the_flag_pair() {
    let (_t, d) = daemon_in("verify");
    d.fast_verify.store(true, Ordering::Relaxed);
    d.verify_lean.store(true, Ordering::Relaxed);
    let e = set_verify_mode(&d, "verify_mode", "warp").unwrap_err();
    assert!(e.contains("full, fast, or lean"), "{e}");
    assert!(d.fast_verify.load(Ordering::Relaxed));
    assert!(d.verify_lean.load(Ordering::Relaxed));
    for (mode, fast, lean) in [
        ("full", false, false),
        ("fast", true, false),
        ("lean", true, true),
    ] {
        assert_eq!(
            set_verify_mode(&d, "verify_mode", mode).unwrap(),
            (true, json!(mode))
        );
        assert_eq!(d.fast_verify.load(Ordering::Relaxed), fast, "{mode}");
        assert_eq!(d.verify_lean.load(Ordering::Relaxed), lean, "{mode}");
    }
    // The echo is the trimmed word.
    assert_eq!(
        set_verify_mode(&d, "verify_mode", " fast ").unwrap(),
        (true, json!("fast"))
    );
}

#[test]
fn set_quota_period_accepts_both_cases() {
    let (_t, d) = daemon_in("quotap");
    d.quota.period.store(b'd', Ordering::Relaxed);
    let e = set_quota_period(&d, "quota_period", "y").unwrap_err();
    assert!(e.contains("d, w or m"), "{e}");
    assert_eq!(d.quota.period.load(Ordering::Relaxed), b'd');
    // §129 2g: weekly joined the menu.
    assert_eq!(
        set_quota_period(&d, "quota_period", "W").unwrap(),
        (true, json!("w"))
    );
    assert_eq!(d.quota.period.load(Ordering::Relaxed), b'w');
    assert_eq!(
        set_quota_period(&d, "quota_period", "M").unwrap(),
        (true, json!("m"))
    );
    assert_eq!(d.quota.period.load(Ordering::Relaxed), b'm');
    assert_eq!(
        set_quota_period(&d, "quota_period", "d").unwrap(),
        (true, json!("d"))
    );
    assert_eq!(d.quota.period.load(Ordering::Relaxed), b'd');
}

#[test]
fn set_password_prompt_lowercases_and_rejects() {
    let (_t, d) = daemon_in("pwprompt");
    *d.password_prompt.lock_ok() = "done".to_string();
    let e = set_password_prompt(&d, "password_prompt", "sometimes").unwrap_err();
    assert!(e.contains("now, done or never"), "{e}");
    assert_eq!(*d.password_prompt.lock_ok(), "done");
    assert_eq!(
        set_password_prompt(&d, "password_prompt", "NOW").unwrap(),
        (true, json!("now"))
    );
    assert_eq!(*d.password_prompt.lock_ok(), "now");
}

#[test]
fn set_failure_link_word_list() {
    let (_t, d) = daemon_in("faillink");
    *d.automation.failure_link.lock_ok() = "off".to_string();
    let e = set_failure_link(&d, "failure_link", "bogus").unwrap_err();
    assert!(e.contains("off, report or regrab"), "{e}");
    assert_eq!(*d.automation.failure_link.lock_ok(), "off");
    assert_eq!(
        set_failure_link(&d, "failure_link", "regrab").unwrap(),
        (true, json!("regrab"))
    );
    assert_eq!(*d.automation.failure_link.lock_ok(), "regrab");
}

#[test]
fn set_update_url_requires_http_or_empty() {
    let (_t, d) = daemon_in("updurl");
    *d.update.url.lock_ok() = "https://known.invalid/u.json".to_string();
    let e = set_update_url(&d, "update_url", "ftp://mirror").unwrap_err();
    assert!(e.contains("http(s)"), "{e}");
    assert_eq!(*d.update.url.lock_ok(), "https://known.invalid/u.json");
    assert_eq!(
        set_update_url(&d, "update_url", "https://example.invalid/m.json").unwrap(),
        (true, json!("https://example.invalid/m.json"))
    );
    assert_eq!(*d.update.url.lock_ok(), "https://example.invalid/m.json");
    // Empty disables checks and is allowed.
    assert_eq!(
        set_update_url(&d, "update_url", "").unwrap(),
        (true, json!(""))
    );
    assert_eq!(*d.update.url.lock_ok(), "");
}

#[test]
fn set_predb_server_shape_checks_and_default_fallback() {
    let (_t, d) = daemon_in("predbsrv");
    assert_eq!(
        set_predb_server(&d, "predb_server", "irc.example.net:7000").unwrap(),
        (true, json!("irc.example.net:7000"))
    );
    let e = set_predb_server(&d, "predb_server", "bad host").unwrap_err();
    assert!(e.contains("host or host:port"), "{e}");
    let e = set_predb_server(&d, "predb_server", "host:xx").unwrap_err();
    assert!(e.contains("port number"), "{e}");
    assert_eq!(*d.predb.server.lock_ok(), "irc.example.net:7000");
    // Empty falls back to the built-in default host.
    let (live, echo) = set_predb_server(&d, "predb_server", "").unwrap();
    assert!(live);
    assert_eq!(echo, json!(nzbkit::predb::DEFAULT_HOST));
    assert_eq!(*d.predb.server.lock_ok(), nzbkit::predb::DEFAULT_HOST);
}

#[test]
fn set_ui_locale_membership_and_empty_auto() {
    let (_t, d) = daemon_in("uilocale");
    *d.ui_locale.lock_ok() = "en".to_string();
    let e = set_ui_locale(&d, "ui_locale", "xx").unwrap_err();
    assert!(e.contains("ui_locale: one of"), "{e}");
    assert_eq!(*d.ui_locale.lock_ok(), "en");
    assert_eq!(
        set_ui_locale(&d, "ui_locale", "DE").unwrap(),
        (true, json!("de"))
    );
    assert_eq!(*d.ui_locale.lock_ok(), "de");
    assert_eq!(
        set_ui_locale(&d, "ui_locale", "").unwrap(),
        (true, json!(""))
    );
    assert_eq!(*d.ui_locale.lock_ok(), "");
}

/// §141 (issue #33). The default is SABnzbd's `*`; a list narrows it;
/// empty turns the header off. Everything else is refused HERE, because
/// the value goes into a response header verbatim and tiny_http header
/// values are ASCII - CR and LF included.
#[test]
fn set_cors_origin_gates_the_charset_and_normalizes_the_list() {
    let (_t, d) = daemon_in("cors");
    assert_eq!(*d.auth.cors_origin.lock_ok(), CORS_DEFAULT);

    // The permissive default round-trips, whitespace and all.
    assert_eq!(
        set_cors_origin(&d, "cors_origin", " * ").unwrap(),
        (true, json!("*"))
    );
    // A list is trimmed and rejoined so the emit side can split on ','.
    assert_eq!(
        set_cors_origin(
            &d,
            "cors_origin",
            "https://a.example ,, moz-extension://abc-123,http://[::1]:6789",
        )
        .unwrap(),
        (
            true,
            json!("https://a.example, moz-extension://abc-123, http://[::1]:6789")
        )
    );
    // Empty is a real value: no header at all.
    assert_eq!(
        set_cors_origin(&d, "cors_origin", "").unwrap(),
        (true, json!(""))
    );
    assert_eq!(*d.auth.cors_origin.lock_ok(), "");

    // Response splitting, a bare host with no scheme, a path, a space,
    // and a quote are all refused - and none of them lands.
    for bad in [
        "https://x.example\r\nX-Evil: 1",
        "https://x.example\nX-Evil: 1",
        "example.com",
        "https://x.example/path",
        "https://x.example/",
        "https://x example",
        // No scheme separator at all, and an empty half either side.
        "://x.example",
        "https://",
        "https://\"x\".example",
        // Non-ASCII cannot even be built into a tiny_http header.
        "https://ünicode.example",
    ] {
        assert!(
            set_cors_origin(&d, "cors_origin", bad).is_err(),
            "accepted {bad:?}"
        );
        assert_eq!(
            *d.auth.cors_origin.lock_ok(),
            "",
            "{bad:?} was stored anyway"
        );
    }

    // A browser accepts exactly one value, so `*` plus named origins is
    // a setting half of which would silently do nothing.
    assert!(set_cors_origin(&d, "cors_origin", "*, https://a.example").is_err());
}

/// Gemini 14 Oct 2026 sweep, M13: the three bounded counts clamp in
/// u64 BEFORE narrowing. `(v as u32).min(..)` wrapped 2^32 to 0 first,
/// so the largest possible typo landed at the floor - a hold count of
/// 0, a heal sweep that starts nothing - instead of the ceiling.
#[test]
fn bounded_counts_clamp_before_they_narrow() {
    let (_t, d) = daemon_in("narrow");
    let wrap = (1u64 << 32).to_string();
    assert_eq!(
        apply_setting(&d, "alt_hold_count", &wrap).unwrap().1,
        json!(10)
    );
    assert_eq!(
        apply_setting(&d, "alt_max_copies", &wrap).unwrap().1,
        json!(10)
    );
    assert_eq!(
        apply_setting(&d, "heal_auto_max_jobs", &wrap).unwrap().1,
        json!(super::super::heal::MAX_HEAL_JOBS)
    );
}

/// Gemini 14 Oct 2026 sweep, M13, the restore half: a settings.json
/// value meets the setter's rule. `alt_max_copies` had no clamp at all
/// (a saved 0 made every spare read as already spent), the other two
/// wrapped like the setters did, and `cors_origin` was installed
/// without the shape check its setter makes.
#[test]
fn restored_settings_meet_the_setters_rules() {
    let (_t, d) = daemon_in("restorebounds");
    let saved = json!({
        "alt_hold_count": 1u64 << 32,
        "alt_max_copies": 0,
        "heal_auto_max_jobs": 1u64 << 32,
        "cors_origin": "https://a.example/path",
    });
    crate::settings_restore::restore_ui_and_index_settings(&d, saved.as_object().unwrap());
    assert_eq!(d.alt.hold_count.load(Ordering::Relaxed), 10);
    assert_eq!(d.alt.max_copies.load(Ordering::Relaxed), 1);
    assert_eq!(
        d.heal_auto.max_jobs.load(Ordering::Relaxed) as usize,
        super::super::heal::MAX_HEAL_JOBS
    );
    assert_eq!(
        *d.auth.cors_origin.lock_ok(),
        CORS_DEFAULT,
        "a malformed saved origin must leave the default in place"
    );
    // A saved EMPTY string still survives as "send no header".
    let saved = json!({"cors_origin": ""});
    crate::settings_restore::restore_ui_and_index_settings(&d, saved.as_object().unwrap());
    assert_eq!(*d.auth.cors_origin.lock_ok(), "");
}

#[cfg(feature = "indexer")]
#[test]
fn set_index_evict_order_membership() {
    let (_t, d) = daemon_in("evictord");
    *d.index_evict.order.lock_ok() = "ladder".to_string();
    let e = set_index_evict_order(&d, "index_evict_order", "sideways").unwrap_err();
    assert!(e.contains("index_evict_order"), "{e}");
    assert_eq!(*d.index_evict.order.lock_ok(), "ladder");
    assert_eq!(
        set_index_evict_order(&d, "index_evict_order", "Oldest").unwrap(),
        (true, json!("oldest"))
    );
    assert_eq!(*d.index_evict.order.lock_ok(), "oldest");
}

#[cfg(feature = "indexer")]
#[test]
fn set_index_evict_kinds_validates_and_dedups() {
    let (_t, d) = daemon_in("evictkinds");
    // A slug-shaped token ("junk") is a valid custom kind since the
    // 27 Aug 2026 widening; only a malformed one is refused.
    let e = set_index_evict_kinds(&d, "index_evict_kinds", "movie,ju nk").unwrap_err();
    assert!(e.contains("unknown kind"), "{e}");
    assert_eq!(
        set_index_evict_kinds(&d, "index_evict_kinds", "Movie, tv, movie").unwrap(),
        (true, json!(["movie", "tv"]))
    );
    assert_eq!(*d.index_evict.kinds.lock_ok(), vec!["movie", "tv"]);
}

#[cfg(feature = "indexer")]
#[test]
fn set_index_keep_kinds_validates_and_dedups() {
    let (_t, d) = daemon_in("keepkinds");
    let e = set_index_keep_kinds(&d, "index_keep_kinds", "tv,ju nk").unwrap_err();
    assert!(e.contains("index_keep_kinds"), "{e}");
    assert!(
        d.index_evict.keep_kinds.lock_ok().is_empty(),
        "refused = unstored"
    );
    assert_eq!(
        set_index_keep_kinds(&d, "index_keep_kinds", "TV, movie, tv").unwrap(),
        (true, json!(["tv", "movie"]))
    );
    assert_eq!(*d.index_evict.keep_kinds.lock_ok(), vec!["tv", "movie"]);
    // Clearing the exemption is spelling it empty.
    assert_eq!(
        set_index_keep_kinds(&d, "index_keep_kinds", "").unwrap(),
        (true, json!([] as [&str; 0]))
    );
    assert!(d.index_evict.keep_kinds.lock_ok().is_empty());
}

#[cfg(feature = "indexer")]
#[test]
fn set_index_evict_scope_membership() {
    let (_t, d) = daemon_in("evictscope");
    *d.index_evict.scope.lock_ok() = "all".to_string();
    let e = set_index_evict_scope(&d, "index_evict_scope", "sideways").unwrap_err();
    assert!(e.contains("index_evict_scope"), "{e}");
    assert_eq!(*d.index_evict.scope.lock_ok(), "all");
    assert_eq!(
        set_index_evict_scope(&d, "index_evict_scope", "Junk_Incomplete").unwrap(),
        (true, json!("junk_incomplete"))
    );
    assert_eq!(*d.index_evict.scope.lock_ok(), "junk_incomplete");
    // "" is a hand-edited file's spelling of the default; stored canonical.
    assert_eq!(
        set_index_evict_scope(&d, "index_evict_scope", "").unwrap(),
        (true, json!("all"))
    );
}

#[cfg(feature = "indexer")]
#[test]
fn set_index_evict_headroom_range() {
    let (_t, d) = daemon_in("evicthr");
    let e = set_index_evict_headroom(&d, "index_evict_headroom", "60").unwrap_err();
    assert!(e.contains("at most 50"), "{e}");
    assert_eq!(
        d.index_evict.headroom.load(Ordering::Relaxed),
        10,
        "refused = unstored, the seeded default stands"
    );
    assert!(set_index_evict_headroom(&d, "index_evict_headroom", "ten").is_err());
    assert_eq!(
        set_index_evict_headroom(&d, "index_evict_headroom", "0").unwrap(),
        (true, json!(0))
    );
    assert_eq!(
        set_index_evict_headroom(&d, "index_evict_headroom", "25").unwrap(),
        (true, json!(25))
    );
    assert_eq!(d.index_evict.headroom.load(Ordering::Relaxed), 25);
    // And the policy the engine sees carries all three new controls.
    *d.index_evict.keep_kinds.lock_ok() = vec!["tv".into()];
    *d.index_evict.scope.lock_ok() = "junk_incomplete".to_string();
    let p = d.evict_policy();
    assert_eq!(p.headroom_pct, Some(25));
    assert_eq!(p.keep_kinds, vec!["tv"]);
    assert_eq!(p.scope, nzbkit::index::EvictScope::JunkOrIncomplete);
}

/// The requests-per-day dial can only ever spend LESS. Every path in
/// and out of the setting is checked for that here: an unknown name is
/// refused rather than dropped, the resolved list is a subset of the
/// built-in menu, the empty default is the full four (the ceiling), and
/// an all-unticked list is refused rather than stored as the empty
/// default - which would silently mean "measure everything".
#[cfg(feature = "indexer")]
#[test]
fn scoreboard_cats_can_only_reduce_the_daily_requests() {
    let (_t, d) = daemon_in("sbcats");
    let labels = |d: &Arc<Daemon>| -> Vec<&'static str> {
        d.scoreboard_categories()
            .into_iter()
            .map(|(_, l)| l)
            .collect()
    };
    // Nothing stored = every category, which is the most this ever asks
    // for: four requests a day.
    assert_eq!(labels(&d), vec!["movies", "tv", "audio", "books"]);

    // A name outside the menu cannot buy a fifth request - and it fails
    // loudly rather than being quietly ignored.
    let e = set_scoreboard_cats(&d, "scoreboard_cats", "movies,anime").unwrap_err();
    assert!(e.contains("unknown category"), "{e}");
    assert_eq!(labels(&d), vec!["movies", "tv", "audio", "books"]);

    // A subset, case-folded and de-duplicated, and reported back in the
    // built-in order rather than the order it was typed.
    assert_eq!(
        set_scoreboard_cats(&d, "scoreboard_cats", "TV, movies, tv").unwrap(),
        (true, json!(["tv", "movies"]))
    );
    assert_eq!(labels(&d), vec!["movies", "tv"]);

    // The floor: one category, one request a day.
    set_scoreboard_cats(&d, "scoreboard_cats", "books").unwrap();
    assert_eq!(labels(&d), vec!["books"]);

    // All boxes cleared is refused. Stored, it would parse to the empty
    // list, which means ALL FOUR - the opposite of what was asked.
    let e = set_scoreboard_cats(&d, "scoreboard_cats", " , ").unwrap_err();
    assert!(e.contains("at least one category"), "{e}");
    assert_eq!(labels(&d), vec!["books"]);

    // Emptying it deliberately returns to the full sample.
    set_scoreboard_cats(&d, "scoreboard_cats", "").unwrap();
    assert_eq!(labels(&d), vec!["movies", "tv", "audio", "books"]);
}

/// Arming the size cap wakes the scan loop, because that loop is what
/// enforces it (`evict_between_passes`, once per pass) and its sleep
/// is the full `index_interval_secs` on any install with something to
/// scan. Spotnet going default-on (129f293e) gave every groupless
/// install something to scan, which turned "switch on the cap" into a
/// 15-minute wait and reddened the nightly `index_size_cap` suite.
///
/// A `Notify` with no waiter stores a permit, so "was the loop woken?"
/// is readable after the fact: `notified()` returns at once iff a permit
/// is banked. Checked before as well as after - the assertion means
/// nothing if the fixture already had one.
#[cfg(feature = "indexer")]
#[test]
fn arming_the_size_cap_wakes_the_scan_loop() {
    let (_t, d) = daemon_in("evictwake");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let woken = |d: &Arc<Daemon>| {
        rt.block_on(async {
            tokio::time::timeout(std::time::Duration::from_millis(50), d.scan_now.notified())
                .await
                .is_ok()
        })
    };
    assert!(!woken(&d), "the fixture starts with no permit banked");

    // The cap alone, with the switch still off, deletes nothing - so it
    // has no reason to wake anyone.
    assert!(apply_setting(&d, "index_max_bytes", "1").is_ok());
    assert!(!woken(&d), "a cap with eviction off must not wake the loop");

    assert!(apply_setting(&d, "index_evict", "1").is_ok());
    assert!(woken(&d), "the switch going on must wake the scan loop");

    // ...and a cap CHANGED while the switch is already on is the same
    // event arriving by the other door.
    assert!(apply_setting(&d, "index_max_bytes", "2").is_ok());
    assert!(woken(&d), "a cap set under a live switch must wake it too");

    // Switching off is not urgent: nothing is waiting to be deleted.
    assert!(apply_setting(&d, "index_evict", "0").is_ok());
    assert!(!woken(&d), "switching eviction off must not wake the loop");
}

/// The metadata pause is only worth having if the lanes actually read
/// it. Three places have to agree - the allowlist arm, the atomic, and
/// `park_metadata_lanes`, which is the one thing the lanes consult - and
/// a break in any of them is SILENT: the setting saves, `get_config`
/// echoes it back, the settings row ticks, and TMDB keeps being asked.
/// So this drives the real `apply_setting` door and asserts on the park.
#[cfg(feature = "indexer")]
#[test]
fn pausing_metadata_parks_the_lanes_and_resuming_releases_them() {
    let (_t, d) = daemon_in("enrich-pause");
    // The fixture ships with the indexer OFF, which parks the lanes for
    // its own reason and would make every arm below read true.
    //
    // Every park below is asked for ZERO seconds, so the true arm sleeps
    // for no time at all and the return value is the whole assertion.
    d.index_enabled.store(true, Ordering::Relaxed);
    assert!(
        !d.park_metadata_lanes(0),
        "indexer on and nothing paused: the lanes must run"
    );

    assert!(apply_setting(&d, "enrich_paused", "1").is_ok());
    assert!(d.enrich_paused.load(Ordering::Relaxed));
    assert!(
        d.park_metadata_lanes(0),
        "the pause must reach the lanes, not just the settings file"
    );

    // ...and it is a pause, not a one-way switch.
    assert!(apply_setting(&d, "enrich_paused", "0").is_ok());
    assert!(
        !d.park_metadata_lanes(0),
        "resuming must let the lanes go again"
    );

    // Independent of the index pause: that one stops NNTP header
    // traffic and has never had anything to do with these lanes.
    assert!(apply_setting(&d, "index_paused", "1").is_ok());
    assert!(
        !d.park_metadata_lanes(0),
        "pausing the index must not park the metadata lanes"
    );
}

// ---- JSON-blob validators -----------------------------------------------

#[test]
fn set_custom_categories_rejects_bad_json_and_bad_slugs() {
    let (_t, d) = daemon_in("customcats");
    let e = set_custom_categories(&d, "custom_categories", "not json").unwrap_err();
    assert!(e.contains("custom_categories:"), "{e}");
    // Valid JSON but a slug validate() refuses (uppercase).
    let e = set_custom_categories(&d, "custom_categories", r#"[{"slug":"TV","match":"x"}]"#)
        .unwrap_err();
    assert!(e.contains("custom_categories:"), "{e}");
    assert!(d.custom_categories.read_ok().is_empty());
    d.reclassify_pending.store(false, Ordering::Relaxed);
    let (live, _) = set_custom_categories(
        &d,
        "custom_categories",
        r#"[{"slug":"anime","match":"anime"}]"#,
    )
    .unwrap();
    assert!(live);
    assert_eq!(d.custom_categories.read_ok().len(), 1);
    assert!(d.reclassify_pending.load(Ordering::Relaxed));
}

#[test]
fn set_prefer_quality_rejects_unknown_values() {
    let (_t, d) = daemon_in("prefq");
    let e = set_prefer_quality(&d, "prefer_quality", r#"{"res":"999p"}"#).unwrap_err();
    assert!(e.contains("prefer_quality:"), "{e}");
    assert_eq!(d.quality_prefs.lock_ok().res, "");
    let (live, echo) =
        set_prefer_quality(&d, "prefer_quality", r#"{"res":"1080p","vcodec":"x265"}"#).unwrap();
    assert!(live);
    assert_eq!(echo["res"], json!("1080p"));
    assert_eq!(d.quality_prefs.lock_ok().res, "1080p");
    assert_eq!(d.quality_prefs.lock_ok().vcodec, "x265");
}

#[test]
fn set_arr_instances_validates_kind_and_url() {
    let (_t, d) = daemon_in("arrinst");
    let e = set_arr_instances(&d, "arr_instances", "not json").unwrap_err();
    assert!(e.contains("arr_instances:"), "{e}");
    let e = set_arr_instances(
        &d,
        "arr_instances",
        r#"[{"name":"a","kind":"lidarr","url":"http://x","apikey":"k"}]"#,
    )
    .unwrap_err();
    assert!(e.contains("sonarr or radarr"), "{e}");
    let e = set_arr_instances(
        &d,
        "arr_instances",
        r#"[{"name":"a","kind":"sonarr","url":"example.com","apikey":"k"}]"#,
    )
    .unwrap_err();
    assert!(e.contains("http"), "{e}");
    assert!(d.arr_instances.lock_ok().is_empty());
    let good = r#"[{"name":"a","kind":"sonarr","url":"http://localhost:8989","apikey":"k"}]"#;
    let (live, _) = set_arr_instances(&d, "arr_instances", good).unwrap();
    assert!(live);
    assert_eq!(d.arr_instances.lock_ok().len(), 1);
    // A blank apikey on a round-trip keeps the stored key.
    let blanked = r#"[{"name":"a","kind":"sonarr","url":"http://localhost:8989","apikey":""}]"#;
    set_arr_instances(&d, "arr_instances", blanked).unwrap();
    assert_eq!(d.arr_instances.lock_ok()[0].apikey, "k");
}

/// AIU-S1 (Gemini 4 sweep, 10 Nov 2026): a SECOND instance added under
/// an existing one's name, with a blank key, is a different server and
/// does not inherit the first one's key - while correcting the first
/// one's host still keeps it.
#[test]
fn a_second_arr_instance_under_the_same_name_gets_no_key() {
    let (_t, d) = daemon_in("arrsteal");
    let one = r#"[{"name":"main","kind":"sonarr","url":"http://a:8989","apikey":"key-a"}]"#;
    set_arr_instances(&d, "arr_instances", one).unwrap();
    let two = r#"[{"name":"main","kind":"sonarr","url":"http://a:8989","apikey":""},
                  {"name":"main","kind":"sonarr","url":"http://b:8989","apikey":""}]"#;
    set_arr_instances(&d, "arr_instances", two).unwrap();
    {
        let got = d.arr_instances.lock_ok();
        assert_eq!(got[0].apikey, "key-a");
        assert_eq!(got[1].apikey, "", "the new instance inherited a key");
    }
    // A typo'd host corrected on the only instance still keeps its key.
    let one = r#"[{"name":"solo","kind":"radarr","url":"http://c:7878","apikey":"key-c"}]"#;
    set_arr_instances(&d, "arr_instances", one).unwrap();
    let moved = r#"[{"name":"solo","kind":"radarr","url":"http://cc:7878","apikey":""}]"#;
    set_arr_instances(&d, "arr_instances", moved).unwrap();
    assert_eq!(d.arr_instances.lock_ok()[0].apikey, "key-c");
}

/// Q5 (owner ruling, 30 Nov 2026, sweep item 54): a blank key box keeps
/// the saved indexer key only while the URL's ORIGIN is unchanged. Moving
/// the entry to another site with the box blank used to carry the old
/// site's key there; it now stores none (the dashboard sees `has_key`
/// go false and asks for it again).
#[test]
fn a_saved_indexer_key_stays_with_its_origin() {
    let (_t, d) = daemon_in("idxorigin");
    let save = |url: &str, key: &str| {
        set_indexers(
            &d,
            "indexers",
            &json!([{"name": "geek", "url": url, "apikey": key}]).to_string(),
        )
        .unwrap();
        d.indexers.lock_ok()[0].apikey.clone()
    };
    assert_eq!(save("https://idx.example", "k1"), "k1");
    // Same site: a path edit, case, a spelled-out default port.
    assert_eq!(save("https://idx.example/api", ""), "k1");
    assert_eq!(save("https://IDX.example:443/api/", ""), "k1");
    // Another site with the box blank: no key carried.
    assert_eq!(save("https://other.example/api", ""), "");
    // ...and it stays gone on a return trip: it was never stored.
    assert_eq!(save("https://idx.example/api", ""), "");
    // A key the user types goes with the entry wherever it points.
    assert_eq!(save("https://other.example/api", "k2"), "k2");
    // Scheme and port are part of the origin.
    assert_eq!(save("http://other.example/api", ""), "");
    assert_eq!(save("https://other.example/api", "k3"), "k3");
    assert_eq!(save("https://other.example:8443/api", ""), "");
}

/// TODO §20c: `feeds` is the one settings list whose VALUE is the
/// credential, so the round trip is the whole design - a saved edit
/// carries the mask back, and only the id can tell the daemon that the
/// mask means "keep what you have".
#[test]
fn a_masked_feed_url_round_trips_by_id() {
    let (_t, d) = daemon_in("feedmask");
    let real = "https://idx.example/rss?t=tvsearch&cat=5030&apikey=b8f3c1d9e7a24601";
    let (live, _) = set_feeds(
        &d,
        "feeds",
        &json!([{"url": real, "interval_secs": 600, "category": "tv"}]).to_string(),
    )
    .unwrap();
    assert!(live);
    let id = d.feeds.lock_ok()[0].id.clone();
    assert_eq!(id.len(), 16, "a feed saved without an id is given one");
    assert_eq!(d.feeds.lock_ok()[0].url, real);

    // The dashboard's own round trip: the masked url comes back beside
    // the id, with an unrelated edit on the row.
    let masked = crate::rss::mask_feed_url(real);
    assert!(!masked.contains("b8f3c1d9e7a24601"));
    let (_, persist) = set_feeds(
        &d,
        "feeds",
        &json!([{"id": id, "url": masked, "interval_secs": 600, "category": "tv",
                 "rules": ["Accept: *1080p*"]}])
        .to_string(),
    )
    .unwrap();
    assert_eq!(d.feeds.lock_ok()[0].url, real, "the stored url is kept");
    assert_eq!(
        d.feeds.lock_ok()[0].rules,
        vec!["Accept: *1080p*".to_string()]
    );
    assert_eq!(d.feeds.lock_ok()[0].id, id, "and the id is stable");
    assert!(
        persist.to_string().contains("b8f3c1d9e7a24601"),
        "what is persisted is the REAL url, not the mask: {persist}"
    );

    // Blank says the same thing, the way a blank apikey or notify token
    // does everywhere else in this file.
    set_feeds(&d, "feeds", &json!([{"id": id, "url": ""}]).to_string()).unwrap();
    assert_eq!(d.feeds.lock_ok()[0].url, real);

    // A url the user actually retyped replaces the stored one - the same
    // address with a new key included, which is the case a merge that
    // keyed on the url could never have got right.
    let rekeyed = "https://idx.example/rss?t=tvsearch&cat=5030&apikey=0000111122223333";
    set_feeds(
        &d,
        "feeds",
        &json!([{"id": id, "url": rekeyed}]).to_string(),
    )
    .unwrap();
    assert_eq!(d.feeds.lock_ok()[0].url, rekeyed);
    assert_eq!(d.feeds.lock_ok()[0].id, id, "a re-key is not a new feed");

    // An id that matches nothing has no stored url to keep, so there is
    // no feed to save - not a feed with a blank address polled forever.
    set_feeds(
        &d,
        "feeds",
        &json!([{"id": "deadbeefdeadbeef", "url": ""}]).to_string(),
    )
    .unwrap();
    assert!(d.feeds.lock_ok().is_empty());
}

/// The masked-field trap: editing one parameter of a masked url leaves
/// the `***` in it, and storing that would destroy the key. Refused with
/// a sentence that says what to do instead.
#[test]
fn a_half_edited_masked_feed_url_is_refused() {
    let (_t, d) = daemon_in("feedhalf");
    let real = "https://idx.example/rss?t=tvsearch&cat=5030&apikey=b8f3c1d9e7a24601";
    set_feeds(&d, "feeds", &json!([{"url": real}]).to_string()).unwrap();
    let id = d.feeds.lock_ok()[0].id.clone();
    let e = set_feeds(
        &d,
        "feeds",
        &json!([{"id": id, "url": "https://idx.example/rss?t=tvsearch&cat=5040&apikey=***"}])
            .to_string(),
    )
    .unwrap_err();
    assert!(e.contains("***"), "{e}");
    assert_eq!(
        d.feeds.lock_ok()[0].url,
        real,
        "a refused save changes nothing"
    );
}

/// F8: two rows with the same address are refused, and the refusal names
/// the offending row by its MASKED url.
///
/// What it prevents: the poller keys the next-poll deadline, the health
/// row and the on-disk seen scope by URL, so a second row with the same
/// address is skipped on every pass forever while displaying the FIRST
/// row's health - a silent permanent starvation that the UI positively
/// asserts is fine. Two rows with disjoint Accept rules could not both
/// work.
///
/// Confirmed to fail before the fix: on the old code `set_feeds` accepted
/// the two-row list and returned `Ok`, so the `unwrap_err` below panics
/// with "called `Result::unwrap_err()` on an `Ok` value" - and the final
/// `d.feeds` assertion would have found two rows stored.
#[test]
fn two_feed_rows_with_the_same_url_are_refused() {
    let (_t, d) = daemon_in("feeddup");
    let real = "https://idx.example/rss?t=tvsearch&cat=5030&apikey=b8f3c1d9e7a24601";
    let e = set_feeds(
        &d,
        "feeds",
        &json!([
            {"url": real, "category": "tv", "rules": ["Accept: *1080p*"]},
            {"url": real, "category": "movies", "rules": ["Accept: *2160p*"]}
        ])
        .to_string(),
    )
    .unwrap_err();
    // The url is named, MASKED - this string reaches the settings UI and
    // the log ring, and the raw one carries the indexer's apikey.
    assert!(
        !e.contains("b8f3c1d9e7a24601"),
        "the refusal must not leak the key: {e}"
    );
    assert!(
        e.contains(&crate::rss::mask_feed_url(real)),
        "the refusal must name the offending row: {e}"
    );
    // And it says what to do instead, which is the whole point of
    // refusing at the moment of the mistake rather than starving later.
    assert!(e.contains("Accept(category="), "{e}");
    assert!(
        d.feeds.lock_ok().is_empty(),
        "a refused save stores nothing"
    );

    // One row of that address is fine, and stays fine on a round trip -
    // the check sits AFTER the id-keyed mask merge, so an untouched row
    // coming back as its mask is compared as the url it stands for, not
    // as `***`. Two untouched rows of two DIFFERENT feeds can mask to the
    // same string, so a check placed before the merge would refuse an
    // ordinary save of a perfectly good list.
    set_feeds(&d, "feeds", &json!([{"url": real}]).to_string()).unwrap();
    let id = d.feeds.lock_ok()[0].id.clone();
    let other = "https://idx.example/rss?t=tvsearch&cat=5040&apikey=00001111aaaabbbb";
    set_feeds(
        &d,
        "feeds",
        &json!([{"id": id, "url": crate::rss::mask_feed_url(real)}, {"url": other}]).to_string(),
    )
    .unwrap();
    assert_eq!(d.feeds.lock_ok().len(), 2);
    assert_eq!(d.feeds.lock_ok()[0].url, real, "the stored url is kept");

    // A row that says "keep the stored url" for an id that no longer
    // exists is dropped by the empty-url retain, so it can never be the
    // row a duplicate is reported against - the check sits after that
    // retain too, and a blank url would otherwise duplicate-match every
    // other blank.
    set_feeds(
        &d,
        "feeds",
        &json!([
            {"url": real},
            {"id": "deadbeefdeadbeef", "url": ""},
            {"id": "feedfeedfeedfeed", "url": ""}
        ])
        .to_string(),
    )
    .unwrap();
    assert_eq!(d.feeds.lock_ok().len(), 1);
}

#[test]
fn json_list_setters_reject_bad_json() {
    let (_t, d) = daemon_in("jsonlists");
    let e = set_feeds(&d, "feeds", "{bad").unwrap_err();
    assert!(e.contains("feeds:"), "{e}");
    let e = set_watchlist(&d, "watchlist", "[{").unwrap_err();
    assert!(e.contains("watchlist:"), "{e}");
    let e = set_smart_folders(&d, "smart_folders", "nope").unwrap_err();
    assert!(e.contains("smart_folders:"), "{e}");
}

#[test]
fn set_categories_keeps_the_builtin_floor() {
    let (_t, d) = daemon_in("cats");
    let (live, echo) = set_categories(&d, "categories", "Anime, *, , tv").unwrap();
    assert!(live);
    let cats = d.cats.lock_ok().clone();
    for c in DEFAULT_CATS {
        assert!(cats.contains(*c), "builtin {c} was dropped");
    }
    assert!(cats.contains("Anime"));
    // The echo is the display list, which hides the "*" wildcard.
    assert_eq!(echo, json!(d.cat_list()));
    assert!(!d.cat_list().contains('*'));
    // All-dots names cannot survive sanitising as themselves: they come
    // back as the "unnamed" placeholder rather than an error or a
    // path-escaping component.
    set_categories(&d, "categories", "...").unwrap();
    assert!(d.cats.lock_ok().contains("unnamed"));
}

// ---- clamp behaviors ----------------------------------------------------

#[test]
fn set_watch_interval_secs_clamps_1_to_3600() {
    let (_t, d) = daemon_in("watchint");
    assert_eq!(
        set_watch_interval_secs(&d, "watch_interval_secs", "0").unwrap(),
        (true, json!(1))
    );
    assert_eq!(d.watch_interval_secs.load(Ordering::Relaxed), 1);
    assert_eq!(
        set_watch_interval_secs(&d, "watch_interval_secs", "99999").unwrap(),
        (true, json!(3600))
    );
    assert_eq!(d.watch_interval_secs.load(Ordering::Relaxed), 3600);
}

#[test]
fn set_watchlist_instant_max_caps_at_3600() {
    let (_t, d) = daemon_in("instmax");
    assert_eq!(
        set_watchlist_instant_max(&d, "watchlist_instant_max", "5000").unwrap(),
        (true, json!(3600))
    );
    assert_eq!(d.watchlist_instant_max.load(Ordering::Relaxed), 3600);
    assert_eq!(
        set_watchlist_instant_max(&d, "watchlist_instant_max", "7").unwrap(),
        (true, json!(7))
    );
    assert_eq!(d.watchlist_instant_max.load(Ordering::Relaxed), 7);
}

/// The accepted threshold cannot exceed the evidence the breaker keeps.
///
/// It used to cap at a round 1000 while a target remembers at most
/// `MAX_STEMS` (64) distinct failed stems, so every value from 65 up was
/// a breaker that could never trip - accepted, echoed back, shown in the
/// settings card, and silently equivalent to "off" (M13, 10 Aug sweep).
#[test]
fn set_arr_giveup_threshold_caps_at_the_evidence_cap() {
    let (_t, d) = daemon_in("giveupthr");
    let e = set_arr_giveup_threshold(&d, "arr_giveup_threshold", "x").unwrap_err();
    assert!(e.contains("not a number"), "{e}");
    let cap = crate::giveup::MAX_STEMS as u64;
    assert_eq!(
        set_arr_giveup_threshold(&d, "arr_giveup_threshold", "5000").unwrap(),
        (true, json!(cap))
    );
    assert_eq!(d.arr_giveup_threshold.load(Ordering::Relaxed), cap);
    // ...and a reachable value is still taken verbatim.
    assert_eq!(
        set_arr_giveup_threshold(&d, "arr_giveup_threshold", "5").unwrap(),
        (true, json!(5))
    );
}

#[test]
fn set_index_tip_secs_zero_off_else_floor_5() {
    let (_t, d) = daemon_in("tipsecs");
    assert_eq!(
        set_index_tip_secs(&d, "index_tip_secs", "0").unwrap(),
        (true, json!(0))
    );
    assert_eq!(d.index_tip_secs.load(Ordering::Relaxed), 0);
    assert_eq!(
        set_index_tip_secs(&d, "index_tip_secs", "3").unwrap(),
        (true, json!(5))
    );
    assert_eq!(d.index_tip_secs.load(Ordering::Relaxed), 5);
    assert_eq!(
        set_index_tip_secs(&d, "index_tip_secs", "60").unwrap(),
        (true, json!(60))
    );
    assert_eq!(d.index_tip_secs.load(Ordering::Relaxed), 60);
}

// ---- apply_setting end to end -------------------------------------------

#[test]
fn apply_setting_tells_unknown_from_read_only() {
    let (_t, d) = daemon_in("applymisc");
    let e = apply_setting(&d, "no_such_thing", "1").unwrap_err();
    assert!(e.contains("unsupported config item"), "{e}");
    let e = apply_setting(&d, "config_path", "/x").unwrap_err();
    assert!(e.contains("is read-only"), "{e}");
    // And a plain arm still routes through: history_rows lands live.
    assert_eq!(
        apply_setting(&d, "history_rows", "42").unwrap(),
        (true, json!(42))
    );
    assert_eq!(d.history_rows.load(Ordering::Relaxed), 42);
}

// ---- §73 phase 2: the preview setting -----------------------------------

/// Three values and nothing else, and a stored value nobody recognises
/// reads as the DEFAULT rather than as "off". The endpoint is gated on
/// this, so the failure mode of guessing wrong is a feature the user
/// never turned off going quiet.
#[test]
fn preview_takes_three_modes_and_falls_back_to_the_default() {
    let (_t, d) = daemon_in("previewset");
    assert_eq!(preview_mode(&d), PREVIEW_DEFAULT);
    for m in PREVIEW_MODES {
        assert_eq!(apply_setting(&d, "preview", m).unwrap(), (true, json!(m)));
        assert_eq!(preview_mode(&d), m);
    }
    // Case and padding are the user's, not the contract's.
    assert_eq!(
        apply_setting(&d, "preview", " Metadata-Only ").unwrap(),
        (true, json!("metadata-only"))
    );
    let e = apply_setting(&d, "preview", "sometimes").unwrap_err();
    assert!(e.contains("off, metadata-only or full"), "{e}");
    // The live value is untouched by the refusal.
    assert_eq!(preview_mode(&d), "metadata-only");
    // A settings.json somebody edited by hand.
    *d.preview.mode.lock_ok() = "yes please".to_string();
    assert_eq!(preview_mode(&d), PREVIEW_DEFAULT);
}

/// M5 (29 Aug 2026 sweep): the apply/save transaction is per SETTING
/// NAME, and both halves of that are load-bearing.
///
/// Same name must be the same mutex, or `apply_and_save`'s live
/// mutation and its `settings.json` write can interleave with another
/// request's and leave the two stores naming different winners - the
/// credential interleave, which was known, is that race on ONE name.
/// Different names must NOT share one, or every settings edit queues
/// behind whichever one is currently probing a NAS that is down.
#[test]
fn the_apply_transaction_is_per_setting_name() {
    let a1 = setting_tx("speedlimit");
    let a2 = setting_tx("speedlimit");
    assert!(
        Arc::ptr_eq(&a1, &a2),
        "two requests for one setting must contend"
    );
    assert!(
        !Arc::ptr_eq(&a1, &setting_tx("move_completed")),
        "a slow destination probe must not hold the whole settings surface"
    );
    // The credential names keep the guarantee the old global lock gave
    // them: their own name, contended with themselves.
    for k in ["apikey", "nzbkey"] {
        assert!(Arc::ptr_eq(&setting_tx(k), &setting_tx(k)));
    }
    assert!(!Arc::ptr_eq(&setting_tx("apikey"), &setting_tx("nzbkey")));
}

// NOT PINNED HERE, and stated rather than left as a gap: the
// interleave itself. A same-name race test was written and MEASURED -
// four writers, 1,600 apply/save rounds, 24 s - and it does not bite
// with the transaction removed, because `bootstrap::save_settings`
// takes its own I/O lock and the file write dominates, so the window
// between one request's apply and its save almost never contains
// another's whole save. A test that cannot fail is worse than none.
// What is asserted above is the MECHANISM the property rests on; the
// interleave needs a barrier inside `apply_and_save`, which is
// instrumentation this file should not add for it.

// ---- B100 (18 Nov 2026 sweep): unbounded figures multiplied later ------

/// `server_outage_mins` is clamped to seven days at the setter (and so in
/// the persisted echo the engine reads) and at the seed, so a huge value
/// cannot overflow the `* 60` it later goes through.
#[test]
fn a_huge_outage_budget_is_clamped_where_it_enters() {
    let (t, d) = daemon_in("outage-clamp");
    let (_live, echo) = apply_setting(&d, "server_outage_mins", "307445734561825861").unwrap();
    assert_eq!(
        echo,
        json!(MAX_OUTAGE_MINS),
        "the persisted echo is clamped"
    );
    assert_eq!(
        d.server_outage_mins.load(Ordering::Relaxed),
        MAX_OUTAGE_MINS
    );
    let (_live, echo) = apply_setting(&d, "server_outage_mins", "30").unwrap();
    assert_eq!(echo, json!(30), "an ordinary value is untouched");
    // A hand-edited settings.json is clamped on the way in too.
    let path = t.0.join("hand.json");
    std::fs::write(&path, r#"{"server_outage_mins": 18446744073709551615}"#).unwrap();
    let seeded = crate::settings_restore::seed_server_outage_mins(&path);
    assert_eq!(seeded.load(Ordering::Relaxed), MAX_OUTAGE_MINS);
}

/// A percentage speed limit against a huge line speed must not overflow
/// `anchor * pct`.
#[test]
fn a_percentage_of_a_huge_line_speed_does_not_overflow() {
    let (_t, d) = daemon_in("pct-overflow");
    d.line_speed.store(u64::MAX / 2, Ordering::Relaxed);
    let (_live, bps) = apply_setting(&d, "speedlimit", "50").unwrap();
    assert_eq!(bps, json!(u64::MAX / 4), "{bps}");
    // And the ordinary case keeps its exact rounding.
    d.line_speed.store(150, Ordering::Relaxed);
    let (_live, bps) = apply_setting(&d, "speedlimit", "50").unwrap();
    assert_eq!(bps, json!(75));
}

/// Every byte-quantity setting reads a lowercase `b` as BYTES. The dashboard
/// sends the typed text verbatim (`setCfg('quota', this.value)`), and the
/// rate parser read `100gb` as gigaBITS: a 12.5 GB quota, a 1.25 GB disk
/// floor, silently. The value that comes back is what settings.json saves.
/// NEGATIVE CONTROL, run: with the `bytes` closures in settings.rs and
/// settings_apply.rs back on `parse_size`, `min_free` reads 1,250,000,000.
#[test]
fn byte_settings_read_lowercase_b_as_bytes() {
    let (_t, d) = daemon_in("byte-settings");
    for (name, typed, want) in [
        ("min_free", "10gb", 10_000_000_000u64),
        ("quota", "100gb", 100_000_000_000),
        ("mem_limit", "100mb", 100_000_000),
        ("alt_max_extra_bytes", "500mb", 500_000_000),
        ("heal_auto_max_bytes", "20gb", 20_000_000_000),
        ("index_max_bytes", "20gb", 20_000_000_000),
    ] {
        let (_live, saved) = apply_setting(&d, name, typed).unwrap();
        assert_eq!(saved, json!(want), "{name} = {typed:?}");
        // The upper-case form the field echoes back (sizeStr) is unchanged.
        let (_live, saved) = apply_setting(&d, name, &typed.to_uppercase()).unwrap();
        assert_eq!(saved, json!(want), "{name} = {:?}", typed.to_uppercase());
    }
    assert_eq!(d.min_free.load(Ordering::Relaxed), 10_000_000_000);
    assert_eq!(d.quota.limit.load(Ordering::Relaxed), 100_000_000_000);
}

/// The two RATES keep the line-speed convention: `900Mb` is megabits.
#[test]
fn rate_settings_still_read_lowercase_b_as_bits() {
    let (_t, d) = daemon_in("rate-settings");
    let (_live, line) = apply_setting(&d, "line_speed", "900Mb").unwrap();
    assert_eq!(d.line_speed.load(Ordering::Relaxed), 112_500_000, "{line}");
    let (_live, bps) = apply_setting(&d, "speedlimit", "800Mb").unwrap();
    assert_eq!(bps, json!(100_000_000));
}
