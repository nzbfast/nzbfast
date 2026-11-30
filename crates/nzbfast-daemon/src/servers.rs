//! The server list the settings UI edits: reading what is on disk (or
//! what an imported SABnzbd/NZBGet config resolves to), normalising one
//! submitted server, and the watch-folder signature helpers beside it.
//!
//! Split out of serve/mod.rs by TODO 106 phase 4 - the code is verbatim,
//! only visibility changed.

use super::*;

/// Current server list as JSON values ready for editing. Prefers the
/// literal config.local.json contents (preserves keys the UI doesn't
/// know, e.g. rcvbuf); falls back to whatever the engine loader resolves
/// (e.g. a SABnzbd ini) so the first UI edit MATERIALIZES those servers
/// into config.local.json instead of silently dropping them.
pub fn current_servers(cfg_path: &std::path::Path) -> Vec<Value> {
    let raw = crate::setup::read_servers(cfg_path);
    if !raw.is_empty() {
        return raw;
    }
    nzbkit::config::Config::load(cfg_path)
        .map(|c| {
            c.servers
                .iter()
                .filter_map(|s| serde_json::to_value(s).ok())
                .collect()
        })
        .unwrap_or_default()
}

/// Well-known NZBGet config locations, per platform.
pub fn nzbget_conf_paths() -> Vec<PathBuf> {
    let mut out = Vec::new();
    #[cfg(windows)]
    for var in ["APPDATA", "LOCALAPPDATA"] {
        if let Ok(base) = std::env::var(var) {
            out.push(
                std::path::Path::new(&base)
                    .join("NZBGet")
                    .join("nzbget.conf"),
            );
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(home) = std::env::var("HOME") {
            let home = std::path::Path::new(&home);
            #[cfg(target_os = "macos")]
            out.push(home.join("Library/Application Support/NZBGet/nzbget.conf"));
            out.push(home.join(".nzbget"));
            out.push(home.join(".config/nzbget/nzbget.conf"));
        }
        out.push(PathBuf::from("/etc/nzbget.conf"));
        out.push(PathBuf::from("/config/nzbget.conf")); // docker convention
    }
    out.retain(|p| p.is_file());
    out
}

/// Merge an incoming UI server object over an existing one (if any):
/// a blank password keeps the stored secret (secrets never round-trip
/// through the UI) while the server still points where it did, cleared
/// optional fields are removed (matching the setup wizard's output),
/// numbers are clamped sane.
///
/// 30 Nov 2026 ruling on sweep item 54 (Q5): a blank password box keeps
/// the stored password only for an UNCHANGED destination, host (trimmed,
/// case-blind) and port. Edit either with the box blank and the saved
/// row carries NO password, so the old provider's password is never
/// sent, in AUTHINFO, to a host it was not given for; the save answer
/// says so (`secrets_not_kept`) and the dashboard asks for it again. The
/// edit itself is still accepted - the rename case N-API-03 (assets.rs)
/// protects is a host change the user then completes by typing the
/// password. TLS is NOT part of the Save rule (it is part of the Test
/// rule in `server_for_a_test_dial`): the ruling names host and port,
/// and a TLS flip on one host is the same provider's own account.
///
/// This doc sat on `nzbget_conf_paths` above - which lists config file
/// locations and has nothing to do with any of it - while the function
/// it describes carried none. Two doc lines had collided when the
/// module was cut.
pub fn normalized_server(
    existing: Option<&Value>,
    incoming: &Value,
) -> std::result::Result<Value, String> {
    let host = incoming
        .get("host")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if host.is_empty() {
        return Err("server needs a host".into());
    }
    let mut o = existing
        .cloned()
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    let ob = o.as_object_mut().expect("filtered to object above");
    ob.insert("host".into(), json!(host));
    let port = incoming
        .get("port")
        .and_then(Value::as_u64)
        .filter(|p| (1..=65535).contains(p))
        .unwrap_or(563);
    ob.insert("port".into(), json!(port));
    // Q5: did the destination move? Read off the row as it was stored,
    // with `ServerConfig`'s own port default for a row that leaves it out.
    let moved = existing.is_some_and(|e| {
        let was_host = e.get("host").and_then(Value::as_str).unwrap_or("").trim();
        let was_port = e.get("port").and_then(Value::as_u64).unwrap_or(563);
        !was_host.eq_ignore_ascii_case(&host) || was_port != port
    });
    ob.insert(
        "tls".into(),
        json!(incoming.get("tls").and_then(Value::as_bool).unwrap_or(true)),
    );
    ob.insert(
        "connections".into(),
        json!(
            incoming
                .get("connections")
                .and_then(Value::as_u64)
                .map_or(8, |c| c.clamp(1, 999))
        ),
    );
    for key in ["username", "group"] {
        match incoming.get(key).and_then(Value::as_str).map(str::trim) {
            Some("") => {
                ob.remove(key);
            }
            Some(v) => {
                ob.insert(key.into(), json!(v));
            }
            None => {}
        }
    }
    if let Some(p) = incoming.get("password").and_then(Value::as_str)
        && !p.is_empty()
    {
        // Obfuscated like every other writer of this field. The
        // dashboard was the ONLY one that wasn't - the setup wizard
        // and both the SAB and NZBGet importers all call this - and
        // Settings -> Servers is the only add-server path that exists
        // on Docker, Synology and Windows, so the majority install
        // kept its provider password in cleartext in config.local.json
        // for the life of the install. That defeats the stated point
        // of obf1: these files end up in screenshots, forum posts and
        // bug reports. ServerConfig's de_secret decodes before connect,
        // so server_test is unaffected. MUST land with the reveal fix
        // below or reveal starts returning obf1 blobs for everyone.
        //
        // The RAW-INPUT encoder, guarded by "is this byte-for-byte what is
        // already stored". `obfuscate`'s prefix guess is what broke a
        // literal `obf1:`-prefixed password (review sweep 12 Aug F16), and
        // `mode=server_secret` hands this field back as CLEARTEXT, so what
        // arrives here is a typed password - except for a caller that
        // echoes the stored value straight back, which the guard leaves
        // exactly as it found it rather than encoding twice.
        let stored = ob.get("password").and_then(Value::as_str);
        if stored != Some(p) {
            ob.insert("password".into(), json!(nzbkit::config::obfuscate_input(p)));
        }
    } else if moved {
        // Q5 (see the doc above): a blank box over a moved destination
        // stores no password rather than the old provider's.
        ob.remove("password");
    }
    for key in ["level", "retention_days", "block_bytes"] {
        match incoming.get(key).and_then(Value::as_u64) {
            Some(0) => {
                ob.remove(key);
            }
            Some(v) => {
                ob.insert(key.into(), json!(v));
            }
            None => {}
        }
    }
    // The three per-server booleans: §36 connection pooling, the
    // connection-count lock, and M7b.2 §5.7's block-account flag. All
    // off unless asked for, and removed rather than written false so
    // the config file stays clean (people hand-edit it) and the serde
    // default keeps meaning "off".
    //
    // ABSENT leaves the stored value alone; only an explicit `false`
    // clears it. Not pedantry: `applyConns` (the ladder's "Apply N to
    // this server" button) posts a partial server object with just the
    // fields it knows, and under the older "absent means false" rule
    // for `pin_connections` that button silently unpinned a server the
    // user had deliberately pinned. The editor form always sends all
    // three, so the clearing path is unaffected.
    //
    // block_account is deliberately independent of `level` and of
    // `block_bytes` above: "every byte here is billed" is the user's
    // statement about their plan, not something to re-derive from
    // where the server sits in the tier order.
    for key in ["warm_pool", "pin_connections", "block_account"] {
        match incoming.get(key).and_then(Value::as_bool) {
            Some(true) => {
                ob.insert(key.into(), json!(true));
            }
            Some(false) => {
                ob.remove(key);
            }
            None => {}
        }
    }
    // Idle release, all three optional. An empty field means "not set",
    // which is NOT the same as 0 - 0 seconds is the deliberate "hold
    // them open" answer for an install that is the account's only
    // consumer, while unset means "derive it from the provider". So an
    // absent or blank value REMOVES the key rather than writing a zero,
    // or clearing the box would silently pin the old behaviour.
    for k in ["idle_release_secs", "idle_keep", "max_source_ips"] {
        match incoming.get(k) {
            Some(Value::Number(n)) if n.as_u64().is_some() => {
                ob.insert(k.into(), json!(n.as_u64().unwrap_or(0)));
            }
            // Blank string from a cleared form field, or an explicit
            // null: back to derived.
            Some(Value::Null) | Some(Value::String(_)) | None => {
                if incoming.get(k).is_some() {
                    ob.remove(k);
                }
            }
            Some(_) => return Err(format!("{k}: not a number")),
        }
    }
    // M32 route controls. `bind_ip` is a local address and is echoed
    // plainly; the SOCKS spec is stored as ONE string that may carry a
    // proxy password, so the form edits it as three fields and this
    // recombines them.
    match incoming
        .get("bind_ip")
        .and_then(Value::as_str)
        .map(str::trim)
    {
        Some("") => {
            ob.remove("bind_ip");
        }
        Some(v) => {
            if v.parse::<std::net::IpAddr>().is_err() {
                return Err("bind address: not an IP address".into());
            }
            ob.insert("bind_ip".into(), json!(v));
        }
        None => {}
    }
    // §291 (issue #60): which address family this server's dials try
    // first. Absent leaves the stored value alone, "auto" REMOVES the
    // key rather than writing the default - the config file is
    // hand-edited, and a key that means "what it did anyway" is noise.
    // A value outside the three is refused here rather than stored,
    // because the config loader reads an unknown one as auto (it must
    // not fail a whole config over one preference) and a silently
    // ignored save is the worst of both.
    if let Some(v) = incoming
        .get("address_family")
        .and_then(Value::as_str)
        .map(str::trim)
    {
        match nzbkit::config::AddressFamily::parse(v) {
            Some(f) if f.is_auto() => {
                ob.remove("address_family");
            }
            Some(f) => {
                ob.insert("address_family".into(), json!(f.as_str()));
            }
            None => return Err("internet address kind: not one of auto, ipv4, ipv6".into()),
        }
    }
    // §291 (issue #60): the name this server's certificate is checked
    // against, and sent as SNI, when that is not the name we dial.
    // Blank REMOVES the key - the field is absent by default and a
    // cleared box must go back to checking the dialled host, not store
    // an empty name every handshake would then fail on.
    //
    // Refused here rather than stored, with rustls' own parser doing
    // the deciding (`check_tls_hostname`): unlike `address_family`
    // there is no lenient loader to catch a bad one, so a stored
    // nonsense name would fail every dial to this provider with a
    // `TlsName` error and nothing on screen connecting it to the box
    // that was typed into.
    match incoming
        .get("tls_hostname")
        .and_then(Value::as_str)
        .map(str::trim)
    {
        Some("") => {
            ob.remove("tls_hostname");
        }
        Some(v) => {
            nzbkit::config::check_tls_hostname(v)?;
            ob.insert("tls_hostname".into(), json!(v));
        }
        None => {}
    }
    // The two proxy options (M32's SOCKS5, TODO 358 item 14's HTTP
    // CONNECT) share one stored shape and one form recombination,
    // `merge_proxy`. The stored specs are read BEFORE either is touched:
    // switching a server from one kind to the other with the password
    // box left blank keeps the credential, the way a blank box keeps it
    // everywhere else on this form.
    let before = |k: &str| ob.get(k).and_then(Value::as_str).map(str::to_string);
    let (was_socks, was_http) = (before("socks5"), before("http_proxy"));
    merge_proxy(
        ob,
        incoming,
        ProxyKeys::SOCKS5,
        was_socks.as_deref().or(was_http.as_deref()),
    )?;
    merge_proxy(
        ob,
        incoming,
        ProxyKeys::HTTP,
        was_http.as_deref().or(was_socks.as_deref()),
    )?;
    if ob.contains_key("socks5") && ob.contains_key("http_proxy") {
        // The dial refuses a row naming both (nntp's connect says why),
        // so a save that would produce one is refused here, with a form
        // message, instead of saving a provider that can never connect.
        return Err("proxy: choose SOCKS5 or HTTP, not both".into());
    }
    Ok(o)
}

/// The three form keys one proxy kind is edited through, and the one
/// stored key they recombine into.
struct ProxyKeys {
    stored: &'static str,
    name_box: &'static str,
    word_box: &'static str,
}

impl ProxyKeys {
    const SOCKS5: ProxyKeys = ProxyKeys {
        stored: "socks5",
        name_box: "socks5_user",
        word_box: "socks5_pass",
    };
    const HTTP: ProxyKeys = ProxyKeys {
        stored: "http_proxy",
        name_box: "http_proxy_user",
        word_box: "http_proxy_pass",
    };
}

/// Recombine one proxy kind's address, user and password boxes into its
/// stored "host:port" / "user:pass@host:port" spec. An absent address
/// key leaves the stored spec alone; a blank one removes it. `carried`
/// is the spec whose credential a blank password box keeps - this
/// kind's own, or the other kind's when the save switches between them.
fn merge_proxy(
    ob: &mut serde_json::Map<String, Value>,
    incoming: &Value,
    keys: ProxyKeys,
    carried: Option<&str>,
) -> std::result::Result<(), String> {
    let Some(addr) = incoming
        .get(keys.stored)
        .and_then(Value::as_str)
        .map(str::trim)
    else {
        return Ok(());
    };
    if addr.is_empty() {
        ob.remove(keys.stored);
        return Ok(());
    }
    if addr.contains('@') {
        // The address box is host:port only - a spec pasted whole
        // would put the proxy password in the echoed field.
        return Err("proxy address: put the user and password in their own boxes".into());
    }
    // `http://127.0.0.1:8080` parsed as host `http` and port
    // `//127.0.0.1:8080` would fail below with a misleading message, and
    // one with a path parsed as a host the dialer then cannot resolve.
    // Say what is wrong instead (Gemini 4 sweep 10 Nov 2026, DT-15).
    if addr.contains('/') {
        return Err("proxy address: host:port only, without a scheme or a path".into());
    }
    // Port 0 parses as a `u16` and is not a port anybody can
    // connect to: accepted here it saved silently and then
    // failed every connection through this provider with an OS
    // error instead of a form message (review sweep 7, L5). The
    // NNTP port above takes the same range.
    if addr
        .rsplit_once(':')
        .and_then(|(h, p)| p.parse::<u16>().ok().filter(|p| *p > 0 && !h.is_empty()))
        .is_none()
    {
        return Err("proxy address: expected host:port".into());
    }
    // Blank password keeps the stored one, exactly like the
    // server password above: it never round-trips through the UI -
    // and, like it, only while the proxy is the one the credential was
    // saved for (Q5, 30 Nov 2026). The carried spec's `host:port`
    // against the address box, host case-blind; a kind switch on the
    // same address is the same proxy and keeps it.
    let (stored_user, stored_pass) = socks5_creds(carried);
    let moved = carried.is_some_and(|c| !same_proxy_addr(&socks5_addr(Some(c)), addr));
    let user = incoming
        .get(keys.name_box)
        .and_then(Value::as_str)
        .map_or(stored_user.clone(), |v| v.trim().to_string());
    // The stored spec is `user:pass@host:port`, split at the FIRST colon
    // here and in the dialer - a colon in the user would hand half of it
    // to the password (DT-15).
    if user.contains(':') {
        return Err("proxy user: a user name cannot contain ':'".into());
    }
    let pass = match incoming.get(keys.word_box).and_then(Value::as_str) {
        Some(p) if !p.is_empty() => p.to_string(),
        // A cleared user means the credential is gone entirely,
        // so the stored password must not survive it.
        _ if user.is_empty() => String::new(),
        // A moved proxy keeps the user name (not a secret) and stores
        // no password: the save answer says so and the form asks.
        _ if moved => String::new(),
        _ => stored_pass,
    };
    ob.insert(
        keys.stored.into(),
        json!(if user.is_empty() {
            addr.to_string()
        } else {
            format!("{user}:{pass}@{addr}")
        }),
    );
    Ok(())
}

/// One proxy `host:port` against another, the host half case-blind
/// (DNS is) and both trimmed.
fn same_proxy_addr(a: &str, b: &str) -> bool {
    let split = |s: &str| {
        let s = s.trim();
        s.rsplit_once(':')
            .map_or((s.to_ascii_lowercase(), String::new()), |(h, p)| {
                (h.to_ascii_lowercase(), p.to_string())
            })
    };
    split(a) == split(b)
}

/// The secrets a save stored `existing` with and `merged` (what
/// `normalized_server` made of the form) no longer carries: `"password"`
/// for the NNTP password, `"proxy_password"` for the proxy's. Both are
/// only ever dropped by the Q5 rule (a blank box over a moved
/// destination) - a blank box otherwise keeps the secret, and clearing a
/// proxy user removes the whole credential, user included - so this is
/// exactly what the user now has to type again, and `server_save` hands
/// it to the dashboard to say so.
pub fn secrets_not_kept(existing: Option<&Value>, merged: &Value) -> Vec<&'static str> {
    let Some(e) = existing else {
        return Vec::new();
    };
    let has = |v: &Value, k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
    };
    let proxies = |v: &Value| {
        ["socks5", "http_proxy"].map(|k| socks5_creds(v.get(k).and_then(Value::as_str)))
    };
    let mut out = Vec::new();
    if has(e, "password") && !has(merged, "password") {
        out.push("password");
    }
    if proxies(e).iter().any(|(_, p)| !p.is_empty())
        && proxies(merged)
            .iter()
            .any(|(u, p)| !u.is_empty() && p.is_empty())
    {
        out.push("proxy_password");
    }
    out
}

/// The `user`, `pass` halves of a stored SOCKS or HTTP proxy spec (""
/// when it has no credentials). Parsed exactly as `nntp::socks5_connect`
/// and `nntp::route::http_connect` parse it, so what the editor shows is
/// what the connection will use.
pub fn socks5_creds(spec: Option<&str>) -> (String, String) {
    let Some((creds, _)) = spec.unwrap_or_default().rsplit_once('@') else {
        return (String::new(), String::new());
    };
    let (u, p) = creds.split_once(':').unwrap_or((creds, ""));
    (u.to_string(), p.to_string())
}

/// The `host:port` half of a stored SOCKS spec - the only part the UI is
/// allowed to see, since the rest is a credential.
pub fn socks5_addr(spec: Option<&str>) -> String {
    let spec = spec.unwrap_or_default();
    spec.rsplit_once('@').map_or(spec, |(_, hp)| hp).to_string()
}

/// (mtime secs, len) of a watch-folder candidate - the signature the
/// poller settles on - or None when it cannot be measured.
///
/// `std::fs::metadata` and NOT the DirEntry's: a DirEntry measures the
/// link itself, and a symlinked .nzb then reports the link's own fixed
/// size and mtime while `read` follows it to a target still being
/// written. The signature would never change, so the file would read as
/// settled on the second pass whatever the writer was doing.
///
/// None means "not settled": a path we cannot stat is one the read two
/// steps later is unlikely to manage either, so the guard costs nothing
/// by failing closed - and failing OPEN would let two consecutive stat
/// errors compare equal and ingest a half-written file.
pub fn watch_sig(p: &std::path::Path) -> Option<(u64, u64)> {
    let m = std::fs::metadata(p).ok()?;
    let mtime = m
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        // MILLISECONDS, not seconds. The signature's whole job is to tell
        // "nobody has written to this since I last looked" from "a copy is
        // still in flight", and at one-second resolution two samples taken
        // a few hundred ms apart are identical BY CONSTRUCTION - which is
        // exactly the comparison the filesystem-notify path now makes.
        .map_or(0, |dur| dur.as_millis() as u64);
    Some((mtime, m.len()))
}

/// Does this look like a WHOLE nzb, rather than one a copy is still
/// writing?
///
/// The watcher used to answer that question purely by timing: same size
/// and mtime one five-second pass later, therefore finished. That is a
/// heuristic, and it is the reason detection cost 5-10 s - two passes had
/// to elapse before anything could be ingested.
///
/// A finished nzb ends with its closing tag, so truncation is DIRECTLY
/// observable and needs no waiting at all. This is strictly stronger than
/// the timing rule for the case that rule exists to catch: a half-written
/// file still parses (the XML reader just stops at the last whole
/// `<file>`), so stillness could never prove completeness, but a missing
/// `</nzb>` proves incompleteness outright.
///
/// Deliberately NOT the only gate: an nzb that is gzipped, or written by
/// something that omits the closing tag, would never pass, so the caller
/// keeps the stability rule as the fallback. This only lets an obviously
/// complete file skip the wait.
pub fn nzb_looks_complete(bytes: &[u8]) -> bool {
    // Trailing whitespace is normal; anything else after </nzb> is not
    // our business. Scan a bounded tail so a huge nzb costs nothing.
    let tail = &bytes[bytes.len().saturating_sub(256)..];
    let end = tail
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(0, |i| i + 1);
    tail[..end].ends_with(b"</nzb>")
}

/// Armed the moment a first run mints an API key, disarmed once the
/// banner has SHOWN that key. Anything that bails in between - the bind
/// is the measured case (fresh dir + held port: attempt 1 dies below the
/// print, the launcher's retry then takes the reuse path and never
/// prints either) - would otherwise exit holding a credential the user
/// has never seen, reachable only via Settings on a daemon that will not
/// start. Drop-based so every `?` between mint and banner is covered
/// without threading the failure through ~3k lines of startup; the
/// happy-path print itself is deliberately NOT moved (it belongs under
/// the dashboard URL, where a new user is looking - see the banner).
pub struct MintDisclosure(pub Option<PathBuf>);

impl MintDisclosure {
    pub fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for MintDisclosure {
    fn drop(&mut self) {
        if let Some(keyfile) = &self.0 {
            eprintln!(
                "⚠ startup failed AFTER this first run created an API key. The key is saved \
                 at {} and the next start will reuse it; Sonarr/Radarr and the dashboard \
                 will need it (Settings → Security can show it once the daemon is up).",
                keyfile.display()
            );
        }
    }
}

#[cfg(test)]
mod proxy_tests {
    use super::*;

    fn merged(addr: &str, user: &str) -> std::result::Result<Option<String>, String> {
        let mut ob = serde_json::Map::new();
        let incoming = json!({"socks5": addr, "socks5_user": user, "socks5_pass": "pw"});
        merge_proxy(&mut ob, &incoming, ProxyKeys::SOCKS5, None)?;
        Ok(ob.get("socks5").and_then(Value::as_str).map(str::to_string))
    }

    /// DT-15 (Gemini 4 sweep, 10 Nov 2026): a scheme or a path in the
    /// address box, and a colon in the user box, are refused with a form
    /// message rather than stored as a spec the dialer splits wrongly.
    #[test]
    fn a_proxy_spec_the_dialer_would_misread_is_refused() {
        assert_eq!(
            merged("127.0.0.1:1080", "me").unwrap().as_deref(),
            Some("me:pw@127.0.0.1:1080")
        );
        assert_eq!(
            merged("[::1]:1080", "").unwrap().as_deref(),
            Some("[::1]:1080")
        );
        assert!(merged("http://127.0.0.1:8080", "").is_err(), "a scheme");
        assert!(merged("proxy.example:8080/x", "").is_err(), "a path");
        assert!(
            merged("127.0.0.1:1080", "me:you").is_err(),
            "a colon in the user"
        );
    }
}
