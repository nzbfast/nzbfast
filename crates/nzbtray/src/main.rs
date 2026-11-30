//! nzbtray - the Windows wrapper around the nzbfast daemon.
//!
//! A no-console tray app: it
//! owns `nzbfast.exe serve` as a hidden child, the web dashboard stays
//! the only real UI. Hand-rolled win32 via windows-sys - a message
//! loop, one hidden window, Shell_NotifyIconW - because the tray-crate
//! ecosystem drags in GUI stacks the mingw static recipe doesn't need.
//!
//! Lifecycle rules (shared with the Mac wrapper):
//! - attach-or-spawn: if the persisted port answers a keyless
//!   mode=version as nzbfast - either the version body or our own
//!   "API Key Required/Incorrect" refusal, see `probe_body` - reuse it
//!   and NEVER kill it (we didn't spawn it); otherwise spawn on the
//!   first free port scanning up from 6789.
//! - spawn with NZBFAST_BUNDLED=1 (update self-swap gate), data in
//!   %LOCALAPPDATA%\nzbfast, downloads in %USERPROFILE%\Downloads\nzbfast.
//! - Quit = POST mode=shutdown, wait ≤5 s, then hard-kill; in-flight
//!   downloads resume from the journal next start.

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(not(windows))]
fn main() {
    eprintln!("nzbtray is the Windows tray wrapper - nothing to do on this OS.");
}

#[cfg(windows)]
fn main() {
    app::run();
}

/// Everything the tray decides and draws that does not need win32, and
/// the only half of this crate any host can run the tests for. The `cfg`
/// is what keeps it that way - see the module's own header.
#[cfg(any(windows, test))]
mod probe_body;

#[cfg(test)]
mod testscratch;
#[cfg(windows)]
mod app {
    use serde_json::Value;
    use std::cell::RefCell;
    use std::io::Write as _;
    use std::os::windows::process::CommandExt as _;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::*;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Registry::*;
    use windows_sys::Win32::System::Threading::CreateMutexW;
    use windows_sys::Win32::UI::Shell::*;
    use windows_sys::Win32::UI::WindowsAndMessaging::*;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const WM_TRAY: u32 = WM_APP + 1;
    /// Posted by a second `nzbtray.exe --quit` process to ask the running
    /// tray to shut down the way the menu item does. The installer uses it
    /// instead of terminating us, so the queue is persisted before an
    /// upgrade overwrites the exe.
    const WM_QUITAPP: u32 = WM_APP + 2;
    /// Must match nzbfast's serve::KEYLESS_MARKER. The tray cannot link
    /// against the daemon, so this is the one place the string is
    /// duplicated; a test in the daemon pins the pair together.
    const KEYLESS_MARKER: &str = "nzbfast cannot start: API key file";
    const TIMER_CHILD: usize = 1;
    /// Tooltip length, in UTF-16 units INCLUDING the terminator.
    ///
    /// The array is 128 and a modern shell reads all of it; 64 is the
    /// documented floor (the limit for the older, smaller form of the
    /// struct), and the smaller of the two is what a tray with nothing
    /// long to say should hold itself to. Every tip this one builds is
    /// under 60, which a test in `probe_body` pins, so this is a guard
    /// against a future tip growing rather than a working limit.
    const TIP_UNITS: usize = 64;
    /// Shortest gap between two tooltip refreshes. The refresh is
    /// hover-driven, and a hover is a stream of WM_MOUSEMOVEs, so
    /// without this one pass of the cursor would fire a request per
    /// mouse position.
    const TIP_MIN_GAP: Duration = Duration::from_millis(1500);
    /// How long a tooltip refresh may wait on the daemon. It runs ON the
    /// message pump, so this is also the longest the tray can appear
    /// stuck when the engine is wedged. Loopback to our own daemon
    /// answers in single-digit milliseconds; the menu's own refresh has
    /// blocked for up to 900 ms since the menu existed.
    const TIP_TIMEOUT_MS: u64 = 500;

    /// Window class + title of the hidden message window, shared by the
    /// running tray and the `--quit` helper that has to find it.
    const MSG_CLASS: &str = "nzbtray_msg";
    const MSG_TITLE: &str = "nzbfast";

    // Menu command ids (TrackPopupMenu with TPM_RETURNCMD).
    const ID_DASH: u16 = 1;
    const ID_DOWNLOADS: u16 = 2;
    const ID_PAUSE: u16 = 3;
    const ID_AUTOSTART: u16 = 4;
    const ID_MANUAL: u16 = 5;
    const ID_RESTART: u16 = 6;
    const ID_QUIT: u16 = 7;
    /// The speed-limit rows are built per-popup from the queue body, so
    /// their ids are positional rather than named: row i is
    /// `ID_LIMIT_BASE + i`, resolved back through the same Vec that drew
    /// them. Based well clear of the named ids above so a dismissed menu
    /// (TrackPopupMenu returns 0) and a stale id can never land in the
    /// range by arithmetic.
    const ID_LIMIT_BASE: u16 = 100;

    const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const RUN_VALUE: &str = "nzbfast";
    /// The floor of the port scan. `probe_body` owns it so the scan and
    /// the second-instance hand-off's last-resort candidate cannot drift
    /// apart - see `probe_body::handoff_candidates`.
    use crate::probe_body::BASE_PORT;

    /// Ports to try above the base before giving up (50 is far beyond
    /// any realistic collision pile-up on a desktop).
    const SCAN_SPAN: u16 = 50;

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct App {
        port: u16,
        /// True when WE spawned the daemon (and may therefore stop it).
        owner: bool,
        child: Option<Child>,
        child_dead: bool,
        /// Last state seen when the menu opened - picks the Pause/Resume label.
        paused: bool,
        /// When the tooltip was last refreshed, for the hover throttle
        /// (see [`refresh_tip`]). None = never, so the first hover of
        /// the session always asks.
        tip_at: Option<Instant>,
        /// The running verdict on the listener, for a tray that ATTACHED
        /// to an engine rather than spawning one. See [`ListenerWatch`].
        watch: ListenerWatch,
        /// When the listener was last challenged (see [`recheck_listener`]).
        probed_at: Instant,
        /// A keyed call came back with nothing, so challenge the listener
        /// on the next tick rather than waiting out the cadence.
        ///
        /// The probe is not run at the call site on purpose: the tooltip
        /// refresh runs ON the message pump and holds itself to
        /// [`TIP_TIMEOUT_MS`] for that reason, and a probe can take four
        /// times that. The timer is one second away and off the hover
        /// path.
        probe_now: bool,
        data_dir: PathBuf,
        out_dir: PathBuf,
        exe_dir: PathBuf,
    }

    thread_local! {
        static APP: RefCell<Option<App>> = const { RefCell::new(None) };
    }

    // ---- small helpers ------------------------------------------------

    /// The TLS settings for talking to OUR OWN daemon over loopback.
    ///
    /// It presents whatever certificate the operator configured, which in
    /// every real deployment is self-signed and issued for a public
    /// hostname rather than for 127.0.0.1 - so a verifying client refuses
    /// it, and refusing is what left the tray unable to manage a
    /// TLS-enabled daemon at all.
    ///
    /// Accepting it costs nothing here, because the certificate was never
    /// what identified this daemon. The connection is to 127.0.0.1, which
    /// no host on the network can sit in the middle of; the threat is a
    /// local process squatting the port, and that is what the
    /// `runtime.json` token handshake is for - a challenge only the engine
    /// that wrote a file our user alone can read is able to answer. The
    /// API key still rides behind that proof, exactly as on plain HTTP.
    /// So nothing we were relying on is given up here, and TLS keeps
    /// doing its real job: encrypting the hop, and letting the tray reach
    /// the same socket the LAN does.
    #[derive(Debug)]
    struct LoopbackCerts(std::sync::Arc<rustls::crypto::CryptoProvider>);

    impl rustls::client::danger::ServerCertVerifier for LoopbackCerts {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        // The signature checks stay REAL: they prove the peer holds the
        // key for the certificate it just presented, which is what stops
        // the handshake being replayed from a recording. Only the "is
        // this certificate trusted for this name" question is waived.
        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    /// Built once and shared: the handshake config is immutable and
    /// assembling it per request would re-do the provider setup on every
    /// menu click.
    fn loopback_tls() -> std::sync::Arc<rustls::ClientConfig> {
        static CFG: std::sync::OnceLock<std::sync::Arc<rustls::ClientConfig>> =
            std::sync::OnceLock::new();
        CFG.get_or_init(|| {
            // The provider is named, never defaulted: a process that links
            // more than one panics inside a provider-less `builder()`, and
            // ring is the one ureq's own rustls feature brings in.
            let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
            let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .expect("ring provider supports the default protocol versions")
                .dangerous()
                .with_custom_certificate_verifier(std::sync::Arc::new(LoopbackCerts(provider)))
                .with_no_client_auth();
            std::sync::Arc::new(cfg)
        })
        .clone()
    }

    /// ureq 3 has no hook for handing it a whole `rustls::ClientConfig`:
    /// its `TlsConfig` exposes `disable_verification()`, whose built-in
    /// verifier also waives the signature checks `LoopbackCerts` keeps
    /// real. So the config above is wired in the one way 3.x leaves
    /// open - a bespoke connector, chained behind the plain TCP one, in
    /// place of `DefaultConnector`'s rustls link. Everything in here is
    /// ureq's own `RustlsConnector` with the config lookup replaced;
    /// re-read that file if a ureq minor ever changes the handshake
    /// dance. `tools/ureq-unversioned-gate.py` refuses a ureq version
    /// this was not re-read against; its header has the rule.
    #[derive(Debug, Default)]
    struct LoopbackTlsConnector;

    impl<In: ureq::unversioned::transport::Transport> ureq::unversioned::transport::Connector<In>
        for LoopbackTlsConnector
    {
        type Out = ureq::unversioned::transport::Either<In, LoopbackTlsTransport>;

        fn connect(
            &self,
            details: &ureq::unversioned::transport::ConnectionDetails,
            chained: Option<In>,
        ) -> Result<Option<Self::Out>, ureq::Error> {
            use ureq::unversioned::transport::Either;
            let Some(transport) = chained else {
                // Same contract as ureq's own rustls link: it is only
                // ever reached second in a chain.
                return Ok(None);
            };
            if !details.needs_tls() || transport.is_tls() {
                return Ok(Some(Either::A(transport)));
            }
            let host = details
                .uri
                .authority()
                .map(|a| a.host())
                .ok_or(ureq::Error::Tls("no authority for tls"))?;
            // ureq names the peer with its PRIVATE
            // `AuthorityExt::host_bare()` (`ureq/src/util.rs`), which
            // strips the RFC 3986 brackets an IPv6 literal carries in a
            // URI authority. `Authority::host()` keeps them, and
            // `ServerName::try_from("[::1]")` is `InvalidDnsNameError`,
            // so a daemon on `https://[::1]:PORT` was unreachable with
            // "invalid dns name" before a byte was sent. Stripping is
            // the whole fix: `try_from` tries the DNS grammar first and
            // falls through to the IP-literal path, and an all-numeric
            // last label is not a valid DNS name, so `::1` and
            // `127.0.0.1` both land on `ServerName::IpAddress`.
            //
            // `tls_peer_name` in `crates/nzbfast-core/src/netfetch.rs`
            // is the same three lines: the tray deliberately has no
            // edge to that crate (see Cargo.toml), so the two copies
            // move together by hand. The netfetch side carries the unit
            // tests - this half is Windows-gated and runs nowhere on
            // the dev fleet.
            //
            // ref-gate: `ureq/src/util.rs` is a file in the ureq
            // CRATE, not in this tree - read it under the cargo
            // registry checkout `tools/ureq-unversioned-gate.py`
            // already resolves for its digest arm.
            let bare = host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(host);
            let name: rustls::pki_types::ServerName<'static> =
                rustls::pki_types::ServerName::try_from(bare)
                    .map_err(|_| ureq::Error::Tls("invalid dns name"))?
                    .to_owned();
            let mut conn = rustls::ClientConnection::new(loopback_tls(), name)?;
            let mut sock = ureq::unversioned::transport::TransportAdapter::new(
                transport.boxed(),
                details.current_time.clone(),
            );
            sock.set_timeout(details.timeout);
            conn.complete_io(&mut sock)?;
            Ok(Some(Either::B(LoopbackTlsTransport {
                buffers: ureq::unversioned::transport::LazyBuffers::new(
                    details.config.input_buffer_size(),
                    details.config.output_buffer_size(),
                ),
                stream: rustls::StreamOwned { conn, sock },
            })))
        }
    }

    /// The TLS half of `LoopbackTlsConnector`'s connection. ureq's own
    /// `RustlsTransport` is private, so this is that type restated.
    struct LoopbackTlsTransport {
        buffers: ureq::unversioned::transport::LazyBuffers,
        stream: rustls::StreamOwned<
            rustls::ClientConnection,
            ureq::unversioned::transport::TransportAdapter,
        >,
    }

    impl std::fmt::Debug for LoopbackTlsTransport {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("LoopbackTlsTransport")
        }
    }

    impl ureq::unversioned::transport::Transport for LoopbackTlsTransport {
        fn buffers(&mut self) -> &mut dyn ureq::unversioned::transport::Buffers {
            &mut self.buffers
        }

        fn transmit_output(
            &mut self,
            amount: usize,
            timeout: ureq::unversioned::transport::NextTimeout,
        ) -> Result<(), ureq::Error> {
            use std::io::Write as _;
            use ureq::unversioned::transport::Buffers as _;
            self.stream.get_mut().set_timeout(timeout);
            let output = &self.buffers.output()[..amount];
            self.stream.write_all(output)?;
            Ok(())
        }

        fn await_input(
            &mut self,
            timeout: ureq::unversioned::transport::NextTimeout,
        ) -> Result<bool, ureq::Error> {
            use std::io::Read as _;
            use ureq::unversioned::transport::Buffers as _;
            self.stream.get_mut().set_timeout(timeout);
            let input = self.buffers.input_append_buf();
            let amount = self.stream.read(input)?;
            self.buffers.input_appended(amount);
            Ok(amount > 0)
        }

        fn is_open(&mut self) -> bool {
            self.stream.get_mut().get_mut().is_open()
        }

        fn is_tls(&self) -> bool {
            true
        }
    }

    /// `timeout_global` and not one of the per-phase timeouts: ureq 2's
    /// `AgentBuilder::timeout` was the whole-call budget, and every
    /// caller below picks its number for the whole call.
    ///
    /// `proxy(None)`, as on every agent `netfetch` builds: ureq 3's
    /// default config reads `HTTP(S)_PROXY` from the environment, and
    /// nothing in ureq exempts loopback unless `NO_PROXY` names it. With
    /// a proxy set, every request here - `keyed_url`, which carries the
    /// daemon's API key in its query - went to the proxy instead of
    /// 127.0.0.1, and the tray could not reach its own engine.
    fn agent(timeout_ms: u64, tls: bool) -> ureq::Agent {
        use ureq::unversioned::transport::Connector as _;
        let cfg = ureq::Agent::config_builder()
            .proxy(None)
            .timeout_global(Some(Duration::from_millis(timeout_ms)))
            .build();
        if tls {
            ureq::Agent::with_parts(
                cfg,
                ureq::unversioned::transport::TcpConnector::default().chain(LoopbackTlsConnector),
                ureq::unversioned::resolver::DefaultResolver::default(),
            )
        } else {
            ureq::Agent::new_with_config(cfg)
        }
    }

    use crate::probe_body::{
        ListenerWatch, SpawnPoll, Verdict, dash_url, keyed_url, origin, query_value, tls_for,
    };

    /// GET an API mode; None on any transport/JSON failure.
    fn api_get(port: u16, data_dir: &Path, mode: &str, timeout_ms: u64) -> Option<Value> {
        api_get_q(port, data_dir, mode, "", timeout_ms)
    }

    /// `api_get` with extra query parameters, each of which must already
    /// be safe to paste into a query string. Every caller today passes
    /// digits and literal names (see `set_limit`), so nothing here
    /// escapes: a caller with user text would have to.
    fn api_get_q(
        port: u16,
        data_dir: &Path,
        mode: &str,
        extra: &str,
        timeout_ms: u64,
    ) -> Option<Value> {
        let tls = tls_for(port, data_dir);
        let url = keyed_url(
            format!("{}/api?mode={mode}&output=json{extra}", origin(port, tls)),
            data_dir,
            proof(port, data_dir),
        );
        let body = agent(timeout_ms, tls)
            .get(&url)
            .call()
            .ok()?
            .into_body()
            .read_to_string()
            .ok()?;
        serde_json::from_str(&body).ok()
    }

    /// What lives on 127.0.0.1:port? Connection refused = free; a body
    /// `probe_body::is_nzbfast` recognises (the version answer OR the
    /// daemon's own auth refusal) is one of ours; anything else is a
    /// stranger. Sent WITHOUT the API key - see `probe_body::is_nzbfast`.
    ///
    /// A reply shape is not identity, though, and an attachable verdict means
    /// attach-and-then-hand-over-the-API-key. So when `runtime.json` names
    /// THIS port, the listener must also prove it holds that file's
    /// per-start token (`probe_body::proof_matches`): any local account can
    /// print our JSON, but only our own user can read that file. A daemon
    /// too old to answer the challenge is accepted as before - refusing
    /// would break attaching across the upgrade - and everything else that
    /// fails the proof is a stranger.
    ///
    /// The scheme comes from `runtime.json` too. When it names this port
    /// its `tls` is authoritative - one request, as before. When it does
    /// NOT (an engine from another data dir, or one older than the key),
    /// we no longer assume plain HTTP: a TLS listener answers a plaintext
    /// GET with an alert and a close, which reads as a transport failure,
    /// so the tray called its own healthy engine a stranger and refused
    /// to attach. Only that miss costs a second request.
    fn probe(port: u16, data_dir: &Path) -> Verdict {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_err() {
            return Verdict::Free;
        }
        let rt = crate::probe_body::runtime(data_dir).filter(|r| r.port == port);
        let nonce = crate::probe_body::probe_nonce();
        let ask = |tls: bool| {
            let url = format!(
                "{}/api?mode=version&output=json&hs={nonce}",
                origin(port, tls)
            );
            agent(900, tls)
                .get(&url)
                .call()
                .ok()
                .and_then(|mut r| r.body_mut().read_to_string().ok())
        };
        let body = match rt.as_ref() {
            Some(r) => ask(r.tls),
            None => ask(false).or_else(|| ask(true)),
        };
        // Proof is mandatory whenever runtime.json names this port - see
        // `probe_body::identity_ok`. It used to be waived for a reply that
        // simply omitted `hs_proof`, which any impostor can do. The whole
        // decision table lives in `probe_body::classify`, which a host
        // test can drive; only the socket work is up here.
        let verdict = crate::probe_body::classify(
            true,
            body.as_deref(),
            rt.as_ref().map(|r| r.token.as_str()),
            &nonce,
        );
        // This records the verdict's own answer, both ways: a proven
        // listener arms, and an ATTACHABLE-but-unproven one (Adopted -
        // an nzbfast shape with no runtime.json to hold it to) stores
        // false, which keeps an adopted port keyless. What it must NOT
        // do is clear on a STRANGER: `probe` is the attach scan's
        // primitive and walks up to fifty candidate PORTS, so a stranger
        // on one of them must not strip the proof we hold for another -
        // hence the attachable() gate. `recheck_listener` is the
        // port-scoped caller that may clear on a stranger.
        if verdict.attachable() {
            crate::probe_body::record_identity_proven(verdict.proves_identity());
        }
        verdict
    }

    /// Ask the listener on the CURRENT port to prove itself again, and
    /// forget the proof if it cannot.
    ///
    /// The counterpart of the note in `probe`: this one is scoped to a
    /// single port by construction, so it is the only place a failed
    /// challenge may disarm. It carries no key and a fresh nonce, so
    /// running it against a stranger teaches the stranger nothing, and a
    /// success re-arms by itself - which is what makes clearing on a
    /// SILENCE affordable at all. Without a way back, one transient
    /// timeout would strip the key from a healthy attached engine for
    /// the rest of the session.
    ///
    /// The caller decides what a verdict is worth (see `ListenerWatch`);
    /// this only decides what the tray may still put on the wire.
    fn recheck_listener(port: u16, data_dir: &Path) -> Verdict {
        let verdict = probe(port, data_dir);
        if !verdict.attachable() {
            crate::probe_body::record_identity_proven(false);
        }
        verdict
    }

    /// The proof token every keyed URL needs, establishing it when this
    /// process has not yet done so. v1.0.22 regressed because arming
    /// the latch was a separate step each path had to remember - the
    /// second-instance hand-off did not, so every file-association add
    /// went keyless and the daemon 403ed it. Now asking for the proof
    /// IS the step: unproven means one probe here, so the runtime.json
    /// token challenge can arm it, and a listener that fails the
    /// challenge still gets only keyless URLs. No path can skip this
    /// and still build a key-bearing URL: `keyed_url`/`dash_url` take
    /// the token, and this is the only place the app obtains one.
    fn proof(port: u16, data_dir: &Path) -> Option<crate::probe_body::IdentityProof> {
        crate::probe_body::identity_proof().or_else(|| {
            let _ = probe(port, data_dir);
            crate::probe_body::identity_proof()
        })
    }

    /// The user's real Downloads folder via the known-folder API - a
    /// OneDrive-redirected or relocated profile puts it far from
    /// %USERPROFILE%\Downloads, which stays as the fallback.
    fn downloads_dir() -> PathBuf {
        use windows_sys::Win32::System::Com::CoTaskMemFree;
        use windows_sys::core::GUID;
        const FOLDERID_DOWNLOADS: GUID = GUID {
            data1: 0x374DE290,
            data2: 0x123F,
            data3: 0x4565,
            data4: [0x91, 0x64, 0x39, 0xC4, 0x92, 0x5E, 0x46, 0x7B],
        };
        // SAFETY: p is read, measured and freed only after
        // SHGetKnownFolderPath returned 0 (S_OK) and set it non-null,
        // which per that API's contract makes it a NUL-terminated UTF-16
        // string allocated for the caller; the length walk stops at that
        // NUL, from_raw_parts stays inside it, and CoTaskMemFree is the
        // documented release for the allocation.
        unsafe {
            let mut p: *mut u16 = std::ptr::null_mut();
            if SHGetKnownFolderPath(&FOLDERID_DOWNLOADS, 0, std::ptr::null_mut(), &mut p) == 0
                && !p.is_null()
            {
                let mut len = 0usize;
                while *p.add(len) != 0 {
                    len += 1;
                }
                let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
                CoTaskMemFree(p as *const _);
                if !s.is_empty() {
                    return PathBuf::from(s);
                }
            }
        }
        let profile = std::env::var("USERPROFILE").unwrap_or_else(|_| ".".into());
        PathBuf::from(profile).join("Downloads")
    }

    fn prefs_path(data_dir: &Path) -> PathBuf {
        data_dir.join("tray.json")
    }

    fn save_port(data_dir: &Path, port: u16) {
        let tmp = prefs_path(data_dir).with_extension("json.tmp");
        if std::fs::write(&tmp, format!("{{\"port\": {port}}}\n")).is_ok() {
            let _ = std::fs::rename(&tmp, prefs_path(data_dir));
        }
    }

    fn open_url(url: &str) {
        // SAFETY: FFI call; the verb and URL are NUL-terminated UTF-16
        // from `w` whose buffers outlive the call, and the null
        // hwnd/parameters/directory arguments are documented as valid.
        unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                w("open").as_ptr(),
                w(url).as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            );
        }
    }

    fn message_box(text: &str, flags: u32) -> i32 {
        // SAFETY: FFI call; text and caption are NUL-terminated UTF-16
        // from `w` whose buffers outlive the call, and a null owner
        // window is documented as valid.
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                w(text).as_ptr(),
                w("nzbfast").as_ptr(),
                flags,
            )
        }
    }

    /// Append one tray-stamped line to daemon.log, in the daemon's own
    /// timestamp format so the two interleave legibly. This exists for
    /// the child-death paths: a native Windows crash (access violation,
    /// heap corruption, a fail-fast) writes NOTHING to stderr, so
    /// without this line an engine death is indistinguishable in the
    /// log from a machine that went to sleep - which is exactly the
    /// hole Gary's silent idle crash fell through (TODO 165).
    fn log_note(data_dir: &Path, msg: &str) {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        // Civil-from-days (Hinnant): enough calendar for a log stamp
        // without pulling a date crate into the tray.
        let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = if m <= 2 { y + 1 } else { y };
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(data_dir.join("daemon.log"))
        {
            let _ = writeln!(
                f,
                "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}Z WARN  [tray] {msg}",
                rem / 3600,
                (rem / 60) % 60,
                rem % 60
            );
        }
    }

    fn log_tail(data_dir: &Path, lines: usize) -> String {
        std::fs::read_to_string(data_dir.join("daemon.log"))
            .map(|s| {
                let v: Vec<&str> = s.lines().rev().take(lines).collect();
                v.into_iter().rev().collect::<Vec<_>>().join("\n")
            })
            .unwrap_or_default()
    }

    // ---- daemon lifecycle ---------------------------------------------

    /// Rotate daemon.log at ~5 MB (keep one generation), then spawn the
    /// daemon on `port` with the wrapper contract: bundled flag, hidden
    /// window, explicit data-dir paths, cwd = data dir.
    fn spawn_daemon(exe_dir: &Path, data_dir: &Path, out_dir: &Path, port: u16) -> Option<Child> {
        let log_path = data_dir.join("daemon.log");
        if std::fs::metadata(&log_path)
            .map(|m| m.len() > 5_000_000)
            .unwrap_or(false)
        {
            let _ = std::fs::remove_file(data_dir.join("daemon.log.1"));
            let _ = std::fs::rename(&log_path, data_dir.join("daemon.log.1"));
        }
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .ok()?;
        let log2 = log.try_clone().ok()?;
        // sandbox-seam-gate: the tray launching OUR OWN daemon, by an
        // absolute path beside the tray executable, with argv the tray built
        // from literals. Confining the daemon is not this seam's job: the seam
        // is what the DAEMON puts round the foreign code IT runs, and a policy
        // here would apply to every download that daemon ever makes.
        Command::new(exe_dir.join("nzbfast.exe"))
            .args(["serve", "--port", &port.to_string()])
            .args([
                "--config",
                &data_dir.join("config.local.json").to_string_lossy(),
            ])
            .args(["--out", &out_dir.to_string_lossy()])
            // Watch the user's actual Downloads folder: save an .nzb the
            // way you save anything and it's queued automatically. Only
            // .nzb files are touched (consumed on ingest); the out dir
            // below it isn't scanned (non-recursive). A folder set in the
            // dashboard persists in settings.json and wins over this flag.
            .args(["--watch", &downloads_dir().to_string_lossy()])
            .args(["--index-db", &data_dir.join("index.db").to_string_lossy()])
            .env("NZBFAST_BUNDLED", "1")
            .current_dir(data_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log2))
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .ok()
    }

    /// Attach to a running nzbfast or spawn our own. Returns
    /// (port, spawned child). Shows an error box and exits on failure.
    /// §98: is the nzbfast engine on `port` older than this tray - and if
    /// so, did we manage to stop it? True means the port is FREE and the
    /// caller should spawn the bundled engine on it. False means attach:
    /// a listener that did not PROVE it is this install's engine
    /// (`verdict`, from the probe the caller just made - see
    /// `Verdict::may_stop_for_upgrade`), same or newer engine, a version
    /// we could not read, or an old engine that would not die (attaching
    /// to it beats stranding the user engineless).
    ///
    /// The identity gate comes first and asks the wire nothing. A
    /// keyless engine answers both calls below without a key, so before
    /// it existed an `Adopted` console `serve` from another data dir,
    /// older than this tray, was shut down and replaced (30 Nov 2026
    /// sweep Q6).
    ///
    /// Shutdown is by authenticated API on the port it serves, which
    /// reaches the old engine wherever its binary lives. The wait is
    /// generous on purpose: `mode=shutdown` persists the queue first, and
    /// a busy engine has taken ~30 s to wind down (TODO §98 point 2), so
    /// an impatient deadline would turn every slow-but-clean shutdown
    /// into a stranded attach. Mirrors the Mac wrapper's upgradeRestart.
    fn upgrade_restart_if_older(port: u16, data_dir: &Path, verdict: Verdict) -> bool {
        if !verdict.may_stop_for_upgrade() {
            return false;
        }
        let Some(mine) = crate::probe_body::bundled_version() else {
            return false;
        };
        let tls = tls_for(port, data_dir);
        let base = origin(port, tls);
        let url = keyed_url(
            format!("{base}/api?mode=version&output=json"),
            data_dir,
            proof(port, data_dir),
        );
        let Some(running) = agent(3000, tls)
            .get(&url)
            .call()
            .ok()
            .and_then(|mut r| r.body_mut().read_to_string().ok())
            .and_then(|b| crate::probe_body::body_version(&b))
        else {
            return false;
        };
        if running >= mine {
            return false;
        }
        let url = keyed_url(
            format!("{base}/api?mode=shutdown&output=json"),
            data_dir,
            proof(port, data_dir),
        );
        let _ = agent(5000, tls).post(&url).send_empty();
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(40) {
            if probe(port, data_dir) == Verdict::Free {
                return true;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        false
    }

    fn ensure_daemon(exe_dir: &Path, data_dir: &Path, out_dir: &Path) -> (u16, Option<Child>) {
        // TWO QUESTIONS, TWO ORDERS, and they are not the same question.
        //
        // "Is an engine already up?" is answered by `handoff_candidates`,
        // which puts `runtime.json` FIRST because that is the only file
        // the daemon itself writes and it records the port the listener
        // actually GOT. This scan used to start from `load_port`, where
        // `settings.json` deliberately wins - and `settings.json` records
        // what the daemon was ASKED for. When the two disagree (the
        // configured port was taken, so a previous `ensure_daemon`
        // scanned past it) the running engine is on the runtime port,
        // 6789 reads Free, and the tray STARTS A SECOND `serve` on the
        // same data dir: two engines over one spool, one index and one
        // watch folder. The NZB handoff path has always probed
        // `runtime.json` first for exactly this reason - the tray mutex
        // serialises trays, not a tray against a leftover engine.
        //
        // "Where should a daemon be started?" is still `load_port` then
        // the scan range, unchanged: the daemon applies `settings.json`
        // over the `--port` we pass, so spawning at a stale runtime port
        // would start an engine that binds somewhere else and leave the
        // tray polling a port nothing is on. The upgrade arms below obey
        // the same rule: after stopping an older engine they spawn and
        // poll at the SAVED port, not the port that engine held.
        let saved = crate::probe_body::load_port(data_dir);
        let mut spawn_at = None;
        for p in crate::probe_body::handoff_candidates(data_dir) {
            match probe(p, data_dir) {
                v if v.attachable() => {
                    // §98: an engine that outlives the tray also outlives
                    // an UPGRADE - a winget/Scoop/zip upgrade replaces the
                    // exes without running the installer's --quit step, so
                    // this arm used to attach to the old engine and the
                    // dashboard kept serving the previous release with no
                    // hint. Restart it only when it PROVED it is this
                    // install's engine (the runtime.json token, so
                    // `Proven`; an `Adopted` listener may be another data
                    // dir's keyless engine, which answers version and
                    // shutdown to anyone), this tray is STRICTLY newer and
                    // both versions were readable. Anything else -
                    // unproven, unreadable versions - attaches as always,
                    // and so does a NEWER running engine (downgrading a
                    // daemon someone deliberately updated ahead of the
                    // tray would be the same silent surprise in reverse).
                    if upgrade_restart_if_older(p, data_dir, v) {
                        // Spawn and poll where settings will bind, not the
                        // port the old engine happened to hold: the child
                        // applies `settings.json` over `--port`, so when
                        // the two disagree a spawn at `p` binds the saved
                        // port while the 15 s poll below watches `p` and
                        // then kills the healthy child.
                        spawn_at = Some(saved.unwrap_or(p));
                        break;
                    }
                    return (p, None); // attach - not ours to manage
                }
                // Free, silent or a stranger: this candidate is not our
                // engine. Keep asking the others rather than claiming the
                // port - the spawn scan below is what decides where to START.
                _ => continue,
            }
        }
        let candidates = saved
            .into_iter()
            .chain((BASE_PORT..BASE_PORT + SCAN_SPAN).filter(|p| Some(*p) != saved));
        if spawn_at.is_none() {
            for p in candidates {
                match probe(p, data_dir) {
                    // Already checked above for the ports handoff_candidates
                    // names, and a live engine on any OTHER port is one this
                    // tray may still attach to rather than spawn beside.
                    v if v.attachable() => {
                        if upgrade_restart_if_older(p, data_dir, v) {
                            // Same rule as the handoff arm above: poll the
                            // port settings will bind, not the one freed.
                            spawn_at = Some(saved.unwrap_or(p));
                            break;
                        }
                        return (p, None);
                    }
                    Verdict::Free => {
                        spawn_at = Some(p);
                        break;
                    }
                    // A stranger, or a port that accepted the connection and
                    // then said nothing: not somewhere to START an engine.
                    // (The attachable verdicts are taken by the guard above;
                    // the compiler cannot see that, hence the wildcard.)
                    _ => continue,
                }
            }
        }
        let Some(port) = spawn_at else {
            message_box(
                &format!(
                    "No free port found (tried {BASE_PORT}–{}).",
                    BASE_PORT + SCAN_SPAN
                ),
                MB_ICONERROR,
            );
            std::process::exit(1);
        };
        let Some(child) = spawn_daemon(exe_dir, data_dir, out_dir, port) else {
            message_box(
                &format!(
                    "Couldn't start nzbfast.exe from:\n{}\n\nReinstalling nzbfast should fix this.",
                    exe_dir.display()
                ),
                MB_ICONERROR,
            );
            std::process::exit(1);
        };
        // The daemon opens its index db and binds before answering; give
        // it 15 s of 250 ms polls like the Mac wrapper.
        let t0 = Instant::now();
        let mut child = child;
        // An answer on the port is not an answer FROM the child (18 Nov
        // 2026 sweep B139). The child mints the key file before it binds,
        // so a child that lost the bind and exited left the key on disk
        // and a squatter answering in the nzbfast shape - and this loop
        // used to arm the identity latch for whatever answered, before
        // the message loop's own `try_wait` could notice the death. So: a
        // dead child is a failed spawn, only a token-PROVEN answer arms
        // the latch (the daemon writes runtime.json before it answers
        // anything, so a healthy child proves itself), and an answer that
        // cannot prove itself is attached to keyless if the child is
        // still alive when the wait runs out.
        let mut adopted = false;
        while t0.elapsed() < Duration::from_secs(15) {
            let exited = matches!(child.try_wait(), Ok(Some(_)));
            // Probed only while the child lives - a dead one's answer is
            // somebody else's.
            let v = if exited {
                Verdict::Free
            } else {
                probe(port, data_dir)
            };
            match crate::probe_body::spawn_poll(exited, v) {
                SpawnPoll::Died => {
                    message_box(
                        &format!(
                            "nzbfast exited while starting on port {port}.\n\nLast log lines:\n{}",
                            log_tail(data_dir, 20)
                        ),
                        MB_ICONERROR,
                    );
                    std::process::exit(1);
                }
                // `probe` has recorded the proof itself.
                SpawnPoll::Attach => return (port, Some(child)),
                SpawnPoll::Unproven => adopted = true,
                SpawnPoll::Waiting => {}
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        if adopted && matches!(child.try_wait(), Ok(None)) {
            // Our child is alive and something nzbfast-shaped answers, but
            // nothing proved the two are the same: attach, keyless. The
            // daemon refuses a keyless URL, which is strictly better than
            // handing the key to a listener we cannot tell from an
            // impostor (see `IdentityProof`).
            crate::probe_body::record_identity_proven(false);
            return (port, Some(child));
        }
        // Timed out: the daemon we started is still ours, and exiting without
        // it leaves an orphan holding the spool, the queue and a listening
        // socket - with no tray to stop it and nothing to attach to it.
        // Whatever the timeout was caused by, it is not a reason to walk away
        // from a child process.
        let _ = child.kill();
        let _ = child.wait();
        message_box(
            &format!(
                "nzbfast didn't come up on port {port} within 15 s.\n\nLast log lines:\n{}",
                log_tail(data_dir, 20)
            ),
            MB_ICONERROR,
        );
        std::process::exit(1);
    }

    /// How long a second instance waits for the first one's daemon
    /// before giving up on the hand-off.
    ///
    /// Sized off `ensure_daemon`'s OWN worst case rather than picked: on
    /// the upgrade path `upgrade_restart_if_older` waits up to 40 s for
    /// the old daemon to free the port, and the spawn that follows polls
    /// for a further 15 s, with the candidate scan ahead of both. This
    /// budget was 45 s until 25 Aug 2026, which is less than those two
    /// documented waits added together - so a first instance doing
    /// exactly what it is supposed to do could outlast the second one's
    /// patience, and the hand-off failed on a healthy upgrade. Keep this
    /// comfortably above 40 + 15 if either of those moves.
    const HANDOFF_WAIT: Duration = Duration::from_secs(90);

    /// The port a second instance should hand its work to, waiting for
    /// the first one to get there. The tray holding the single-instance
    /// mutex takes it BEFORE `ensure_daemon`, and `save_port` runs only
    /// after all of that returns. So a one-shot read of a persisted port
    /// is wrong in two ways during that window: the file may not exist
    /// at all on a first run, or may still name a port nothing is
    /// listening on, and the hand-off is refused at once and the .nzb
    /// dropped with an error box.
    ///
    /// Two things make this work, and both are load-bearing. Every
    /// candidate is RE-READ on each pass, which is what lets us pick up
    /// a non-BASE port the other instance writes only at the end, when
    /// something else already holds 6789. And the candidates are
    /// `probe_body::handoff_candidates`, not `load_port` - that function
    /// answers "where should a daemon be started", so `settings.json`
    /// wins it, and `settings.json` names the port the daemon was ASKED
    /// for. `runtime.json` names the one it BOUND. Polling only the
    /// former meant that a configured port held by a stranger sent this
    /// loop to the wrong socket for the whole budget while the daemon
    /// answered on another, permanently rather than as a race.
    ///
    /// Every candidate goes through `probe`, so a guess that is wrong is
    /// merely a guess: only a listener that identifies as nzbfast (and
    /// proves it holds `runtime.json`'s per-start token, when that file
    /// names the port) is ever returned. Returns None when nothing did,
    /// and the caller must then hand over NOTHING - see the call site.
    fn wait_for_running_port(data_dir: &Path) -> Option<u16> {
        let t0 = Instant::now();
        loop {
            for port in crate::probe_body::handoff_candidates(data_dir) {
                if probe(port, data_dir).attachable() {
                    return Some(port);
                }
            }
            if t0.elapsed() >= HANDOFF_WAIT {
                return None;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    /// The daemon's own ceiling on a whole-NZB POST (`API_BODY_MAX`).
    ///
    /// Checked HERE, against the file's metadata, rather than only there:
    /// this wrapper used to read the whole file into memory and then copy
    /// it into a second buffer, so a file association pointed at a very
    /// large or sparse `.nzb` could take the tray to twice the file's
    /// size and be killed for it - before the daemon's cap ever had a
    /// chance to refuse the upload.
    const NZB_POST_MAX: u64 = 256 << 20;

    /// Multipart POST of one .nzb to addfile. Returns the queued name.
    fn post_nzb(port: u16, data_dir: &Path, path: &Path) -> Result<String, String> {
        let size = std::fs::metadata(path)
            .map_err(|e| format!("read {}: {e}", path.display()))?
            .len();
        if size > NZB_POST_MAX {
            return Err(format!(
                "{} is {} MB - too large for an NZB (the limit is {} MB)",
                path.display(),
                size / (1 << 20),
                NZB_POST_MAX / (1 << 20)
            ));
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "job.nzb".into());
        // ONE buffer: the header, then the file read straight in after
        // it, then the trailer. The old shape read the file into `bytes`
        // and then copied it into `body`, which is 2x the file resident
        // at the copy for no reason.
        let mut body = Vec::with_capacity(size as usize + 512);
        // A boundary the PAYLOAD cannot forge. It was the fixed literal
        // `nzbtray9f4c2b7e`, and `for_each_split` looks for `--<boundary>`
        // anywhere in the body with no line anchoring - so a .nzb whose
        // metadata or subject text carried that marker split the body
        // where the poster chose. Everything after such a part is parsed
        // as another form field, and `handle_api` merges non-file fields
        // into the request parameters, on a call already carrying the
        // full API key. Derived per call, then CHECKED against the bytes,
        // which is the half that makes it correct.
        let boundary = crate::probe_body::unique_boundary(path, size);
        let _ = write!(
            body,
            "--{boundary}\r\nContent-Disposition: form-data; name=\"nzbfile\"; \
             filename=\"{name}\"\r\nContent-Type: application/x-nzb\r\n\r\n"
        );
        {
            use std::io::Read;
            let mut f =
                std::fs::File::open(path).map_err(|e| format!("read {}: {e}", path.display()))?;
            f.read_to_end(&mut body)
                .map_err(|e| format!("read {}: {e}", path.display()))?;
        }
        // `saturating_sub`: `size` is the length the metadata reported
        // BEFORE the read, and an NZB a browser is still writing can be
        // shorter by the time it is read. A plain subtraction underflows
        // there and panics the tray's message loop over a file that is
        // merely early. Saturating means the delimiter scan below covers
        // the WHOLE body rather than the payload alone, which is the
        // safe direction: it can only refuse more, never less.
        let head = body.len().saturating_sub(size as usize);
        if crate::probe_body::find_bytes(&body[head..], format!("--{boundary}").as_bytes())
            .is_some()
        {
            return Err(format!(
                "{} contains the upload delimiter - refusing rather than \
                 sending a body it could split",
                path.display()
            ));
        }
        let _ = write!(body, "\r\n--{boundary}--\r\n");
        let tls = tls_for(port, data_dir);
        let url = keyed_url(
            format!("{}/api?mode=addfile&output=json", origin(port, tls)),
            data_dir,
            proof(port, data_dir),
        );
        let resp = agent(10_000, tls)
            .post(&url)
            .header(
                "Content-Type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .send(&body[..])
            .map_err(|e| format!("addfile: {e}"))?;
        let v: Value = serde_json::from_str(&resp.into_body().read_to_string().unwrap_or_default())
            .map_err(|e| format!("addfile parse: {e}"))?;
        if v.get("status").and_then(Value::as_bool) == Some(true) {
            Ok(name)
        } else {
            Err(v
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("rejected")
                .to_string())
        }
    }

    /// Hand a clicked `nzblnk:` link to mode=addnzblnk. Returns the
    /// queued name.
    ///
    /// The link crosses VERBATIM as one query value: `nzbkit::nzblnk` in
    /// the daemon is the only parser, and the only one that is fuzzed.
    ///
    /// A longer timeout than post_nzb's: resolving a header can mean a
    /// round of searches against the user's indexers, where posting an
    /// .nzb is a local write.
    fn post_nzblnk(port: u16, data_dir: &Path, link: &str) -> Result<String, String> {
        let tls = tls_for(port, data_dir);
        let url = keyed_url(
            format!(
                "{}/api?mode=addnzblnk&output=json&link={}",
                origin(port, tls),
                query_value(link)
            ),
            data_dir,
            proof(port, data_dir),
        );
        let resp = agent(45_000, tls)
            .get(&url)
            .call()
            .map_err(|e| format!("addnzblnk: {e}"))?;
        let v: Value = serde_json::from_str(&resp.into_body().read_to_string().unwrap_or_default())
            .map_err(|e| format!("addnzblnk parse: {e}"))?;
        if v.get("status").and_then(Value::as_bool) == Some(true) {
            Ok(v.get("name")
                .and_then(Value::as_str)
                .unwrap_or("download")
                .to_string())
        } else {
            Err(v
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("rejected")
                .to_string())
        }
    }

    // ---- graceful stop, for the installer -----------------------------

    /// Find the running tray's hidden window. It is a message-only window
    /// (HWND_MESSAGE parent), which the plain top-level FindWindowW search
    /// does not enumerate - the message-only pseudo-parent has to be named
    /// explicitly.
    fn find_tray_window() -> HWND {
        // SAFETY: FFI call; class and title are NUL-terminated UTF-16
        // from `w` whose buffers outlive the call, a null child-after
        // handle is documented as valid, and HWND_MESSAGE is the
        // documented pseudo-parent for the message-only search.
        unsafe {
            FindWindowExW(
                HWND_MESSAGE,
                std::ptr::null_mut(),
                w(MSG_CLASS).as_ptr(),
                w(MSG_TITLE).as_ptr(),
            )
        }
    }

    /// `nzbtray.exe --quit`: stop the stack cleanly and wait for it to be
    /// gone. Exists so the installer can replace the exes without killing
    /// processes - an unsigned installer running `taskkill /F` is exactly
    /// the pattern Defender's ML heuristics score as malware, and it also
    /// discarded the queue instead of persisting it.
    ///
    /// Preferred path is asking the running tray, because the tray owns
    /// the daemon child and already has the drain-then-kill logic. Falling
    /// back to a direct shutdown POST covers a daemon started some other
    /// way (a console `nzbfast serve`, or a tray that already died).
    fn quit_running_instance(data_dir: &Path) {
        let hwnd = find_tray_window();
        if !hwnd.is_null() {
            // SAFETY: FFI call carrying only a window handle and
            // integers, no pointers into our memory.
            unsafe { PostMessageW(hwnd, WM_QUITAPP, 0, 0) };
            // The tray gives its daemon 5 s to drain before hard-killing,
            // so allow a little more than that before giving up.
            let t0 = Instant::now();
            while t0.elapsed() < Duration::from_secs(12) {
                // SAFETY: FFI call carrying only a window handle, no
                // pointers into our memory.
                if unsafe { IsWindow(find_tray_window()) } == 0 {
                    // The tray is gone, but its quit() stops only a
                    // daemon it SPAWNED: an attached one (a tray that
                    // reattached, or one relaunched over an engine that
                    // outlived its tray) is deliberately left running by
                    // the menu Quit - and this helper's caller, the
                    // installer, needs the whole stack gone before it
                    // replaces files (18 Nov 2026 sweep B141). So stop
                    // whatever is still answering here too. After an
                    // owned-child quit every port is Free and this costs
                    // one refused connect per candidate.
                    legacy_shutdown(data_dir);
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            // Still there: this is a tray from 1.0.8 or earlier. Those
            // register the same window class but have no WM_QUITAPP
            // handler, and their only route to a clean stop is the
            // tray-menu item, which nothing outside the process can
            // reach. So do by hand exactly what that menu item does -
            // drain the daemon over its own API, then close the window -
            // and fall through to the shared shutdown below.
            //
            // This is what makes an upgrade FROM a pre-1.0.9 install
            // possible at all: the Restart Manager cannot help, because
            // the tray's window is message-only (invisible to RM's
            // enumeration) and the daemon has no window whatsoever.
        }
        legacy_shutdown(data_dir);
    }

    /// Stop a running stack that cannot be asked nicely: shut the daemon
    /// down through the HTTP API it already exposes, then close the
    /// tray's window so its process exits and its image file unlocks.
    /// Both halves are cooperative - nothing here terminates a process.
    fn legacy_shutdown(data_dir: &Path) {
        // Every attachable port this data dir's files name, `runtime.json`
        // first (the helper dedups) - not `load_port` alone. That function
        // answers "where should a daemon be STARTED", so `settings.json`
        // wins it, and when the configured port was taken the live engine
        // sits on the runtime port instead: probing only the settings port
        // left it running and the installer against a locked exe. Same
        // order the NZB handoff and `ensure_daemon` already use.
        for port in crate::probe_body::handoff_candidates(data_dir) {
            if !probe(port, data_dir).attachable() {
                continue;
            }
            let tls = tls_for(port, data_dir);
            let url = keyed_url(
                format!("{}/api?mode=shutdown&output=json", origin(port, tls)),
                data_dir,
                proof(port, data_dir),
            );
            let _ = agent(2000, tls).post(&url).send_empty();
            // 40 s, the same wind-down budget `upgrade_restart_if_older`
            // allows: a clean shutdown drains for up to ~30 s, and this
            // helper's caller replaces the engine's files once it returns
            // (it waited 8 s, so a slow drain lost the race).
            let t0 = Instant::now();
            while t0.elapsed() < Duration::from_secs(40) {
                if probe(port, data_dir) == Verdict::Free {
                    break;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }
        // The daemon is down (or was never up). Now the tray itself: an
        // old tray answers WM_CLOSE through DefWindowProc, which destroys
        // the window and ends its message loop.
        let hwnd = find_tray_window();
        if hwnd.is_null() {
            return;
        }
        // SAFETY: FFI call carrying only a window handle and integers, no
        // pointers into our memory.
        unsafe { PostMessageW(hwnd, WM_CLOSE, 0, 0) };
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(8) {
            // SAFETY: FFI call carrying only a window handle, no pointers
            // into our memory.
            if unsafe { IsWindow(find_tray_window()) } == 0 {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    // ---- autostart (HKCU Run) -----------------------------------------

    fn autostart_enabled() -> bool {
        // SAFETY: FFI call; key and value names are NUL-terminated UTF-16
        // from `w` whose buffers outlive the call, ty and len point at
        // live locals, and a null data buffer is documented as a
        // size-only query.
        unsafe {
            let mut ty = 0u32;
            let mut len = 0u32;
            RegGetValueW(
                HKEY_CURRENT_USER,
                w(RUN_KEY).as_ptr(),
                w(RUN_VALUE).as_ptr(),
                RRF_RT_REG_SZ,
                &mut ty,
                std::ptr::null_mut(),
                &mut len,
            ) == ERROR_SUCCESS
        }
    }

    fn set_autostart(on: bool) {
        // SAFETY: FFI calls; all string arguments are NUL-terminated
        // UTF-16 from `w` whose buffers outlive each call, hkey points at
        // a live local, null security/class/disposition arguments are
        // documented as valid, the REG_SZ pointer/length pair describes
        // exactly val's buffer (val.len() u16s = twice that in bytes,
        // including the terminating NUL from `w`), and each key handle is
        // used and closed only on the ERROR_SUCCESS path that opened it.
        unsafe {
            if on {
                let exe = std::env::current_exe().unwrap_or_default();
                let val = w(&format!("\"{}\"", exe.display()));
                let mut hkey = std::ptr::null_mut();
                if RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    w(RUN_KEY).as_ptr(),
                    0,
                    std::ptr::null(),
                    0,
                    KEY_SET_VALUE,
                    std::ptr::null(),
                    &mut hkey,
                    std::ptr::null_mut(),
                ) == ERROR_SUCCESS
                {
                    RegSetValueExW(
                        hkey,
                        w(RUN_VALUE).as_ptr(),
                        0,
                        REG_SZ,
                        val.as_ptr().cast(),
                        (val.len() * 2) as u32,
                    );
                    RegCloseKey(hkey);
                }
            } else {
                let mut hkey = std::ptr::null_mut();
                if RegOpenKeyExW(
                    HKEY_CURRENT_USER,
                    w(RUN_KEY).as_ptr(),
                    0,
                    KEY_SET_VALUE,
                    &mut hkey,
                ) == ERROR_SUCCESS
                {
                    RegDeleteValueW(hkey, w(RUN_VALUE).as_ptr());
                    RegCloseKey(hkey);
                }
            }
        }
    }

    // ---- tray icon ----------------------------------------------------

    fn nid(hwnd: HWND) -> NOTIFYICONDATAW {
        // SAFETY: NOTIFYICONDATAW is windows-sys's #[repr(C)] mirror of
        // the documented OS struct - integers, handles and u16 arrays -
        // so the all-zero bit pattern is a valid value for every field.
        let mut n: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        n.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        n.hWnd = hwnd;
        n.uID = 1;
        n
    }

    fn tray_add(hwnd: HWND) {
        let mut n = nid(hwnd);
        n.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        n.uCallbackMessage = WM_TRAY;
        // Resource id 1 (see build.rs); stock glyph if the resource is absent.
        // SAFETY: FFI calls; `1 as _` is the documented integer-resource
        // encoding of that id, and null module/instance arguments are
        // documented as valid.
        n.hIcon = unsafe {
            let h = LoadImageW(
                GetModuleHandleW(std::ptr::null()),
                1 as _,
                IMAGE_ICON,
                0,
                0,
                LR_DEFAULTSIZE,
            );
            if h.is_null() {
                LoadIconW(std::ptr::null_mut(), IDI_APPLICATION)
            } else {
                h as HICON
            }
        };
        put_w(&mut n.szTip, MSG_TITLE, TIP_UNITS);
        // SAFETY: FFI call; &n points at a live local NOTIFYICONDATAW
        // with cbSize set (see nid) for the duration of the call.
        unsafe { Shell_NotifyIconW(NIM_ADD, &n) };
    }

    /// Put the icon back if the shell no longer has it (18 Nov 2026
    /// sweep B146). An Explorer restart rebuilds the notification area
    /// empty, and the autostart at logon can run `tray_add` before the
    /// shell's tray exists - and this tray cannot hear the shell's
    /// `TaskbarCreated` broadcast, because its only window is
    /// message-only and those receive no broadcasts (the `--quit` helper
    /// finds it by that parent, so it stays). So the one-second timer
    /// asks instead: an `NIM_MODIFY` that changes nothing fails exactly
    /// when the shell does not know this icon, and the icon is added
    /// again. An `NIM_ADD` for an icon the shell does still have (a busy
    /// shell timing the modify out) fails harmlessly on the duplicate id.
    fn tray_ensure(hwnd: HWND) {
        let n = nid(hwnd);
        // SAFETY: FFI call; the NOTIFYICONDATAW local from nid, with
        // cbSize set and no flags, lives for the duration of the call.
        if unsafe { Shell_NotifyIconW(NIM_MODIFY, &n) } == 0 {
            tray_add(hwnd);
        }
    }

    fn tray_remove(hwnd: HWND) {
        // SAFETY: FFI call; the NOTIFYICONDATAW temporary from nid, with
        // cbSize set, lives for the duration of the call.
        unsafe { Shell_NotifyIconW(NIM_DELETE, &nid(hwnd)) };
    }

    /// Copy a string into one of the shell's fixed UTF-16 buffers.
    ///
    /// `cap` is what the SHELL will read, which is not always the
    /// array's length: see [`TIP_UNITS`]. `probe_body::wide_capped`
    /// guarantees the result fits and is terminated - the arms that used
    /// to be written inline here truncated with a plain `min`, which
    /// fills the array and leaves the shell reading whatever follows the
    /// string in the struct.
    fn put_w(dst: &mut [u16], s: &str, cap: usize) {
        let v = crate::probe_body::wide_capped(s, cap.min(dst.len()));
        dst[..v.len()].copy_from_slice(&v);
    }

    /// Put a live reading behind the tray icon's tooltip.
    ///
    /// Hover-driven, so nothing polls: the shell delivers WM_MOUSEMOVE
    /// through the icon's callback the moment the cursor enters it, and
    /// the tooltip is not drawn until the hover delay has elapsed - so a
    /// refresh started here lands before the text is shown. That is the
    /// same moment NIN_POPUPOPEN would give us without asking the icon
    /// to speak NOTIFYICON_VERSION_4, which would also move every mouse
    /// event into the low word of `lParam` and rewrite the click and
    /// menu contract this tray has always used.
    ///
    /// `force` skips the throttle for a state change the user just made
    /// themselves, where a stale tooltip reads as a failed command.
    ///
    /// The queue body answers the Pause/Resume label too, so the state
    /// the menu draws from is refreshed here rather than fetched twice.
    /// A daemon that does not answer in time leaves the plain product
    /// name, never a half-built sentence.
    fn refresh_tip(hwnd: HWND, force: bool) {
        let Some((port, data_dir)) = APP.with(|a| {
            let mut a = a.borrow_mut();
            let app = a.as_mut()?;
            let due = force || app.tip_at.is_none_or(|t| t.elapsed() >= TIP_MIN_GAP);
            // Stamped before the request, not after: the pump is
            // single-threaded, so a slow answer must not let the
            // mousemoves queued behind it each start another one.
            due.then(|| {
                app.tip_at = Some(Instant::now());
                (app.port, app.data_dir.clone())
            })
        }) else {
            return;
        };
        let q = api_get(port, &data_dir, "queue", TIP_TIMEOUT_MS);
        let paused = q
            .as_ref()
            .and_then(|v| v.pointer("/queue/paused"))
            .and_then(Value::as_bool);
        APP.with(|a| {
            if let Some(app) = a.borrow_mut().as_mut() {
                if let Some(p) = paused {
                    app.paused = p;
                }
                // Nothing came back from a port we hold a proof for.
                // That is the arm that catches a real death promptly,
                // and it only fires while the user is at the tray -
                // which is also the only time this tray puts the key on
                // the wire at all. The cadence in the timer covers the
                // rest, including a listener that answers this call
                // convincingly and is not ours.
                app.probe_now |= q.is_none();
            }
        });
        let tip = q
            .as_ref()
            .and_then(|v| {
                crate::probe_body::tip_from_queue(v, crate::probe_body::unit_bits(&data_dir))
            })
            .unwrap_or_else(|| MSG_TITLE.to_string());
        let mut n = nid(hwnd);
        n.uFlags = NIF_TIP;
        put_w(&mut n.szTip, &tip, TIP_UNITS);
        // SAFETY: FFI call; &n points at a live local NOTIFYICONDATAW
        // with cbSize set (see nid) for the duration of the call.
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &n) };
    }

    fn balloon(hwnd: HWND, title: &str, text: &str) {
        let mut n = nid(hwnd);
        n.uFlags = NIF_INFO;
        n.dwInfoFlags = NIIF_INFO;
        put_w(&mut n.szInfoTitle, title, 64);
        put_w(&mut n.szInfo, text, 256);
        // SAFETY: FFI call; &n points at a live local NOTIFYICONDATAW
        // with cbSize set (see nid) for the duration of the call.
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &n) };
    }

    // ---- menu ---------------------------------------------------------

    fn show_menu(hwnd: HWND) {
        let (port, data_dir, engine_gone, paused, queue) = APP.with(|a| {
            let mut a = a.borrow_mut();
            let app = a.as_mut().unwrap();
            // Refresh the pause state while the user is mid-click; a slow
            // daemon just leaves the previous label.
            let q = api_get(app.port, &app.data_dir, "queue", 900);
            if let Some(q) = &q
                && let Some(p) = q.pointer("/queue/paused").and_then(Value::as_bool)
            {
                app.paused = p;
            }
            // Same evidence the tooltip refresh takes, and for the same
            // reason: a right-click is the other moment this tray puts
            // the key on the wire.
            app.probe_now |= q.is_none();
            // Restart is offered for a child that died AND for an
            // attached listener the watch has called gone - see
            // `ListenerWatch::engine_gone`. The `owner` half is what
            // keeps a live child's menu clean; the attached half had no
            // way to draw this item at all before 26 Aug 2026, so a
            // balloon telling the user to restart would have named a
            // menu item that was not there.
            let gone = (app.owner && app.child_dead) || app.watch.engine_gone();
            (app.port, app.data_dir.clone(), gone, app.paused, q)
        });
        // The speed-limit rows come off the SAME body as the pause label
        // above - one request for the whole menu, and the checkmark and
        // the label can never describe different instants. A daemon that
        // did not answer leaves the submenu out rather than drawing one
        // whose rows would all be wrong.
        let limit_rows = queue
            .as_ref()
            .map(|q| crate::probe_body::limit_menu(q, crate::probe_body::unit_bits(&data_dir)))
            .unwrap_or_default();
        // SAFETY: FFI calls; menu labels are NUL-terminated UTF-16 from
        // `w` whose buffers outlive each AppendMenuW call, null pointers
        // are passed only where the API documents them as valid, &mut pt
        // points at a live local, and m is the menu handle created at the
        // top of this block and destroyed exactly once at the bottom -
        // which also frees the speed-limit submenu, since DestroyMenu
        // takes the popups attached to it with it.
        unsafe {
            let m = CreatePopupMenu();
            let add = |m, id: u16, label: &str, flags: u32| {
                AppendMenuW(m, flags, id as usize, w(label).as_ptr());
            };
            add(m, ID_DASH, "Open Dashboard", MF_STRING);
            add(m, ID_DOWNLOADS, "Open Downloads Folder", MF_STRING);
            AppendMenuW(m, MF_SEPARATOR, 0, std::ptr::null());
            add(
                m,
                ID_PAUSE,
                if paused { "Resume" } else { "Pause" },
                MF_STRING,
            );
            if !limit_rows.is_empty() {
                let sub = CreatePopupMenu();
                for (i, r) in limit_rows.iter().enumerate() {
                    AppendMenuW(
                        sub,
                        MF_STRING
                            | if r.checked { MF_CHECKED } else { 0 }
                            // The custom row is a readout of a limit set
                            // somewhere else, not a button - greying it
                            // says so, and it keeps its checkmark.
                            | if r.pick == crate::probe_body::LimitPick::Live {
                                MF_GRAYED
                            } else {
                                0
                            },
                        (ID_LIMIT_BASE + i as u16) as usize,
                        w(&r.label).as_ptr(),
                    );
                }
                AppendMenuW(
                    m,
                    MF_POPUP | MF_STRING,
                    sub as usize,
                    w("Speed Limit").as_ptr(),
                );
            }
            AppendMenuW(m, MF_SEPARATOR, 0, std::ptr::null());
            add(
                m,
                ID_AUTOSTART,
                "Start with Windows",
                MF_STRING | if autostart_enabled() { MF_CHECKED } else { 0 },
            );
            add(m, ID_MANUAL, "User Manual", MF_STRING);
            if engine_gone {
                AppendMenuW(m, MF_SEPARATOR, 0, std::ptr::null());
                add(m, ID_RESTART, "Restart nzbfast", MF_STRING);
            }
            AppendMenuW(m, MF_SEPARATOR, 0, std::ptr::null());
            add(m, ID_QUIT, "Quit nzbfast", MF_STRING);
            SetMenuDefaultItem(m, ID_DASH as u32, 0);

            let mut pt = POINT { x: 0, y: 0 };
            GetCursorPos(&mut pt);
            // Foreground first or the menu won't dismiss on outside-click
            // (the classic Shell_NotifyIcon menu gotcha).
            SetForegroundWindow(hwnd);
            let cmd = TrackPopupMenu(
                m,
                TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
                pt.x,
                pt.y,
                0,
                hwnd,
                std::ptr::null(),
            );
            // Destroys the submenu with it: DestroyMenu is documented
            // to free any popup menu attached to the one it is given.
            DestroyMenu(m);
            let cmd = cmd as u16;
            match limit_rows.get(cmd.wrapping_sub(ID_LIMIT_BASE) as usize) {
                Some(row) if cmd >= ID_LIMIT_BASE => set_limit(hwnd, port, &data_dir, row.pick),
                _ => handle_command(hwnd, cmd, port, &data_dir),
            }
        }
    }

    fn handle_command(hwnd: HWND, cmd: u16, port: u16, data_dir: &Path) {
        match cmd {
            ID_DASH => open_url(&dash_url(
                port,
                tls_for(port, data_dir),
                data_dir,
                proof(port, data_dir),
            )),
            ID_DOWNLOADS => {
                // Prefer the daemon's live out_dir (an attached daemon may
                // download somewhere other than our default) - but only a
                // PROVEN daemon's: the string goes to create_dir_all and
                // ShellExecuteW, and an unproven listener may be a port
                // squatter (`probe_body::proven_out_dir`, sweep H6).
                let ours = || APP.with(|a| a.borrow().as_ref().unwrap().out_dir.clone());
                let proof = proof(port, data_dir);
                let dir = proof
                    .and_then(|_| api_get(port, data_dir, "get_config", 1500))
                    .and_then(|v| crate::probe_body::proven_out_dir(Some(&v), proof))
                    .map(PathBuf::from)
                    .unwrap_or_else(ours);
                let _ = std::fs::create_dir_all(&dir);
                // `open` on anything but a folder launches or browses it;
                // a name create_dir_all could not make a folder of falls
                // back to ours rather than being shell-opened as a file.
                let dir = if dir.is_dir() { dir } else { ours() };
                open_url(&dir.to_string_lossy());
            }
            ID_PAUSE => {
                let paused = APP.with(|a| a.borrow().as_ref().unwrap().paused);
                let mode = if paused { "resume" } else { "pause" };
                if crate::probe_body::api_succeeded(api_get(port, data_dir, mode, 2000).as_ref()) {
                    APP.with(|a| a.borrow_mut().as_mut().unwrap().paused = !paused);
                    // The user just changed the state; the next hover
                    // must not still describe the old one.
                    refresh_tip(hwnd, true);
                }
            }
            ID_AUTOSTART => set_autostart(!autostart_enabled()),
            ID_MANUAL => open_url(&format!("{}/manual", origin(port, tls_for(port, data_dir)))),
            ID_RESTART => restart_daemon(hwnd),
            ID_QUIT => quit(hwnd),
            _ => {}
        }
    }

    /// Apply one speed-limit pick, then redraw the tooltip.
    ///
    /// The calls are made in the order `limit_calls` returns them and the
    /// run STOPS on the first that does not SUCCEED - no reply, or a
    /// `{"status":false}` refusal (`api_succeeded`): the two-call arms
    /// clear the governor before setting a ceiling, and going on to set a
    /// ceiling after failing to clear it would leave the governor free to
    /// overwrite it a second later - a limit that visibly refuses to
    /// stick. The tooltip refresh is forced for the same reason the pause
    /// item forces one: the user just changed the state, and the next
    /// hover must not still describe the old one.
    fn set_limit(hwnd: HWND, port: u16, data_dir: &Path, pick: crate::probe_body::LimitPick) {
        for (name, value) in crate::probe_body::limit_calls(pick) {
            let reply = api_get_q(
                port,
                data_dir,
                "config",
                &format!("&name={name}&value={value}"),
                2000,
            );
            if !crate::probe_body::api_succeeded(reply.as_ref()) {
                return;
            }
        }
        refresh_tip(hwnd, true);
    }

    /// Point an already-borrowed App back at a live listener instead of
    /// spawning: the engine survived, only the tray's belief died. The
    /// dead child (if any) was already reaped by the watchdog's
    /// `try_wait`; `probe` re-recorded the identity proof on the
    /// attachable verdict that got us here.
    fn reattach(app: &mut App, hwnd: HWND, port: u16) {
        app.child = None;
        app.child_dead = false;
        // Attached again - not ours to manage until a restart WE perform.
        app.owner = false;
        app.watch.restarted();
        app.probe_now = false;
        app.probed_at = Instant::now();
        app.port = port;
        save_port(&app.data_dir, port);
        balloon(
            hwnd,
            "nzbfast",
            "The download engine is still running - reconnected to it.",
        );
    }

    /// Start a replacement engine after the current one died - but ask
    /// `ensure_daemon`'s first question first: an engine any of this data
    /// dir's files still name is re-attached to (or, Silent on the
    /// runtime port, asked to stop) rather than doubled.
    ///
    /// RE-RESOLVES THE PORT, and that is not tidiness. `App.port` is
    /// written once, when `ensure_daemon` returned at startup, and never
    /// again - while the port the NEXT daemon binds comes from
    /// `settings.json`, which the dashboard can change at any time and
    /// which the engine applies over the `--port` we pass it. Restarting
    /// on the remembered port therefore started a child that bound
    /// somewhere else: the child stayed alive, so the death UI never
    /// came back, while every tray action - the dashboard link, the
    /// speed limit, the shutdown POST - addressed a port nothing was
    /// listening on. Same two questions `ensure_daemon` separates, and
    /// the same answer to the second one: `load_port` (settings first),
    /// then the scan range.
    ///
    /// It also clears the listener proof. The engine that proved itself
    /// is gone; a fresh listener on the same port is a different
    /// generation and has to prove itself again before this tray will
    /// hand it the API key. The readiness probe in the child watcher
    /// re-establishes it exactly as `ensure_daemon` does.
    fn restart_daemon(hwnd: HWND) {
        APP.with(|a| {
            let mut a = a.borrow_mut();
            let app = a.as_mut().unwrap();
            // Same FIRST question as `ensure_daemon`, in the same order
            // (`runtime.json` before the settings port): is an engine
            // still up? The Restart item is drawn once three silent
            // probes call the listener gone, and a long index hold
            // (~80 s, TODO 166) reads exactly like that from here - so
            // spawning without asking starts a SECOND `serve` over the
            // same spool, index and watch folder. `serve.lock` usually
            // kills the newcomer after ~3 s; where it cannot, both stay.
            for p in crate::probe_body::handoff_candidates(&app.data_dir) {
                if probe(p, &app.data_dir).attachable() {
                    reattach(app, hwnd, p);
                    return;
                }
            }
            // A Silent runtime port is what a live engine wedged in a
            // long transaction looks like: ask it to stop, and give it a
            // bounded moment. Waking it may instead ANSWER our probe -
            // then it is healthy and we re-attach - and only a port gone
            // Free proves it stopped. The shutdown POST is best-effort:
            // with the proof cleared it goes keyless and a live engine
            // refuses it, which the attachable arm then absorbs.
            if let Some(p) = crate::probe_body::runtime(&app.data_dir).map(|r| r.port)
                && probe(p, &app.data_dir) == Verdict::Silent
            {
                let tls = tls_for(p, &app.data_dir);
                let url = keyed_url(
                    format!("{}/api?mode=shutdown&output=json", origin(p, tls)),
                    &app.data_dir,
                    proof(p, &app.data_dir),
                );
                let _ = agent(2000, tls).post(&url).send_empty();
                let t0 = Instant::now();
                let mut last = Verdict::Silent;
                while t0.elapsed() < Duration::from_secs(10) {
                    last = probe(p, &app.data_dir);
                    if last.attachable() {
                        reattach(app, hwnd, p);
                        return;
                    }
                    if last != Verdict::Silent {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
                if last == Verdict::Silent {
                    // Still holding the socket and still saying nothing:
                    // most likely a live engine mid-hold, and starting a
                    // second serve beside it is the one outcome worse
                    // than waiting. Refuse rather than spawn.
                    balloon(
                        hwnd,
                        "nzbfast",
                        &format!(
                            "The engine on port {p} is busy and did not stop within 10 s. Try Restart again in a minute."
                        ),
                    );
                    return;
                }
            }
            let saved = crate::probe_body::load_port(&app.data_dir);
            let port = saved
                .into_iter()
                .chain((BASE_PORT..BASE_PORT + SCAN_SPAN).filter(|p| Some(*p) != saved))
                .find(|p| probe(*p, &app.data_dir) == Verdict::Free)
                .unwrap_or(app.port);
            crate::probe_body::record_identity_proven(false);
            if let Some(c) = spawn_daemon(&app.exe_dir, &app.data_dir, &app.out_dir, port) {
                app.child = Some(c);
                app.child_dead = false;
                // A tray that ATTACHED reaches this now (the Restart item
                // is drawn for it once the listener is called gone), and
                // from here on the engine IS ours: this flag is what puts
                // Restart back if the new child dies, and what lets Quit
                // stop it. It stayed false through every restart until
                // 26 Aug 2026, which cost nothing only because an
                // attached tray could not restart at all.
                app.owner = true;
                app.watch.restarted();
                app.probe_now = false;
                app.probed_at = Instant::now();
                app.port = port;
                save_port(&app.data_dir, port);
                balloon(hwnd, "nzbfast", "Restarting the download engine…");
            } else {
                balloon(
                    hwnd,
                    "nzbfast",
                    "Restart failed - see daemon.log in the data folder.",
                );
            }
        });
    }

    /// Challenge the listener an ATTACHED tray is talking to, and act on
    /// what it says.
    ///
    /// THE CLOCK. The Mac wrapper rides the poll its menu bar already
    /// runs; this tray has no such poll - `refresh_tip` is driven by
    /// WM_MOUSEMOVE plus `TIP_MIN_GAP`, so a user who never goes near
    /// the tray icon never runs it, and a re-proof riding it would never
    /// fire. What the tray does have is the one-second `TIMER_CHILD`
    /// watchdog, running for the app's life and already the place a
    /// child's proof is re-armed. So this is not a second timer either:
    /// it is the same tick, spending one keyless loopback GET per
    /// `ListenerWatch::GAP`.
    ///
    /// TWO ARMS, because they see different things. `probe_now` is set
    /// by a keyed call that got nothing back, which is what a real death
    /// looks like from here and is worth acting on at once. The cadence
    /// covers what that arm cannot see: a listener that answers a keyed
    /// call convincingly and cannot answer the keyless challenge -
    /// rehearsed 26 Aug 2026, where a plausible `mode=queue` answer came
    /// back from a squatter that had no `hs_proof` to give.
    ///
    /// ATTACHED ONLY. A child of ours is watched by `try_wait` in the
    /// same tick, which is the authority on its death and arrives on its
    /// own; a probe can also come back silent against a child that is
    /// alive and merely wedged, and calling that a death would balloon
    /// over a running engine. The test is `child.is_some()` and NOT
    /// `owner`, which records how the engine was FIRST obtained.
    ///
    /// STATED COSTS, both measured rather than reasoned. The probe runs
    /// ON the message pump, like everything else this window does, so a
    /// dead or wedged port holds the tray for up to `probe`'s own budget
    /// - 250 ms to connect plus 900 ms per ask, and a legacy daemon with
    /// no `runtime.json` costs two asks. That is once per `GAP`, and the
    /// child re-arm above has carried the same exposure since it landed.
    /// A refused connect, which is what a DEAD port gives, is free:
    /// 200 loopback connects to a closed port measured 11.4 ms in total
    /// on this fleet's dev box, 162 us worst. And a daemon that is
    /// merely ADOPTED answers every keyed call with a 403, which `ureq`
    /// reports as an error, so `probe_now` is set on each of them - one
    /// extra keyless GET per user action against an engine that is
    /// already refusing them. `record` folds `Adopted` in as a live
    /// listener, so that engine is never called gone.
    fn recheck_attached(hwnd: HWND) {
        let due = APP.with(|a| {
            let mut a = a.borrow_mut();
            let app = a.as_mut()?;
            if app.child.is_some() {
                return None;
            }
            let due = app.probe_now || app.probed_at.elapsed() >= app.watch.gap();
            // Stamped before the request, not after - the same rule
            // `refresh_tip` follows, and here it also keeps a slow probe
            // from being restarted by the tick behind it.
            due.then(|| {
                app.probe_now = false;
                app.probed_at = Instant::now();
                (app.port, app.data_dir.clone())
            })
        });
        let Some((port, data_dir)) = due else {
            return;
        };
        // The key is already off the wire by the time this returns, on
        // any verdict but an attachable one. What the watch decides is
        // the louder half: whether to say so.
        let verdict = recheck_listener(port, &data_dir);
        let Some(why) = APP.with(|a| {
            a.borrow_mut()
                .as_mut()
                .and_then(|app| app.watch.record(verdict))
        }) else {
            return;
        };
        let text = match why {
            Verdict::Stranger => format!(
                "Another program is answering on port {port}, so nzbfast has stopped talking to it. Right-click the tray icon → Restart nzbfast."
            ),
            _ => format!(
                "The engine on port {port} stopped answering. This tray attached to an engine it did not start, so there is no log here from the run that ended. Right-click the tray icon → Restart nzbfast."
            ),
        };
        // Into daemon.log as well as onto the desktop, for the reason
        // `log_note` exists: a balloon is gone in ten seconds and an
        // engine this tray did not start writes nothing of its own about
        // having stopped.
        log_note(
            &data_dir,
            &match why {
                Verdict::Stranger => format!(
                    "the listener on port {port} answered but is not the engine we proved - key withheld"
                ),
                _ => format!(
                    "the attached engine on port {port} stopped answering the keyless challenge - key withheld"
                ),
            },
        );
        // A balloon and not a message box. `message_box` is modal and
        // this runs on the message pump from a REPEATING timer, so a
        // dialog here would freeze the tray behind it; the child-death
        // arm makes the same choice for the same reason, and reserves
        // the modal for the one death that is never worth retrying.
        balloon(hwnd, "nzbfast stopped", &text);
    }

    /// Graceful stop per the shared spec: POST mode=shutdown, give the
    /// daemon 5 s to persist and exit, then hard-kill. Attached daemons
    /// (not ours) are left running.
    fn quit(hwnd: HWND) {
        // The timer re-adds a missing icon (`tray_ensure`), so it stops
        // before the icon is taken down.
        // SAFETY: FFI call carrying only a window handle and an id.
        unsafe { KillTimer(hwnd, TIMER_CHILD) };
        tray_remove(hwnd);
        APP.with(|a| {
            let mut a = a.borrow_mut();
            let app = a.as_mut().unwrap();
            if let Some(child) = app.child.as_mut()
                && child.try_wait().ok().flatten().is_none()
            {
                let tls = tls_for(app.port, &app.data_dir);
                let url = keyed_url(
                    format!("{}/api?mode=shutdown&output=json", origin(app.port, tls)),
                    &app.data_dir,
                    proof(app.port, &app.data_dir),
                );
                let _ = agent(2000, tls).post(&url).send_empty();
                let t0 = Instant::now();
                while t0.elapsed() < Duration::from_secs(5) {
                    if child.try_wait().ok().flatten().is_some() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                if child.try_wait().ok().flatten().is_none() {
                    // An engine that ignores an authenticated shutdown
                    // for 5 s is wedged, not slow - record that before
                    // the kill, or the log just stops mid-sentence and
                    // the death reads like a crash (TODO 165).
                    log_note(
                        &app.data_dir,
                        "engine did not answer the shutdown request within 5s - \
                         killed by the tray while quitting (the API was unresponsive)",
                    );
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        });
        // SAFETY: FFI call with no pointer arguments.
        unsafe { PostQuitMessage(0) };
    }

    // ---- window proc / message loop -----------------------------------

    // SAFETY: unsafe only to match the WNDPROC signature; the sole
    // registration is the WNDCLASSW in `run`, so the OS message
    // dispatcher is the only caller and supplies the arguments.
    unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
        // SAFETY: the FFI calls made here (DefWindowProcW,
        // PostQuitMessage) carry only the handles and integers the OS
        // dispatcher passed in, no pointers into our memory.
        unsafe {
            match msg {
                WM_TRAY => {
                    match lp as u32 {
                        WM_LBUTTONDBLCLK => {
                            let (port, data_dir) = APP.with(|a| {
                                let b = a.borrow();
                                let app = b.as_ref().unwrap();
                                (app.port, app.data_dir.clone())
                            });
                            open_url(&dash_url(
                                port,
                                tls_for(port, &data_dir),
                                &data_dir,
                                proof(port, &data_dir),
                            ));
                        }
                        WM_RBUTTONUP | WM_CONTEXTMENU => show_menu(hwnd),
                        // The cursor entered the icon: there are a few
                        // hundred milliseconds before the shell draws
                        // the tooltip, which is enough to put a live
                        // reading in it. Throttled inside.
                        WM_MOUSEMOVE => refresh_tip(hwnd, false),
                        _ => {}
                    }
                    0
                }
                // An `nzbtray.exe --quit` helper (the installer) asking for the
                // same clean stop the tray menu performs.
                WM_QUITAPP => {
                    quit(hwnd);
                    0
                }
                WM_TIMER if wp == TIMER_CHILD => {
                    tray_ensure(hwnd);
                    // Child-death watchdog: single-threaded try_wait poll (no
                    // handle juggling across threads).
                    let died = APP.with(|a| {
                        let mut a = a.borrow_mut();
                        let app = a.as_mut().unwrap();
                        if app.child_dead {
                            return None;
                        }
                        match app.child.as_mut().map(|c| c.try_wait()) {
                            Some(Ok(Some(status))) => {
                                app.child_dead = true;
                                // The proof described the process that just
                                // died, and the port outlives it. Nothing
                                // cleared it here until 26 Aug 2026, so a
                                // hover after a child death handed the master
                                // key to whatever had taken the port - the
                                // same leak as the attached case below, on the
                                // one death this tray could already see. The
                                // re-arm arm below is guarded on `child_dead`,
                                // so this stands until `restart_daemon`.
                                crate::probe_body::record_identity_proven(false);
                                Some(status)
                            }
                            _ => None,
                        }
                    });
                    // A restart cleared the listener proof, because the
                    // engine that had proved itself was gone. Re-arm it
                    // once the replacement PROVES itself on the port we
                    // resolved for it - the same test `ensure_daemon`
                    // makes after its own spawn (18 Nov 2026 sweep B139).
                    // Any attachable answer used to do it, on the theory
                    // that the spawn identifies the child; it does not -
                    // a squatter answering while the child is still
                    // binding got the key - and it also re-armed the
                    // keyless attach `ensure_daemon` chose on purpose.
                    // `probe` records a Proven answer's proof itself.
                    // Done here rather than inside `restart_daemon`
                    // because that runs on the UI thread and the engine
                    // takes seconds to open its index and bind.
                    if died.is_none() {
                        let need = APP.with(|a| {
                            let app = a.borrow();
                            let app = app.as_ref().unwrap();
                            (!app.child_dead
                                && app.child.is_some()
                                && crate::probe_body::identity_proof().is_none())
                            .then(|| (app.port, app.data_dir.clone()))
                        });
                        if let Some((port, dir)) = need {
                            let _ = probe(port, &dir);
                        }
                        recheck_attached(hwnd);
                    }
                    if let Some(status) = died {
                        // Stamp the death and its exit status into the
                        // log FIRST: a native crash said nothing to
                        // stderr, so this line is the only record of
                        // when and how the engine went (0xC0000005 is
                        // an access violation, 0xC0000374 heap
                        // corruption, 0xC00000FD stack overflow, 3 a
                        // CRT abort).
                        {
                            let dir = APP.with(|a| a.borrow().as_ref().unwrap().data_dir.clone());
                            let how = match status.code() {
                                Some(c) => format!("exit status {c} (0x{:08X})", c as u32),
                                None => "an unknown exit status".to_string(),
                            };
                            log_note(&dir, &format!("engine exited on its own with {how}"));
                        }
                        // Some deaths are not "try again" deaths. A missing
                        // or unusable API key stops startup deliberately and
                        // will do so every time, so telling this user to hit
                        // Restart sends them round a loop with no way out and
                        // no idea why. The daemon writes the whole
                        // explanation to daemon.log before it exits; if that
                        // is what happened, show it and say nothing about
                        // restarting.
                        let dir = APP.with(|a| a.borrow().as_ref().unwrap().data_dir.clone());
                        let tail = log_tail(&dir, 40);
                        if let Some(at) = tail.find(KEYLESS_MARKER) {
                            message_box(&tail[at..], MB_ICONERROR);
                        } else {
                            balloon(
                                hwnd,
                                "nzbfast stopped unexpectedly",
                                "The download engine exited. Right-click the tray icon → Restart nzbfast.",
                            );
                        }
                    }
                    0
                }
                WM_DESTROY => {
                    PostQuitMessage(0);
                    0
                }
                _ => DefWindowProcW(hwnd, msg, wp, lp),
            }
        }
    }

    pub fn run() {
        // An unrecognised flag must NEVER fall through to a normal
        // startup. Every tray up to 1.0.8 did, and it cost us the 1.0.9
        // upgrade: the 1.0.9 installer calls `{app}\nzbtray.exe --quit`
        // on the tray it is replacing and waits for it to exit, so an
        // older tray answered the request to shut down by starting a
        // resident tray plus a fresh daemon that re-locked the install
        // directory, and Setup hung on "Preparing to Install" until it
        // was force-closed. That installer now version-gates the call,
        // but the gate only protects trays that ship AFTER it - this
        // check is what makes the next flag we invent survivable.
        //
        // Bare paths are not flags: non-.nzb ones are filtered below and
        // a plain launch is the normal double-click case.
        //
        // `args_os`, never `args` (18 Nov 2026 sweep B148): `args` PANICS
        // on the first argument that is not valid Unicode - a .nzb path
        // with an unpaired UTF-16 surrogate, legal in an NTFS name - and
        // this line ran first, so the GUI binary died with no window and
        // nothing queued.
        let argv: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
        if crate::probe_body::has_unknown_flag(&argv) {
            // Exit silently, including for --version/--help. This is a
            // GUI-subsystem binary with no console to print to, and the
            // obvious alternative - a message box - would block forever
            // whenever there is no desktop to show it on: a silent
            // installer, a scheduled task, a remote shell. Hanging an
            // unattended caller is the failure this whole check exists
            // to prevent, so it must not be reintroduced here.
            return;
        }

        // --open: always end by opening the dashboard, first run or not.
        // The installer passes it so setup finishes with the user looking
        // at the web UI (a reinstall/upgrade box isn't a "first run", so
        // the prefs-file heuristic alone would stay silent there).
        let open_ui = std::env::args_os()
            .skip(1)
            .any(|a| a.eq_ignore_ascii_case("--open"));
        let args: Vec<PathBuf> = std::env::args_os()
            .skip(1)
            .map(PathBuf::from)
            .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("nzb")) && p.exists())
            .collect();
        // nzblnk: links, from the URL-scheme association the installer
        // writes. They cannot ride `args`: that filter demands a .nzb
        // extension AND that the path exists on disk, and a link is
        // neither a file nor a path. They survive the unknown-flag guard
        // above only because a link starts with neither `-` nor `/`.
        //
        // A scheme TEST, not a parse. The daemon owns the only NZBLNK
        // parser (nzbkit::nzblnk) and the tray deliberately does not
        // depend on nzbkit - pulling the engine crate in for a prefix
        // check would drag rusqlite and tokio into a tray that ships
        // with plain-HTTP ureq and nothing else. This is strictly
        // narrower than the daemon's own `looks_like`, which also peels
        // wrapping quotes and brackets; argv from the registry's "%1"
        // never has them. Narrower is the safe direction.
        let links: Vec<String> = crate::probe_body::nzblnk_args(&argv);

        let local = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".into());
        let data_dir = PathBuf::from(local).join("nzbfast");

        // --quit: stop a running stack and exit. Handled before the
        // single-instance mutex, or we would take the "already running"
        // branch and open the dashboard instead of closing it. Creates
        // nothing on disk: an uninstall must not resurrect the data dir.
        if std::env::args_os()
            .skip(1)
            .any(|a| a.eq_ignore_ascii_case("--quit"))
        {
            quit_running_instance(&data_dir);
            return;
        }
        // Finished downloads land inside the user's Downloads folder.
        // Pre-1.0.2 installs used Downloads\nzbfast - keep that when it
        // already exists so an upgrade doesn't split the library.
        let dl = downloads_dir();
        let legacy = dl.join("nzbfast");
        let out_dir = if legacy.is_dir() {
            legacy
        } else {
            dl.join("nzbfast downloads")
        };
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| PathBuf::from("."));
        let first_run = !prefs_path(&data_dir).exists();
        for d in [&data_dir, &out_dir] {
            let _ = std::fs::create_dir_all(d);
        }

        // Single instance: second launches hand their .nzb (or a dashboard
        // request) to the running stack and exit.
        // SAFETY: FFI calls; the mutex name is NUL-terminated UTF-16 from
        // `w` whose buffer outlives the call, and a null
        // security-attributes pointer is documented as valid.
        unsafe {
            CreateMutexW(
                std::ptr::null(),
                0,
                w("Local\\nzbfast-tray-single").as_ptr(),
            );
            if GetLastError() == ERROR_ALREADY_EXISTS {
                // Wait for the first instance to have a daemon listening
                // before handing anything over - it may still be inside
                // ensure_daemon, and the persisted port is written only
                // after that. See `wait_for_running_port`.
                //
                // NOTHING ANSWERING MEANS WE HAND OVER NOTHING. This
                // branch used to fall back to `load_port` or, failing
                // that, to 6789, and post there anyway - after the wait
                // above had just spent its whole budget establishing
                // that no nzbfast is on any port we know to try. That
                // guess has exactly two outcomes and neither is the one
                // it was written for: the socket is dead, and the user
                // gets an error naming their file for a reason that has
                // nothing to do with it; or a STRANGER holds it, and the
                // .nzb body is posted into somebody else's listener. The
                // mutex proves that a tray started, never that a
                // hand-off endpoint exists, so "not ready" has to be
                // sayable. The key is not at risk either way - `proof`
                // only mints one against a listener that answered the
                // token challenge - but the file is, and so is the
                // user's understanding of what just happened.
                let Some(port) = wait_for_running_port(&data_dir) else {
                    message_box(
                        &format!(
                            "nzbfast is starting up and hasn't answered yet, so nothing \
                             was handed to it.\n\nNothing has been queued or lost. Wait \
                             for the nzbfast tray icon to appear, then try again.\n\nLast \
                             log lines:\n{}",
                            log_tail(&data_dir, 20)
                        ),
                        MB_ICONERROR,
                    );
                    return;
                };
                // The identity proof is per-PROCESS and this is a fresh
                // process: the tray holding the mutex proved the daemon
                // at its own startup, but that proof lives over there.
                // Each hand-off below establishes its own through
                // `proof()`, which probes on demand - v1.0.22 shipped a
                // latch this branch had to arm by hand, did not, and
                // every file-association add went keyless into the 403
                // dialog. An impostor on the port still fails the
                // challenge and still gets no key.
                if args.is_empty() && links.is_empty() {
                    open_url(&dash_url(
                        port,
                        tls_for(port, &data_dir),
                        &data_dir,
                        proof(port, &data_dir),
                    ));
                } else {
                    for p in &args {
                        if let Err(e) = post_nzb(port, &data_dir, p) {
                            message_box(
                                &format!("Couldn't queue {}:\n{e}", p.display()),
                                MB_ICONERROR,
                            );
                        }
                    }
                    for l in &links {
                        if let Err(e) = post_nzblnk(port, &data_dir, l) {
                            message_box(&format!("Couldn't add that link:\n{e}"), MB_ICONERROR);
                        }
                    }
                }
                return;
            }
        }

        let (port, child) = ensure_daemon(&exe_dir, &data_dir, &out_dir);
        save_port(&data_dir, port);

        // Hidden message window + tray icon.
        // SAFETY: FFI calls; cls and the title are NUL-terminated UTF-16
        // from `w` whose buffers outlive the RegisterClassW and
        // CreateWindowExW calls that read them, &wc points at a live
        // local, null handles/pointers are used only where documented as
        // valid, and HWND_MESSAGE is the documented message-only parent.
        let hwnd = unsafe {
            let hinst = GetModuleHandleW(std::ptr::null());
            let cls = w(MSG_CLASS);
            let wc = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(wndproc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinst,
                hIcon: std::ptr::null_mut(),
                hCursor: std::ptr::null_mut(),
                hbrBackground: std::ptr::null_mut(),
                lpszMenuName: std::ptr::null(),
                lpszClassName: cls.as_ptr(),
            };
            RegisterClassW(&wc);
            CreateWindowExW(
                0,
                cls.as_ptr(),
                w(MSG_TITLE).as_ptr(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                std::ptr::null_mut(),
                hinst,
                std::ptr::null(),
            )
        };

        APP.with(|a| {
            *a.borrow_mut() = Some(App {
                port,
                owner: child.is_some(),
                child,
                child_dead: false,
                paused: false,
                tip_at: None,
                watch: ListenerWatch::new(),
                probed_at: Instant::now(),
                probe_now: false,
                data_dir: data_dir.clone(),
                out_dir,
                exe_dir,
            })
        });
        tray_add(hwnd);
        // SAFETY: FFI call carrying only handles and integers; a None
        // timer proc is documented as valid (WM_TIMER is posted to the
        // window instead).
        unsafe { SetTimer(hwnd, TIMER_CHILD, 1000, None) };

        // File-association / drag-onto-exe path: queue, then say so.
        for p in &args {
            match post_nzb(port, &data_dir, p) {
                Ok(name) => balloon(hwnd, "nzbfast", &format!("Queued {name}")),
                Err(e) => {
                    message_box(
                        &format!("Couldn't queue {}:\n{e}", p.display()),
                        MB_ICONERROR,
                    );
                }
            }
        }
        // Same, for a link clicked while nothing was running yet.
        for l in &links {
            match post_nzblnk(port, &data_dir, l) {
                Ok(name) => balloon(hwnd, "nzbfast", &format!("Queued {name}")),
                Err(e) => {
                    message_box(&format!("Couldn't add that link:\n{e}"), MB_ICONERROR);
                }
            }
        }
        // First run ever (or --open from the installer): open the
        // dashboard so the welcome banner (add your Usenet server) is
        // actually seen. ensure_daemon has already confirmed the daemon
        // answers on this port, so the page can't land on a dead socket.
        if first_run || open_ui {
            open_url(&dash_url(
                port,
                tls_for(port, &data_dir),
                &data_dir,
                proof(port, &data_dir),
            ));
        }
        // ...and say where it went. The window that just opened is an
        // ordinary browser tab, so a user who closes it has no reason to
        // think the download engine is still there, or that the tray
        // icon is the way back to it. Only on a genuine first run: an
        // upgrade takes the `--open` arm above and has been told this
        // once already.
        if first_run {
            balloon(
                hwnd,
                "nzbfast is in your tray",
                "It keeps running here after you close the page. Double-click the tray icon \
                 to open the dashboard again, or bookmark it in your browser - it is an \
                 ordinary web page. Hover the icon for the current speed.",
            );
        }

        // SAFETY: MSG is windows-sys's #[repr(C)] mirror of the
        // documented OS struct, for which the all-zero bit pattern is a
        // valid value, and &mut msg passed to the loop calls points at
        // that live local.
        unsafe {
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }

    #[cfg(test)]
    mod tests {
        /// The tray speaks only to its own daemon on 127.0.0.1, with the
        /// API key in the URL, so no agent here may inherit a proxy from
        /// the environment. NEGATIVE CONTROL: drop the `proxy(None)` in
        /// `agent` and run with `HTTPS_PROXY` set, and both arms fail.
        #[test]
        fn no_tray_agent_inherits_a_proxy_from_the_environment() {
            for tls in [false, true] {
                assert!(
                    super::agent(1_000, tls).config().proxy().is_none(),
                    "a tray agent picked up a proxy (tls={tls})"
                );
            }
        }
    }
}
