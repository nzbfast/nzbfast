//! 18 Nov 2026 sweep B142: an embedded stop under steady HTTP traffic.
//!
//! The HTTP workers used to check the stop epoch only on their idle
//! 500 ms tick, so a worker that was handed a request at least that often
//! never saw the stop - and a host polling "is the old engine down yet?"
//! is exactly that caller. `nzbfast_stop` then waited out the runtime's
//! whole shutdown budget, and the listener stayed open behind it for as
//! long as the poll went on, because it closes only when the last worker
//! drops its server handle.
//!
//! Its own test binary, i.e. its own process, for `reclaim.rs`'s stated
//! reason: the engine is process-global.

use std::ffi::CString;
use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

fn http_version_ok(port: u16, apikey: &str) -> bool {
    let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", port)) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let req = format!(
        "GET /api?mode=version&output=json&apikey={apikey} HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n"
    );
    if s.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut body = String::new();
    let _ = s.read_to_string(&mut body);
    body.contains("version")
}

#[test]
fn a_stop_under_steady_polling_releases_the_port_promptly() {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("probe port")
        .local_addr()
        .expect("addr")
        .port();
    let dir = std::env::temp_dir().join(format!("nzbfast-ffi-stoppoll-{port}"));
    std::fs::create_dir_all(&dir).expect("config dir");
    // Seeded for `cycle.rs`'s stated reason: a missing config falls back
    // to whatever SABnzbd install `$HOME` holds.
    std::fs::write(
        dir.join(nzbfast_ffi::CONFIG_FILE),
        r#"{"servers":[{"host":"flat.example","enabled":true}]}"#,
    )
    .expect("seed config");
    let dir_c = CString::new(dir.to_str().expect("utf8 dir")).unwrap();
    let key = "testkey";
    let key_c = CString::new(key).unwrap();
    assert_eq!(
        // SAFETY: both non-NULL pointers come from `CString`s that live
        // for the whole test, so each is a valid NUL-terminated UTF-8
        // string for the duration of the call, and a NULL `out_dir` is
        // explicitly allowed - the whole of `nzbfast_start`'s safety
        // contract.
        unsafe {
            nzbfast_ffi::nzbfast_start(dir_c.as_ptr(), std::ptr::null(), port, key_c.as_ptr(), 0)
        },
        0,
        "start"
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    while !http_version_ok(port, key) {
        assert!(Instant::now() < deadline, "mode=version never answered");
        std::thread::sleep(Duration::from_millis(100));
    }
    // A host's "is it down yet?" poll, well inside the 500 ms idle tick,
    // kept going THROUGH the stop and after it.
    let done = Arc::new(AtomicBool::new(false));
    let poller = {
        let done = done.clone();
        std::thread::spawn(move || {
            while !done.load(Ordering::Relaxed) {
                let _ = http_version_ok(port, key);
                std::thread::sleep(Duration::from_millis(40));
            }
        })
    };
    std::thread::sleep(Duration::from_millis(500));
    let t0 = Instant::now();
    assert_eq!(nzbfast_ffi::nzbfast_stop(), 0, "stop");
    let took = t0.elapsed();
    // The poll is still running: the port must be free regardless.
    let bound = (0..20).any(|_| {
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
        false
    });
    done.store(true, Ordering::Relaxed);
    let _ = poller.join();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        bound,
        "the port was still held 2 s after stop returned, under a steady poll"
    );
    assert!(
        took < Duration::from_secs(6),
        "stop took {took:?} under a steady poll - a worker never saw it"
    );
}
