//! 18 Nov 2026 sweep B145: a non-NULL optional argument that is not UTF-8
//! is a bad argument (-2), never "you choose". Mapped to NULL, a host's
//! non-UTF-8 key gave an install with no key file an OPEN API where it had
//! asked for a keyed one, and a non-UTF-8 out_dir sent downloads to a
//! directory the host never named.
//!
//! Its own test binary, i.e. its own process, for `reclaim.rs`'s stated
//! reason - though both refusals here happen before any engine state moves.

use std::ffi::CString;

#[test]
fn a_non_utf8_key_or_out_dir_is_refused_not_ignored() {
    let n = std::process::id();
    let dir = std::env::temp_dir().join(format!("nzbfast-ffi-badargs-{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("config dir");
    // Seeded, so -3 cannot be the answer this test reads.
    std::fs::write(
        dir.join(nzbfast_ffi::CONFIG_FILE),
        r#"{"servers":[{"host":"flat.example","enabled":true}]}"#,
    )
    .expect("seed config");
    let dir_c = CString::new(dir.to_str().expect("utf8 dir")).unwrap();
    let bad = CString::new(vec![b'k', 0xff, 0xfe, b'y']).unwrap();
    // SAFETY: every non-NULL pointer comes from a `CString` that outlives
    // the call, so each is a valid NUL-terminated string. The `# Safety`
    // clause asks for UTF-8, and handing it a string that is NOT is the
    // subject of this test: the function must refuse it, which it does
    // before reading anything past the bytes.
    let key_rc =
        unsafe { nzbfast_ffi::nzbfast_start(dir_c.as_ptr(), std::ptr::null(), 0, bad.as_ptr(), 0) };
    // SAFETY: as above.
    let out_rc =
        unsafe { nzbfast_ffi::nzbfast_start(dir_c.as_ptr(), bad.as_ptr(), 0, std::ptr::null(), 0) };
    let up = nzbfast_ffi::nzbfast_is_up();
    if up == 1 {
        let _ = nzbfast_ffi::nzbfast_stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(key_rc, -2, "a non-UTF-8 apikey must be refused");
    assert_eq!(out_rc, -2, "a non-UTF-8 out_dir must be refused");
    assert_eq!(up, 0, "nothing may have started");
}
