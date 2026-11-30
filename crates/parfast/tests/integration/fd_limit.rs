//! A repair that needs more open files than the shell's soft limit
//! (18 Nov 2026 Mythos sweep B030).
//!
//! The engine's patch pass opens EVERY damaged member's destination
//! before it writes any of them, so a set with a few hundred damaged
//! volumes holds a few hundred descriptors at once. macOS starts a
//! Terminal (and launchd starts the GUI) at a soft limit of 256, Linux at
//! 1024, and `nzbfast` raises its own limit at startup where `parfast`
//! did not - so a set every block of which was recoverable failed with
//! an opaque "Too many open files" and repaired nothing.
//!
//! Driven through the real binary, because the rlimit is per-process and
//! the raise lives in `main`. The child starts at a soft limit of 48 (the
//! hard limit untouched, as a shell's is), and the set has 120 damaged
//! members.
//!
//! Negative control: without the raise in `main.rs`, the repair exits
//! non-zero and the members stay damaged.

use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Output};

use crate::scratch::scratch;

const MEMBERS: usize = 120;
const SOFT_LIMIT: libc::rlim_t = 48;

fn bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn parfast(dir: &Path, args: &[&str], soft_limit: Option<libc::rlim_t>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_parfast"));
    cmd.args(args).current_dir(dir);
    if let Some(soft) = soft_limit {
        // SAFETY: getrlimit/setrlimit are async-signal-safe and touch
        // only the stack local; nothing else runs between fork and exec.
        unsafe {
            cmd.pre_exec(move || {
                let mut lim: libc::rlimit = std::mem::zeroed();
                if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                lim.rlim_cur = soft.min(lim.rlim_max);
                if libc::setrlimit(libc::RLIMIT_NOFILE, &lim) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    cmd.output().expect("run parfast")
}

#[test]
fn a_repair_of_more_damaged_members_than_the_soft_fd_limit_succeeds() {
    let dir = scratch("fd-limit-b030");
    let names: Vec<String> = (0..MEMBERS).map(|i| format!("m{i:03}.bin")).collect();
    let originals: Vec<Vec<u8>> = (0..MEMBERS).map(|i| bytes(i as u64 + 1, 256)).collect();
    for (n, b) in names.iter().zip(&originals) {
        std::fs::write(dir.join(n), b).unwrap();
    }
    let mut args: Vec<&str> = vec!["c", "-q", "-s128", "-c160", "-n1", "set.par2"];
    args.extend(names.iter().map(String::as_str));
    let made = parfast(&dir, &args, None);
    assert!(
        made.status.success(),
        "create failed: {}",
        String::from_utf8_lossy(&made.stderr)
    );
    // One byte of each member's first block: 120 damaged members, 120
    // blocks to rebuild from 160 recovery blocks.
    for n in &names {
        let p = dir.join(n);
        let mut b = std::fs::read(&p).unwrap();
        b[3] ^= 0x5a;
        std::fs::write(&p, &b).unwrap();
    }
    let fixed = parfast(&dir, &["r", "-q", "set.par2"], Some(SOFT_LIMIT));
    assert!(
        fixed.status.success(),
        "a fully recoverable set failed under a soft limit of {SOFT_LIMIT}: exit {:?}\n{}\n{}",
        fixed.status.code(),
        String::from_utf8_lossy(&fixed.stdout),
        String::from_utf8_lossy(&fixed.stderr)
    );
    for (n, b) in names.iter().zip(&originals) {
        assert!(
            std::fs::read(dir.join(n)).unwrap() == *b,
            "{n} is not its original bytes after the repair"
        );
    }
}
