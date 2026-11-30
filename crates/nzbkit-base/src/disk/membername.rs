//! Where a PAR2 member NAME lands on disk, under one of two policies -
//! the one resolver the downloader and the `parfast` CLI share (the
//! 18 Nov 2026 Mythos parfast sweep, M01 / decision D1).
//!
//! # Why two policies
//!
//! [`sanitize_out_name`] is the downloader's rule, and it is right for
//! the downloader: the daemon WRITES every member from untrusted wire
//! names, so on every platform it trims leading whitespace and trailing
//! dots and spaces, maps a leading dot to `_` (a dot-file is furniture
//! to its payload heuristics, M4-66) and prefixes a DOS device name.
//! Every file the daemon ever wrote sits at that spelling, so the daemon
//! must keep resolving names exactly that way, and
//! [`NamePolicy::Sanitized`] IS that rule, byte for byte.
//!
//! The CLI is the other case. A PAR2 set over LOCAL files describes
//! names that already exist under their real spelling, written by
//! whatever tool made the set (par2cmdline stores them literally). Run
//! through the downloader's rule, `.env` was looked for as `_env`, so
//! `parfast r` called an intact `.env` damaged, "repaired" it by writing
//! `_env` (over an unrelated user file of that name, which was then
//! gone), reported success over a `.config` it never read, and called
//! an intact `par2 c -R` tree over `.git/config`, `trail.` and `aux`
//! unrepairable. [`NamePolicy::Declared`] joins the declared name
//! LITERALLY whenever it is a safe relative path this platform can hold,
//! which is what the reference does, and falls back to the sanitized
//! form otherwise.
//!
//! # What Declared still refuses (and then answers sanitized)
//!
//! A declared name is still untrusted bytes from a packet, so the
//! literal join is taken only when ALL of these hold, and otherwise the
//! answer is [`sanitize_out_name_for`]'s, whole:
//!
//!  * relative: no leading separator (absolute, or a UNC `//server`) and
//!    no drive prefix (`C:`, `C:evil`) on the first component, on every
//!    platform, exactly as [`sanitize_relpath_for`] refuses them;
//!  * every component non-empty and not all dots, so `.`, `..` and
//!    `...` never reach a join;
//!  * no control character (`Cc`, NUL included), no U+2028 / U+2029, and
//!    no format character (`Cf`, the sanitizer's own table) other than
//!    the two JOINERS below;
//!  * each component at most `MAX_COMPONENT` bytes, the whole name at
//!    most `MAX_TOTAL`, and at most [`MAX_DEPTH`] components - the same
//!    three numbers the sanitized path is held to;
//!  * ON WINDOWS, the platform's own rules as well: none of `:<>"|?*`,
//!    no leading or trailing whitespace, no trailing dot, and no
//!    reserved DOS device name (the sanitizer's own test). The one rule
//!    Declared drops on every platform is the leading-dot map, because
//!    it is the downloader's furniture rule and not a filesystem fact -
//!    NTFS holds `.env` as happily as APFS does.
//!
//! Both `/` and `\` separate components, as they do on the sanitized
//! path (PAR2 sets built on Windows store backslashes), and the answer
//! is `/`-joined.
//!
//! # The zero-width joiner, decided
//!
//! U+200D ZERO WIDTH JOINER and U+200C ZERO WIDTH NON-JOINER are `Cf`,
//! and the sanitizer maps them; Declared KEEPS them. The verifier's case
//! (`G-N1`, `A-F2` in the sweep) is an emoji name: `par2 c` over a file
//! whose name carries a family emoji verifies clean under the reference,
//! and parfast called it damaged because it looked for `fam_woman.rar`.
//! The joiners are content, not formatting tricks: they select a glyph
//! (emoji sequences, Persian and Indic shaping) and cannot reorder what
//! a name DISPLAYS, which is the attack the `Cf` mapping exists for -
//! `readme\u{202e}gpj.exe` showing as a `.jpg`. Those bidi controls, the
//! invisible separators and every other `Cf` character still send the
//! whole name to the sanitized form. The residue accepted with it: two
//! declared names that differ only by a joiner are two files a person
//! cannot easily tell apart, which is a property of the set the user
//! named, not something this resolver can repair.
//!
//! # What is deliberately NOT here
//!
//! No "the literal file is absent, so try the sanitized spelling". That
//! fallback is how the unrelated `_env` was destroyed (the sweep's
//! scenario (c)): a name has ONE resolution under a policy, decided from
//! the name alone and never from what happens to be on disk.
//!
//! The COMPARISON keys the engine builds from names
//! (`par2repair::name_identity_key`) stay on the sanitized rule under
//! both policies, and that is sound rather than an oversight: equal
//! literal names give equal sanitized keys, so every declared file is
//! still recognised, and the only extra matches are names that sanitize
//! alike - which can only make a file look MORE like somebody's payload
//! (never swept, never renamed away), the safe direction for every set
//! those keys feed.
//!
//! [`sanitize_out_name`]: super::sanitize_out_name
//! [`sanitize_relpath_for`]: super::sanitize_relpath_for

use super::relpath::{MAX_COMPONENT, MAX_DEPTH, MAX_TOTAL};
use super::sanitize::{is_format_char, is_reserved_device_name};
use super::{join_out_name, sanitize_out_name_for};
use std::path::{Path, PathBuf};

/// How a member name becomes a path. See the module header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum NamePolicy {
    /// The downloader's rule, [`sanitize_out_name`](super::sanitize_out_name)
    /// byte for byte. The default, because every caller that does not
    /// say otherwise is the daemon or behaves like it.
    #[default]
    Sanitized,
    /// The CLI's rule: the literal declared name when it is a safe
    /// relative path this platform can hold, the sanitized form
    /// otherwise.
    Declared,
}

/// The `/`-joined out-relative name `name` resolves to under `policy`,
/// with this platform's rules.
pub fn member_out_name(name: &str, policy: NamePolicy) -> String {
    member_out_name_for(name, policy, cfg!(windows))
}

/// [`member_out_name`] with the platform as a parameter, the same
/// convention (and reason) as `sanitize_out_name_for`: the Windows rules
/// are asserted by the suite on the Mac and Linux boxes CI runs on.
pub fn member_out_name_for(name: &str, policy: NamePolicy, windows: bool) -> String {
    match policy {
        NamePolicy::Sanitized => sanitize_out_name_for(name, windows),
        NamePolicy::Declared => {
            declared_literal(name, windows).unwrap_or_else(|| sanitize_out_name_for(name, windows))
        }
    }
}

/// Where `name` lands under `root`: [`member_out_name`] joined
/// component-wise by [`join_out_name`].
pub fn member_path(root: &Path, name: &str, policy: NamePolicy) -> PathBuf {
    join_out_name(root, &member_out_name(name, policy))
}

/// `Some(name, '/'-joined)` when the declared name can be used as it
/// stands; `None` sends the caller to the sanitized form.
fn declared_literal(name: &str, windows: bool) -> Option<String> {
    let norm = name.replace('\\', "/");
    if norm.starts_with('/') || norm.len() > MAX_TOTAL {
        return None;
    }
    let comps: Vec<&str> = norm.split('/').collect();
    if comps.len() > MAX_DEPTH {
        return None;
    }
    let first = comps[0].as_bytes();
    if first.len() >= 2 && first[0].is_ascii_alphabetic() && first[1] == b':' {
        return None;
    }
    comps
        .iter()
        .all(|c| component_holdable(c, windows))
        .then_some(norm)
}

/// One component, judged for a literal join. See the module header for
/// each clause.
fn component_holdable(c: &str, windows: bool) -> bool {
    if c.is_empty() || c.len() > MAX_COMPONENT || c.chars().all(|ch| ch == '.') {
        return false;
    }
    let lies = |ch: char| {
        ch.is_control()
            || matches!(ch, '\u{2028}' | '\u{2029}')
            || (is_format_char(ch) && !matches!(ch, '\u{200c}' | '\u{200d}'))
    };
    if c.chars().any(lies) {
        return false;
    }
    if windows {
        if c.contains([':', '<', '>', '"', '|', '?', '*']) {
            return false;
        }
        if c.starts_with(char::is_whitespace)
            || c.ends_with(|ch: char| ch == '.' || ch.is_whitespace())
        {
            return false;
        }
        if is_reserved_device_name(c) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: NamePolicy = NamePolicy::Declared;
    const S: NamePolicy = NamePolicy::Sanitized;

    /// The daemon's door is today's rule byte for byte, on both
    /// platforms, for exactly the names the CLI now resolves literally.
    #[test]
    fn sanitized_is_sanitize_out_name_byte_for_byte() {
        for w in [false, true] {
            for n in NAMES {
                assert_eq!(
                    member_out_name_for(n, S, w),
                    sanitize_out_name_for(n, w),
                    "{n:?} windows={w}"
                );
            }
        }
    }

    const NAMES: &[&str] = &[
        ".env",
        "notes.",
        " lead.bin",
        "trail.bin ",
        "aux",
        "CON.txt",
        "tree/.git/config",
        "fam\u{1f468}\u{200d}\u{1f469}.rar",
        "a\u{202e}gpj.exe",
        "../x",
        "/abs",
        "C:evil",
        "ok.bin",
        "a\\b.bin",
        "..twodots",
        "a.bin..",
    ];

    /// The unix answers, one per sweep shape.
    #[test]
    fn declared_keeps_every_name_unix_can_hold() {
        for n in [
            ".env",
            "notes.",
            " lead.bin",
            "trail.bin ",
            "aux",
            "CON.txt",
            "tree/.git/config",
            "tree/sub/.DS_Store",
            "fam\u{1f468}\u{200d}\u{1f469}.rar",
            "..twodots",
            "a.bin..",
            "what?.bin",
            "a:b.bin",
            "Bj\u{f6}rk.bin",
        ] {
            assert_eq!(member_out_name_for(n, D, false), n, "{n:?}");
        }
        // A backslash is a separator here exactly as it is sanitized.
        assert_eq!(member_out_name_for("a\\b.bin", D, false), "a/b.bin");
    }

    /// What must stay refused or mapped falls back to the SANITIZED
    /// answer, whole - never a half-literal mixture.
    #[test]
    fn declared_falls_back_to_sanitized_for_every_unsafe_shape() {
        let deep = vec!["d"; MAX_DEPTH + 1].join("/");
        let long_leaf = "x".repeat(MAX_COMPONENT + 1);
        for n in [
            "../x",
            "a/../b",
            "./a",
            "a//b",
            "a/./b",
            "...",
            "/abs",
            "//server/share/x",
            "\\\\server\\share\\x",
            "C:evil",
            "c:/x",
            "a\0b",
            "line\nbreak",
            "a\u{202e}gpj.exe",
            "zero\u{200b}width",
            "sep\u{2028}arator",
            "",
            deep.as_str(),
            long_leaf.as_str(),
        ] {
            for w in [false, true] {
                assert_eq!(
                    member_out_name_for(n, D, w),
                    sanitize_out_name_for(n, w),
                    "{n:?} windows={w}"
                );
            }
        }
    }

    /// Windows keeps its own rules, and drops only the downloader's
    /// leading-dot map.
    #[test]
    fn declared_on_windows_keeps_the_platform_rules() {
        for n in [
            "notes.",
            "trail.bin ",
            " lead.bin",
            "aux",
            "CON.txt",
            "com1.log",
            "what?.bin",
            "a:b.bin",
            "pipe|d",
        ] {
            assert_eq!(
                member_out_name_for(n, D, true),
                sanitize_out_name_for(n, true),
                "{n:?}"
            );
        }
        for n in [".env", "tree/.git/config", "Bj\u{f6}rk.bin", "ok.bin"] {
            assert_eq!(member_out_name_for(n, D, true), n, "{n:?}");
        }
    }

    /// Every Declared answer stays inside the root, whatever the name.
    #[test]
    fn declared_never_escapes_the_root() {
        let root = Path::new("/work/set");
        for n in NAMES {
            for p in [D, S] {
                let path = member_path(root, n, p);
                assert!(path.starts_with(root), "{n:?} {p:?} -> {path:?}");
                assert!(
                    path.components()
                        .all(|c| !matches!(c, std::path::Component::ParentDir)),
                    "{n:?} {p:?} -> {path:?}"
                );
            }
        }
    }
}
