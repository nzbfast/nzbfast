//! SFV, MD5, SHA-1 and SHA-256 files: read, write and check.
//!
//! # Why this is not `nzbfast-engine`'s parser
//!
//! There is one SFV/MD5 reader in this workspace already, in
//! `nzbfast-engine/src/get/sfvname.rs`, and its module doc forbids
//! growing it: it exists to learn a NAME out of a sidecar during a
//! download, it is `pub(super)`, and it is deliberately incurious about
//! anything else in the file. What a checksum pane needs is the
//! opposite - every line, in order, with its expected digest, its
//! resolved path and a verdict per row - so this is a second reader on
//! purpose and not by omission.
//!
//! # The two line shapes
//!
//! SFV is `name hex`, digest LAST, because that is how `cksfv` and
//! every Usenet poster has written it since the 1990s. The three
//! digest formats are `hex *name` or `hex  name`, digest FIRST, which
//! is `md5sum`'s shape and what `sha256sum -c` reads back. A `;`
//! comment is SFV's; a `#` comment is nobody's standard but every tool
//! in the field tolerates it, so both are skipped.
//!
//! Names are stored with forward slashes whatever the platform, which
//! is what makes a file written on Windows check on macOS.

use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::job::ChecksumFormat;

/// One line of a checksum file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The name exactly as the file spells it, forward slashes and all.
    pub name: String,
    /// The expected digest, lower-case hex. A CRC32 is eight hex
    /// digits; the rest are their own lengths.
    pub digest: String,
}

/// A parsed checksum file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChecksumFile {
    pub format: ChecksumFormat,
    pub entries: Vec<Entry>,
}

/// What one row came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RowStatus {
    Ok,
    Mismatch,
    Missing,
}

/// One row of the verify table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    pub name: String,
    pub expected: String,
    /// What the file on disk actually came to; empty when it is not
    /// there.
    pub actual: String,
    pub status: RowStatus,
}

/// Why a checksum file could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChecksumError {
    pub code: &'static str,
    pub message: String,
}

impl std::fmt::Display for ChecksumError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

fn err(code: &'static str, message: impl Into<String>) -> ChecksumError {
    ChecksumError {
        code,
        message: message.into(),
    }
}

/// Parse a checksum file's TEXT.
///
/// `hint` is what the file's extension implied, or `None`. The CONTENT
/// decides whichever way: a `.md5` holding SFV lines is an SFV file,
/// because what a tool has to do with it depends on where the digest
/// is and not on what somebody named it. The digest LENGTH then picks
/// between MD5, SHA-1 and SHA-256, which is unambiguous - 32, 40 and 64
/// hex digits.
///
/// # A line both shapes can read goes with the FILE
///
/// `<32 hex> <8 hex>` is an MD5 line for a file called `<8 hex>` AND an
/// SFV line for a file called `<32 hex>` - and hex file names are the
/// ordinary shape of an obfuscated Usenet post, which is exactly what
/// gets an SFV beside it. Read per line, digest-first always won, so such
/// an SFV either failed as `mixed_formats` or, with every name hex,
/// verified as an MD5 file of names that do not exist. So an ambiguous
/// line takes the format the file's UNAMBIGUOUS lines settle on, then
/// the extension's, and only then the digest-first reading.
pub fn parse(text: &str, hint: Option<ChecksumFormat>) -> Result<ChecksumFile, ChecksumError> {
    // A byte-order mark is not part of the first line. `str::trim` does
    // not take it (U+FEFF is not whitespace), so a Notepad-saved file
    // failed on line 1 as "not a checksum line".
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = Vec::new();
    let mut settled: Option<ChecksumFormat> = None;
    for (n, raw) in text.lines().enumerate() {
        // ONLY the line ending comes off the record. `lines` takes `\n`
        // and `\r\n`; a stray `\r` is taken here. The whole line used to
        // be trimmed, which took a trailing space that is part of a
        // digest-first record's NAME (18 Nov 2026 sweep, 14). The trimmed
        // copy decides blank and comment lines and is the SFV reading,
        // whose name LEADS the line and whose digest ends it.
        let record = raw.trim_end_matches(['\r', '\n']);
        let line = record.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        let first = digest_first(record.trim_start());
        let last = sfv_shape(line);
        if settled.is_none() {
            match (&first, &last) {
                (Some((_, _, f)), None) => settled = Some(*f),
                (None, Some(_)) => settled = Some(ChecksumFormat::Sfv),
                _ => {}
            }
        }
        lines.push((n, line, first, last));
    }
    let prefer_sfv = settled.or(hint) == Some(ChecksumFormat::Sfv);
    let mut entries = Vec::new();
    let mut format: Option<ChecksumFormat> = None;
    for (n, line, first, last) in lines {
        let picked = match (first, last) {
            (Some(_), Some((name, digest))) if prefer_sfv => {
                Some((name, digest, ChecksumFormat::Sfv))
            }
            (Some(f), _) => Some(f),
            (None, Some((name, digest))) => Some((name, digest, ChecksumFormat::Sfv)),
            (None, None) => None,
        };
        let (name, digest, shape) = picked.ok_or_else(|| {
            err(
                "bad_line",
                format!("line {}: not a checksum line: {line}", n + 1),
            )
        })?;
        if let Some(prev) = format
            && prev != shape
        {
            {
                return Err(err(
                    "mixed_formats",
                    format!(
                        "line {}: this file holds {} lines and {} lines; a checksum file carries \
                         one format",
                        n + 1,
                        prev.extension(),
                        shape.extension()
                    ),
                ));
            }
        }
        format = Some(shape);
        entries.push(Entry {
            name: name.replace('\\', "/"),
            digest: digest.to_ascii_lowercase(),
        });
    }
    // NO LINES IS NOT A FORMAT AND IT IS NOT A CHECK. The extension hint
    // used to rescue an entry-less file, so `empty.sha256` holding one
    // comment parsed, verified zero of zero, and came back Done with a
    // green tick - while the identical text named `empty.txt` was
    // refused. Which of those two answers a user got turned on the
    // spelling of the file name, and "nothing was checked" is not a
    // successful check under either. The hint still decides the format
    // of a file that HAS lines it cannot otherwise place.
    if entries.is_empty() {
        return Err(err(
            "empty",
            "this file holds no checksum lines".to_string(),
        ));
    }
    let format = format
        .or(hint)
        .ok_or_else(|| err("empty", "this file holds no checksum lines".to_string()))?;
    Ok(ChecksumFile { format, entries })
}

/// One line read digest-first: `(name, digest, the format its length
/// implies)`.
///
/// The discriminator is WHERE the hex is, and it is decided per line
/// rather than per file so a hand-edited file with a stray line fails
/// on that line instead of being read as the other format entirely -
/// except a line BOTH readings accept, which [`parse`] settles from the
/// rest of the file.
///
/// # The record has positions, and the name is everything after them
///
/// `shasum` / `sha256sum` / `md5sum` write `<hex><sep><mode><name>`: ONE
/// separator, then a one-character mode marker - `*` for binary, a space
/// for text - then the name, byte for byte, to the end of the line. So
/// `hex  *star.bin` is text mode over a file called `*star.bin`, and
/// `hex   leading.bin` is text mode over ` leading.bin`. This reader used
/// to consume EVERY space after the digest and then a star, so both of
/// those named a different file, and a trailing space in a name was lost
/// to the line trim in both modes (18 Nov 2026 sweep, 14). Now exactly
/// the separator and one optional marker are consumed. A hand-written
/// `hex name` with no marker still reads: the character after the
/// separator is the name's own when it is not a marker.
fn digest_first(line: &str) -> Option<(&str, &str, ChecksumFormat)> {
    let split = line.find([' ', '\t'])?;
    let (head, rest) = line.split_at(split);
    let f = digest_format(head)?;
    let rest = &rest[1..]; // the one separator, ASCII
    let name = rest
        .strip_prefix('*')
        .or_else(|| rest.strip_prefix(' '))
        .unwrap_or(rest);
    (!name.is_empty()).then_some((name, head, f))
}

/// One line read the SFV way, `name crc32`: `(name, digest)`.
fn sfv_shape(line: &str) -> Option<(&str, &str)> {
    // `name hex`: digest last, which is SFV's. The name may hold
    // spaces, so split at the LAST whitespace run and not the first.
    let trimmed = line.trim_end();
    let idx = trimmed.rfind(char::is_whitespace)?;
    let (name, tail) = trimmed.split_at(idx);
    let tail = tail.trim_start();
    let name = name.trim_end();
    if name.is_empty() || !is_hex(tail, 8) {
        return None;
    }
    Some((name, tail))
}

/// A checksum file's BYTES as text: UTF-8 with or without a byte-order
/// mark, or UTF-16 in either order WITH one, which is what Windows tools
/// that write "Unicode" produce. `read_to_string` refused both of the
/// UTF-16 shapes outright. Anything else that is not UTF-8 is refused by
/// name rather than decoded lossily: a guessed code page would turn every
/// accented name into one that resolves to no file, and a row of false
/// Missing answers is worse than a refusal that says why.
pub fn decode_text(bytes: &[u8]) -> Result<String, ChecksumError> {
    let utf16 = |rest: &[u8], unit: fn([u8; 2]) -> u16| {
        if !rest.len().is_multiple_of(2) {
            return Err(err(
                "not_utf8",
                "this UTF-16 file has an odd number of bytes",
            ));
        }
        let units: Vec<u16> = rest.as_chunks::<2>().0.iter().map(|c| unit(*c)).collect();
        String::from_utf16(&units).map_err(|_| err("not_utf8", "this UTF-16 file is not valid"))
    };
    match bytes {
        [0xFF, 0xFE, rest @ ..] => utf16(rest, u16::from_le_bytes),
        [0xFE, 0xFF, rest @ ..] => utf16(rest, u16::from_be_bytes),
        // UTF-16 with NO byte-order mark: every ASCII character is half
        // NUL, which is valid UTF-8 and so used to reach the parser as
        // text and fail on line 1 as "not a checksum line". No checksum
        // file has a NUL in it, so one is enough to say what this is.
        _ if bytes.contains(&0) => Err(err(
            "not_utf8",
            "this file holds NUL bytes, so it is not UTF-8 text (UTF-16 without a byte-order \
             mark, most likely); save it as UTF-8 and check again",
        )),
        _ => {
            let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
            String::from_utf8(bytes.to_vec()).map_err(|e| {
                err(
                    "not_utf8",
                    format!(
                        "this file is not UTF-8 or UTF-16 text (byte {} is not); save it as \
                         UTF-8 and check again",
                        e.utf8_error().valid_up_to()
                    ),
                )
            })
        }
    }
}

/// The format a digest-first token's LENGTH implies, or `None` for a
/// token that is not a digest at all.
fn digest_format(tok: &str) -> Option<ChecksumFormat> {
    match tok.len() {
        32 if is_hex(tok, 32) => Some(ChecksumFormat::Md5),
        40 if is_hex(tok, 40) => Some(ChecksumFormat::Sha1),
        64 if is_hex(tok, 64) => Some(ChecksumFormat::Sha256),
        _ => None,
    }
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The digest of one file, in the format's own hex.
pub fn digest_of(path: &Path, format: ChecksumFormat) -> std::io::Result<String> {
    // TWO `Digest` traits, from the two `digest` versions this
    // workspace already resolves - see the `md-5` entry in Cargo.toml.
    // Named rather than glob-imported so it is obvious at each call
    // site which one is in play.
    use md5::Digest as Md5Digest;
    use sha2::Digest as _;

    let mut file = open_ordinary(path)?;
    // 1 MiB: big enough that the syscall is not the cost and small
    // enough that a hundred of these in a queue is not a hundred MiB.
    let mut buf = vec![0u8; 1 << 20];
    match format {
        ChecksumFormat::Sfv => {
            let mut crc = 0u32;
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                // The engine's own CRC32, which is the SIMD one the
                // download path uses - not a second table here.
                crc = nzbkit::yenc_simd::crc32(&buf[..n], crc);
            }
            Ok(format!("{crc:08x}"))
        }
        ChecksumFormat::Md5 => {
            // `nzbkit::md5fast::Md5` is the workspace's MD5 and
            // implements the same digest traits `sha2` does, so it
            // drives through the identical loop.
            let mut h = nzbkit::md5fast::Md5::default();
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                Md5Digest::update(&mut h, &buf[..n]);
            }
            Ok(hex(&Md5Digest::finalize(h)))
        }
        ChecksumFormat::Sha1 => {
            let mut h = sha1::Sha1::new();
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            Ok(hex(&h.finalize()))
        }
        ChecksumFormat::Sha256 => {
            let mut h = sha2::Sha256::new();
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            Ok(hex(&h.finalize()))
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// The text of a checksum file over these `(name, path)` pairs.
///
/// `name` is what goes IN the file; the caller decided whether that is
/// a basename or a relative path, because only the caller knows where
/// the output file will sit.
pub fn write_text(
    entries: &[(String, PathBuf)],
    format: ChecksumFormat,
) -> std::io::Result<String> {
    write_text_watched(entries, format, |_| true)
}

/// [`write_text`] with a per-file callback: it is handed the index of
/// the file about to be hashed and answers whether to carry on.
///
/// This is where a checksum create's cancellation actually has to live.
/// The runner's control loop ran BEFORE this call and only built a list
/// of paths, so every byte of hashing happened inside one uninterruptible
/// call afterwards: a Cancel pressed during a 200 GiB folder was noticed
/// when the last file finished, and the progress bar had already read
/// 100% before the first one started. API.md promises cancellation
/// between files, which is exactly the grain this gives it.
pub fn write_text_watched(
    entries: &[(String, PathBuf)],
    format: ChecksumFormat,
    mut before_each: impl FnMut(usize) -> bool,
) -> std::io::Result<String> {
    let mut out = String::new();
    if format == ChecksumFormat::Sfv {
        // The one comment `cksfv` itself writes. A reader that chokes
        // on it chokes on every SFV in the field.
        out.push_str("; Generated by parfast\n");
    }
    for (i, (name, path)) in entries.iter().enumerate() {
        if !before_each(i) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "cancelled",
            ));
        }
        let d = digest_of(path, format)?;
        out.push_str(&line(name, &d, format));
    }
    Ok(out)
}

/// One written line, newline included. The ONE spelling: the writer
/// uses it and [`name_as_read_back`] asks the reader about it.
fn line(name: &str, digest: &str, format: ChecksumFormat) -> String {
    let name = name.replace('\\', "/");
    if format == ChecksumFormat::Sfv {
        format!("{name} {digest}\n")
    } else {
        // The binary-mode star, which is what `md5sum -c` expects
        // back from a file `md5sum -b` wrote and what every tool
        // accepts either way.
        format!("{digest} *{name}\n")
    }
}

/// The name [`parse`] reads back from the line [`write_text`] writes for
/// `name`, or `None` when that line does not read back as one entry.
///
/// The reader skips `;` / `#` comments and blank lines, and an SFV line
/// is read trimmed, because its name LEADS the line and its digest ends
/// it - so a name with a leading or trailing space or a leading `;` or
/// `#` in an SFV, a line break in any format, or (on unix) a backslash
/// is written fine and read back as some OTHER name or none at all. A
/// digest-first line keeps its name byte for byte (see `digest_first`),
/// so leading and trailing spaces survive there. The
/// create asks this before it writes, so a file it cannot name honestly
/// is refused up front instead of verifying as Missing (Gemini sweep M1).
pub fn name_as_read_back(name: &str, format: ChecksumFormat) -> Option<String> {
    let width = match format {
        ChecksumFormat::Sfv => 8,
        ChecksumFormat::Md5 => 32,
        ChecksumFormat::Sha1 => 40,
        ChecksumFormat::Sha256 => 64,
    };
    let parsed = parse(&line(name, &"0".repeat(width), format), Some(format)).ok()?;
    match parsed.entries.as_slice() {
        [only] if parsed.format == format => Some(only.name.clone()),
        _ => None,
    }
}

/// The file a checksum line's `name` refers to, relative to `base`, or
/// `None` for a name this reader refuses to follow.
///
/// # Why this is not `disk::sanitize_out_name`
///
/// It was, and that was a category error. `sanitize_out_name` is the
/// DOWNLOAD path's name function: it takes a name declared by a stranger
/// in an NZB, a PAR2 FileDesc or an archive entry and answers what to
/// CREATE on disk for it, so it is free to rewrite anything awkward -
/// it trims leading whitespace, folds trailing dots and spaces the way
/// Windows would, maps a leading dot to `_`, and caps long components.
/// That is right for a name being invented and wrong for a name being
/// LOOKED UP: every one of those rewrites names a DIFFERENT file from
/// the one the checksum line points at.
///
/// The damage is not theoretical and does not need a hostile file. Write
/// a checksum file over `" report.txt"` with this very crate and check it
/// in place, and the read resolves `"report.txt"`: a file that exists,
/// was just hashed, and is reported Missing. `.config` checks as
/// `_config`. A verifier that silently nominates a neighbouring file is
/// worse than one that finds nothing, because both of its answers are
/// wrong - Missing for a file that is there, and, where the rewritten
/// name happens to exist, a verdict about a file nobody asked about.
///
/// So the traversal rules are kept and the renaming is dropped: an
/// absolute name, a drive or UNC prefix, and any `..` or empty component
/// are refused outright (`None`), a `.` component is skipped (it names
/// the directory it is in - `./payload.bin` is what `shasum` writes for
/// an argument spelled that way), and every other component is
/// joined onto `base` EXACTLY as the file spells it. Windows keeps its
/// own restrictions for free - a name it cannot open simply does not
/// open, and that is a Missing row rather than a rewrite.
pub fn resolve(base: &Path, name: &str) -> Option<PathBuf> {
    // Both separators: a checksum file written on Windows carries `\`,
    // and `parse` has already folded those to `/`. Doing it again here
    // means a caller resolving a raw name is held to the same rule.
    if name.is_empty() || name.starts_with('/') || name.starts_with('\\') {
        return None;
    }
    // `C:...`, and the `\\?\` / `\\server\share` forms, both of which
    // `Path::join` would let win over `base` outright.
    let mut chars = name.chars();
    if chars.next().is_some_and(|c| c.is_ascii_alphabetic()) && chars.next() == Some(':') {
        return None;
    }
    let mut out = base.to_path_buf();
    let mut any = false;
    for part in name.split(['/', '\\']) {
        // A `.` component names the directory it is in, so it is skipped:
        // `shasum -a 256 ./payload.bin` writes `./payload.bin`, the
        // reference tool's own check passes it, and refusing it reported
        // a file that is right there as Missing (18 Nov 2026 sweep, 13).
        // `..` and empty components are still refused - the first is
        // traversal, the second is a doubled or trailing separator.
        if part == "." {
            continue;
        }
        if part.is_empty() || part == ".." {
            return None;
        }
        out.push(part);
        any = true;
    }
    // Belt for a platform whose `Path::push` reads something in a
    // component as a root after all.
    if !any || !out.starts_with(base) {
        return None;
    }
    Some(out)
}

/// The most verify rows a job's result carries; see
/// [`crate::job::ChecksumResult::entries_omitted`]. Far past any table a
/// person reads, and small enough that a snapshot polled at every wake
/// stays a few MB.
pub const ENTRY_ROWS_CAP: usize = 10_000;

/// `rows` held to [`ENTRY_ROWS_CAP`], and how many were left out.
///
/// Every row that is NOT OK is kept ahead of any OK one, because those are
/// the rows the table is for; then OK rows fill what is left. The kept
/// rows stay in the file's own order.
pub fn cap_rows(rows: Vec<Row>) -> (Vec<Row>, usize) {
    let mut capped = RowCap::default();
    for row in rows {
        capped.push(row);
    }
    capped.finish()
}

/// [`cap_rows`] as the rows are made, so a verify never holds more than
/// twice [`ENTRY_ROWS_CAP`] of them however long the manifest is: the
/// first `ENTRY_ROWS_CAP` OK rows and the first `ENTRY_ROWS_CAP` other
/// rows, each with its place in the file. [`RowCap::finish`] keeps every
/// non-OK row it holds and fills what is left with OK rows in order, which
/// is the rule above exactly (Mythos sweep review: the first fix capped
/// the rows only after building every one of them).
#[derive(Default)]
pub struct RowCap {
    ok: Vec<(usize, Row)>,
    bad: Vec<(usize, Row)>,
    total: usize,
}

impl RowCap {
    pub fn push(&mut self, row: Row) {
        let at = self.total;
        self.total += 1;
        let into = if row.status == RowStatus::Ok {
            &mut self.ok
        } else {
            &mut self.bad
        };
        if into.len() < ENTRY_ROWS_CAP {
            into.push((at, row));
        }
    }

    /// The kept rows in file order, and how many were left out.
    pub fn finish(mut self) -> (Vec<Row>, usize) {
        self.ok.truncate(ENTRY_ROWS_CAP - self.bad.len());
        let mut kept: Vec<(usize, Row)> = self.ok;
        kept.append(&mut self.bad);
        kept.sort_by_key(|(at, _)| *at);
        let omitted = self.total - kept.len();
        (kept.into_iter().map(|(_, r)| r).collect(), omitted)
    }
}

/// The largest checksum file a verify reads: 512 MiB, several million
/// entries. The manifest is read whole and parsed into one entry per line,
/// so an unbounded one was an unbounded allocation before any check ran.
pub const MANIFEST_READ_CAP: u64 = 512 << 20;

/// Open `path` for reading only if it is an ORDINARY FILE, judged on the
/// handle that was opened rather than on a look at the name first.
///
/// A fifo OPENS by blocking until a writer appears, forever, inside a call
/// no cancel interrupts. A `metadata` check before the open leaves a window
/// in which a fifo swapped in for the file still blocks (Mythos sweep
/// review of G-F10), so on unix the open itself is NON-BLOCKING, which a
/// fifo answers at once, and the opened handle is then asked what it is.
/// `O_NONBLOCK` changes nothing for an ordinary file's reads. Windows has
/// no fifos a path opens this way; the handle is checked there too.
pub fn open_ordinary(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if file.metadata()?.is_file() {
        Ok(file)
    } else {
        Err(std::io::Error::other("not an ordinary file"))
    }
}

/// Check every entry against the files beside `base`.
pub fn check(file: &ChecksumFile, base: &Path) -> std::io::Result<Vec<Row>> {
    let mut rows = Vec::with_capacity(file.entries.len());
    for e in &file.entries {
        // A name from a checksum file is untrusted text like any other
        // sidecar's, so it is resolved and not simply joined - but by
        // [`resolve`], which refuses what it cannot follow instead of
        // rewriting it into some other file. See there.
        //
        // AN ORDINARY FILE OR NOTHING. A fifo the manifest names OPENS by
        // blocking until a writer appears, forever, inside a call no
        // cancel interrupts and under the knob lock, so one `mkfifo`d name
        // in an unpacked folder stopped the whole queue until relaunch
        // (Mythos sweep 18 Nov 2026, G-F10). The create side already
        // refuses one (`planner::expand_sources`). A socket, a device or a
        // folder is no file to take a digest of either, so all of them are
        // Missing. [`digest_of`] opens through [`open_ordinary`], which
        // follows a link as any open does, so a link to an ordinary file is
        // still checked, and decides on the OPENED handle, so a fifo swapped
        // in after a look cannot block it.
        let (actual, status) = match resolve(base, &e.name)
            .ok_or_else(|| std::io::Error::other("unusable name"))
            .and_then(|path| digest_of(&path, file.format))
        {
            Ok(d) if d == e.digest => (d, RowStatus::Ok),
            Ok(d) => (d, RowStatus::Mismatch),
            Err(_) => (String::new(), RowStatus::Missing),
        };
        rows.push(Row {
            name: e.name.clone(),
            expected: e.digest.clone(),
            actual,
            status,
        });
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the writer writes, the reader reads back as the same name -
    /// or the name is reported as one this format cannot carry.
    #[test]
    fn a_name_reads_back_as_itself_or_is_reported_unrepresentable() {
        for f in [
            ChecksumFormat::Sfv,
            ChecksumFormat::Md5,
            ChecksumFormat::Sha1,
            ChecksumFormat::Sha256,
        ] {
            for ok in ["a.bin", "sub/a b.bin", "with  two spaces.bin"] {
                assert_eq!(
                    name_as_read_back(ok, f).as_deref(),
                    Some(ok),
                    "{f:?} {ok:?}"
                );
            }
            assert_ne!(
                name_as_read_back("two\nlines.bin", f).as_deref(),
                Some("two\nlines.bin"),
                "{f:?}"
            );
            // A trailing space is part of a digest-first record's name
            // (18 Nov 2026 sweep, 14) and is lost only where the name
            // leads the line and a digest follows it - SFV.
            assert_eq!(
                name_as_read_back("trailing.bin ", f).as_deref() == Some("trailing.bin "),
                f != ChecksumFormat::Sfv,
                "{f:?}"
            );
        }
        // The name LEADS an SFV line, so the line trim takes its leading
        // space; in the digest-first formats the star shields it.
        assert_ne!(
            name_as_read_back(" leading.bin", ChecksumFormat::Sfv).as_deref(),
            Some(" leading.bin")
        );
        assert_eq!(
            name_as_read_back(" leading.bin", ChecksumFormat::Md5).as_deref(),
            Some(" leading.bin")
        );
        // A comment marker leads an SFV line, and only an SFV line.
        assert_eq!(name_as_read_back("#notes.txt", ChecksumFormat::Sfv), None);
        assert_eq!(name_as_read_back(";x.bin", ChecksumFormat::Sfv), None);
        assert_eq!(
            name_as_read_back("#notes.txt", ChecksumFormat::Md5).as_deref(),
            Some("#notes.txt")
        );
    }

    fn fixture(name: &str) -> String {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name);
        std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
    }

    /// An SFV written by `cksfv`, with its comment header and a name
    /// holding a space. Digest LAST.
    #[test]
    fn a_cksfv_file_parses() {
        let f = parse(&fixture("cksfv.sfv"), Some(ChecksumFormat::Sfv)).expect("parses");
        assert_eq!(f.format, ChecksumFormat::Sfv);
        assert_eq!(
            f.entries,
            vec![
                Entry {
                    name: "alpha.bin".into(),
                    digest: "3d08bb4a".into()
                },
                Entry {
                    name: "two words.bin".into(),
                    digest: "0b3c4d5e".into()
                },
                Entry {
                    name: "sub/beta.bin".into(),
                    digest: "ffffffff".into()
                },
            ]
        );
    }

    /// `md5sum -b` output: digest FIRST, a star before the name.
    #[test]
    fn an_md5sum_file_parses() {
        let f = parse(&fixture("md5sum.md5"), None).expect("parses");
        assert_eq!(f.format, ChecksumFormat::Md5);
        assert_eq!(f.entries.len(), 2);
        assert_eq!(f.entries[0].name, "alpha.bin");
        assert_eq!(f.entries[0].digest, "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(f.entries[1].name, "two words.bin");
    }

    /// `sha256sum` output, two spaces and no star, upper-case hex
    /// folded down.
    #[test]
    fn a_sha256sum_file_parses_and_folds_its_hex() {
        let f = parse(&fixture("sha256sum.sha256"), None).expect("parses");
        assert_eq!(f.format, ChecksumFormat::Sha256);
        assert_eq!(f.entries.len(), 2);
        assert!(
            f.entries[1].digest.chars().all(|c| !c.is_ascii_uppercase()),
            "upper-case hex is folded so a comparison is a comparison"
        );
    }

    #[test]
    fn a_sha1sum_file_parses() {
        let f = parse(&fixture("sha1sum.sha1"), None).expect("parses");
        assert_eq!(f.format, ChecksumFormat::Sha1);
        assert_eq!(f.entries.len(), 1);
        assert_eq!(f.entries[0].digest.len(), 40);
    }

    /// The CONTENT decides, not the name: an SFV saved as `.md5` is
    /// still an SFV, because where the digest sits is what a checker
    /// has to know.
    #[test]
    fn the_content_decides_the_format_and_not_the_extension() {
        let f = parse("alpha.bin 3d08bb4a\n", Some(ChecksumFormat::Md5)).expect("parses");
        assert_eq!(f.format, ChecksumFormat::Sfv);
    }

    #[test]
    fn a_file_that_mixes_two_shapes_is_refused_at_the_line_that_mixes_them() {
        let e = parse(
            "alpha.bin 3d08bb4a\nd41d8cd98f00b204e9800998ecf8427e *beta.bin\n",
            None,
        )
        .expect_err("mixed shapes refuse");
        assert_eq!(e.code, "mixed_formats");
        assert!(e.message.contains("line 2"), "{}", e.message);
    }

    #[test]
    fn comments_and_blank_lines_are_skipped_in_both_dialects() {
        let f = parse("; a comment\n\n# another\nalpha.bin 3d08bb4a\n", None).expect("parses");
        assert_eq!(f.entries.len(), 1);
    }

    /// The round trip over real bytes, in all four formats: write the
    /// file, check it, then damage one byte and check again.
    #[test]
    fn every_format_round_trips_and_catches_a_single_flipped_byte() {
        let d = std::env::temp_dir().join(format!(
            "parfast-session-ck-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("temp dir");
        std::fs::write(d.join("a.bin"), b"the quick brown fox").expect("a");
        std::fs::write(d.join("b b.bin"), vec![9u8; 5000]).expect("b");
        let entries = vec![
            ("a.bin".to_string(), d.join("a.bin")),
            ("b b.bin".to_string(), d.join("b b.bin")),
        ];
        for format in [
            ChecksumFormat::Sfv,
            ChecksumFormat::Md5,
            ChecksumFormat::Sha1,
            ChecksumFormat::Sha256,
        ] {
            let text = write_text(&entries, format).expect("write");
            let parsed = parse(&text, Some(format)).expect("re-parse");
            assert_eq!(parsed.format, format, "{format:?}");
            assert_eq!(parsed.entries.len(), 2, "{format:?}: {text}");
            let rows = check(&parsed, &d).expect("check");
            assert!(
                rows.iter().all(|r| r.status == RowStatus::Ok),
                "{format:?}: {rows:?}"
            );

            std::fs::write(d.join("a.bin"), b"the quick brown fax").expect("damage");
            let rows = check(&parsed, &d).expect("check");
            assert_eq!(rows[0].status, RowStatus::Mismatch, "{format:?}");
            assert_eq!(rows[1].status, RowStatus::Ok, "{format:?}");
            std::fs::write(d.join("a.bin"), b"the quick brown fox").expect("restore");
        }
        // And a name nothing answers is Missing rather than an error
        // that stops the whole table.
        let f = ChecksumFile {
            format: ChecksumFormat::Sfv,
            entries: vec![Entry {
                name: "nothing.bin".into(),
                digest: "00000000".into(),
            }],
        };
        assert_eq!(check(&f, &d).expect("check")[0].status, RowStatus::Missing);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Lead 3 of the 17 Sep sweep: hashing stops when the caller says
    /// stop, BETWEEN files, which is the grain API.md advertises.
    ///
    /// The runner's control loop ran before the hashing rather than
    /// around it, so the whole pass happened inside one uninterruptible
    /// call: a Cancel on a large folder was honoured when the last file
    /// finished. Deterministic here - the callback refuses at a known
    /// index and the test reads back which files were opened at all.
    #[test]
    fn hashing_stops_between_files_when_the_caller_says_so() {
        let d = std::env::temp_dir().join(format!(
            "parfast-session-ck-cancel-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("temp dir");
        let entries: Vec<(String, PathBuf)> = (0..4)
            .map(|i| {
                let name = format!("f{i}.bin");
                std::fs::write(d.join(&name), vec![i as u8; 64]).expect("fixture");
                (name, d.join(format!("f{i}.bin")))
            })
            .collect();

        let mut seen = Vec::new();
        let err = write_text_watched(&entries, ChecksumFormat::Sha256, |i| {
            seen.push(i);
            i < 2
        })
        .expect_err("a refused callback must stop the pass");
        assert_eq!(err.kind(), std::io::ErrorKind::Interrupted);
        assert_eq!(
            seen,
            vec![0, 1, 2],
            "the pass must stop AT the refusal, not after the list"
        );

        // ...and an accepting callback still sees every file, in order.
        let mut seen = Vec::new();
        let text = write_text_watched(&entries, ChecksumFormat::Sha256, |i| {
            seen.push(i);
            true
        })
        .expect("write");
        assert_eq!(seen, vec![0, 1, 2, 3]);
        assert_eq!(text.lines().count(), 4);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A name that tries to walk out of the directory is resolved by
    /// the engine's own sanitizer, exactly as a FileDesc name is.
    #[test]
    fn a_traversing_name_cannot_reach_outside_the_base() {
        let d = std::env::temp_dir().join(format!(
            "parfast-session-ck-esc-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("temp dir");
        let f = ChecksumFile {
            format: ChecksumFormat::Md5,
            entries: vec![Entry {
                name: "../../../../etc/passwd".into(),
                digest: "d41d8cd98f00b204e9800998ecf8427e".into(),
            }],
        };
        let rows = check(&f, &d).expect("check");
        assert_eq!(rows[0].status, RowStatus::Missing, "{rows:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// 18 Nov 2026 sweep, finding 14: a digest-first record is
    /// `<hex><sep><mode><name>`, and the name is every byte after the
    /// mode marker. These are the lines `shasum -a 256` writes in text
    /// mode (`-t`, two spaces: the separator and a space marker) and
    /// binary mode (`-b`, a space and a star) for three awkward names,
    /// with both line endings.
    #[test]
    fn a_digest_first_name_keeps_every_byte_after_the_mode_marker() {
        let hex = "ab".repeat(32);
        for name in ["*star.bin", " leading.bin", "trailing.bin ", "plain.bin"] {
            for (mode, marker) in [("text", ' '), ("binary", '*')] {
                for ending in ["\n", "\r\n"] {
                    let text = format!("{hex} {marker}{name}{ending}");
                    let f = parse(&text, None).unwrap_or_else(|e| panic!("{name:?} {mode}: {e}"));
                    assert_eq!(f.format, ChecksumFormat::Sha256, "{name:?} {mode}");
                    assert_eq!(
                        f.entries,
                        vec![Entry {
                            name: name.to_string(),
                            digest: hex.clone()
                        }],
                        "{name:?} in {mode} mode, ending {ending:?}"
                    );
                }
            }
        }
        // A hand-written line with ONE space and no marker still reads:
        // the character after the separator is the name's own.
        let f = parse(&format!("{hex} plain.bin\n"), None).expect("parses");
        assert_eq!(f.entries[0].name, "plain.bin");
    }

    /// ...and the same lines CHECK against files of those names on disk,
    /// which is the end-to-end claim: `shasum -c` passes them, so must we.
    #[test]
    fn a_shasum_manifest_over_awkward_names_checks_clean() {
        let d = std::env::temp_dir().join(format!(
            "parfast-session-ck-awkward-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("temp dir");
        let names = ["*star.bin", " leading.bin", "trailing.bin "];
        for name in names {
            std::fs::write(d.join(name), name.as_bytes()).expect("file");
        }
        for marker in [' ', '*'] {
            let mut text = String::new();
            for name in names {
                let digest = digest_of(&d.join(name), ChecksumFormat::Sha256).expect("digest");
                text.push_str(&format!("{digest} {marker}{name}\n"));
            }
            let f = parse(&text, None).expect("parses");
            let rows = check(&f, &d).expect("check");
            assert!(
                rows.iter().all(|r| r.status == RowStatus::Ok),
                "marker {marker:?}: {rows:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// 18 Nov 2026 sweep, finding 13: `./payload.bin` is the ordinary
    /// spelling `shasum -a 256 ./payload.bin` writes, and it names the
    /// file beside the manifest. Interior `.` components fold away too;
    /// `..`, absolute names and empty components are still refused.
    #[test]
    fn a_dot_component_is_skipped_and_traversal_is_still_refused() {
        let base = Path::new("base");
        assert_eq!(
            resolve(base, "./payload.bin"),
            Some(base.join("payload.bin"))
        );
        assert_eq!(
            resolve(base, "sub/./a.bin"),
            Some(base.join("sub").join("a.bin"))
        );
        assert_eq!(resolve(base, ".\\win.bin"), Some(base.join("win.bin")));
        for refused in [
            "./",
            ".",
            "../a.bin",
            "./../a.bin",
            "sub/../a.bin",
            "/abs.bin",
            "a//b.bin",
            "C:x.bin",
        ] {
            assert_eq!(resolve(base, refused), None, "{refused:?}");
        }
        // And end to end, in both digest-first modes.
        let d = std::env::temp_dir().join(format!(
            "parfast-session-ck-dot-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("temp dir");
        std::fs::write(d.join("payload.bin"), b"payload").expect("payload");
        let digest = digest_of(&d.join("payload.bin"), ChecksumFormat::Sha256).expect("digest");
        for marker in [' ', '*'] {
            let f = parse(&format!("{digest} {marker}./payload.bin\n"), None).expect("parses");
            let rows = check(&f, &d).expect("check");
            assert_eq!(rows[0].status, RowStatus::Ok, "marker {marker:?}: {rows:?}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The known-answer digests, so a wiring mistake between the four
    /// implementations is caught by value and not only by round trip.
    #[test]
    fn the_four_digests_are_the_known_answers_for_abc() {
        let d = std::env::temp_dir().join(format!(
            "parfast-session-ck-kat-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("temp dir");
        let p = d.join("abc");
        std::fs::write(&p, b"abc").expect("abc");
        assert_eq!(digest_of(&p, ChecksumFormat::Sfv).expect("crc"), "352441c2");
        assert_eq!(
            digest_of(&p, ChecksumFormat::Md5).expect("md5"),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            digest_of(&p, ChecksumFormat::Sha1).expect("sha1"),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            digest_of(&p, ChecksumFormat::Sha256).expect("sha256"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A byte-order mark is not part of the first name, in UTF-8 or in
    /// either UTF-16 order; and a file in some other encoding is refused
    /// by name rather than read into false Missing rows.
    #[test]
    fn a_bom_or_utf16_file_reads_as_its_text() {
        let text = "d41d8cd98f00b204e9800998ecf8427e *empty.bin\n";
        let want = parse(text, None).expect("plain");
        let mut bom = b"\xEF\xBB\xBF".to_vec();
        bom.extend_from_slice(text.as_bytes());
        let mut le = vec![0xFF, 0xFE];
        let mut be = vec![0xFE, 0xFF];
        for u in text.encode_utf16() {
            le.extend_from_slice(&u.to_le_bytes());
            be.extend_from_slice(&u.to_be_bytes());
        }
        for (what, bytes) in [("utf-8 bom", bom), ("utf-16le", le), ("utf-16be", be)] {
            let decoded = decode_text(&bytes).unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!(parse(&decoded, None).expect(what), want, "{what}");
        }
        // And a BOM that reached `parse` as text is taken off there too.
        assert_eq!(
            parse(&format!("\u{feff}{text}"), None).expect("bom text"),
            want
        );
        let latin1 = b"d41d8cd98f00b204e9800998ecf8427e *caf\xe9.bin\n";
        assert_eq!(decode_text(latin1).expect_err("not utf-8").code, "not_utf8");
        // UTF-16 with no byte-order mark is named for what it is, not
        // failed later as a bad line.
        let bare: Vec<u8> = text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert_eq!(
            decode_text(&bare).expect_err("bare utf-16").code,
            "not_utf8"
        );
    }

    /// An SFV whose names are 32 hex digits - an obfuscated post's
    /// ordinary shape - is an SFV, not an MD5 file of 8-hex names.
    #[test]
    fn an_sfv_with_hex_names_is_read_as_an_sfv() {
        let sfv = "; made by a poster\n\
                   0123456789abcdef0123456789abcdef deadbeef\n\
                   fedcba9876543210fedcba9876543210 0badf00d\n";
        // Every line reads both ways, so the `.sfv` extension decides.
        // (With no hint at all such a file is undecidable and keeps the
        // digest-first reading it always had.)
        let f = parse(sfv, Some(ChecksumFormat::Sfv)).expect("parses");
        assert_eq!(f.format, ChecksumFormat::Sfv);
        assert_eq!(f.entries[0].name, "0123456789abcdef0123456789abcdef");
        assert_eq!(f.entries[0].digest, "deadbeef");
        // One unambiguous SFV line settles the rest without a hint.
        let mixed = "0123456789abcdef0123456789abcdef deadbeef\nplain name.bin 0badf00d\n";
        assert_eq!(
            parse(mixed, None).expect("parses").format,
            ChecksumFormat::Sfv
        );
        // ...and a genuine MD5 file of 8-hex names stays MD5 under its hint.
        let md5 = "0123456789abcdef0123456789abcdef deadbeef\n";
        assert_eq!(
            parse(md5, Some(ChecksumFormat::Md5)).expect("md5").format,
            ChecksumFormat::Md5
        );
    }

    /// Review item 8b (M52): `RowCap` never HOLDS more than twice the cap
    /// however many rows it is fed, and answers what `cap_rows` over the
    /// whole list would: every bad row kept, OK rows filling the rest, file
    /// order. 300,000 rows with bad ones at the start, the middle and the
    /// end.
    #[test]
    fn the_row_cap_holds_a_bounded_number_of_rows() {
        let row = |i: usize| Row {
            name: format!("f{i}"),
            expected: String::new(),
            actual: String::new(),
            status: if matches!(i, 0 | 150_000 | 299_999) {
                RowStatus::Mismatch
            } else {
                RowStatus::Ok
            },
        };
        let mut cap = RowCap::default();
        for i in 0..300_000 {
            cap.push(row(i));
            assert!(cap.ok.len() + cap.bad.len() <= 2 * ENTRY_ROWS_CAP);
        }
        let (kept, omitted) = cap.finish();
        assert_eq!(kept.len(), ENTRY_ROWS_CAP);
        assert_eq!(omitted, 300_000 - ENTRY_ROWS_CAP);
        let bad: Vec<&str> = kept
            .iter()
            .filter(|r| r.status != RowStatus::Ok)
            .map(|r| r.name.as_str())
            .collect();
        assert_eq!(bad, ["f0", "f150000", "f299999"]);
        assert_eq!(kept[1].name, "f1", "file order");
    }
}
