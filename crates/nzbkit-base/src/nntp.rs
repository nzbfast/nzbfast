//! Async NNTP client (RFC 3977) over TLS (rustls) or plain TCP.
//!
//! Design note: `send_*` and `read_*` are deliberately split so callers can
//! pipeline - write several `BODY` commands, then consume the responses in
//! order. NNTP responses arrive strictly in command order, which is what
//! makes pipelining safe. AUTHINFO is never pipelined (done once at connect).

// Documented in full as part of TODO 84's missing_docs ratchet. The lint
// is on here so the count cannot climb back: a new public item in this
// module (or in `resolve`, which inherits this) needs a doc comment.
#![warn(missing_docs)]

use std::sync::Arc;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::config::{AddressFamily, ServerConfig};
use tracing::warn;

pub mod resolve;
// The `bind_ip` kill switch and the HTTP CONNECT tunnel (TODO 358
// item 14); its own header carries the design.
pub mod route;
pub use resolve::{Resolve, ResolveFuture, SystemResolver, install_resolver, resolver_installed};

/// Everything that can go wrong on an NNTP conversation.
///
/// The variants split into two classes, and the distinction decides
/// whether the socket can be reused. [`Io`], [`Closed`], [`Timeout`],
/// [`Unexpected`] and [`IdMismatch`] are SESSION-level: the connection's
/// remaining responses can no longer be attributed, so the caller must
/// drop it rather than issue another command. [`AuthFailed`] and
/// [`TlsName`] happen before the session is usable at all, and
/// [`TooLarge`] is a refusal the reader makes deliberately.
///
/// [`Io`]: NntpError::Io
/// [`Closed`]: NntpError::Closed
/// [`Timeout`]: NntpError::Timeout
/// [`Unexpected`]: NntpError::Unexpected
/// [`IdMismatch`]: NntpError::IdMismatch
/// [`AuthFailed`]: NntpError::AuthFailed
/// [`TlsName`]: NntpError::TlsName
/// [`TooLarge`]: NntpError::TooLarge
#[derive(Debug, thiserror::Error)]
pub enum NntpError {
    /// The underlying socket failed: a read, a write, or the TLS layer.
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    /// The configured hostname is not a valid TLS server name, so the
    /// handshake was never attempted. A configuration fault, not a
    /// network one.
    #[error("invalid TLS server name")]
    TlsName,
    /// The peer closed the connection while a response was still owed.
    #[error("connection closed by server")]
    Closed,
    /// The server refused to authenticate us. `kind` says whether that is
    /// worth retrying: see [`AuthRefusal`].
    #[error("authentication failed: {line}")]
    AuthFailed {
        /// Whether retrying can ever help, which the reply code alone
        /// cannot say. See [`AuthRefusal`].
        kind: AuthRefusal,
        /// The server's verbatim refusal line, kept because the
        /// free-form text is what `kind` was classified from and is the
        /// only thing worth showing an operator.
        line: String,
    },
    /// The server answered a command with a status this client does not
    /// accept for it. A session-level failure: with responses attributed
    /// positionally, an unexpected one means the rest cannot be trusted.
    #[error("unexpected response to {cmd}: {line}")]
    Unexpected {
        /// The command that was sent, for the operator log. Carries the
        /// argument too where the argument is what makes the failure
        /// legible (`GROUP alt.binaries.x`).
        cmd: String,
        /// The server's verbatim status line.
        line: String,
    },
    /// The response echoed a message-id, and it is not the one the
    /// caller asked for. On a pipelined connection responses are
    /// attributed POSITIONALLY, so one dropped or reordered response
    /// desyncs the whole conversation and silently files every later
    /// body under the wrong article - this is the only check that can
    /// see it. A session-level failure, same as [`Unexpected`]: the
    /// socket's remaining responses cannot be trusted.
    ///
    /// [`Unexpected`]: NntpError::Unexpected
    #[error("response echoed a different message-id (asked for {expected}): {line}")]
    IdMismatch {
        /// The message-id the caller asked for, which is what the
        /// echoed one should have matched.
        expected: String,
        /// The server's verbatim status line, carrying the id it
        /// actually echoed.
        line: String,
    },
    /// A multiline response ran past the reader's byte cap and was cut
    /// off. The cap exists so a buggy or hostile peer cannot grow the
    /// read buffer without bound; the value carried is the cap, not the
    /// size the response reached.
    #[error("multiline response exceeded {0} bytes")]
    TooLarge(usize),
    /// No response arrived within the command timeout. Session-level:
    /// the answer may still be in flight, so the socket cannot be
    /// reused without desyncing it.
    #[error("timed out waiting for a server response")]
    Timeout,
}

/// Why a server refused to authenticate, which decides whether trying
/// again can ever help.
///
/// The reply CODE alone cannot tell these apart. RFC 4643 assigns 481 to
/// "authentication failed/rejected", but real providers overload it:
/// Giganews answers `481 max simultaneous IP addresses reached` for a
/// perfectly valid account that is simply at its cap, and the same 481
/// for a wrong password. So the free-form TEXT is the only signal, and
/// the classification is deliberately conservative - anything not
/// recognisably about capacity is treated as [`Permanent`], because
/// retrying a bad credential forever is the worse failure.
///
/// [`Permanent`]: AuthRefusal::Permanent
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthRefusal {
    /// Bad credentials, a disabled account, a blocked host. Retrying
    /// cannot fix it and hammering makes things worse, so the caller
    /// should stop using this server and say so loudly.
    Permanent,
    /// The account is fine but the server will not give us ANOTHER
    /// session right now: a simultaneous-connection or simultaneous-IP
    /// cap. Retrying at the same connection count re-provokes it; the
    /// useful response is to back off and ask for FEWER connections.
    Capacity,
}

/// An article command refused because of the SESSION's state rather
/// than the article's: the server never looked the article up, so the
/// refusal says nothing about whether it holds it, and the remedy is
/// one non-pipelined command on the same socket and then asking again.
/// TODO 358 items 2 and 12.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRefusal {
    /// `480 authentication required`: the login this socket made at
    /// connect has lapsed (RFC 4643 lets a server demand it again at
    /// any point). Answered with [`Connection::authenticate`].
    AuthRequired,
    /// `412 no newsgroup selected`: a server that will not serve
    /// `BODY <message-id>` until some `GROUP` is selected. RFC 3977
    /// does not require one for the message-id form, but a minority of
    /// frontends enforce it. Answered with [`Connection::group`].
    NoGroup,
}

impl NntpError {
    /// Whether this error is a [`SessionRefusal`] to an article command
    /// (`BODY`, `ARTICLE`, `STAT`). Only the [`NntpError::Unexpected`]
    /// shape the article readers raise for a status they do not accept
    /// can be one, and the command name is checked so a 480 to anything
    /// else (a GROUP, a DATE fence) is never mistaken for it.
    pub fn session_refusal(&self) -> Option<SessionRefusal> {
        let NntpError::Unexpected { cmd, line } = self else {
            return None;
        };
        if !matches!(cmd.as_str(), "BODY" | "ARTICLE" | "STAT") {
            return None;
        }
        match status_code_of(line) {
            480 => Some(SessionRefusal::AuthRequired),
            412 => Some(SessionRefusal::NoGroup),
            _ => None,
        }
    }
}

/// WHICH capacity limit a [`AuthRefusal::Capacity`] refusal names.
///
/// The control-flow answer is deliberately the same for both - back off,
/// ask for fewer - which is why they share one `AuthRefusal` arm. But
/// they are not the same FACT, and telemetry that conflates them lies:
/// the sessions held at a simultaneous-IP refusal are an incidental
/// count, not the account's connection ceiling, and "lower your
/// connection count" is not the remedy. Reducing local sockets need not
/// help at all when the problem is that the account is reachable from
/// more than one public address (review sweep 5, M9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapacityLimit {
    /// "too many connections", "connections per user" - the sessions we
    /// hold ARE the ceiling, and asking for fewer is the fix.
    Connections,
    /// "max simultaneous IP addresses reached" - about WHERE the account
    /// is being used from. Says nothing about how many sockets it grants.
    SourceIps,
}

/// Which limit a capacity refusal is about. Only meaningful for a line
/// already classified [`AuthRefusal::Capacity`].
pub fn capacity_limit(line: &str) -> CapacityLimit {
    let l = line.to_ascii_lowercase();
    match l.contains("ip address") || l.contains("simultaneous ip") || l.contains("addresses") {
        true => CapacityLimit::SourceIps,
        false => CapacityLimit::Connections,
    }
}

/// Classify an AUTHINFO refusal from the server's own reply line.
///
/// Matched on the text because the codes are not diagnostic (see
/// [`AuthRefusal`]). Substrings are drawn from what real providers
/// actually send: Giganews `481 max simultaneous IP addresses reached`,
/// `502 too many connections`, Astraweb `481 Connection limit reached`,
/// and the RFC's own 482 "too many" family.
pub fn classify_auth_refusal(line: &str) -> AuthRefusal {
    let l = line.to_ascii_lowercase();
    const CAPACITY: &[&str] = &[
        "max simultaneous",
        "simultaneous ip",
        "too many connection",
        "too many session",
        "connection limit",
        "session limit",
        "concurrent connection",
        "maximum connections",
        "max connections",
        // Giganews says "exceeded maximum number of connections per
        // user", and the two words "number of" walked straight past
        // both "maximum connections" and "max connections" above. A
        // capacity refusal was therefore classified Permanent, so the
        // pool wrote a working provider off mid-download ("not
        // retrying") and the account holder was sent to check a
        // password that was never wrong - the one outcome this
        // classification exists to prevent. Matching the quantity
        // phrasing rather than the exact noun pair keeps that from
        // turning on a provider's choice of words. Measured against
        // the live account 18 Aug 2026.
        "number of connections",
        "connections per user",
        "sessions per user",
        "connection count",
        "no more connections",
        "try again later",
    ];
    match CAPACITY.iter().any(|p| l.contains(p)) {
        true => AuthRefusal::Capacity,
        false => AuthRefusal::Permanent,
    }
}

/// Absolute ceiling on a single dot-terminated multiline response (article
/// body, OVER block, HEAD/CAPABILITIES). No legitimate response comes close
/// - real yEnc articles are well under a megabyte and even wide OVER ranges
/// are tens of MB - so this only ever trips on a buggy/hostile/MITM'd peer
/// that streams a body with no terminating `.` line. Without it a single
/// connection appends at link rate for the whole read_timeout window (multi-
/// GB at gigabit) before the timeout fires, and the bloated buffer is then
/// retained by the BufPool for the rest of the run.
pub const MAX_MULTILINE_BYTES: usize = 256 * 1024 * 1024;

/// Cap on a single status line. NNTP status lines are short (a code plus a
/// short message); 64 KiB is orders of magnitude over any real one and
/// exists only to bound a peer that never sends the terminating newline.
pub const MAX_STATUS_BYTES: usize = 64 * 1024;

/// Inline capacity for a status line's text.
///
/// A status line is a code, an optional article number, usually the
/// echoed message-id, and a few words of prose: "222 0 <id> body
/// follows" with a 60-character powerpost-style id is 79 bytes, and
/// the refusals are shorter still. Anything past this - a chatty
/// greeting, a verbose 441 - spills to a `String`, which costs exactly
/// what the old unconditional `to_string()` cost and only on lines
/// that are not the per-article path.
///
/// `Status` is `STATUS_INLINE + 16` bytes (104 here), so this trades a
/// wider move through the read path for a `malloc`/`free` pair per
/// article on every reactor thread. The pair is the more expensive
/// half, and it is the half that contends across threads.
const STATUS_INLINE: usize = 88;

/// Where a [`Status`]'s text lives. Always valid UTF-8: every
/// constructor goes through a `&str`, and the one wire path that can
/// see invalid bytes repairs them once, on the spot.
#[derive(Clone)]
enum StatusLine {
    Inline { len: u8, buf: [u8; STATUS_INLINE] },
    Heap(String),
}

/// A parsed status line, e.g. `222 0 <id> body follows`.
///
/// The text is held inline when it fits, so reading a status line
/// allocates nothing on the reactor threads - the per-article readers
/// only ever look at the BYTES ([`echoed_message_id`],
/// [`takedown_flavoured`]), and the owned `String` the error variants
/// carry is built by [`Status::into_line`] on a path that is already
/// returning an error.
#[derive(Clone)]
pub struct Status {
    /// The three-digit NNTP reply code. Public because callers outside
    /// this crate branch on it directly; the text beside it stays
    /// crate-private so the inline representation can change.
    pub code: u16,
    line: StatusLine,
}

impl Status {
    /// The three-digit NNTP status code. Public because callers outside
    /// this crate (the probe's posting-capability check) branch on it;
    /// the field itself stays crate-private.
    pub fn code(&self) -> u16 {
        self.code
    }
}

impl std::fmt::Debug for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Status")
            .field("code", &self.code)
            .field("line", &self.line())
            .finish()
    }
}

impl Status {
    /// A status from an already-parsed code and text. The wire path
    /// uses `Status::from_wire`; this is for callers that synthesize
    /// one rather than reading it off a socket.
    pub fn new(code: u16, line: &str) -> Status {
        let line = if line.len() <= STATUS_INLINE {
            let mut buf = [0u8; STATUS_INLINE];
            buf[..line.len()].copy_from_slice(line.as_bytes());
            StatusLine::Inline {
                len: line.len() as u8,
                buf,
            }
        } else {
            StatusLine::Heap(line.to_string())
        };
        Status { code, line }
    }

    /// Parse one raw status line off the wire. Trailing CRLF (and any
    /// other trailing ASCII whitespace) is dropped, and the code is the
    /// leading three digits or 0.
    ///
    /// Both arms trim the same way, on the raw bytes, before anything
    /// else looks at them. That is ASCII whitespace only, where the old
    /// `from_utf8_lossy(..).trim_end()` trimmed UNICODE whitespace: a
    /// status line ending in U+00A0 would now keep it. NNTP status
    /// lines are ASCII by the grammar and no provider has ever sent
    /// otherwise, and one rule across both arms is worth more here than
    /// matching a case that cannot arise.
    fn from_wire(raw: &[u8]) -> Status {
        let end = raw
            .iter()
            .rposition(|b| !b.is_ascii_whitespace())
            .map_or(0, |i| i + 1);
        let trimmed = &raw[..end];
        match std::str::from_utf8(trimmed) {
            Ok(text) => Status::new(status_code_of(text), text),
            // Not UTF-8. Repair it once, here, so everything downstream
            // can assume the stored bytes are text - one allocation, on
            // a line no real server sends. The repair EXPANDS (every
            // bad byte becomes a 3-byte U+FFFD), which is why the
            // length that picks inline-or-heap is measured on the
            // repaired string inside `new`, never on the wire bytes.
            Err(_) => {
                let text = String::from_utf8_lossy(trimmed).into_owned();
                Status::new(status_code_of(&text), &text)
            }
        }
    }

    /// The status line's text.
    pub fn line(&self) -> &str {
        match &self.line {
            StatusLine::Inline { len, buf } => match std::str::from_utf8(&buf[..*len as usize]) {
                Ok(text) => text,
                // Unreachable: every constructor writes a `&str` in.
                // A future one that does not is a bug worth failing a
                // test over, but not worth panicking a live download
                // over, so it is loud in debug and empty in release.
                Err(_) => {
                    debug_assert!(false, "a Status line must be built from a &str");
                    ""
                }
            },
            StatusLine::Heap(s) => s,
        }
    }

    /// The status line's raw bytes - what the per-article readers use,
    /// so the hot path never re-validates UTF-8.
    pub fn line_bytes(&self) -> &[u8] {
        match &self.line {
            StatusLine::Inline { len, buf } => &buf[..*len as usize],
            StatusLine::Heap(s) => s.as_bytes(),
        }
    }

    /// The status line as an owned `String`. Allocates for an inline
    /// line, which is why the callers are error paths.
    pub fn into_line(self) -> String {
        match self.line {
            StatusLine::Inline { len, buf } => {
                String::from_utf8_lossy(&buf[..len as usize]).into_owned()
            }
            StatusLine::Heap(s) => s,
        }
    }
}

/// The leading three digits of a status line, or 0 when they are not a
/// number (a truncated or non-conforming response).
fn status_code_of(text: &str) -> u16 {
    text.get(..3).and_then(|c| c.parse().ok()).unwrap_or(0)
}

/// The message-id a status line echoes, when a plausible one is
/// present. RFC 3977 responses to BODY/ARTICLE/STAT echo the id
/// (`"222 0 <id> body follows"`, `"220 0 <id> article follows"`, and some
/// servers echo it on 430/423 refusals too) - but plenty of real
/// providers echo a bare `0` or omit the field entirely, so absence
/// means "no evidence", never "mismatch". Plausible = an
/// angle-bracketed token; anything else on the line is ignored.
///
/// Bytes rather than `&str`: this runs on every article the reactor
/// threads read, and the caller already holds the line as bytes.
pub fn echoed_message_id(line: &[u8]) -> Option<&[u8]> {
    line.split(u8::is_ascii_whitespace)
        .find(|t| t.len() > 2 && t.first() == Some(&b'<') && t.last() == Some(&b'>'))
}

/// Enforce the echoed message-id against the id the caller asked for,
/// when the caller supplied one AND the line carries a plausible id
/// (see [`echoed_message_id`]). Case-insensitive: message-ids are
/// compared byte-wise everywhere else, but a server canonicalizing
/// case must not read as a desync. Applies to any status shape that
/// echoes an id - 222 (BODY), 220 (ARTICLE), and refusals (430/423,
/// Giganews's 451) alike.
fn check_echoed_id(st: &Status, expected: Option<&str>) -> Result<(), NntpError> {
    if let Some(exp) = expected
        && let Some(got) = echoed_message_id(st.line_bytes())
        && !got.eq_ignore_ascii_case(exp.as_bytes())
    {
        return Err(NntpError::IdMismatch {
            expected: exp.to_string(),
            line: st.line().to_string(),
        });
    }
    Ok(())
}

/// Does this refusal say the article was REMOVED, rather than merely
/// never seen? Giganews documents the split outright and is the one
/// backbone known to make it on the wire: 430 = "article not found,
/// reason unknown", 451 = removed for a DMCA request (Supernews shares
/// that spool). Omicron's own support pages lump takedowns under a
/// generic 423/430, and the Dutch NTD providers document nothing at
/// protocol level - so on most backbones this can never fire, and a
/// FALSE here is no evidence either way. The token scan on refusal
/// text is cheap insurance for providers that name the reason
/// ("removed due to DMCA" was Astraweb's shape); no current client
/// reads it, so expect the 451 arm to do the real work.
///
/// A takedown-flavoured refusal is a HINT and never a gate: it is still
/// exactly one refusal for the unanimity contract and every routing
/// decision. What it feeds is diagnosis (the failure summary can say
/// "removed for a takedown request" instead of the propagation-shaped
/// missing wording) and the availability oracle, where "the server said
/// removed" is stronger gone-evidence than a bare not-found.
///
/// Only refusal codes are ever classified: a 2xx cannot be a takedown
/// whatever its text says. Substring match on ASCII-lowercased text -
/// the vocabulary on the wire is tiny and a false positive only colors
/// a message about an article that is genuinely refused anyway.
pub fn takedown_flavoured(code: u16, line: &[u8]) -> bool {
    if code == 451 {
        return true;
    }
    if !matches!(code, 423 | 430) {
        return false;
    }
    // Bytes, like `echoed_message_id`: the caller runs this per article
    // off the raw status line. The lowercasing copy is real but it is
    // reached only by a refusal, never by a 222.
    let l = line.to_ascii_lowercase();
    [b"dmca".as_slice(), b"remov", b"takedown", b"taken down"]
        .iter()
        .any(|t| memchr::memmem::find(&l, t).is_some())
}

/// What a STAT status line means: `Ok(true)` the article exists (223),
/// `Ok(false)` it does not (423/430, plus Giganews's nonstandard
/// `"451 0 <msgid>"` for removed/DMCA'd articles - treating that as a
/// protocol error threw away whole sample batches, so Giganews
/// takedowns were never counted as misses).
///
/// One function, three readers: [`Connection::read_stat`] for the
/// serial callers that own the whole conversation,
/// [`Connection::read_stat_checked`] for the pipelined sweeps that own
/// their own socket, and [`Connection::read_stat_noting`] for the
/// pool's. They differ in what they do around the status line -
/// timeouts, positional attribution, TTFB - and must never differ in
/// what a refusal IS, because the pool now charges a STAT's refusal to
/// the same unanimity that a BODY's answers to (TODO 96.4).
fn stat_verdict(st: Status) -> Result<bool, NntpError> {
    match st.code {
        223 => Ok(true),
        423 | 430 | 451 => Ok(false),
        _ => Err(NntpError::Unexpected {
            cmd: "STAT".into(),
            line: st.into_line(),
        }),
    }
}

/// A server's answer to `GROUP`: how many articles it holds for that
/// group and the article-number range they sit in.
///
/// `count` is the server's own estimate and is NOT `high - low + 1`:
/// numbers are retired as articles expire, so the range is almost
/// always sparse. Use `low` and `high` to drive a scan and `count`
/// only as a rough size.
pub struct GroupInfo {
    /// The server's estimate of how many articles the group holds.
    pub count: u64,
    /// Lowest article number the server still has.
    pub low: u64,
    /// Highest article number the server still has.
    pub high: u64,
}

/// One row of an OVER/XOVER response.
#[derive(Debug, Clone)]
pub struct OverEntry {
    /// Article number within the group this row was fetched from.
    /// Group-local and not stable across servers.
    pub number: u64,
    /// The Subject header, decoded by [`decode_header_line`], so the
    /// latin-1 bytes a Spotnet signature covers survive intact.
    pub subject: String,
    /// The From header, decoded the same way as `subject`.
    pub from: String,
    /// The Message-ID, angle brackets included, trimmed of surrounding
    /// whitespace. This is the identity that survives across servers.
    pub message_id: String,
    /// The server's declared article size in bytes. ON-WIRE bytes, so
    /// yEnc overhead is included and this over-reads the decoded
    /// payload by a few percent.
    pub bytes: u64,
    /// Unix time from the Date field (0 = unparseable).
    pub date: i64,
}

/// Decode one raw header line. Usenet headers are supposed to be ASCII
/// (RFC 2047 for anything else), but a real share of them are raw
/// ISO-8859-1: measured over 40,000 `free.pt` OVER lines, 1.0% are
/// non-ASCII and 99.5% of those are latin-1, not UTF-8.
///
/// `from_utf8_lossy` turns every one of those bytes into U+FFFD, which
/// both mangles the indexed title and destroys the exact bytes a Spotnet
/// signature covers (see `crate::spot`). A latin-1 fallback is lossless
/// and reversible - collapsing each char back to one byte recovers the
/// wire bytes exactly.
pub fn decode_header_line(line: &[u8]) -> std::borrow::Cow<'_, str> {
    match std::str::from_utf8(line) {
        Ok(s) => std::borrow::Cow::Borrowed(s),
        Err(_) => std::borrow::Cow::Owned(line.iter().map(|&b| b as char).collect()),
    }
}

/// Is this OVER row's Message-ID one we could ever spell on the wire?
///
/// An OVER id reaches the wire as `BODY {id}` with NO second parse in
/// between (index probe -> `probe_fetch` -> [`Connection::body`], and
/// the Spotnet head/body path), so this is the parse boundary that has
/// to apply the same gate `nzb::is_wire_safe` applies to an NZB-sourced
/// id. `str::trim` strips surrounding Unicode whitespace only: an
/// interior space, NUL or bare CR survives it, and there is no length
/// bound at all. Such an id is stored in the index as a real article
/// and can never be fetched.
///
/// The OVER spelling carries the angle brackets and the NZB spelling
/// does not, so the brackets come off before the check - `is_wire_safe`
/// refuses '<' and '>' by design. Some servers send the id bare, and that
/// is kept (`over_tests` pins it), but only when it has the '@' every
/// Message-ID has (RFC 5536 3.1.3): a bare `12345` reaches the wire as
/// `BODY 12345`, which RFC 3977 reads as an ARTICLE NUMBER in the
/// selected group, so it would fetch some other post and file its bytes
/// under this row. `MAX_WIRE_TOKEN` is RFC 3977 3.1's 512-octet
/// command-line cap, the same figure `nzb.rs` uses.
fn over_id_is_fetchable(id: &str) -> bool {
    if id.is_empty() || id.len() > crate::nzb::limits::MAX_WIRE_TOKEN {
        return false;
    }
    let inner = match id.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
        Some(inner) => inner,
        None if id.contains('@') => id,
        None => return false,
    };
    !inner.is_empty() && crate::nzb::is_wire_safe(inner)
}

/// Parse one raw OVER/XOVER response line. `None` for a line with too few
/// fields (including the empty tail a trailing newline leaves behind), and
/// for a row whose Message-ID could never be spelled on the wire (see
/// `over_id_is_fetchable`, which is private, so this is not an intra-doc
/// link: `-D rustdoc::private-intra-doc-links` makes a public item linking
/// a private one fatal) - the OVER equivalent of the NZB parser's
/// `dropped_segments` arm.
pub fn parse_over_line(line: &[u8]) -> Option<OverEntry> {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let text = decode_header_line(line);
    // number \t subject \t from \t date \t message-id \t refs \t bytes \t lines
    let f: Vec<&str> = text.split('\t').collect();
    if f.len() < 7 {
        return None;
    }
    let message_id = f[4].trim();
    if !over_id_is_fetchable(message_id) {
        return None;
    }
    Some(OverEntry {
        number: f[0].trim().parse().unwrap_or(0),
        subject: f[1].to_string(),
        from: f[2].to_string(),
        message_id: message_id.to_string(),
        bytes: f[6].trim().parse().unwrap_or(0),
        date: parse_nntp_date(f[3]).unwrap_or(0),
    })
}

/// One row of a `LIST ACTIVE` response: the group plus the server's
/// current article-number range (high - low ≈ articles on the server).
#[derive(Debug, Clone)]
pub struct ActiveGroup {
    /// The group name, as the server spells it.
    pub name: String,
    /// Highest article number the server currently holds.
    pub high: u64,
    /// Lowest article number the server currently holds.
    pub low: u64,
    /// Posting status flag: 'y' posting allowed, 'n' not, 'm' moderated.
    pub status: char,
}

/// Parse a `LIST ACTIVE` body: one `name high low status` line per group.
/// Malformed lines are skipped - a 100k-group listing from a busy server
/// routinely carries a few junk entries and must not fail the whole fetch.
pub fn parse_list_active(raw: &[u8]) -> Vec<ActiveGroup> {
    let mut out = Vec::new();
    for line in String::from_utf8_lossy(raw).lines() {
        let mut f = line.split_whitespace();
        let (Some(name), Some(high), Some(low)) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        if name.is_empty() || !name.is_ascii() {
            continue;
        }
        let (Ok(high), Ok(low)) = (high.parse::<u64>(), low.parse::<u64>()) else {
            continue;
        };
        // Same ingress guard as GROUP: article numbers never approach
        // 2^62, so an implausible high-water mark is a poisoned line.
        if high >= 1 << 62 {
            continue;
        }
        out.push(ActiveGroup {
            name: name.to_string(),
            high,
            low,
            status: f.next().and_then(|s| s.chars().next()).unwrap_or('y'),
        });
    }
    out
}

/// Parse a `LIST NEWSGROUPS` body: `name<ws>description` per line.
pub fn parse_list_newsgroups(raw: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in String::from_utf8_lossy(raw).lines() {
        let mut parts = line.splitn(2, ['\t', ' ']);
        let Some(name) = parts.next().filter(|n| !n.is_empty() && n.is_ascii()) else {
            continue;
        };
        let desc = parts.next().unwrap_or("").trim();
        // Placeholder descriptions ("?", "No description.") carry nothing.
        if desc.is_empty() || desc == "?" {
            continue;
        }
        out.push((name.to_string(), desc.to_string()));
    }
    out
}

/// RFC 5322 date as seen in overview lines ("Thu, 02 May 2024 12:34:56
/// +0000", optional weekday/seconds, alpha zones, "(CST)" comments,
/// two-digit years) → unix seconds. None if it doesn't look like a date.
pub fn parse_nntp_date(s: &str) -> Option<i64> {
    let s = s.split('(').next().unwrap_or(s);
    let toks: Vec<&str> = s
        .split([' ', ',', '\t'])
        .filter(|t| !t.is_empty())
        .collect();
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let month_of = |t: &str| {
        let l = t.to_ascii_lowercase();
        MONTHS
            .iter()
            .position(|m| l.starts_with(m))
            .map(|i| i as i64 + 1)
    };
    let mi = toks
        .iter()
        .position(|t| t.len() >= 3 && month_of(t).is_some())?;
    let month = month_of(toks[mi])?;
    let day: i64 = toks.get(mi.checked_sub(1)?)?.parse().ok()?;
    if !(1..=31).contains(&day) {
        return None;
    }
    let mut year: i64 = toks.get(mi + 1)?.parse().ok()?;
    if year < 100 {
        year += if year >= 70 { 1900 } else { 2000 };
    }
    let mut hms = toks.get(mi + 2)?.split(':');
    let h: i64 = hms.next()?.parse().ok()?;
    let m: i64 = hms.next()?.parse().ok()?;
    let sec: i64 = hms.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    // Bound before the arithmetic below: year, hour, minute and second come
    // from a POSTER-controlled Date header on every OVER row, and the civil-
    // days maths multiplies them (`era * 146097`, `days * 86400`, `h * 3600`).
    // A year of 300000000000 overflows i64 - a panic in a debug/test build,
    // and in release a wrapped timestamp that is stored as `first_posted` and
    // then drives retention masking and the oracle's age bucket.
    // `newznab::parse_rfc2822` already range-checks for exactly this reason.
    if !(1970..=3000).contains(&year)
        || !(0..=23).contains(&h)
        || !(0..=59).contains(&m)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    let offset = match toks.get(mi + 3).copied().unwrap_or("+0000") {
        // is_ascii guard: len() counts BYTES but z[1..3] slices a &str -
        // a Usenet-controlled zone like "+€x" panicked the OVER consumer.
        z if z.starts_with(['+', '-']) && z.len() == 5 && z.is_ascii() => {
            let hh: i64 = z[1..3].parse().unwrap_or(0);
            let mm: i64 = z[3..5].parse().unwrap_or(0);
            let v = hh * 3600 + mm * 60;
            if z.starts_with('-') { -v } else { v }
        }
        "EST" => -5 * 3600,
        "EDT" => -4 * 3600,
        "CST" => -6 * 3600,
        "CDT" => -5 * 3600,
        "MST" => -7 * 3600,
        "MDT" => -6 * 3600,
        "PST" => -8 * 3600,
        "PDT" => -7 * 3600,
        _ => 0, // GMT / UT / UTC / Z / unknown
    };
    // Days from 1970-01-01 (Howard Hinnant's civil-days algorithm).
    let (yy, mm) = if month <= 2 {
        (year - 1, month)
    } else {
        (year, month)
    };
    let era = if yy >= 0 { yy } else { yy - 399 } / 400;
    let yoe = yy - era * 400;
    let doy = (153 * ((mm + 9) % 12) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + h * 3600 + m * 60 + sec - offset)
}

trait Transport: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Transport for T {}

/// True when a CAPABILITIES response advertises RFC 8054 DEFLATE
/// ("COMPRESS DEFLATE", possibly alongside other algorithms). Labels
/// are case-insensitive per RFC 3977 §9.5.
pub fn caps_support_compress_deflate(caps: &[String]) -> bool {
    caps.iter().any(|line| {
        let mut toks = line.split_whitespace();
        toks.next()
            .is_some_and(|k| k.eq_ignore_ascii_case("COMPRESS"))
            && toks.any(|a| a.eq_ignore_ascii_case("DEFLATE"))
    })
}

/// RFC 8054 framing: after "COMPRESS DEFLATE" → 206, BOTH directions of
/// the connection become raw DEFLATE streams (no zlib header, no
/// per-response framing). Reads decompress on the way in; writes buffer
/// compressed bytes locally and `poll_flush` emits a Z_SYNC_FLUSH so
/// the server sees a complete, decodable command per flush - without
/// the sync marker the encoder could sit on the tail of a command
/// indefinitely and the exchange would deadlock.
struct DeflateTransport<T> {
    inner: T,
    dec: flate2::Decompress,
    enc: flate2::Compress,
    /// Compressed wire bytes not yet fed to the decompressor.
    cbuf: Vec<u8>,
    cpos: usize,
    /// Decompressed bytes not yet handed to the caller.
    dbuf: Vec<u8>,
    dpos: usize,
    /// Compressed output not yet written to the wire. Bounded in
    /// practice: only commands ride the write path (tiny), and every
    /// `Connection::send` flushes.
    wbuf: Vec<u8>,
    wpos: usize,
    /// The peer ended its deflate stream (Z_FINISH) - serve what is
    /// decoded, then EOF.
    reof: bool,
    /// Sync-flush already emitted for the buffered writes - keeps a
    /// re-polled `poll_flush` (inner returned Pending) from appending
    /// one sync marker per wakeup.
    flushed: bool,
}

impl<T> DeflateTransport<T> {
    /// `leftover` = bytes a buffered reader slurped past the 206 status
    /// line - under RFC 8054 those are already deflate-stream bytes.
    fn new(inner: T, leftover: Vec<u8>) -> Self {
        DeflateTransport {
            inner,
            dec: flate2::Decompress::new(false),
            enc: flate2::Compress::new(flate2::Compression::default(), false),
            cbuf: leftover,
            cpos: 0,
            dbuf: Vec::new(),
            dpos: 0,
            wbuf: Vec::new(),
            wpos: 0,
            reof: false,
            flushed: true,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for DeflateTransport<T> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        let me = self.get_mut();
        loop {
            // Serve already-decompressed bytes first.
            if me.dpos < me.dbuf.len() {
                let n = buf.remaining().min(me.dbuf.len() - me.dpos);
                buf.put_slice(&me.dbuf[me.dpos..me.dpos + n]);
                me.dpos += n;
                if me.dpos == me.dbuf.len() {
                    me.dbuf.clear();
                    me.dpos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if me.reof {
                return Poll::Ready(Ok(())); // nothing filled = EOF
            }
            // Refill compressed input from the wire when exhausted.
            if me.cpos == me.cbuf.len() {
                me.cbuf.clear();
                me.cpos = 0;
                let mut tmp = [0u8; 16 * 1024];
                let mut rb = tokio::io::ReadBuf::new(&mut tmp);
                match std::pin::Pin::new(&mut me.inner).poll_read(cx, &mut rb) {
                    Poll::Ready(Ok(())) => {
                        if rb.filled().is_empty() {
                            return Poll::Ready(Ok(())); // wire EOF
                        }
                        me.cbuf.extend_from_slice(rb.filled());
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            // Decompress what we have. Consuming input without producing
            // output is legal mid-block - the outer loop reads more wire.
            while me.cpos < me.cbuf.len() && !me.reof {
                me.dbuf.reserve(16 * 1024);
                let before_in = me.dec.total_in();
                let status = match me.dec.decompress_vec(
                    &me.cbuf[me.cpos..],
                    &mut me.dbuf,
                    flate2::FlushDecompress::None,
                ) {
                    Ok(s) => s,
                    // Corrupt stream: fail the connection cleanly - the
                    // caller reconnects uncompressed rather than parse
                    // garbage overview lines.
                    Err(e) => {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            e,
                        )));
                    }
                };
                me.cpos += (me.dec.total_in() - before_in) as usize;
                match status {
                    flate2::Status::StreamEnd => me.reof = true,
                    // No forward progress possible (output space was just
                    // reserved, so it needs more input) - read the wire.
                    flate2::Status::BufError => break,
                    flate2::Status::Ok => {}
                }
                // Inflate only what this read can take (NP-18). The
                // compressed side holds up to a whole `WireBuf` leftover
                // (256 KiB) after `enable_deflate`, and inflating all of
                // it before yielding let a maximal-ratio stream allocate
                // hundreds of MiB here, synchronously, before any
                // multiline cap downstream saw a byte. Undone input stays
                // in `cbuf` for the next read.
                if me.dbuf.len() - me.dpos >= buf.remaining().max(16 * 1024) {
                    break;
                }
            }
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for DeflateTransport<T> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::task::Poll;
        let me = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        me.flushed = false;
        loop {
            // compress_vec only fills spare capacity - reserve, and grow
            // on the (rare) round where deflate wanted more room.
            me.wbuf.reserve((buf.len() / 2 + 256).max(1024));
            let before = me.enc.total_in();
            if let Err(e) = me
                .enc
                .compress_vec(buf, &mut me.wbuf, flate2::FlushCompress::None)
            {
                return Poll::Ready(Err(std::io::Error::other(e)));
            }
            let used = (me.enc.total_in() - before) as usize;
            if used > 0 {
                return Poll::Ready(Ok(used));
            }
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        let me = self.get_mut();
        if !me.flushed {
            // Z_SYNC_FLUSH: push everything buffered in the encoder plus
            // the 00 00 FF FF marker so the peer can decode NOW.
            loop {
                me.wbuf.reserve(4 * 1024);
                let cap = me.wbuf.capacity();
                if let Err(e) = me
                    .enc
                    .compress_vec(&[], &mut me.wbuf, flate2::FlushCompress::Sync)
                {
                    return Poll::Ready(Err(std::io::Error::other(e)));
                }
                // Spare room left over means the encoder is drained.
                if me.wbuf.len() < cap {
                    break;
                }
            }
            me.flushed = true;
        }
        while me.wpos < me.wbuf.len() {
            match std::pin::Pin::new(&mut me.inner).poll_write(cx, &me.wbuf[me.wpos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(n)) => me.wpos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        me.wbuf.clear();
        me.wpos = 0;
        std::pin::Pin::new(&mut me.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => {}
            other => return other,
        }
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// The socket, buffered exactly once.
///
/// TLS deliberately gets NO `BufReader` on its PLAINTEXT side. rustls
/// already holds decrypted plaintext and `tokio_rustls::TlsStream` hands
/// it out as a borrowed chunk through `AsyncBufRead`, so a `BufReader`
/// on top re-copies every byte for nothing. It cannot even amortise
/// syscalls: rustls stops reading the socket the moment one record's
/// plaintext is available (`wants_read()` is false while
/// `received_plaintext` is non-empty, and its limit is 16 KB), so a
/// 256 KB `BufReader` over TLS still delivers ~16 KB per call - it was
/// pure copy cost. Plain TCP and the DEFLATE-wrapped stream buffer
/// nothing themselves, so those keep ours.
///
/// The CIPHERTEXT side is the opposite case and does get one - see
/// [`TLS_WIRE_READ_BUF`]. That same `wants_read()` rule means rustls
/// reads the socket one record at a time (measured 16,133 bytes per
/// `read()` on the loopback rig, TODO 70C), and a `BufReader` UNDER the
/// `TlsStream` turns those into one read per buffer-full without
/// touching the plaintext path.
///
/// The plain side's buffer is our own [`wirebuf::WireBuf`], not
/// tokio's: same shape, plus `unread`, which is what lets a body read
/// go straight into the caller's `Vec` and hand back only the overrun
/// (2 Sep 2026 audit, one-pass lane finding 5 - see the module and
/// [`MultilineSource`]). Whether that direct read runs is
/// PLATFORM-DEPENDENT: ON at 256 KiB on Linux, where it measured -27%
/// user CPU with system time unmoved, and off on macOS, where the same
/// change measured +8% client CPU with the sys term eating the saved
/// memcpy. `NZBFAST_WIRE_DIRECT` overrides either arm;
/// `wirebuf::direct_read_cap` and `wirebuf::DIRECT_READ_DEFAULT` carry
/// the two measurements. TLS never reads direct: rustls hands plaintext out of
/// its own buffer, `poll_read` and `fill_buf` alike, so a direct read
/// there is the same one copy under another name.
///
/// One stream, not a `tokio::io::split` pair: `send_body` and
/// `read_body_into` are never in flight at the same time (NNTP
/// pipelining batches commands, then reads responses), so the split
/// bought nothing and cost the `AsyncBufRead` impl - `ReadHalf` does not
/// forward it.
enum Wire {
    Tls(Box<tokio_rustls::client::TlsStream<tlswire::TlsSocket>>),
    Buffered(wirebuf::WireBuf<Box<dyn Transport>>),
}

impl Wire {
    fn buffered(t: Box<dyn Transport>) -> Wire {
        Wire::Buffered(wirebuf::WireBuf::with_capacity(256 * 1024, t))
    }

    /// Bytes already sitting in our buffers, removed. Used only when
    /// swapping the transport underneath ourselves (COMPRESS DEFLATE):
    /// whatever was read past the 206 belongs to the new stream. Never
    /// awaits - it drains what is buffered and nothing more.
    fn take_buffered(&mut self) -> Vec<u8> {
        match self {
            Wire::Buffered(br) => {
                let v = br.buffer().to_vec();
                std::pin::Pin::new(br).consume(v.len());
                v
            }
            Wire::Tls(s) => {
                // rustls' plaintext queue is readable synchronously -
                // `Reader` is a plain `io::Read` over already-decrypted
                // bytes and returns WouldBlock when empty, so this
                // touches the socket not at all.
                use std::io::Read as _;
                let (_, conn) = s.get_mut();
                let mut out = Vec::new();
                let mut tmp = [0u8; 8192];
                while let Ok(n) = conn.reader().read(&mut tmp) {
                    if n == 0 {
                        break;
                    }
                    out.extend_from_slice(&tmp[..n]);
                }
                out
            }
        }
    }

    fn into_transport(self) -> Box<dyn Transport> {
        match self {
            Wire::Tls(s) => s,
            Wire::Buffered(br) => br.into_inner(),
        }
    }
}

macro_rules! wire_dispatch {
    ($self:ident, $s:ident => $body:expr) => {
        match $self.get_mut() {
            Wire::Tls($s) => {
                let $s = std::pin::Pin::new(&mut **$s);
                $body
            }
            Wire::Buffered($s) => {
                let $s = std::pin::Pin::new($s);
                $body
            }
        }
    };
}

/// The plain side reads direct when `NZBFAST_WIRE_DIRECT` asks (up to
/// its buffer's size per read, so the overrun always fits back); the
/// TLS side never does - see the note on [`Wire`].
impl MultilineSource for Wire {
    fn direct_cap(&self) -> usize {
        match self {
            Wire::Buffered(b) => wirebuf::direct_read_cap().min(b.capacity()),
            Wire::Tls(_) => 0,
        }
    }
    fn buffered(&self) -> &[u8] {
        match self {
            Wire::Buffered(b) => b.buffer(),
            Wire::Tls(_) => &[],
        }
    }
    fn unread(&mut self, tail: &[u8]) {
        match self {
            Wire::Buffered(b) => b.unread(tail),
            Wire::Tls(_) => unreachable!("TLS never reads direct"),
        }
    }
}

impl AsyncRead for Wire {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        wire_dispatch!(self, s => s.poll_read(cx, buf))
    }
}

impl tokio::io::AsyncBufRead for Wire {
    fn poll_fill_buf(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<&[u8]>> {
        wire_dispatch!(self, s => s.poll_fill_buf(cx))
    }

    fn consume(self: std::pin::Pin<&mut Self>, amt: usize) {
        wire_dispatch!(self, s => s.consume(amt))
    }
}

impl AsyncWrite for Wire {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        wire_dispatch!(self, s => s.poll_write(cx, buf))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        wire_dispatch!(self, s => s.poll_flush(cx))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        wire_dispatch!(self, s => s.poll_shutdown(cx))
    }
}

/// One NNTP session: a socket plus the per-connection state that
/// decides how the next command is issued.
///
/// Commands are split into `send_*` and `read_*` halves so a caller can
/// PIPELINE, writing several `BODY` commands before consuming any
/// response. That is safe only because NNTP answers strictly in command
/// order, which also means responses are attributed POSITIONALLY: one
/// dropped or reordered response desyncs everything after it, so a
/// session-level error must end the connection rather than be retried
/// on it.
///
/// The connection also LATCHES what it learns about the server - whether
/// OVER is understood, whether header compression was negotiated - so a
/// capability a server lacks costs one doomed round-trip per
/// connection rather than one per chunk.
pub struct Connection {
    wire: Wire,
    line: Vec<u8>,
    /// Whether this server understands OVER (RFC 3977) - learned on the
    /// first attempt. Some providers only implement legacy XOVER and
    /// reject OVER with an unknown-command status; without the latch a
    /// header scan pays that doomed round-trip on EVERY chunk.
    over_supported: Option<bool>,
    /// Header compression negotiated via `XFEATURE COMPRESS GZIP`
    /// (Highwinds-style). When on, OVER/XOVER response bodies arrive as
    /// one compressed stream (gzip/zlib/raw-deflate, server's choice)
    /// with the dot terminator either inside the stream or trailing it
    /// in plain text (the "TERMINATOR" capability variant).
    header_gzip: bool,
    /// A multiline body read failed partway (gzip CRC/length mismatch,
    /// oversized body): the response's remaining bytes - possibly a
    /// TERMINATOR-variant's plain-text "." line - are still on the
    /// wire, so every later status read would be attributed to the
    /// WRONG command. Callers that keep a connection across an `over()`
    /// error (the scan bisect, nettools probes) would then silently
    /// file the previous range's rows as the next range's answer. Once
    /// set, `exec` refuses with `Closed` so the caller reconnects.
    ///
    /// Not only a BODY read sets it: `exec` latches it too when a command
    /// it wrote gets no readable status line (a timeout leaves that
    /// answer owed, to arrive as the reply to the next command), and
    /// [`Connection::read_multiline_into`] when a body it reads fails.
    desynced: bool,
    /// Liveness counter for the OVER body read: every chunk taken off
    /// the wire is added to it as it lands (see
    /// [`Connection::note_over_progress`]). `None` for every caller that
    /// does not ask, which is all of them but the header scan.
    over_progress: Option<Arc<std::sync::atomic::AtomicU64>>,
    /// The tokio runtime this session was dialled on, which is the one
    /// whose I/O driver its socket is registered with for life. When that
    /// runtime is dropped, every read and write on the socket fails with
    /// "A Tokio 1.x context was found, but it is being shutdown" from
    /// whichever runtime asks, so a holder that outlives the runtime -
    /// the warm pool, fed by `pool::fetch_all_sharded`'s per-shard
    /// runtimes - has to know where the session came from. `None` only
    /// for a session built outside any runtime (test fixtures).
    runtime: Option<tokio::runtime::Id>,
}

/// Hard bound on the whole connect sequence (DNS + TCP + TLS handshake +
/// greeting + AUTHINFO). None of those steps has its own timeout, so a
/// black-holed provider (SYN swallowed, TLS peer gone mute, greeting never
/// sent) would otherwise park the caller forever - the connect-time twin of
/// the 190 GB QUIT hang. 20 s is an eternity next to a healthy sub-second
/// connect but well under any "the server is down, move on" threshold.
#[doc(hidden)]
pub const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// Hard bound on a single command/response transaction *after* connect.
/// CONNECT_TIMEOUT only covers the connect sequence; every command issued
/// afterwards (the POST/IHAVE acceptance response, CAPABILITIES, COMPRESS,
/// GROUP, ...) reads a status line with no deadline of its own, so a server
/// that greets and authenticates normally and then goes mute on a later
/// response would park the caller forever - the post worker blocks on the
/// final 240, its coordinator blocks on the join, and the scan worker blocks
/// on CAPABILITIES/COMPRESS. A status line is three digits plus a short
/// message; no healthy server takes anywhere near 60 s to emit one, so this
/// only ever trips a stalled or hostile peer. The download pool bounds its
/// bulk body reads separately (`read_timeout`, per fill).
const COMMAND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// How long [`Connection::quit`] stays polite waiting for the goodbye.
/// The QUIT itself is already sent by then - the wait only avoids
/// closing with the server's `205` still in flight (an unread byte at
/// close can turn a graceful FIN into an RST on some stacks). 150 ms
/// covers any realistic goodbye RTT; the fault matrix's mutequit
/// profile showed mid-run courtesy quits to a never-answering peer
/// each eating the old 500 ms bound (+2 s on a 22 s job).
/// `NZBFAST_QUIT_BOUND_MS` overrides for A/B.
fn quit_bound() -> std::time::Duration {
    static MS: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    std::time::Duration::from_millis(*MS.get_or_init(|| {
        std::env::var("NZBFAST_QUIT_BOUND_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|&m| m > 0)
            .unwrap_or(150)
    }))
}

/// Idle (no-progress) bound on a multiline body read. `MAX_MULTILINE_BYTES`
/// only bites when bytes KEEP ARRIVING; a peer that emits "224 overview
/// follows" and then goes silent - a provider process that died without a
/// RST, an LB failover that dropped the flow's state, a NAT/CGNAT idle
/// timer evicting a long OVER range - never trips it, and the reader parks
/// forever. The header-scan path is where that hurt: a wedged scan worker
/// never delivers its chunk and never drops its channel sender, so the
/// collector's `recv()` never returns and no further scan pass ever starts.
///
/// This is deliberately an IDLE deadline, not a total-duration one: it wraps
/// each individual awaited socket read, and `fill_buf` returns the moment ANY
/// bytes land, so a legitimate multi-minute 100k-article OVER over a slow
/// link is never cut off - only a stream that has gone silent is. 120 s is
/// larger than `COMMAND_TIMEOUT` on purpose (a mid-stream pause is far more
/// legitimate than a missing status line) and comfortably larger than the
/// download pool's own 30 s per-fill `read_timeout`, so the pool's outer
/// deadline still always wins first and its shedding logic is unchanged.
/// Complementary to `MAX_MULTILINE_BYTES`: that bounds the flood, this
/// bounds the silence.
const STREAM_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

// The multiline readers and the A6 rate floor live in a child module
// (TODO 106 size-gate split); the glob re-export keeps every existing
// `read_multiline_*` / `RateFloor` / `body_rate_floor` spelling.
mod multiline;
pub use multiline::*;

// The userspace TLS socket - the ciphertext read buffer and the rung
// that builds it (TODO 70C) - is a child module for the same reason.
mod tlswire;
mod wirebuf;

// Everything ABOUT the TLS session rather than about NNTP - the suite
// and trust-anchor policy, the shared `ClientConfig` cache, the
// handshake ladder and the Linux kernel offload - is a child module for
// the same reason. `Connection` reaches into it three times and the
// three public doors keep their `nzbkit::nntp::` paths through the
// re-export below.
mod tls;
use tls::{mark_tls_full_host, tls_full_host, tls_handshake};
pub use tls::{probe_tls, set_extra_ca, shared_tls_client_config};

// The Linux kernel TLS offload is its own child again - one platform and
// one cargo feature, so the cfg lives HERE, on the declaration, and
// nothing inside the module carries one.
//
// IT IS `ktls` AND ITS SIBLINGS REACH IT AS `super::ktls`. It was an
// INLINE `mod ktls_offload` until the TODO 106 split, named that way
// because the module and the `ktls` CRATE were then both spelled inside
// this one file and a bare `ktls::` would have been ambiguous between
// them. The split ended that collision - the crate is now named only
// from inside ktls.rs, where the module's own name is not in scope - but
// it left four call sites still saying `ktls_offload::`, which resolves
// to nothing from any of them. Four E0433s, invisible to this whole
// fleet and to every CI job, because nothing builds `--features ktls` on
// linux; fixed 29 Aug 2026 by qualifying the three sites in tls.rs and
// dropping the prefix on the one INSIDE the module, which is a sibling
// item and never needed one. So do not "restore" the bare `ktls_offload`
// spelling: no module of that name has ever existed on disk.
#[cfg(all(feature = "ktls", target_os = "linux"))]
mod ktls;

/// Resolve `host`, order the candidates by this server's
/// `address_family` and `bind_ip` ([`resolve::order_candidates`] carries
/// the whole reasoning and is where it must stay), apply bind_ip/rcvbuf,
/// and connect to the first that answers ([`dial_in_order`]).
async fn direct_connect(
    host: &str,
    port: u16,
    server: &ServerConfig,
) -> std::io::Result<tokio::net::TcpStream> {
    let fam = server.address_family;
    direct_connect_opts(host, port, server.bind_ip.as_deref(), server.rcvbuf, fam).await
}

/// A `bind_ip` setting as the address to bind, in CANONICAL form (NP-11).
///
/// The kill switch (`route::addr_is_up`) already canonicalizes, so
/// `::ffff:10.8.0.2` passes it as the VPN's 10.8.0.2 - and then the raw
/// IPv6 spelling went on to `order_candidates`, whose family filter
/// (`is_ipv4() == false`) dropped every A record: an IPv4-only provider
/// could not be dialled at all, and a dual-stack one only over v6
/// through the wrong source. Canonical, it is the IPv4 bind it means.
pub(crate) fn parse_bind_ip(s: &str) -> std::io::Result<std::net::IpAddr> {
    s.trim()
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.to_canonical())
        .map_err(|_| std::io::Error::other(format!("bind_ip {s:?} is not an IP address")))
}

/// As [`direct_connect`] but with no `ServerConfig`, for the TLS probe.
async fn direct_connect_opts(
    host: &str,
    port: u16,
    bind_ip: Option<&str>,
    rcvbuf: Option<u32>,
    family: AddressFamily,
) -> std::io::Result<tokio::net::TcpStream> {
    let bind = bind_ip.map(parse_bind_ip).transpose()?;
    // The kill switch (TODO 358 item 14), BEFORE the lookup: a bind
    // address that is not on an interface that is up refuses the dial by
    // name, and a dead tunnel leaks no DNS query over the bare line.
    // `route`'s header carries the two silent failures this replaces.
    if let Some(ip) = bind {
        route::ensure_bind_up(ip)?;
    }
    // The one DNS call on the download path, behind the §129 3a seam:
    // production resolves with `lookup_host` exactly as before, the rig
    // installs a registry (`mock::dns`) so DNS faults are reproducible.
    let answer = resolve::resolve(host, port).await?;
    let addrs = resolve::order_candidates(host, answer, bind, family)?;
    let one = |addr: std::net::SocketAddr| async move {
        let socket = if addr.is_ipv4() {
            tokio::net::TcpSocket::new_v4()?
        } else {
            tokio::net::TcpSocket::new_v6()?
        };
        if let Some(rcvbuf) = rcvbuf {
            // Best effort - the kernel clamps to its per-socket max.
            let _ = socket.set_recv_buffer_size(rcvbuf);
        }
        // Keepalive experiment (dark, NZBFAST_KEEPALIVE=1): a NAT or
        // provider silently dropping a connection otherwise costs a full
        // read_timeout of dead air (or kills a parked warm session
        // invisibly). Probe after 15 s idle, every 5 s, give up after 4
        // misses - the kernel declares the death in ~35 s worst case and
        // in seconds for a half-open peer, instead of us inferring it
        // from silence. Best effort on both platforms.
        #[cfg(unix)]
        if std::env::var("NZBFAST_KEEPALIVE").is_ok_and(|v| v == "1") {
            set_keepalive(&socket);
        }
        if let Some(ip) = bind {
            socket.bind(std::net::SocketAddr::new(ip, 0))?;
        }
        socket.connect(addr).await
    };
    dial_in_order(&addrs, one).await
}

/// How many resolved addresses a single dial will actually try. A
/// provider's DNS pool can answer with a dozen; walking all of them
/// would shrink each attempt's share of [`CONNECT_TIMEOUT`] to
/// something too small to complete a real handshake on a slow link.
/// Three is enough to survive a dead node without turning one dial into
/// a scan.
const MAX_DIAL_CANDIDATES: usize = 3;

/// Dial the candidates in order, first TCP connect wins.
///
/// Until §129 3a this returned after `addrs[0]` alone, so one dead node
/// in a provider's A-record set failed the dial outright while a live
/// address sat right behind it - a coin-flip outage on a two-address
/// pool, and the only escape was the dark `NZBFAST_DIAL_RACE`. Walking
/// the list is what `TcpStream::connect((host, port))` does and what
/// every other client does; the reproduction is
/// `resolve_tests::dead_first_candidate_still_connects`.
///
/// That flag is gone (§129 3c tail, priced 8 Aug 2026 - the table is in
/// TODO §129). Once this walk existed the race won only one shape, a
/// first node alive but congested, and lost two the walk handles: it
/// cancels a healthy in-flight dial when the second candidate refuses,
/// and being a two-way `select!` it can never reach a third candidate.
/// `dial_race_tests::the_walk_reaches_a_live_third_candidate` is what
/// remains of the round.
///
/// Bounded on purpose. With more than one candidate each attempt gets
/// an equal slice of [`CONNECT_TIMEOUT`], so an address that blackholes
/// the SYN (no RST - the OS would sit on it for ~75 s) cannot eat the
/// whole budget and starve the address behind it, and the total stays
/// inside the caller's existing bound. A single candidate keeps the old
/// shape byte for byte: no extra deadline, `Connection::connect`'s
/// CONNECT_TIMEOUT is still the only clock.
#[doc(hidden)]
pub async fn dial_in_order<T, F, Fut>(addrs: &[std::net::SocketAddr], one: F) -> std::io::Result<T>
where
    F: Fn(std::net::SocketAddr) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<T>>,
{
    let tried = &addrs[..addrs.len().min(MAX_DIAL_CANDIDATES)];
    match tried {
        // Public, so an empty list is a caller's to hand in, and the
        // slice below divides by the count.
        [] => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "no address to dial",
            ));
        }
        [only] => return one(*only).await,
        _ => {}
    }
    let slice = CONNECT_TIMEOUT / tried.len() as u32;
    // Report the LAST failure, matching `TcpStream::connect`'s
    // multi-address behavior: the final address tried is the one whose
    // error is most likely to describe the host as a whole.
    let mut last = None;
    for &addr in tried {
        match tokio::time::timeout(slice, one(addr)).await {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) => last = Some(e),
            Err(_) => {
                last = Some(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("connect to {addr} timed out"),
                ));
            }
        }
    }
    Err(last.expect("the candidate list is never empty here"))
}

/// Best-effort short TCP keepalive on a not-yet-connected socket (see
/// the keepalive experiment note at the call site). Unix only - the
/// Windows equivalent (WSAIoctl SIO_KEEPALIVE_VALS) is a separate
/// experiment if this one earns its keep.
#[cfg(unix)]
fn set_keepalive(socket: &tokio::net::TcpSocket) {
    use std::os::fd::AsRawFd;
    let fd = socket.as_raw_fd();
    // SAFETY: each setsockopt below passes a pointer to a live `c_int`
    // local together with that type's own size, which is exactly what
    // every one of these SOL_SOCKET/IPPROTO_TCP options expects, and the
    // kernel only reads it. `fd` is borrowed from a `&TcpSocket` that
    // outlives this call, so it cannot have been closed underneath us.
    // The return codes are deliberately ignored: this is a best-effort
    // tuning pass, and a kernel that rejects an option has changed
    // nothing.
    unsafe {
        let on: libc::c_int = 1;
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            (&raw const on).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let idle: libc::c_int = 15;
        let interval: libc::c_int = 5;
        let count: libc::c_int = 4;
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPALIVE,
            (&raw const idle).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        // TCP_KEEPIDLE is spelled and scaled the same on FreeBSD as on
        // Linux (seconds until the first probe), so it shares this arm.
        // TCP_USER_TIMEOUT below does NOT exist on FreeBSD, which is why
        // the two options are not set together.
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd"))]
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPIDLE,
            (&raw const idle).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // TCP_USER_TIMEOUT: also bound how long WRITTEN data may sit
            // unacknowledged - catches the half-open peer mid-transfer,
            // which keepalive (idle-only) cannot.
            let user_ms: libc::c_uint = 20_000;
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_USER_TIMEOUT,
                (&raw const user_ms).cast(),
                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
            );
        }
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "linux",
            target_os = "android",
            target_os = "freebsd"
        ))]
        {
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPINTVL,
                (&raw const interval).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPCNT,
                (&raw const count).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        // Other platforms: SO_KEEPALIVE alone, kernel defaults.
        let _ = (interval, count);
    }
}

/// Minimal SOCKS5 client (RFC 1928 CONNECT + RFC 1929 user/pass):
/// `spec` is "host:port" or "user:pass@host:port". The target hostname
/// is sent as ATYP=DOMAIN so the proxy does the resolving.
async fn socks5_connect(
    spec: &str,
    host: &str,
    port: u16,
    server: &ServerConfig,
) -> std::io::Result<tokio::net::TcpStream> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    fn err(m: impl Into<String>) -> std::io::Error {
        std::io::Error::other(m.into())
    }
    let (creds, proxy_hp) = match spec.rsplit_once('@') {
        Some((c, hp)) => (Some(c.split_once(':').unwrap_or((c, ""))), hp),
        None => (None, spec),
    };
    // `route::split_host_port` drops the brackets of an IPv6 literal,
    // which the resolver would otherwise read as a hostname.
    let (phost, pport) = route::split_host_port(proxy_hp)
        // `proxy_hp`, never `spec`: the documented form is
        // "user:pass@host:port", so `spec` still carries the proxy password
        // here. This error reaches the log file, the logtee ring served by
        // mode=log, and .spool/bench_history.json (the scheduled-benchmark loop
        // stores the message verbatim) - a port typo would have persisted the
        // credential in all three.
        .ok_or_else(|| err(format!("socks5 {proxy_hp:?}: expected host:port")))?;
    let mut s = direct_connect(phost, pport, server).await?;

    // Method negotiation: offer user/pass only when we have one.
    let methods: &[u8] = if creds.is_some() {
        &[0x00, 0x02]
    } else {
        &[0x00]
    };
    let mut hello = vec![0x05, methods.len() as u8];
    hello.extend_from_slice(methods);
    s.write_all(&hello).await?;
    let mut rep = [0u8; 2];
    s.read_exact(&mut rep).await?;
    match (rep[0], rep[1]) {
        (0x05, 0x00) => {}
        (0x05, 0x02) => {
            let (user, pass) = creds.ok_or_else(|| err("socks5 proxy wants auth"))?;
            if user.len() > 255 || pass.len() > 255 {
                return Err(err("socks5 credentials too long"));
            }
            let mut a = vec![0x01, user.len() as u8];
            a.extend_from_slice(user.as_bytes());
            a.push(pass.len() as u8);
            a.extend_from_slice(pass.as_bytes());
            s.write_all(&a).await?;
            let mut ar = [0u8; 2];
            s.read_exact(&mut ar).await?;
            if ar[1] != 0x00 {
                return Err(err("socks5 auth rejected"));
            }
        }
        _ => return Err(err("socks5 proxy offered no usable auth method")),
    }

    // CONNECT host:port, hostname as a domain literal.
    if host.len() > 255 {
        return Err(err("hostname too long for socks5"));
    }
    let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).await?;
    if head[1] != 0x00 {
        return Err(err(format!("socks5 connect refused (code {})", head[1])));
    }
    // Drain the BND.ADDR/PORT the reply carries.
    let addr_len = match head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            l[0] as usize
        }
        t => return Err(err(format!("socks5 reply ATYP {t} unknown"))),
    };
    let mut skip = vec![0u8; addr_len + 2];
    s.read_exact(&mut skip).await?;
    Ok(s)
}

impl Connection {
    /// Connect, read the greeting, authenticate if credentials are present.
    /// Bounded by [`CONNECT_TIMEOUT`] end to end.
    pub async fn connect(server: &ServerConfig) -> Result<(Connection, Status), NntpError> {
        match tokio::time::timeout(CONNECT_TIMEOUT, Self::connect_unbounded(server)).await {
            Ok(r) => r,
            Err(_) => Err(NntpError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "connect timed out",
            ))),
        }
    }

    async fn connect_unbounded(server: &ServerConfig) -> Result<(Connection, Status), NntpError> {
        let tcp_connect = || async {
            let tcp = if let (Some(_), Some(_)) = (&server.socks5, &server.http_proxy) {
                // One proxy or none: picking one of two in silence would
                // send this provider's traffic somewhere the user did
                // not choose, so the row is refused until it says.
                return Err(NntpError::Io(std::io::Error::other(
                    "this server names both a SOCKS5 and an HTTP proxy: keep one",
                )));
            } else if let Some(proxy) = &server.socks5 {
                // M32: all traffic (DNS included - the hostname goes to
                // the proxy verbatim) rides the SOCKS5 tunnel.
                socks5_connect(proxy, &server.host, server.port, server).await?
            } else if let Some(proxy) = &server.http_proxy {
                // TODO 358 item 14: the same, over HTTP CONNECT. TLS and
                // NNTP below run over this socket unchanged.
                route::http_connect(proxy, &server.host, server.port, server).await?
            } else {
                direct_connect(server.host.as_str(), server.port, server).await?
            };
            tcp.set_nodelay(true)?;
            Ok::<_, NntpError>(tcp)
        };
        let tcp = tcp_connect().await?;

        let wire = if server.tls {
            let name = rustls::pki_types::ServerName::try_from(server.tls_name().to_string())
                .map_err(|_| NntpError::TlsName)?;
            // The handshake ladder: kernel TLS (when it is built in,
            // asked for, and the kernel takes it), then userspace
            // rustls on the pinned suite, then userspace rustls on the
            // full cipher list. Every rung consumes its socket, so each
            // one redials - and each rung can only be taken once (kTLS
            // latches off, the full-list decision is remembered per
            // host), so a steady-state connect takes the first and
            // stops.
            let mut tcp = tcp;
            let mut wire = None;
            // This connection's own retry with everything, apart from the
            // per-host memory (B018, below).
            let mut force_full = false;
            for _ in 0..3 {
                // Hosts that rejected the AES-128-only offer skip
                // straight to the full suite list instead of paying a
                // doomed handshake each time.
                let full = force_full || tls_full_host(&server.host);
                match tls_handshake(name.clone(), tcp, !full).await {
                    Ok(Some(w)) => {
                        wire = Some(w);
                        break;
                    }
                    // The kernel refused the handoff. kTLS is off for
                    // the rest of the process now; this connection just
                    // redials and goes through userspace like any
                    // other.
                    Ok(None) => {}
                    Err(e) if !full => {
                        // The reduced offer failed. It is almost
                        // certainly a real fault (cert, name, network)
                        // that will fail again, but a server supporting
                        // neither AES-128 nor ChaCha would look
                        // identical, and that server must still work.
                        // Retry ONCE with everything; a genuine fault
                        // surfaces from the retry with its own error.
                        //
                        // Remember the HOST only when the server refused
                        // the offer itself (B018, 18 Nov 2026 sweep). The
                        // memory is process-long and insert-only, so
                        // keying it on any handshake error let one reset
                        // mid-handshake - a provider restart, an
                        // accept-then-RST connection limit - unpin the
                        // suite for that provider until restart, and on a
                        // soft-AES box that is the per-byte collapse the
                        // pin exists to prevent.
                        force_full = true;
                        if tls::is_suite_refusal(&e) {
                            mark_tls_full_host(&server.host);
                        }
                        warn!(
                            target: "tls",
                            "{}: TLS handshake failed on the pinned cipher suite ({e}); \
                             retrying with the full cipher list",
                            server.host
                        );
                    }
                    Err(e) => return Err(e.into()),
                }
                tcp = tcp_connect().await?;
            }
            match wire {
                Some(w) => w,
                // Unreachable: the third rung either connects or
                // returns its own error. An error beats a silent
                // reconnect loop if that ever stops being true.
                None => {
                    return Err(NntpError::Io(std::io::Error::other(
                        "TLS handshake did not settle",
                    )));
                }
            }
        } else {
            Wire::buffered(Box::new(tcp))
        };

        let mut conn = Connection {
            wire,
            line: Vec::with_capacity(512),
            over_supported: None,
            header_gzip: false,
            desynced: false,
            over_progress: None,
            runtime: tokio::runtime::Handle::try_current().ok().map(|h| h.id()),
        };

        let greeting = conn.read_status().await?;
        if !matches!(greeting.code, 200 | 201) {
            // Providers reject over-cap connections in the GREETING as
            // often as at AUTHINFO ("502 too many connections" before any
            // command). Route those through the same capacity
            // classification so the pool's one-at-a-time yield path takes
            // over instead of the whole fleet hammering the generic
            // connect-failure backoff. A non-capacity refusal stays
            // Unexpected: a greeting 502 is also plain "permission
            // denied" on some servers, and guessing Permanent there
            // would blacklist a server over a transient wording.
            if matches!(greeting.code, 400..=599)
                && classify_auth_refusal(greeting.line()) == AuthRefusal::Capacity
            {
                return Err(NntpError::AuthFailed {
                    kind: AuthRefusal::Capacity,
                    line: greeting.into_line(),
                });
            }
            return Err(NntpError::Unexpected {
                cmd: "<greeting>".into(),
                line: greeting.into_line(),
            });
        }

        // A username alone asks for a login - see `ServerConfig::login`.
        if let Some((user, pass)) = server.login() {
            conn.authenticate(user, pass).await?;
        }

        Ok((conn, greeting))
    }

    /// `AUTHINFO USER` / `AUTHINFO PASS` on this connection, refused as
    /// [`NntpError::AuthFailed`] with the server's own line classified.
    ///
    /// The connect path's login, and since TODO 358 item 2 also the
    /// pool's re-login after a mid-session `480`: a provider whose
    /// session authentication lapses (a timeout on the login, not on
    /// the socket) answers the next article command with 480, and
    /// logging in again on the SAME socket is what that reply asks for.
    /// Never pipelined: the caller must have read every outstanding
    /// response first, because a 281/381 read off a socket with a BODY
    /// answer still queued on it would be misattributed exactly as a
    /// dropped pipelined response is.
    pub async fn authenticate(&mut self, user: &str, pass: &str) -> Result<(), NntpError> {
        let st = self.exec(&format!("AUTHINFO USER {user}")).await?;
        let st = match st.code {
            281 => st,
            381 => self.exec(&format!("AUTHINFO PASS {pass}")).await?,
            _ => {
                return Err(NntpError::AuthFailed {
                    kind: classify_auth_refusal(st.line()),
                    line: st.into_line(),
                });
            }
        };
        if st.code != 281 {
            return Err(NntpError::AuthFailed {
                kind: classify_auth_refusal(st.line()),
                line: st.into_line(),
            });
        }
        Ok(())
    }

    /// A command line must not contain a bare CR or LF: this is a
    /// CRLF-delimited protocol, so an embedded one ends our command and starts
    /// whatever follows it as a NEW command on an authenticated session. The
    /// values that reach here from untrusted input are NZB message-ids and
    /// group names (`BODY <{id}>`, `GROUP {name}`); those are filtered at the
    /// parse boundary by `nzb::is_wire_safe`, and this is the backstop so a
    /// future command built from a new untrusted field cannot reopen the hole.
    fn check_cmd(cmd: &str) -> Result<(), NntpError> {
        if cmd.bytes().any(|b| b == b'\r' || b == b'\n') {
            return Err(NntpError::Unexpected {
                cmd: "send".into(),
                line: "refusing to send a command containing CR/LF".into(),
            });
        }
        Ok(())
    }

    /// Write a command (CRLF appended) and flush.
    pub async fn send(&mut self, cmd: &str) -> Result<(), NntpError> {
        Self::check_cmd(cmd)?;
        self.write_line(&[cmd.as_bytes()]).await?;
        self.wire.flush().await?;
        Ok(())
    }

    /// One command line, CRLF appended, as ONE write.
    ///
    /// B020 (18 Nov 2026 sweep): neither wire BUFFERS writes - the plain
    /// wire forwards each `poll_write` to the socket, and on TLS each call
    /// is sealed into its own record - so the old two or three
    /// `write_all`s per command (verb, id, CRLF) were two or three
    /// syscalls, TCP segments and AEAD records per pipelined BODY, on the
    /// strength of a buffer that never existed. Assembled on the stack
    /// for any line RFC 3977 3.1 permits (512 octets), on the heap past
    /// that. Only a DEFLATE session buffers, and there `flush` is what
    /// puts the batch on the wire; everywhere else a write is on the wire
    /// when this returns.
    async fn write_line(&mut self, parts: &[&[u8]]) -> Result<(), NntpError> {
        let len = parts.iter().map(|p| p.len()).sum::<usize>() + 2;
        let mut stack = [0u8; 600];
        let mut heap = Vec::new();
        let buf: &mut [u8] = if len <= stack.len() {
            &mut stack[..len]
        } else {
            heap.resize(len, 0);
            &mut heap
        };
        let mut at = 0;
        for p in parts {
            buf[at..at + p.len()].copy_from_slice(p);
            at += p.len();
        }
        buf[at..].copy_from_slice(b"\r\n");
        self.wire.write_all(buf).await?;
        Ok(())
    }

    /// Write a pre-formatted raw block (already CRLF-lined and
    /// dot-stuffed - a POST/IHAVE article payload) and flush.
    ///
    /// Bounded by `STREAM_IDLE_TIMEOUT` as a no-progress deadline, the
    /// write-side twin of the body read's: a peer that stops READING
    /// fills its receive window and then our send buffer, and a bare
    /// `write_all` parks the post worker on it forever - the status-line
    /// reads around it are bounded, this was the one await in a POST
    /// that was not. Per chunk rather than per payload, so a slow but
    /// moving uplink is never cut off for being slow. A failure leaves a
    /// partial article on the wire, so it latches `desynced` and the
    /// caller reconnects.
    pub async fn send_raw(&mut self, data: &[u8]) -> Result<(), NntpError> {
        self.send_raw_bounded(data, STREAM_IDLE_TIMEOUT).await
    }

    /// [`Connection::send_raw`] with the no-progress deadline named, so a
    /// test can watch it fire without waiting two minutes.
    async fn send_raw_bounded(
        &mut self,
        data: &[u8],
        idle: std::time::Duration,
    ) -> Result<(), NntpError> {
        // 64 KiB a step: at the 120 s default a peer must drain about
        // half a kilobyte a second to count as moving.
        const STEP: usize = 64 * 1024;
        let wire = &mut self.wire;
        let r = async {
            for chunk in data.chunks(STEP) {
                idle_bounded_for(idle, wire.write_all(chunk)).await?;
            }
            idle_bounded_for(idle, wire.flush()).await
        }
        .await;
        if r.is_err() {
            self.desynced = true;
        }
        r
    }

    /// Write a command without flushing - for batching pipelined commands.
    ///
    /// "Unflushed" means no flush is REQUESTED: on a plain or TLS wire
    /// the line is on the wire when this returns (see
    /// `write_line`); only DEFLATE holds it for
    /// [`flush`](Self::flush).
    pub async fn send_unflushed(&mut self, cmd: &str) -> Result<(), NntpError> {
        Self::check_cmd(cmd)?;
        self.write_line(&[cmd.as_bytes()]).await
    }

    /// [`send_unflushed`](Self::send_unflushed) for the verb-plus-one-
    /// argument commands the download path dispatches per article
    /// (`BODY <id>`, `STAT <id>`). `format!`ing those built a fresh
    /// `String` per article on a reactor thread; the pieces are copied
    /// into one stack line instead and written once, with no allocation.
    ///
    /// `verb` is a caller-side literal and carries its own trailing
    /// space; `arg` is the untrusted half, so it gets the CR/LF
    /// backstop [`send_unflushed`](Self::send_unflushed) applies to a
    /// whole command line.
    async fn send_arg_unflushed(&mut self, verb: &str, arg: &str) -> Result<(), NntpError> {
        Self::check_cmd(arg)?;
        self.write_line(&[verb.as_bytes(), arg.as_bytes()]).await
    }

    /// Flush everything written by the `send_*_unflushed` calls.
    ///
    /// The second half of pipelining on a DEFLATE session, which is the
    /// one wire that buffers writes: there the batch goes out at this
    /// flush. On a plain or TLS wire every command was already on the
    /// wire when its `send_*` returned (B020), so here it moves nothing
    /// a caller depends on; it stays so callers need not know which wire
    /// they hold.
    pub async fn flush(&mut self) -> Result<(), NntpError> {
        self.wire.flush().await?;
        Ok(())
    }

    /// Read one status line. Capped: a real status line is well under a
    /// kilobyte, so a peer that streams a status response with no `\n`
    /// (buggy, hostile, or MITM'd) is cut off instead of growing the line
    /// buffer without bound. Mirrors the multiline `MAX_MULTILINE_BYTES`
    /// cap for the single-line path.
    pub async fn read_status(&mut self) -> Result<Status, NntpError> {
        use tokio::io::AsyncReadExt as _; // `.take()` on the reader
        self.line.clear();
        let n = tokio::time::timeout(
            COMMAND_TIMEOUT,
            (&mut self.wire)
                .take(MAX_STATUS_BYTES as u64)
                .read_until(b'\n', &mut self.line),
        )
        .await
        .map_err(|_| NntpError::Timeout)??;
        if n == 0 {
            return Err(NntpError::Closed);
        }
        // Hit the cap without a terminating newline: an over-long status
        // line is not a legitimate response.
        if n >= MAX_STATUS_BYTES && self.line.last() != Some(&b'\n') {
            return Err(NntpError::TooLarge(MAX_STATUS_BYTES));
        }
        Ok(Status::from_wire(&self.line))
    }

    /// Send a command and read its (single-line) response.
    pub async fn exec(&mut self, cmd: &str) -> Result<Status, NntpError> {
        // A desynced conversation cannot attribute responses to
        // commands any more (see the `desynced` field) - refuse with
        // the same error a dead socket gives, so callers reconnect
        // instead of reading the previous body's leftovers as answers.
        if self.desynced {
            return Err(NntpError::Closed);
        }
        // Checked before anything reaches the wire, so a refused command
        // line leaves the conversation exactly where it was.
        Self::check_cmd(cmd)?;
        // From here on the command may be on the wire, and an answer we
        // failed to read is still owed: a status line that timed out
        // arrives LATER and is read as the reply to whatever is asked
        // next. That is the same misattribution the `desynced` field
        // exists to stop, reached through the status line rather than a
        // body, so it latches the same way. Every single-line command
        // goes through here (OVER, HEAD, GROUP, CAPABILITIES, LIST, DATE),
        // so a caller that keeps a connection across the error - the
        // header scan does - gets `Closed` on its next command and
        // reconnects instead of filing one command's answer as another's.
        let r = match self.send(cmd).await {
            Ok(()) => self.read_status().await,
            Err(e) => Err(e),
        };
        if r.is_err() {
            self.desynced = true;
        }
        r
    }

    /// Read a dot-terminated multiline block, appending the raw wire
    /// bytes (still dot-stuffed) to `out`. The terminator line (a lone
    /// "." on its own line, CRLF or bare-LF) is consumed and not
    /// appended. Bytes after the terminator are NOT consumed - with
    /// pipelining the next response is already in the buffer.
    ///
    /// Bulk path (M32 perf, TODO §3c item 2): the old line-at-a-time
    /// `read_until` loop copied every article twice (BufReader → line →
    /// out) and burned ~20% of the loopback-ceiling CPU in memchr/
    /// memmove. Whole chunks since, scanned in place against the two
    /// bytes before them (`read_multiline_paced_noting`); the plain
    /// path CAN read the socket straight into `out`, but that is off
    /// by default (`wirebuf::direct_read_cap`).
    pub async fn read_multiline_into(&mut self, out: &mut Vec<u8>) -> Result<(), NntpError> {
        let r = read_multiline_generic(&mut self.wire, out).await;
        // A body that died partway leaves the rest of it on the wire,
        // which is `over()`'s latch for the same reason (HEAD,
        // CAPABILITIES and both LISTs read their bodies through here).
        if r.is_err() {
            self.desynced = true;
        }
        r
    }
}

/// Bound one awaited socket read by [`STREAM_IDLE_TIMEOUT`]. Applied per
/// read rather than around the whole body, which makes it a no-progress
/// deadline: any byte arriving resets it.
async fn idle_bounded<F, T>(f: F) -> Result<T, NntpError>
where
    F: std::future::Future<Output = std::io::Result<T>>,
{
    idle_bounded_for(STREAM_IDLE_TIMEOUT, f).await
}

/// [`idle_bounded`] with a caller-chosen no-progress deadline (the
/// adaptive fetch path runs a much tighter stall bound than the 120 s
/// default; see [`Connection::read_body_into_two_phase`]).
async fn idle_bounded_for<F, T>(d: std::time::Duration, f: F) -> Result<T, NntpError>
where
    F: std::future::Future<Output = std::io::Result<T>>,
{
    match tokio::time::timeout(d, f).await {
        Err(_) => Err(NntpError::Timeout),
        Ok(r) => Ok(r?),
    }
}

/// Read one compressed OVER/XOVER response body (XFEATURE COMPRESS
/// GZIP mode): a single gzip/zlib/raw-deflate stream, then the dot
/// terminator - which some servers compress INTO the stream and others
/// (the "TERMINATOR" capability variant, e.g. Newshosting) append in
/// plain text after it. Decompressed output is appended to `out` with
/// the terminator line stripped, so callers parse exactly what the
/// plain path would have produced. Bounded by [`MAX_MULTILINE_BYTES`]
/// on the DECOMPRESSED size (a hostile peer could otherwise expand a
/// tiny wire stream into gigabytes).
pub(crate) async fn read_gzip_multiline_generic<R>(
    reader: &mut R,
    out: &mut Vec<u8>,
    arrivals: Arrivals<'_>,
) -> Result<(), NntpError>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    use tokio::io::{AsyncBufReadExt, AsyncReadExt};
    let start = out.len();
    // Every `consume` below is bytes off the WIRE, which is what a
    // liveness watcher wants - the decompressed total says nothing about
    // whether the socket is still moving. The header and trailer reads
    // are not credited: they are a couple of dozen bytes and the body
    // loop is where a slow stream actually spends its time.
    let arrived = |n: usize| {
        if let Some(f) = arrivals {
            f(n as u64);
        }
    };
    // Sniff the framing from the first byte: 0x1f = gzip, 0x78 = zlib,
    // anything else = raw deflate (all three seen in the wild for this
    // extension - it predates any spec). flate2's Decompress does zlib
    // and raw only, so the gzip wrapper (RFC 1952 header + 8-byte
    // trailer) is handled here around a raw-deflate stream.
    let first = {
        let buf = idle_bounded(reader.fill_buf()).await?;
        if buf.is_empty() {
            return Err(NntpError::Closed);
        }
        buf[0]
    };
    let bad = |what: &str| NntpError::Unexpected {
        cmd: "OVER (compressed)".into(),
        line: format!("bad compressed stream: {what}"),
    };
    let gzip = first == 0x1f;
    if gzip {
        let mut hdr = [0u8; 10];
        idle_bounded(reader.read_exact(&mut hdr)).await?;
        if hdr[0] != 0x1f || hdr[1] != 0x8b || hdr[2] != 8 {
            return Err(bad("gzip header"));
        }
        let flags = hdr[3];
        if flags & 4 != 0 {
            // FEXTRA: little-endian length + payload.
            let mut l = [0u8; 2];
            idle_bounded(reader.read_exact(&mut l)).await?;
            let mut skip = vec![0u8; u16::from_le_bytes(l) as usize];
            idle_bounded(reader.read_exact(&mut skip)).await?;
        }
        for bit in [8u8, 16] {
            // FNAME / FCOMMENT: null-terminated strings. BOUNDED, like every
            // other read in this function: `idle_bounded` wraps the WHOLE
            // future, so a peer that keeps sending non-NUL bytes never trips
            // a no-progress deadline - it just grows this Vec for the full
            // stream timeout (~15 GB at 1 Gbps, an OOM kill on a NAS). A
            // gzip FNAME is a filename; the terminator search below already
            // uses this same `take` idiom for the same reason.
            if flags & bit != 0 {
                let mut z = Vec::new();
                idle_bounded(reader.take(MAX_STATUS_BYTES as u64).read_until(0, &mut z)).await?;
            }
        }
        if flags & 2 != 0 {
            // FHCRC
            let mut c = [0u8; 2];
            idle_bounded(reader.read_exact(&mut c)).await?;
        }
    }
    let mut d = if gzip {
        flate2::Decompress::new(false)
    } else if first == 0x78 {
        flate2::Decompress::new(true)
    } else {
        flate2::Decompress::new(false)
    };
    let mut tmp = vec![0u8; 64 * 1024];
    'stream: loop {
        let buf = idle_bounded(reader.fill_buf()).await?;
        if buf.is_empty() {
            return Err(NntpError::Closed);
        }
        let mut consumed = 0usize;
        while consumed < buf.len() {
            let before_in = d.total_in();
            let before_out = d.total_out();
            let status = d
                .decompress(&buf[consumed..], &mut tmp, flate2::FlushDecompress::None)
                .map_err(|e| bad(&e.to_string()))?;
            let in_used = (d.total_in() - before_in) as usize;
            let out_made = (d.total_out() - before_out) as usize;
            consumed += in_used;
            out.extend_from_slice(&tmp[..out_made]);
            if out.len() - start > MAX_MULTILINE_BYTES {
                reader.consume(consumed);
                arrived(consumed);
                return Err(NntpError::TooLarge(MAX_MULTILINE_BYTES));
            }
            match status {
                flate2::Status::StreamEnd => {
                    reader.consume(consumed);
                    arrived(consumed);
                    break 'stream;
                }
                // Needs more input than this chunk holds (or made no
                // progress) - refill from the socket.
                flate2::Status::BufError => break,
                flate2::Status::Ok if in_used == 0 && out_made == 0 => break,
                flate2::Status::Ok => {}
            }
        }
        reader.consume(consumed);
        arrived(consumed);
    }
    if gzip {
        // RFC 1952 trailer: CRC32 + ISIZE (mod 2^32). Verify BOTH. The
        // length check alone let single-bit corruption through: a
        // damaged STORED deflate block inflates to the right length
        // with the wrong bytes, and the §123 chip-6 rig fed exactly
        // that shape straight into the overview parser as clean rows.
        // The CRC is the only integrity the compressed path has - the
        // plain-text path gets per-article yEnc CRCs, headers get
        // nothing else.
        let mut tr = [0u8; 8];
        idle_bounded(reader.read_exact(&mut tr)).await?;
        let isize = u32::from_le_bytes([tr[4], tr[5], tr[6], tr[7]]);
        if isize != ((out.len() - start) as u32) {
            return Err(bad("gzip length mismatch"));
        }
        let crc = u32::from_le_bytes([tr[0], tr[1], tr[2], tr[3]]);
        if crc != crc32fast::hash(&out[start..]) {
            return Err(bad("gzip crc mismatch"));
        }
    }
    // Terminator: inside the stream ("\n.\r\n" tail, dot-stuffing makes
    // a lone dot line unambiguous) or plain text on the wire after it.
    // An EMPTY overview compressed in-stream is just the dot line with
    // no preceding newline to anchor the suffix checks - a valid reply
    // for a range whose articles all expired between GROUP and OVER.
    if out[start..] == *b".\r\n" || out[start..] == *b".\n" {
        out.truncate(start);
        return Ok(());
    }
    if out[start..].ends_with(b"\n.\r\n") {
        out.truncate(out.len() - 3);
        return Ok(());
    }
    if out[start..].ends_with(b"\n.\n") {
        out.truncate(out.len() - 2);
        return Ok(());
    }
    // External terminator (TERMINATOR variant): a lone "." line, with a
    // tolerated leading blank line. Cap the search so a peer that never
    // terminates can't hang us here.
    for _ in 0..2 {
        let mut line = Vec::with_capacity(8);
        use tokio::io::AsyncReadExt as _;
        let n = idle_bounded(
            reader
                .take(MAX_STATUS_BYTES as u64)
                .read_until(b'\n', &mut line),
        )
        .await?;
        if n == 0 {
            return Err(NntpError::Closed);
        }
        let trimmed: &[u8] = {
            let mut t = &line[..];
            while t.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
                t = &t[..t.len() - 1];
            }
            t
        };
        if trimmed == b"." {
            return Ok(());
        }
        if !trimmed.is_empty() {
            return Err(NntpError::Unexpected {
                cmd: "OVER (compressed)".into(),
                line: String::from_utf8_lossy(&line).into_owned(),
            });
        }
    }
    Err(NntpError::Unexpected {
        cmd: "OVER (compressed)".into(),
        line: "no terminator after compressed block".into(),
    })
}

impl Connection {
    // -- Convenience commands -------------------------------------------------

    /// Ask the server what it supports (`CAPABILITIES`, RFC 3977), one
    /// capability line per element.
    ///
    /// Not every server implements the command, and one that does not
    /// answers a non-101 status, which comes back as
    /// [`NntpError::Unexpected`] rather than an empty list. Absence of
    /// a capability here is not proof the feature is missing: several
    /// providers support `XOVER` or header compression without
    /// advertising either.
    pub async fn capabilities(&mut self) -> Result<Vec<String>, NntpError> {
        let st = self.exec("CAPABILITIES").await?;
        if st.code != 101 {
            return Err(NntpError::Unexpected {
                cmd: "CAPABILITIES".into(),
                line: st.into_line(),
            });
        }
        let mut raw = Vec::new();
        self.read_multiline_into(&mut raw).await?;
        Ok(String::from_utf8_lossy(&raw)
            .lines()
            .map(str::to_string)
            .collect())
    }

    /// Try to enable Highwinds-style header compression (`XFEATURE
    /// COMPRESS GZIP`). Returns whether the server accepted (290);
    /// anything else leaves the connection in plain mode - callers can
    /// always attempt this and fall back silently. Only OVER/XOVER
    /// reads change behavior; enable it on scan connections, never on
    /// article-body connections.
    ///
    /// `false` also covers a session that BROKE on the way (no status
    /// line came back), which is not a decline. That case is not lost:
    /// `exec` has latched `desynced`, so the caller's next command is
    /// refused with `Closed` rather than reading this one's late answer.
    pub async fn enable_header_gzip(&mut self) -> bool {
        if self.header_gzip {
            return true;
        }
        match self.exec("XFEATURE COMPRESS GZIP").await {
            Ok(st) if st.code == 290 => {
                self.header_gzip = true;
                true
            }
            _ => false,
        }
    }

    /// Whether header compression is active (see `enable_header_gzip`).
    pub fn header_gzip(&self) -> bool {
        self.header_gzip
    }

    /// RFC 8054: negotiate DEFLATE for the REST of this connection (both
    /// directions - overview text compresses ~10:1 on byte-throttled
    /// backbones; we have measured backbones where server-side
    /// compression CPU made the XFEATURE variant a LOSS - that is why
    /// callers gate on the CAPABILITIES advert and fall back
    /// hard). Consumes the connection: on Err the half-negotiated stream
    /// is unusable and has been dropped - reconnect uncompressed. Only
    /// the indexer scan path opts in; the download path never should
    /// (yEnc bodies don't compress, the CPU would be pure waste).
    /// Mutually exclusive with the XFEATURE gzip mode by construction:
    /// this wraps the whole transport, that one re-frames OVER reads.
    pub async fn enable_compression(mut self) -> Result<Connection, NntpError> {
        let st = self.exec("COMPRESS DEFLATE").await?;
        if st.code != 206 {
            return Err(NntpError::Unexpected {
                cmd: "COMPRESS DEFLATE".into(),
                line: st.into_line(),
            });
        }
        // Anything read past the 206 line is already deflate-stream
        // bytes - seed the adapter with it, then wrap the transport.
        let leftover = self.wire.take_buffered();
        let stream = self.wire.into_transport();
        let wrapped: Box<dyn Transport> = Box::new(DeflateTransport::new(stream, leftover));
        Ok(Connection {
            wire: Wire::buffered(wrapped),
            line: self.line,
            over_supported: self.over_supported,
            header_gzip: false,
            desynced: self.desynced,
            // The COMPRESS upgrade is a new transport around the same
            // socket, so a watcher installed before it keeps watching.
            over_progress: self.over_progress,
            // Same socket, so the same I/O driver.
            runtime: self.runtime,
        })
    }

    /// Select a group (`GROUP`) and return the counts the server reports
    /// for it.
    ///
    /// Selecting a group is per-connection state that later
    /// article-number commands read, so a caller driving several groups
    /// over one socket must re-issue this between them. A malformed
    /// count field degrades to 0 rather than failing the command; a
    /// non-211 status is a [`NntpError::Unexpected`].
    pub async fn group(&mut self, name: &str) -> Result<GroupInfo, NntpError> {
        let st = self.exec(&format!("GROUP {name}")).await?;
        if st.code != 211 {
            return Err(NntpError::Unexpected {
                cmd: format!("GROUP {name}"),
                line: st.into_line(),
            });
        }
        let mut parts = st.line().split_whitespace().skip(1);
        let mut next = || {
            parts
                .next()
                .and_then(|p| p.parse::<u64>().ok())
                .unwrap_or(0)
        };
        let count = next();
        let low = next();
        let high = next();
        // The article numbers are server-supplied and untrusted. A hostile or
        // buggy server can report `high = u64::MAX` or `low > high`, which the
        // scanner's chunk arithmetic (`lo + chunk - 1`, cursor increments)
        // would wrap - re-scanning ranges forever, i.e. a remotely triggered
        // hang. Reject internally inconsistent bounds at ingress; a genuine
        // group never approaches u64::MAX (article numbers are assigned
        // sequentially and reset well below that), so the ceiling below only
        // ever trips a poisoned response.
        // RFC 3977 §6.1.1.2 gives three legitimate EMPTY-group encodings, and
        // the one servers SHOULD use is `211 0 <high+1> <high>` - the high
        // water mark one BELOW the low water mark, retaining the real
        // high-water value. So `low == high + 1` is not an inconsistency: it
        // is the normal answer for a group whose articles have all expired,
        // and rejecting it would fail that group's scan on every pass forever.
        // Only a gap wider than that is genuinely self-contradictory.
        if low > high.saturating_add(1) {
            return Err(NntpError::Unexpected {
                cmd: format!("GROUP {name}"),
                line: format!("inconsistent bounds low={low} > high={high}"),
            });
        }
        // The scan cursor is an atomic `fetch_add`, which WRAPS. Keeping the
        // ceiling far below u64::MAX means `high + chunk·workers` can never
        // reach it, so a poisoned high-water mark cannot wrap the cursor back
        // to zero and walk the whole u64 space in OVER requests. Real article
        // numbers are assigned sequentially and never approach 2^62.
        if high >= 1 << 62 {
            return Err(NntpError::Unexpected {
                cmd: format!("GROUP {name}"),
                line: format!("implausible high-water mark {high}"),
            });
        }
        Ok(GroupInfo { count, low, high })
    }

    /// `LIST ACTIVE`: every group the server carries, with article
    /// ranges. Multi-megabyte on a full-feed server (~100k+ groups);
    /// the read is idle-bounded like every other multiline response.
    pub async fn list_active(&mut self) -> Result<Vec<ActiveGroup>, NntpError> {
        let st = self.exec("LIST ACTIVE").await?;
        if st.code != 215 {
            return Err(NntpError::Unexpected {
                cmd: "LIST ACTIVE".into(),
                line: st.into_line(),
            });
        }
        let mut raw = Vec::new();
        self.read_multiline_into(&mut raw).await?;
        Ok(parse_list_active(&raw))
    }

    /// `LIST NEWSGROUPS`: one-line descriptions. Optional on many binary
    /// providers - callers treat a rejection as "no descriptions".
    pub async fn list_newsgroups(&mut self) -> Result<Vec<(String, String)>, NntpError> {
        let st = self.exec("LIST NEWSGROUPS").await?;
        if st.code != 215 {
            return Err(NntpError::Unexpected {
                cmd: "LIST NEWSGROUPS".into(),
                line: st.into_line(),
            });
        }
        let mut raw = Vec::new();
        self.read_multiline_into(&mut raw).await?;
        Ok(parse_list_newsgroups(&raw))
    }

    /// Watch this connection's OVER body reads: every chunk taken off
    /// the wire is added to `counter` as it lands.
    ///
    /// For a caller whose own deadline is coarser than one OVER - the
    /// header scan collects WHOLE CHUNKS off a channel, and a 100k-row
    /// range on a slow link is minutes of perfectly healthy transfer
    /// that delivers nothing until it is finished - this is the
    /// difference between a no-progress deadline and a whole-chunk one.
    /// Relaxed both ways: the reader only ever needs to know the number
    /// MOVED, never what it is.
    pub fn note_over_progress(&mut self, counter: Arc<std::sync::atomic::AtomicU64>) {
        self.over_progress = Some(counter);
    }

    /// The runtime whose I/O driver this session's socket is registered
    /// with (see the field). A session is only usable while that runtime
    /// is alive, so anything that keeps one past the caller's own
    /// lifetime asks this first.
    pub fn runtime_id(&self) -> Option<tokio::runtime::Id> {
        self.runtime
    }

    /// OVER (falling back to XOVER) for an article-number range in the
    /// currently selected group.
    pub async fn over(&mut self, from: u64, to: u64) -> Result<Vec<OverEntry>, NntpError> {
        let mut st = if self.over_supported == Some(false) {
            // Known XOVER-only server: don't burn a round-trip on a
            // command it rejects (measured ~10-16 ms per chunk).
            self.exec(&format!("XOVER {from}-{to}")).await?
        } else {
            let st = self.exec(&format!("OVER {from}-{to}")).await?;
            if matches!(st.code, 224 | 423) {
                // 423 is an ANSWER, not a rejection: the server ran OVER
                // and found the range empty. Latching on it too matters
                // because the tip watcher's steady state IS the empty
                // range - without this the very first chunk it asks for
                // leaves the capability undecided, and every later empty
                // chunk pays a doomed XOVER round-trip forever.
                self.over_supported = Some(true);
            } else if matches!(st.code, 400 | 500 | 501) {
                // Some servers (Newshosting) reject OVER outright and
                // only implement the legacy XOVER, with nonstandard
                // error codes ("400 Unrecognized command"). Latch only
                // on unknown/unsupported-command codes - a transient
                // failure (e.g. 503) must not pin a compliant server
                // onto XOVER, which an RFC 3977-only server may not
                // implement at all.
                self.over_supported = Some(false);
            }
            st
        };
        // An empty range is already a complete answer, so it must not be
        // retried as XOVER - that is a round-trip spent to be told the
        // same thing, on every empty chunk, for the life of the process.
        if st.code != 224 && !matches!(st.code, 420 | 423) {
            st = self.exec(&format!("XOVER {from}-{to}")).await?;
        }
        if st.code != 224 {
            // A valid range that simply holds no articles answers 423 (RFC
            // 3977; INN says exactly this), or 420 on older servers. That is
            // an empty result, not a failure: an error here made every
            // resuming scan abandon its pass WITHOUT advancing its
            // high-water mark, so it asked for the same empty range forever.
            // Kept narrow on purpose - 411 no-such-group and every 5xx stay
            // errors, because those mean we learned nothing about the range.
            if matches!(st.code, 420 | 423) {
                return Ok(Vec::new());
            }
            return Err(NntpError::Unexpected {
                cmd: "OVER".into(),
                line: st.into_line(),
            });
        }
        let mut raw = Vec::new();
        // Credit the wire as it arrives, so a caller watching a whole
        // chunk can tell a slow OVER from a dead one. The two arms are
        // otherwise byte for byte what `read_multiline_into` and the
        // sink-less gzip read did: same bound, same ceiling, no floor.
        let watched = self.over_progress.is_some();
        let counter = self.over_progress.clone();
        // A plain local closure, not a boxed one: `Arrivals` is a
        // `&dyn Fn(u64) + Sync` and a Box of that is NOT Send, which is
        // enough to make this whole future unspawnable - and the scan
        // fan-out spawns it.
        let bump = move |n: u64| {
            if let Some(c) = &counter {
                c.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
            }
        };
        let arrivals: Arrivals<'_> = if watched { Some(&bump) } else { None };
        let body = if self.header_gzip {
            read_gzip_multiline_generic(&mut self.wire, &mut raw, arrivals).await
        } else {
            read_multiline_paced_noting(
                &mut self.wire,
                &mut raw,
                STREAM_IDLE_TIMEOUT,
                MAX_MULTILINE_BYTES,
                None,
                arrivals,
            )
            .await
        };
        if let Err(e) = body {
            // The body read died partway - a CRC/length mismatch or an
            // oversized block leaves the rest of the response (and for
            // TERMINATOR-variant servers a plain-text "." line) unread
            // on the wire. Latch the desync so this connection refuses
            // further commands rather than mis-attributing responses.
            self.desynced = true;
            return Err(e);
        }

        let mut entries = Vec::new();
        for line in raw.split(|&b| b == b'\n') {
            if let Some(e) = parse_over_line(line) {
                entries.push(e);
            }
        }
        Ok(entries)
    }

    /// Issue a BODY command without waiting for the response (pipelining).
    /// `message_id` must include the angle brackets.
    pub async fn send_body(&mut self, message_id: &str) -> Result<(), NntpError> {
        self.send_arg_unflushed("BODY ", message_id).await
    }

    /// §129 3g: the alignment fence, sent straight after a BODY on a
    /// provider whose refusals arrive bare.
    ///
    /// A bare "430 no such article" carries nothing the pool can check,
    /// so a response dropped upstream is invisible: every later read
    /// answers the slot behind, and a present article collects the
    /// refusal meant for the next one. An id-echoing provider is immune
    /// for free - `check_echoed_id` fails the first misaligned response
    /// and the session dies before anything is misfiled - and this is
    /// how a bare one gets the same protection: put a command in the
    /// stream whose answer cannot be mistaken for a BODY's. It rides
    /// the same pipeline, so it costs no round trip, and DATE is the
    /// cheapest thing a server can answer.
    pub async fn send_fence(&mut self) -> Result<(), NntpError> {
        self.send_unflushed("DATE").await
    }

    /// Read the answer to a [`Self::send_fence`]. Anything a BODY could
    /// have answered means the stream is off by one and this slot holds
    /// somebody else's response; anything else - 111, or an error from
    /// a server that does not implement DATE - is the fence's own
    /// answer, and alignment holds through it.
    ///
    /// Accepting the refusals is the point of not requiring 111: a
    /// provider that answers DATE with 500 is odd but harmless, while
    /// treating that as a desync would cut every session it ever gave
    /// us. A shifted BODY response cannot hide in that gap, because the
    /// codes a BODY answers with are exactly the ones rejected here.
    ///
    /// 223 IS IN THE SET TOO, since read-only sweep finding 12 (21 Sep
    /// 2026), and the sentence above is why it was not: BODY never
    /// answers 223, but a BODY is not the only thing this pipeline
    /// sends. STAT success is 223, and `stat_probe`
    /// (`NZBFAST_STAT_PROBE`, off by default) puts STATs in the same
    /// stream - so a DATE dropped upstream between two STATs read the
    /// second STAT's success as the fence's own answer, alignment held
    /// through it, and the desync was left for a later status to find.
    pub async fn read_fence(&mut self) -> Result<(), NntpError> {
        let st = self.read_status().await?;
        match st.code {
            222 | 220 | 223 | 423 | 430 | 451 => Err(NntpError::Unexpected {
                cmd: "DATE".into(),
                line: st.into_line(),
            }),
            _ => Ok(()),
        }
    }

    /// Read one BODY response into a caller-supplied buffer (buffer-pool
    /// friendly). `Ok(true)` on 222 with the raw dot-stuffed body appended
    /// to `out`; `Ok(false)` if the article is missing (423/430, plus
    /// Giganews's nonstandard `"451 0 <msgid>"` for removed/DMCA'd
    /// articles - the same shape `read_stat` already accepts).
    ///
    /// 451 belongs here for the same reason it belongs there, only the
    /// stakes are higher: on this path a protocol error is a SESSION
    /// failure, so it drops the connection and charges the session-backoff
    /// ladder. A takedown is hundreds of adjacent articles, so treating
    /// them as protocol errors retires every worker on that server against
    /// the give-up ceiling - turning "one removed file fails" into "the
    /// whole job fails" on a single-server setup. A removed article is a
    /// miss, not a broken conversation.
    ///
    /// `expected`: the message-id this response is being attributed to
    /// (with angle brackets). On the pipelined path attribution is
    /// positional, so when the status line echoes a DIFFERENT id the
    /// conversation has desynced and this errors ([`NntpError::IdMismatch`],
    /// a session-level failure). `None` skips the check (serial
    /// callers that own the whole conversation).
    ///
    /// `id_echoed`: whether this response's status line carried a
    /// (matching) message-id, on a hit as well as a miss. An un-echoed
    /// miss is positional-only evidence - if an upstream frontend
    /// dropped the previous pipelined response, this "430 no such
    /// article" belongs to the NEXT article - and the pool treats it as
    /// suspect rather than authoritative (see `handle_missing`). An
    /// echoed one is the opposite and is worth as much: it passed
    /// `check_echoed_id`, so it PROVES the socket was still aligned at
    /// this response, which is what bounds §129 3g's suspect window.
    ///
    /// `takedown`: set on a miss whose refusal says the article was
    /// removed rather than never seen (see [`takedown_flavoured`]).
    /// Hint only - the hit/miss verdict is unchanged either way.
    pub async fn read_body_into(
        &mut self,
        out: &mut Vec<u8>,
        expected: Option<&str>,
        arrivals: Arrivals<'_>,
        id_echoed: &std::sync::atomic::AtomicBool,
        takedown: &std::sync::atomic::AtomicBool,
    ) -> Result<bool, NntpError> {
        let st = self.read_status().await?;
        check_echoed_id(&st, expected)?;
        // A plausible id on the line already passed check_echoed_id, so
        // presence = confirmed echo - on a hit exactly as on a miss. It
        // only counts when the caller named the article it expected:
        // with `expected` None nothing was compared, and an id that was
        // never checked proves nothing about alignment.
        id_echoed.store(
            expected.is_some() && echoed_message_id(st.line_bytes()).is_some(),
            std::sync::atomic::Ordering::Release,
        );
        match st.code {
            222 => {
                // `arrivals` sees the body's chunks as they land (the
                // flat path's twin of the two-phase read's sink).
                read_multiline_paced_noting(
                    &mut self.wire,
                    out,
                    STREAM_IDLE_TIMEOUT,
                    MAX_MULTILINE_BYTES,
                    None,
                    arrivals,
                )
                .await?;
                Ok(true)
            }
            423 | 430 | 451 => {
                takedown.store(
                    takedown_flavoured(st.code, st.line_bytes()),
                    std::sync::atomic::Ordering::Release,
                );
                Ok(false)
            }
            _ => Err(NntpError::Unexpected {
                cmd: "BODY".into(),
                line: st.into_line(),
            }),
        }
    }

    /// [`Self::read_body_into`] decomposed into the two phases a flat
    /// whole-response timeout conflates:
    ///
    /// - **pre-byte** (`first_byte`): dispatch to status line. This is
    ///   where a dead connection sits, and where a tight adaptive bound
    ///   (the pool derives it from a per-server TTFB EWMA) detects it in
    ///   seconds instead of the flat timeout's worst case.
    /// - **post-byte** (`stall`): a per-read no-progress deadline on the
    ///   body. Any byte arriving resets it, so a slow-but-alive transfer
    ///   is never killed for taking longer than a flat cap - only a
    ///   genuine mid-body stall trips. On top of it rides the A6 rate
    ///   floor (`body_rate_floor`): a body must also average a very
    ///   low minimum rate over a rolling window, so a peer dribbling
    ///   single bytes cannot reset the idle deadline forever and squat
    ///   the connection slot for the run.
    ///
    /// Both expiries surface as [`NntpError::Timeout`]. Returns the
    /// measured time-to-status alongside the hit/miss so the caller can
    /// feed its EWMA (measured for misses too: a 430 is a healthy,
    /// timed response).
    pub async fn read_body_into_two_phase<'a>(
        &mut self,
        out: &mut Vec<u8>,
        expected: Option<&str>,
        first_byte: std::time::Duration,
        stall: impl Into<StallBound<'a>>,
    ) -> Result<(bool, std::time::Duration), NntpError> {
        let status_seen = std::sync::atomic::AtomicBool::new(false);
        let id_echoed = std::sync::atomic::AtomicBool::new(false);
        let takedown = std::sync::atomic::AtomicBool::new(false);
        self.read_body_into_two_phase_noting(
            out,
            expected,
            first_byte,
            stall,
            None,
            &status_seen,
            &id_echoed,
            &takedown,
        )
        .await
    }

    /// [`Self::read_body_into_two_phase`], additionally flipping
    /// `status_seen` the moment the status line lands - so a caller
    /// racing this read against a suspicion timer (the TODO 115 TTFB
    /// hedge) can tell "still in pre-byte silence" from "bytes are
    /// flowing, just slowly" without waiting for the read to finish.
    /// `arrivals` sees every 222 body chunk as it lands (see
    /// [`Arrivals`]); the status line and a refusal never reach it.
    #[expect(clippy::too_many_arguments)]
    pub async fn read_body_into_two_phase_noting<'a>(
        &mut self,
        out: &mut Vec<u8>,
        expected: Option<&str>,
        first_byte: std::time::Duration,
        stall: impl Into<StallBound<'a>>,
        arrivals: Arrivals<'_>,
        status_seen: &std::sync::atomic::AtomicBool,
        id_echoed: &std::sync::atomic::AtomicBool,
        takedown: &std::sync::atomic::AtomicBool,
    ) -> Result<(bool, std::time::Duration), NntpError> {
        let t0 = std::time::Instant::now();
        let st = match tokio::time::timeout(first_byte, self.read_status()).await {
            Err(_) => return Err(NntpError::Timeout),
            Ok(r) => r?,
        };
        status_seen.store(true, std::sync::atomic::Ordering::Release);
        let ttfb = t0.elapsed();
        check_echoed_id(&st, expected)?;
        // See `read_body_into`: a plausible id means it matched the
        // `expected` the caller named, hit or miss alike.
        id_echoed.store(
            expected.is_some() && echoed_message_id(st.line_bytes()).is_some(),
            std::sync::atomic::Ordering::Release,
        );
        match st.code {
            222 => {
                // The A6 floor rides only this read: the article body is
                // the one place a dribbling peer can hold a slot for a
                // whole run (scans and probes have their own budgets,
                // and the flat path is whole-response capped).
                read_multiline_paced_noting(
                    &mut self.wire,
                    out,
                    stall,
                    MAX_MULTILINE_BYTES,
                    body_rate_floor(),
                    arrivals,
                )
                .await?;
                Ok((true, ttfb))
            }
            423 | 430 | 451 => {
                takedown.store(
                    takedown_flavoured(st.code, st.line_bytes()),
                    std::sync::atomic::Ordering::Release,
                );
                Ok((false, ttfb))
            }
            _ => Err(NntpError::Unexpected {
                cmd: "BODY".into(),
                line: st.into_line(),
            }),
        }
    }

    /// Fetch an article's headers via HEAD. `Ok(Some(raw))` on 221 with the
    /// raw dot-stuffed header block appended, `Ok(None)` if the article is
    /// missing (423/430). Spot ingestion (M14j) uses this: the full spot
    /// XML rides in X-XML continuation headers, no body fetch needed.
    pub async fn head(&mut self, message_id: &str) -> Result<Option<Vec<u8>>, NntpError> {
        let st = self.exec(&format!("HEAD {message_id}")).await?;
        match st.code {
            221 => {
                let mut raw = Vec::new();
                self.read_multiline_into(&mut raw).await?;
                Ok(Some(raw))
            }
            // 451 for the same reason as STAT and BODY: a removed article
            // is a miss. Spot ingestion HEADs in batches, so a takedown
            // run would otherwise error out whole batches rather than
            // skipping the articles that are gone.
            423 | 430 | 451 => Ok(None),
            _ => Err(NntpError::Unexpected {
                cmd: "HEAD".into(),
                line: st.into_line(),
            }),
        }
    }

    /// Issue a STAT command without waiting for the response (pipelining).
    /// STAT transfers no body - ~50 bytes per round trip - which is what
    /// makes the pre-flight availability sweep near-free.
    pub async fn send_stat(&mut self, message_id: &str) -> Result<(), NntpError> {
        self.send_arg_unflushed("STAT ", message_id).await
    }

    /// Read one STAT response: `Ok(true)` if the article exists (223),
    /// `Ok(false)` if not (423/430, plus Giganews's nonstandard
    /// `"451 0 <msgid>"` for removed/DMCA'd articles - treating that as a
    /// protocol error threw away whole sample batches, so Giganews
    /// takedowns were never counted as misses).
    ///
    /// SERIAL callers only - one command in flight, so the reply cannot
    /// belong to anything but the id just sent and there is nothing to
    /// check it against. A caller that has more than one STAT on the
    /// wire wants [`Self::read_stat_checked`]; see there for what
    /// happens when it does not.
    pub async fn read_stat(&mut self) -> Result<bool, NntpError> {
        let st = self.read_status().await?;
        stat_verdict(st)
    }

    /// [`Self::read_stat`] for a PIPELINED sweep that owns its own
    /// socket: same command, same verdict alphabet (`stat_verdict`),
    /// plus the one thing positional attribution requires -
    /// `check_echoed_id` against the id this reply is being filed
    /// against.
    ///
    /// Every pipelined STAT reader here tracks its ids in a positional
    /// queue (a `VecDeque` in the pre-flight sweep, a receive counter
    /// in sysbench, a bare `for id in &ids` in the daemon's oracle
    /// sampler and health prober). All five called plain `read_stat`
    /// until 28 Aug 2026, which validates nothing: if a server or an
    /// upstream frontend under-replies once on the leg, EVERY later
    /// reply on it is filed against the wrong article for the rest of
    /// the leg. A shifted 430 marks a present article Missing across
    /// the server union, which in the pre-flight sweep is enough to
    /// drive a false Impossible fast-abort on a healthy post. Do not
    /// reintroduce it by reaching for `read_stat` in a loop that sent
    /// more than one STAT before reading.
    ///
    /// A MISSING echoed id is NOT an error, and that is load-bearing
    /// rather than lenient: all five real backbones answer a bare
    /// "430 no such article" with no id on it, so absence has to mean
    /// "no evidence" (see [`echoed_message_id`]). Only a PRESENT id
    /// that disagrees fails.
    ///
    /// This is the sibling to reach for rather than
    /// [`Self::read_stat_noting`], which wants a first-byte budget and
    /// three `&AtomicBool` out-params the pool needs and a sweep has no
    /// use for, and which moves the timeout inside.
    pub async fn read_stat_checked(&mut self, expected: Option<&str>) -> Result<bool, NntpError> {
        let st = self.read_status().await?;
        check_echoed_id(&st, expected)?;
        stat_verdict(st)
    }

    /// TODO 96.4: [`Self::read_stat`] for the PIPELINED path - the same
    /// command and the same verdict alphabet (`stat_verdict`, shared
    /// with the serial reader above), read with the attribution and
    /// alignment discipline [`Self::read_body_into`] applies to a BODY's.
    ///
    /// That discipline is the whole reason this exists rather than the
    /// pool calling `read_stat`: on a pipelined socket a response is
    /// attributed POSITIONALLY, so it has to pass `check_echoed_id` and
    /// report whether the id was echoed, or a dropped response upstream
    /// files this refusal against the article behind it - the §129 3g
    /// class. The pipelined sweeps (preflight, sysbench, the daemon's
    /// oracle sampler and health prober) need the id check and take it
    /// from [`Self::read_stat_checked`]; they have no suspicion timer
    /// to report an arrival to and no TTFB to bank, which is what this
    /// one adds on top. Only the genuinely SERIAL callers - scan's
    /// `stat_one` and the POST path, which send, flush and read inside
    /// one future - own the whole conversation and need none of it.
    ///
    /// `first_byte` bounds the wait for the status line, and
    /// `status_seen` reports its arrival to a caller racing a
    /// suspicion timer. There is no second phase: a STAT has no body to
    /// stall in the middle of.
    pub async fn read_stat_noting(
        &mut self,
        expected: Option<&str>,
        first_byte: std::time::Duration,
        status_seen: &std::sync::atomic::AtomicBool,
        id_echoed: &std::sync::atomic::AtomicBool,
        takedown: &std::sync::atomic::AtomicBool,
    ) -> Result<(bool, std::time::Duration), NntpError> {
        let t0 = std::time::Instant::now();
        let st = match tokio::time::timeout(first_byte, self.read_status()).await {
            Err(_) => return Err(NntpError::Timeout),
            Ok(r) => r?,
        };
        status_seen.store(true, std::sync::atomic::Ordering::Release);
        let ttfb = t0.elapsed();
        check_echoed_id(&st, expected)?;
        id_echoed.store(
            expected.is_some() && echoed_message_id(st.line_bytes()).is_some(),
            std::sync::atomic::Ordering::Release,
        );
        takedown.store(
            takedown_flavoured(st.code, st.line_bytes()),
            std::sync::atomic::Ordering::Release,
        );
        Ok((stat_verdict(st)?, ttfb))
    }

    /// Read one BODY response. `Ok(Some(raw))` on 222 (raw dot-stuffed body,
    /// ready for `yenc::decode`), `Ok(None)` if the article is missing.
    /// Serial path (one command in flight): no echoed-id enforcement.
    pub async fn read_body(&mut self) -> Result<Option<Vec<u8>>, NntpError> {
        let mut raw = Vec::with_capacity(800 * 1024);
        let id_echoed = std::sync::atomic::AtomicBool::new(false);
        let takedown = std::sync::atomic::AtomicBool::new(false);
        Ok(self
            .read_body_into(&mut raw, None, None, &id_echoed, &takedown)
            .await?
            .then_some(raw))
    }

    /// Polite disconnect - lets the server release the session immediately
    /// instead of waiting out a TCP timeout on an abrupt close. Hard-bounded:
    /// a peer can take the QUIT and never answer (seen live - a provider
    /// ACKed the QUIT at TCP level, sent no goodbye, and the unbounded read
    /// here parked a completed 190 GB job forever). Both results are
    /// discarded and dropping `self` closes the socket regardless, so the
    /// bound only caps how long we stay polite.
    pub async fn quit(mut self) {
        let _ = tokio::time::timeout(quit_bound(), async {
            let _ = self.send("QUIT").await;
            let _ = self.read_status().await;
        })
        .await;
    }

    /// RFC 3977 DATE: the cheapest thing that proves a session is still
    /// alive end to end. One line out, one line back, no state touched -
    /// which is what makes it the right keepalive and the right
    /// validation for a connection parked between jobs (see
    /// `crate::warmpool`). Bounded by `COMMAND_TIMEOUT` through
    /// `read_status`, so a peer that has gone mute fails rather than
    /// parking the caller.
    ///
    /// Any status other than 111 is still a live, responsive server, so
    /// it counts as success for liveness purposes; only an I/O or
    /// protocol failure means the session is gone - and a `400`, which
    /// is the server saying exactly that (RFC 3977 3.2.1: "service not
    /// available", and the server closes). A provider's idle reaper
    /// writes its `400 Idle timeout` and hangs up, so on a parked
    /// session that line is ALREADY in the buffer when the DATE goes out
    /// and reads as its answer: every liveness probe here (the warm
    /// pool's checkout and keepalive, the pool's held-session keepalive)
    /// called that session alive and handed out a socket the peer had
    /// closed. An error, so all three drop it through the arm they
    /// already have for a dead one.
    pub async fn date(&mut self) -> Result<Status, NntpError> {
        let st = self.exec("DATE").await?;
        if st.code == 400 {
            return Err(NntpError::Unexpected {
                cmd: "DATE".into(),
                line: st.into_line(),
            });
        }
        Ok(st)
    }

    /// Fetch one article body, blocking on the response (the serial path).
    pub async fn body(&mut self, message_id: &str) -> Result<Option<Vec<u8>>, NntpError> {
        self.send(&format!("BODY {message_id}")).await?;
        self.read_body().await
    }

    /// [`Connection::body`] under a caller-supplied byte ceiling.
    ///
    /// For callers spending bytes on their OWN curiosity rather than on
    /// the user's download - today that is pre-flight's block-size
    /// probe, which budgets 8 MiB for the whole probe. `body` bounds the
    /// read only at [`MAX_MULTILINE_BYTES`] (256 MiB), so a server that
    /// answers with one enormous well-formed article blows such a budget
    /// 32x over AND is decoded into a second body-sized Vec, both while
    /// the caller is still waiting to find out how big the answer was.
    /// Over budget is [`NntpError::TooLarge`], which leaves the socket
    /// mid-body: callers must drop or `quit` the connection rather than
    /// ask it anything else.
    pub async fn body_capped(
        &mut self,
        message_id: &str,
        max: usize,
    ) -> Result<Option<Vec<u8>>, NntpError> {
        self.send(&format!("BODY {message_id}")).await?;
        let st = self.read_status().await?;
        match st.code {
            222 => {
                let mut raw = Vec::with_capacity(max.min(800 * 1024));
                read_multiline_paced_max(&mut self.wire, &mut raw, STREAM_IDLE_TIMEOUT, max, None)
                    .await?;
                Ok(Some(raw))
            }
            423 | 430 | 451 => Ok(None),
            _ => Err(NntpError::Unexpected {
                cmd: "BODY".into(),
                line: st.into_line(),
            }),
        }
    }
}
// The multiline read cap - a child module (the `unit_tests` pattern
// below) so nntp.rs stays inside its size-gate entry.
#[cfg(test)]
mod capped_read_tests;
// The direct (into-the-Vec) body read and its in-place terminator
// scan across read boundaries, same pattern.
#[cfg(test)]
mod direct_read_tests;

// OVER/XOVER capability, fallback and body-path tests - a child module
// (the `unit_tests` pattern below) so nntp.rs stays inside its
// size-gate entry.
#[cfg(test)]
mod over_tests;

// Compression negotiation and BODY/STAT read-path tests - a child
// module (the `unit_tests` pattern below) so nntp.rs stays inside its
// size-gate entry.
#[cfg(test)]
mod compress_tests;

// Read-ladder unit tests (coverage §122.5) - a child module, the
// pool/unit_tests.rs pattern, so nntp.rs stays inside its size-gate
// entry while `super::*` keeps the private internals reachable.
#[cfg(test)]
mod unit_tests;

// DNS fault families (§129 3a) were `mod resolve_tests;` here until the
// nzbkit-base cut on 3 Sep 2026. Four of their tests drive a fleet
// through `pool::fetch_all_multi`, and `pool` is a SIBLING of this
// crate, not something under it - so the file went up to the facade
// whole, as `nzbkit`'s own `nntp_resolve_tests`. The one item it still
// reaches here, `dial_in_order`, is `#[doc(hidden)] pub` for it and for
// nothing else. (This named three until the Gemini 14 Oct 2026 sweep,
// L9; `CandidateWalk` and `dial_candidate_cap` no longer exist.)

#[cfg(test)]
mod dial_race_tests;

// TODO 358 item 14: the bind-address kill switch and HTTP CONNECT,
// driven through `Connection::connect`.
#[cfg(test)]
mod route_tests;
