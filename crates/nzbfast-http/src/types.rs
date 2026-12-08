//! Headers, methods, responses and the admission budget.

use std::fmt;
use std::io::{Cursor, Read};
use std::str::FromStr;
use std::time::Duration;

/// A string known to be ASCII.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsciiString(String);

impl AsciiString {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn from_ascii(bytes: &[u8]) -> Result<AsciiString, ()> {
        match std::str::from_utf8(bytes) {
            Ok(s) if s.is_ascii() => Ok(AsciiString(s.to_string())),
            _ => Err(()),
        }
    }
}

impl std::ops::Deref for AsciiString {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AsciiString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A header's name. Comparisons ignore case.
#[derive(Debug, Clone)]
pub struct HeaderField(AsciiString);

impl HeaderField {
    pub fn as_str(&self) -> &AsciiString {
        &self.0
    }

    pub fn equiv(&self, other: &str) -> bool {
        other.eq_ignore_ascii_case(&self.0)
    }
}

impl PartialEq for HeaderField {
    fn eq(&self, other: &HeaderField) -> bool {
        self.equiv(&other.0)
    }
}

impl fmt::Display for HeaderField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Header {
    pub field: HeaderField,
    pub value: AsciiString,
}

impl Header {
    /// `Err` for anything non-ASCII. A CR or LF is refused when the header
    /// is put on the wire.
    #[allow(clippy::result_unit_err)]
    pub fn from_bytes<K: AsRef<[u8]>, V: AsRef<[u8]>>(field: K, value: V) -> Result<Header, ()> {
        Ok(Header {
            field: HeaderField(AsciiString::from_ascii(field.as_ref())?),
            value: AsciiString::from_ascii(value.as_ref())?,
        })
    }
}

impl FromStr for Header {
    type Err = ();

    fn from_str(input: &str) -> Result<Header, ()> {
        let (field, value) = input.split_once(':').ok_or(())?;
        if field.contains(char::is_whitespace) {
            return Err(());
        }
        Header::from_bytes(field, value.trim())
    }
}

impl fmt::Display for Header {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Method {
    Get,
    Head,
    Post,
    Put,
    Delete,
    Connect,
    Options,
    Trace,
    Patch,
    NonStandard(String),
}

impl Method {
    pub fn as_str(&self) -> &str {
        match self {
            Method::Get => "GET",
            Method::Head => "HEAD",
            Method::Post => "POST",
            Method::Put => "PUT",
            Method::Delete => "DELETE",
            Method::Connect => "CONNECT",
            Method::Options => "OPTIONS",
            Method::Trace => "TRACE",
            Method::Patch => "PATCH",
            Method::NonStandard(s) => s,
        }
    }
}

impl From<&str> for Method {
    fn from(s: &str) -> Method {
        match s {
            "GET" => Method::Get,
            "HEAD" => Method::Head,
            "POST" => Method::Post,
            "PUT" => Method::Put,
            "DELETE" => Method::Delete,
            "CONNECT" => Method::Connect,
            "OPTIONS" => Method::Options,
            "TRACE" => Method::Trace,
            "PATCH" => Method::Patch,
            other => Method::NonStandard(other.to_string()),
        }
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusCode(pub u16);

impl From<u16> for StatusCode {
    fn from(code: u16) -> StatusCode {
        StatusCode(code)
    }
}

impl From<i32> for StatusCode {
    fn from(code: i32) -> StatusCode {
        StatusCode(u16::try_from(code).unwrap_or(500))
    }
}

impl PartialEq<u16> for StatusCode {
    fn eq(&self, other: &u16) -> bool {
        self.0 == *other
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct HttpVersion(pub u8, pub u8);

/// A response whose body is read from `R`.
///
/// Built with `from_string` / `from_data` / `empty`, the body is already in
/// memory: `respond` hands it over and returns without waiting for the
/// client. Built with [`Response::new`], it is streamed, and `respond`
/// returns only when the whole of it has been handed to the connection.
pub struct Response<R> {
    pub(crate) status: StatusCode,
    pub(crate) headers: Vec<Header>,
    pub(crate) reader: R,
    pub(crate) length: Option<usize>,
    pub(crate) in_memory: bool,
    pub(crate) close: bool,
}

impl<R: Read> Response<R> {
    /// A streamed response. `length` of `None` sends it chunked (or, to an
    /// HTTP/1.0 client, delimited by closing the connection).
    pub fn new(
        status: StatusCode,
        headers: Vec<Header>,
        reader: R,
        length: Option<usize>,
        _additional_headers: Option<()>,
    ) -> Response<R> {
        let mut resp = Response {
            status,
            headers: Vec::with_capacity(headers.len()),
            reader,
            length,
            in_memory: false,
            close: false,
        };
        for h in headers {
            resp.add_header(h);
        }
        resp
    }

    /// Framing and connection headers are the server's to write and are
    /// dropped here (`Connection: close` is remembered so HTTP/1 closes
    /// after replying); `Content-Length` sets the body length; a second
    /// `Content-Type` replaces the first.
    pub fn add_header(&mut self, header: impl Into<Header>) {
        let header = header.into();
        let f = &header.field;
        if f.equiv("Connection") {
            if header
                .value
                .split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("close"))
            {
                self.close = true;
            }
            return;
        }
        if f.equiv("Trailer") || f.equiv("Transfer-Encoding") || f.equiv("Upgrade") {
            return;
        }
        if f.equiv("Content-Length") {
            if let Ok(n) = header.value.parse() {
                self.length = Some(n);
            }
            return;
        }
        if f.equiv("Content-Type")
            && let Some(old) = self
                .headers
                .iter_mut()
                .find(|h| h.field.equiv("Content-Type"))
        {
            old.value = header.value;
            return;
        }
        self.headers.push(header);
    }

    pub fn with_header(mut self, header: impl Into<Header>) -> Self {
        self.add_header(header);
        self
    }

    pub fn with_status_code(mut self, code: impl Into<StatusCode>) -> Self {
        self.status = code.into();
        self
    }

    /// Kept for callers that ask for identity framing: a response of known
    /// length is always sent with `Content-Length` here.
    pub fn with_chunked_threshold(self, _length: usize) -> Self {
        self
    }

    pub fn status_code(&self) -> StatusCode {
        self.status
    }

    pub fn data_length(&self) -> Option<usize> {
        self.length
    }

    pub fn headers(&self) -> &[Header] {
        &self.headers
    }

    pub fn into_reader(self) -> R {
        self.reader
    }
}

impl Response<Cursor<Vec<u8>>> {
    pub fn from_data<D: Into<Vec<u8>>>(data: D) -> Response<Cursor<Vec<u8>>> {
        let data = data.into();
        let length = Some(data.len());
        Response {
            status: StatusCode(200),
            headers: Vec::new(),
            reader: Cursor::new(data),
            length,
            in_memory: true,
            close: false,
        }
    }

    pub fn from_string<S: Into<String>>(data: S) -> Response<Cursor<Vec<u8>>> {
        let data: String = data.into();
        let mut resp = Response::from_data(data.into_bytes());
        resp.add_header(Header {
            field: HeaderField(AsciiString("Content-Type".into())),
            value: AsciiString("text/plain; charset=UTF-8".into()),
        });
        resp
    }
}

impl Response<std::io::Empty> {
    pub fn empty(code: impl Into<StatusCode>) -> Response<std::io::Empty> {
        Response {
            status: code.into(),
            headers: Vec::new(),
            reader: std::io::empty(),
            length: Some(0),
            in_memory: true,
            close: false,
        }
    }
}

/// What one connection, and one request on it, may cost.
#[derive(Debug, Clone)]
pub struct ServerLimits {
    /// Concurrent connections. Past it a new one is closed at once.
    pub max_connections: usize,
    /// Total time for a request line plus headers (and for an idle
    /// keep-alive connection to send its next one). Also bounds the TLS
    /// handshake.
    pub header_deadline: Duration,
    /// Longest request target.
    pub max_request_line: usize,
    /// Longest single header.
    pub max_header_line: usize,
    /// Total bytes of request line plus headers.
    pub max_header_bytes: usize,
    /// Most header fields in one request.
    pub max_headers: usize,
    /// How long a request body may move nothing much before the
    /// sustained-rate floor applies; also the longest single silence.
    pub body_grace: Duration,
    /// Minimum sustained request-body rate, bytes per second.
    pub min_body_rate: u64,
    /// Absolute ceiling on one request body.
    pub max_body_time: Duration,
    /// As `body_grace`, for response writes. Only time spent blocked on the
    /// socket counts, so a `/stream` waiting on articles is not charged.
    pub write_grace: Duration,
    /// Minimum sustained response-write rate, bytes per second.
    pub min_write_rate: u64,
    /// Most unread body bytes worth discarding to keep a connection alive.
    pub max_drain: usize,
    /// How long that discarding may take.
    pub max_drain_time: Duration,
    /// Concurrent event streams ([`crate::Request::respond_events`]).
    pub max_event_streams: usize,
}

impl Default for ServerLimits {
    fn default() -> ServerLimits {
        ServerLimits {
            // A browser opens ~6, the *arrs a couple, /stream caps at 64.
            max_connections: 256,
            header_deadline: Duration::from_secs(30),
            max_request_line: 8 * 1024,
            max_header_line: 8 * 1024,
            max_header_bytes: 64 * 1024,
            max_headers: 100,
            body_grace: Duration::from_secs(30),
            // A 256 MiB NZB on a bad link beats this easily; a drip does not.
            min_body_rate: 8 * 1024,
            max_body_time: Duration::from_secs(3600),
            write_grace: Duration::from_secs(30),
            min_write_rate: 2 * 1024,
            max_drain: 1024 * 1024,
            max_drain_time: Duration::from_secs(2),
            max_event_streams: 32,
        }
    }
}
