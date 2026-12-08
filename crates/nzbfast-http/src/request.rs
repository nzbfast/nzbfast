//! The request a blocking handler holds, and the ways to answer it.

use std::io::{self, Cursor, Read};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::runtime::Handle;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};

use crate::body::OutBody;
use crate::types::{Header, HttpVersion, Method, Response};

/// The route back to the connection.
pub(crate) struct Reply {
    pub(crate) head: oneshot::Sender<http::Response<OutBody>>,
    pub(crate) handle: Handle,
    pub(crate) events: Arc<Semaphore>,
    pub(crate) stopping: watch::Receiver<bool>,
}

pub struct Request {
    pub(crate) method: Method,
    pub(crate) url: String,
    pub(crate) headers: Vec<Header>,
    pub(crate) remote_addr: Option<SocketAddr>,
    pub(crate) version: HttpVersion,
    pub(crate) secure: bool,
    pub(crate) body: Box<dyn Read + Send>,
    pub(crate) body_length: Option<usize>,
    pub(crate) body_buffered: bool,
    /// `None` for a [`TestRequest`], and once answered.
    pub(crate) reply: Option<Reply>,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Request({} {})", self.method, self.url)
    }
}

impl Request {
    pub fn method(&self) -> &Method {
        &self.method
    }

    /// Path and query, as received.
    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn headers(&self) -> &[Header] {
        &self.headers
    }

    pub fn remote_addr(&self) -> Option<&SocketAddr> {
        self.remote_addr.as_ref()
    }

    pub fn http_version(&self) -> &HttpVersion {
        &self.version
    }

    pub fn secure(&self) -> bool {
        self.secure
    }

    pub fn body_length(&self) -> Option<usize> {
        self.body_length
    }

    /// Whether the whole body is already in memory, so reading it cannot
    /// make a handler wait on the client.
    pub fn body_is_buffered(&self) -> bool {
        self.body_buffered
    }

    pub fn as_reader(&mut self) -> &mut dyn Read {
        &mut self.body
    }

    pub fn respond<R: Read>(mut self, response: Response<R>) -> io::Result<()> {
        let Some(reply) = self.reply.take() else {
            return Ok(());
        };
        let head_only = self.method == Method::Head;
        let is_h2 = self.version == HttpVersion(2, 0);
        // The request body is done with: let it start draining.
        drop(std::mem::replace(&mut self.body, Box::new(io::empty())));
        match send(reply, response, head_only, is_h2) {
            // The client left. There is nothing for a handler to do.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::ConnectionReset
                ) =>
            {
                Ok(())
            }
            other => other,
        }
    }

    /// Answer with a long-lived stream, and return at once.
    ///
    /// `next` is called on the server's blocking pool every `interval`; what
    /// it returns is sent (an empty chunk sends nothing) and `None` ends the
    /// stream. No thread is held between calls. Answers 503 and returns
    /// `false` when the server already carries as many streams as it allows.
    pub fn respond_events<F>(mut self, headers: Vec<Header>, interval: Duration, next: F) -> bool
    where
        F: FnMut() -> Option<Vec<u8>> + Send + 'static,
    {
        let Some(reply) = self.reply.take() else {
            return false;
        };
        if self.method == Method::Head {
            let mut head = http::Response::new(OutBody::empty());
            copy_headers(&headers, head.headers_mut());
            return reply.head.send(head).is_ok();
        }
        let Ok(permit) = reply.events.clone().try_acquire_owned() else {
            self.reply = Some(reply);
            let mut busy = Response::from_string("too many event streams").with_status_code(503);
            for h in headers {
                if h.field
                    .as_str()
                    .get(..15)
                    .is_some_and(|p| p.eq_ignore_ascii_case("access-control-"))
                    || h.field.equiv("Vary")
                {
                    busy.add_header(h);
                }
            }
            let _ = self.respond(busy);
            return false;
        };
        let (tx, body) = OutBody::stream(None);
        let mut head = http::Response::new(body);
        copy_headers(&headers, head.headers_mut());
        if reply.head.send(head).is_err() {
            return false;
        }
        reply
            .handle
            .spawn(feed(tx, interval, next, reply.stopping, permit));
        true
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        // A handler that drops a request unanswered (or panics) still owes
        // the client a response.
        if let Some(reply) = self.reply.take() {
            let mut resp = http::Response::new(OutBody::empty());
            *resp.status_mut() = http::StatusCode::INTERNAL_SERVER_ERROR;
            let _ = reply.head.send(resp);
        }
    }
}

async fn feed<F>(
    tx: mpsc::Sender<io::Result<Bytes>>,
    interval: Duration,
    mut next: F,
    mut stopping: watch::Receiver<bool>,
    _permit: OwnedSemaphorePermit,
) where
    F: FnMut() -> Option<Vec<u8>> + Send + 'static,
{
    loop {
        let Ok((back, chunk)) = tokio::task::spawn_blocking(move || {
            let chunk = next();
            (next, chunk)
        })
        .await
        else {
            return;
        };
        next = back;
        let Some(chunk) = chunk else { return };
        if !chunk.is_empty() && tx.send(Ok(Bytes::from(chunk))).await.is_err() {
            return;
        }
        tokio::select! {
            () = tokio::time::sleep(interval) => {}
            () = tx.closed() => return,
            _ = stopping.changed() => return,
        }
    }
}

fn copy_headers(from: &[Header], to: &mut http::HeaderMap) {
    for h in from {
        // A name or value that cannot go on the wire (CR, LF, NUL) is
        // dropped rather than written.
        if let (Ok(name), Ok(value)) = (
            http::HeaderName::from_bytes(h.field.as_str().as_bytes()),
            http::HeaderValue::from_str(&h.value),
        ) {
            to.append(name, value);
        }
    }
}

fn send<R: Read>(
    reply: Reply,
    response: Response<R>,
    head_only: bool,
    is_h2: bool,
) -> io::Result<()> {
    let Response {
        status,
        headers,
        mut reader,
        length,
        in_memory,
        close,
    } = response;
    let status =
        http::StatusCode::from_u16(status.0).unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR);
    let bodiless = head_only
        || status.is_informational()
        || status == http::StatusCode::NO_CONTENT
        || status == http::StatusCode::NOT_MODIFIED;

    let build = |body: OutBody| {
        let mut resp = http::Response::new(body);
        *resp.status_mut() = status;
        copy_headers(&headers, resp.headers_mut());
        if close && !is_h2 {
            resp.headers_mut().insert(
                http::header::CONNECTION,
                http::HeaderValue::from_static("close"),
            );
        }
        resp
    };
    let gone = || io::Error::from(io::ErrorKind::BrokenPipe);

    if bodiless {
        let mut resp = build(OutBody::empty());
        // HEAD advertises the length its GET would have had.
        if let (true, Some(n)) = (head_only, length) {
            resp.headers_mut()
                .insert(http::header::CONTENT_LENGTH, n.into());
        }
        return reply.head.send(resp).map_err(|_| gone());
    }

    if in_memory {
        let mut data = Vec::with_capacity(length.unwrap_or(0));
        reader.read_to_end(&mut data)?;
        let resp = build(OutBody::Full(Some(Bytes::from(data))));
        return reply.head.send(resp).map_err(|_| gone());
    }

    let (tx, body) = OutBody::stream(length.map(|n| n as u64));
    reply.head.send(build(body)).map_err(|_| gone())?;
    let mut left = length.map(|n| n as u64);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let want = left.map_or(buf.len(), |n| n.min(buf.len() as u64) as usize);
        if want == 0 {
            return Ok(());
        }
        let failure = match reader.read(&mut buf[..want]) {
            Ok(0) if left.is_none() => return Ok(()),
            Ok(0) => io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "body ended short of its length",
            ),
            Ok(n) => {
                if let Some(left) = &mut left {
                    *left -= n as u64;
                }
                tx.blocking_send(Ok(Bytes::copy_from_slice(&buf[..n])))
                    .map_err(|_| gone())?;
                continue;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => e,
        };
        let kind = failure.kind();
        let _ = tx.blocking_send(Err(io::Error::new(kind, failure.to_string())));
        return Err(failure);
    }
}

/// A request built by hand, for handler tests.
pub struct TestRequest {
    inner: Request,
}

impl Default for TestRequest {
    fn default() -> TestRequest {
        TestRequest::new()
    }
}

impl TestRequest {
    pub fn new() -> TestRequest {
        TestRequest {
            inner: Request {
                method: Method::Get,
                url: "/".to_string(),
                headers: Vec::new(),
                remote_addr: Some(SocketAddr::from(([127, 0, 0, 1], 23456))),
                version: HttpVersion(1, 1),
                secure: false,
                body: Box::new(io::empty()),
                body_length: Some(0),
                body_buffered: true,
                reply: None,
            },
        }
    }

    pub fn with_method(mut self, method: Method) -> TestRequest {
        self.inner.method = method;
        self
    }

    pub fn with_path(mut self, path: &str) -> TestRequest {
        self.inner.url = path.to_string();
        self
    }

    pub fn with_header(mut self, header: Header) -> TestRequest {
        self.inner.headers.push(header);
        self
    }

    pub fn with_remote_addr(mut self, addr: SocketAddr) -> TestRequest {
        self.inner.remote_addr = Some(addr);
        self
    }

    pub fn with_body(mut self, body: &'static str) -> TestRequest {
        self.inner.body_length = Some(body.len());
        self.inner.body = Box::new(Cursor::new(body.as_bytes()));
        self
    }
}

impl From<TestRequest> for Request {
    fn from(test: TestRequest) -> Request {
        test.inner
    }
}
