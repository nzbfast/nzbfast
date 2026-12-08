//! Listening, TLS, the hyper connections and the queue handlers pull from.

use std::collections::VecDeque;
use std::error::Error;
use std::io::{self, Cursor};
use std::net::{SocketAddr, TcpListener, ToSocketAddrs};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, mpsc as std_mpsc};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::runtime::{Handle, Runtime};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot, watch};
use tokio_rustls::TlsAcceptor;

use crate::body::{OutBody, WireBody, preread};
use crate::io::BoundedIo;
use crate::request::{Reply, Request};
use crate::types::{Header, HttpVersion, Method, ServerLimits};

type BoxError = Box<dyn Error + Send + Sync + 'static>;

/// A `Content-Length` bigger than any body we take is a malformed request.
const MAX_CONTENT_LENGTH: u64 = 1 << 30;
/// A body this small is read before a handler sees the request.
const PREREAD_MAX: u64 = 1024;
/// Streams one HTTP/2 connection may have open.
const MAX_H2_STREAMS: u32 = 32;
/// How long an HTTP/2 connection with nothing in flight is kept.
const H2_IDLE: Duration = Duration::from_secs(60);
/// How long closing the server waits for replies still being written.
const CLOSE_GRACE: Duration = Duration::from_secs(2);

/// A prebuilt TLS configuration. Certificate loading, validation and the
/// choice of crypto provider belong to the caller.
pub struct SslConfig {
    pub server_config: Arc<rustls::ServerConfig>,
}

#[derive(Debug, Clone, Copy)]
pub struct ListenAddr(SocketAddr);

impl ListenAddr {
    pub fn to_ip(self) -> Option<SocketAddr> {
        Some(self.0)
    }
}

impl std::fmt::Display for ListenAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

struct Queue {
    waiting: Mutex<VecDeque<(Request, OwnedSemaphorePermit)>>,
    arrived: Condvar,
}

impl Queue {
    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<(Request, OwnedSemaphorePermit)>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What every connection shares.
struct Shared {
    limits: ServerLimits,
    queue: Arc<Queue>,
    room: Arc<Semaphore>,
    events: Arc<Semaphore>,
    stopping: watch::Receiver<bool>,
    handle: Handle,
    secure: bool,
}

pub struct Server {
    addr: SocketAddr,
    queue: Arc<Queue>,
    room: Arc<Semaphore>,
    stop: watch::Sender<bool>,
    closed: Mutex<std_mpsc::Receiver<()>>,
    runtime: Option<Runtime>,
}

impl Server {
    pub fn http<A: ToSocketAddrs>(addr: A) -> Result<Server, BoxError> {
        Server::from_listener(TcpListener::bind(addr)?, None, ServerLimits::default())
    }

    pub fn http_with_limits<A: ToSocketAddrs>(
        addr: A,
        limits: ServerLimits,
    ) -> Result<Server, BoxError> {
        Server::from_listener(TcpListener::bind(addr)?, None, limits)
    }

    pub fn https<A: ToSocketAddrs>(addr: A, ssl: SslConfig) -> Result<Server, BoxError> {
        Server::from_listener(TcpListener::bind(addr)?, Some(ssl), ServerLimits::default())
    }

    pub fn from_listener(
        listener: TcpListener,
        ssl: Option<SslConfig>,
        limits: ServerLimits,
    ) -> Result<Server, BoxError> {
        let addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("http")
            .enable_all()
            .build()?;
        let listener = {
            let _inside = runtime.enter();
            tokio::net::TcpListener::from_std(listener)?
        };
        let tls = ssl.map(|ssl| {
            let mut config = (*ssl.server_config).clone();
            config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            TlsAcceptor::from(Arc::new(config))
        });
        let queue = Arc::new(Queue {
            waiting: Mutex::new(VecDeque::new()),
            arrived: Condvar::new(),
        });
        let (stop, stopping) = watch::channel(false);
        let (closed_tx, closed) = std_mpsc::channel();
        let room = Arc::new(Semaphore::new(limits.max_connections));
        let shared = Arc::new(Shared {
            room: room.clone(),
            events: Arc::new(Semaphore::new(limits.max_event_streams)),
            queue: queue.clone(),
            stopping,
            handle: runtime.handle().clone(),
            secure: tls.is_some(),
            limits,
        });
        runtime.spawn(accept(listener, tls, shared, closed_tx));
        Ok(Server {
            addr,
            queue,
            room,
            stop,
            closed: Mutex::new(closed),
            runtime: Some(runtime),
        })
    }

    pub fn server_addr(&self) -> ListenAddr {
        ListenAddr(self.addr)
    }

    /// The next request, or `None` if none arrived within `timeout`.
    pub fn recv_timeout(&self, timeout: Duration) -> io::Result<Option<Request>> {
        let deadline = Instant::now() + timeout;
        let mut waiting = self.queue.lock();
        loop {
            if let Some((request, _room)) = waiting.pop_front() {
                return Ok(Some(request));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            waiting = self
                .queue
                .arrived
                .wait_timeout(waiting, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Every request, as it arrives, for as long as the server lives.
    pub fn incoming_requests(&self) -> impl Iterator<Item = Request> + '_ {
        std::iter::from_fn(|| self.recv().ok())
    }

    pub fn recv(&self) -> io::Result<Request> {
        loop {
            if let Some(request) = self.recv_timeout(Duration::from_secs(3600))? {
                return Ok(request);
            }
        }
    }
}

impl Drop for Server {
    /// Closes the listener before returning, so the port can be bound again,
    /// then gives replies in flight a moment to reach their clients.
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        // Wake and reject queued waiters before draining so freed permits
        // cannot push fresh requests behind the drain.
        self.room.close();
        let closed = self
            .closed
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        // First message: the listener is gone.
        let _ = closed.recv_timeout(CLOSE_GRACE);
        // Unread requests are answered 500 by their `Drop`.
        let unread: Vec<_> = self.queue.lock().drain(..).collect();
        drop(unread);
        // Second: the connections have finished.
        let _ = closed.recv_timeout(CLOSE_GRACE);
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

async fn accept(
    listener: tokio::net::TcpListener,
    tls: Option<TlsAcceptor>,
    shared: Arc<Shared>,
    closed: std_mpsc::Sender<()>,
) {
    let slots = Arc::new(Semaphore::new(shared.limits.max_connections));
    let live = Arc::new(AtomicUsize::new(0));
    let mut stopping = shared.stopping.clone();
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            _ = stopping.changed() => break,
        };
        let (socket, peer) = match accepted {
            Ok(pair) => pair,
            Err(e) => {
                // ECONNABORTED and descriptor exhaustion pass; giving up
                // would leave the daemon running and deaf.
                log::warn!("http: accept failed, still listening: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let _ = socket.set_nodelay(true);
        let io = BoundedIo::new(socket, &shared.limits);
        let tls = tls.clone();
        let shared = shared.clone();
        let live = live.clone();
        live.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            let _slot = slot;
            let _live = Counted(live);
            match tls {
                None => serve_h1(io, peer, shared).await,
                Some(tls) => {
                    let handshake =
                        tokio::time::timeout(shared.limits.header_deadline, tls.accept(io));
                    let Ok(Ok(stream)) = handshake.await else {
                        return;
                    };
                    if stream.get_ref().1.alpn_protocol() == Some(b"h2") {
                        serve_h2(stream, peer, shared).await;
                    } else {
                        serve_h1(stream, peer, shared).await;
                    }
                }
            }
        });
    }
    drop(listener);
    let _ = closed.send(());
    let deadline = Instant::now() + CLOSE_GRACE;
    while live.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let _ = closed.send(());
}

struct Counted(Arc<AtomicUsize>);

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn serve_h1<I>(io: I, peer: SocketAddr, shared: Arc<Shared>)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut stopping = shared.stopping.clone();
    let per_request = shared.clone();
    let service = hyper::service::service_fn(move |req| handle(req, peer, per_request.clone()));
    let conn = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(shared.limits.header_deadline)
        .max_headers(shared.limits.max_headers)
        .max_buf_size(shared.limits.max_header_bytes + 8 * 1024)
        .title_case_headers(true)
        .serve_connection(TokioIo::new(io), service);
    let mut conn = std::pin::pin!(conn);
    tokio::select! {
        _ = conn.as_mut() => return,
        _ = stopping.changed() => {}
    }
    conn.as_mut().graceful_shutdown();
    let _ = conn.await;
}

/// A response body that counts as in flight until it has been written.
struct Tracked {
    body: OutBody,
    _count: Counted,
}

impl Body for Tracked {
    type Data = bytes::Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<bytes::Bytes>, io::Error>>> {
        Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

async fn serve_h2<I>(io: I, peer: SocketAddr, shared: Arc<Shared>)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut stopping = shared.stopping.clone();
    let busy = Arc::new(AtomicUsize::new(0));
    let per_request = shared.clone();
    let in_flight = busy.clone();
    let service = hyper::service::service_fn(move |req| {
        let shared = per_request.clone();
        in_flight.fetch_add(1, Ordering::SeqCst);
        let count = Counted(in_flight.clone());
        async move {
            let resp = handle(req, peer, shared).await?;
            Ok::<_, io::Error>(resp.map(|body| Tracked {
                body,
                _count: count,
            }))
        }
    });
    let conn = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
        .timer(TokioTimer::new())
        .max_concurrent_streams(MAX_H2_STREAMS)
        .max_header_list_size(shared.limits.max_header_bytes as u32)
        .keep_alive_interval(shared.limits.header_deadline)
        .keep_alive_timeout(shared.limits.header_deadline)
        .serve_connection(TokioIo::new(io), service);
    let mut conn = std::pin::pin!(conn);
    // A peer that answers pings but asks for nothing must not keep a slot.
    let tick = Duration::from_secs(5);
    let mut idle = Duration::ZERO;
    loop {
        tokio::select! {
            _ = conn.as_mut() => return,
            _ = stopping.changed() => break,
            () = tokio::time::sleep(tick) => {
                idle = if busy.load(Ordering::SeqCst) == 0 { idle + tick } else { Duration::ZERO };
                if idle >= H2_IDLE {
                    break;
                }
            }
        }
    }
    conn.as_mut().graceful_shutdown();
    let _ = tokio::time::timeout(CLOSE_GRACE, conn).await;
}

fn refuse(status: u16, version: http::Version) -> http::Response<OutBody> {
    let mut resp = http::Response::new(OutBody::empty());
    *resp.status_mut() =
        http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::BAD_REQUEST);
    if version < http::Version::HTTP_2 {
        resp.headers_mut().insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("close"),
        );
    }
    resp
}

/// The checks hyper does not make: size limits and framing this server will
/// not guess at.
fn admit(parts: &http::request::Parts, limits: &ServerLimits) -> Result<Vec<Header>, u16> {
    let target = parts.uri.path_and_query().map_or(0, |p| p.as_str().len());
    if target + parts.method.as_str().len() > limits.max_request_line {
        return Err(414);
    }
    if parts.headers.len() > limits.max_headers {
        return Err(431);
    }
    let mut total = target;
    let mut headers = Vec::with_capacity(parts.headers.len() + 1);
    for (name, value) in &parts.headers {
        let size = name.as_str().len() + value.len();
        total += size;
        if size > limits.max_header_line || total > limits.max_header_bytes {
            return Err(431);
        }
        headers.push(Header::from_bytes(name.as_str(), value.as_bytes()).map_err(|()| 400u16)?);
    }
    let count = |name| parts.headers.get_all(name).iter().count();
    let lengths = count(http::header::CONTENT_LENGTH);
    let codings = count(http::header::TRANSFER_ENCODING);
    if codings > 1 || (codings > 0 && lengths > 0) {
        return Err(400);
    }
    for value in parts.headers.get_all(http::header::CONTENT_LENGTH) {
        let text = value.to_str().map_err(|_| 400u16)?;
        let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
        match text.parse::<u64>() {
            Ok(n) if digits && n <= MAX_CONTENT_LENGTH => {}
            _ => return Err(400),
        }
    }
    // HTTP/2 names the host in `:authority`; handlers read `Host`.
    if !parts.headers.contains_key(http::header::HOST)
        && let Some(authority) = parts.uri.authority()
        && let Ok(host) = Header::from_bytes("host", authority.as_str())
    {
        headers.push(host);
    }
    Ok(headers)
}

async fn handle(
    req: http::Request<Incoming>,
    peer: SocketAddr,
    shared: Arc<Shared>,
) -> Result<http::Response<OutBody>, io::Error> {
    let (parts, body) = req.into_parts();
    let headers = match admit(&parts, &shared.limits) {
        Ok(headers) => headers,
        Err(status) => return Ok(refuse(status, parts.version)),
    };
    let expects_continue = parts
        .headers
        .get_all(http::header::EXPECT)
        .iter()
        .any(|v| v.as_bytes().eq_ignore_ascii_case(b"100-continue"));
    let length = body.size_hint().exact();
    let buffered =
        length == Some(0) || (!expects_continue && length.is_some_and(|n| n <= PREREAD_MAX));
    let body: Box<dyn io::Read + Send> = if length == Some(0) {
        Box::new(io::empty())
    } else if buffered {
        // Read here, not by a handler: a small body that dribbles in costs
        // a connection slot and nothing else.
        match preread(body, shared.limits.clone()).await {
            Ok(data) => Box::new(Cursor::new(data)),
            Err(_) => return Ok(refuse(408, parts.version)),
        }
    } else {
        Box::new(WireBody::new(
            body,
            shared.limits.clone(),
            shared.handle.clone(),
            expects_continue,
        ))
    };

    let secure = shared.secure;
    let url = match (parts.version, parts.uri.scheme()) {
        // Absolute-form on HTTP/1 is kept whole; on HTTP/2 the scheme and
        // authority are always there and are not part of the path.
        (v, Some(_)) if v < http::Version::HTTP_2 => parts.uri.to_string(),
        _ => parts
            .uri
            .path_and_query()
            .map_or_else(|| parts.uri.to_string(), |p| p.as_str().to_string()),
    };
    let version = match parts.version {
        http::Version::HTTP_10 => HttpVersion(1, 0),
        http::Version::HTTP_2 => HttpVersion(2, 0),
        _ => HttpVersion(1, 1),
    };

    let mut stopping = shared.stopping.clone();
    if *stopping.borrow_and_update() {
        return Ok(refuse(503, parts.version));
    }
    let room = tokio::select! {
        acquired = shared.room.clone().acquire_owned() => match acquired {
            Ok(room) => room,
            Err(_) => return Ok(refuse(503, parts.version)),
        },
        _ = stopping.changed() => return Ok(refuse(503, parts.version)),
    };
    let (head, answer) = oneshot::channel();
    let request = Request {
        method: Method::from(parts.method.as_str()),
        url,
        headers,
        remote_addr: Some(peer),
        version,
        secure,
        body,
        body_length: length.and_then(|n| usize::try_from(n).ok()),
        body_buffered: buffered,
        reply: Some(Reply {
            head,
            handle: shared.handle.clone(),
            events: shared.events.clone(),
            stopping: shared.stopping.clone(),
        }),
    };
    shared.queue.lock().push_back((request, room));
    shared.queue.arrived.notify_one();
    answer.await.map_err(io::Error::other)
}
