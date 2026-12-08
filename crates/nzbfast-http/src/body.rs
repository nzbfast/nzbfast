//! Request bodies (async socket to blocking `Read`) and response bodies
//! (blocking producer to async socket).

use std::io::{self, Read};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use tokio::runtime::Handle;
use tokio::sync::mpsc;

use crate::types::ServerLimits;

/// Chunks in flight between a socket and its blocking side.
const CHANNEL_DEPTH: usize = 4;

/// A request body that is still on the wire.
///
/// Nothing is read until the handler asks, so `Expect: 100-continue` is
/// answered only for a body somebody wants. A pump task does the reading and
/// applies the rate floor; the handler only waits on its channel.
pub(crate) struct WireBody {
    state: State,
    chunk: Bytes,
    limits: ServerLimits,
    handle: Handle,
    expects_continue: bool,
}

enum State {
    Unread(Option<Incoming>),
    Pumping(mpsc::Receiver<io::Result<Bytes>>),
    Done,
}

impl WireBody {
    pub(crate) fn new(
        body: Incoming,
        limits: ServerLimits,
        handle: Handle,
        expects_continue: bool,
    ) -> WireBody {
        WireBody {
            state: State::Unread(Some(body)),
            chunk: Bytes::new(),
            limits,
            handle,
            expects_continue,
        }
    }
}

impl Read for WireBody {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if !self.chunk.is_empty() {
                let n = out.len().min(self.chunk.len());
                self.chunk.copy_to_slice(&mut out[..n]);
                return Ok(n);
            }
            match &mut self.state {
                State::Done => return Ok(0),
                State::Unread(body) => {
                    let (tx, rx) = mpsc::channel(CHANNEL_DEPTH);
                    if let Some(body) = body.take() {
                        self.handle.spawn(pump(body, tx, self.limits.clone()));
                    }
                    self.state = State::Pumping(rx);
                }
                State::Pumping(rx) => match rx.blocking_recv() {
                    // The pump's end-of-body mark.
                    Some(Ok(bytes)) if bytes.is_empty() => {
                        self.state = State::Done;
                        return Ok(0);
                    }
                    Some(Ok(bytes)) => self.chunk = bytes,
                    Some(Err(e)) => {
                        self.state = State::Done;
                        return Err(e);
                    }
                    // The pump was dropped (the server is closing): not
                    // the same thing as a complete body.
                    None => {
                        self.state = State::Done;
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                },
            }
        }
    }
}

impl Drop for WireBody {
    fn drop(&mut self) {
        // A body nobody read is discarded, within bounds, so the client can
        // finish sending and read its answer. Not one behind an unanswered
        // `Expect: 100-continue`: that client was never told to send it.
        if let State::Unread(body) = &mut self.state
            && !self.expects_continue
            && let Some(body) = body.take()
        {
            self.handle.spawn(drain(body, self.limits.clone()));
        }
    }
}

/// A whole small body, read under the same floor as any other.
pub(crate) async fn preread(body: Incoming, limits: ServerLimits) -> io::Result<Vec<u8>> {
    let (tx, mut rx) = mpsc::channel(CHANNEL_DEPTH);
    let read = async {
        let mut data = Vec::new();
        while let Some(chunk) = rx.recv().await {
            let chunk: Bytes = chunk?;
            data.extend_from_slice(&chunk);
        }
        Ok(data)
    };
    tokio::join!(pump(body, tx, limits), read).1
}

/// Next data frame, or `None` at the end of the body.
async fn next_data(body: &mut Incoming) -> Option<Result<Bytes, hyper::Error>> {
    loop {
        match std::future::poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await? {
            Ok(frame) => {
                // Trailers are accepted and discarded.
                if let Ok(data) = frame.into_data() {
                    return Some(Ok(data));
                }
            }
            Err(e) => return Some(Err(e)),
        }
    }
}

async fn pump(mut body: Incoming, tx: mpsc::Sender<io::Result<Bytes>>, limits: ServerLimits) {
    let started = Instant::now();
    // Time spent waiting on the client, never on the handler: a slow
    // consumer must not read as a slow uploader.
    let mut blocked = Duration::ZERO;
    let mut moved = 0u64;
    loop {
        let allowed = limits.body_grace
            + Duration::from_secs_f64(moved as f64 / limits.min_body_rate.max(1) as f64);
        let patience = allowed
            .saturating_sub(blocked)
            .min(limits.body_grace)
            .min(limits.max_body_time.saturating_sub(started.elapsed()));
        let waiting = Instant::now();
        let next = tokio::select! {
            next = tokio::time::timeout(patience, next_data(&mut body)) => next,
            // The handler stopped reading.
            () = tx.closed() => return drain(body, limits).await,
        };
        blocked += waiting.elapsed();
        let item = match next {
            Ok(Some(Ok(data))) if data.is_empty() => continue,
            Ok(Some(Ok(data))) => {
                moved += data.len() as u64;
                Ok(data)
            }
            Ok(Some(Err(e))) => Err(io::Error::new(io::ErrorKind::UnexpectedEof, e)),
            Ok(None) => {
                let _ = tx.send(Ok(Bytes::new())).await;
                return;
            }
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "request body below the minimum sustained rate",
            )),
        };
        let failed = item.is_err();
        if tx.send(item).await.is_err() {
            return drain(body, limits).await;
        }
        if failed {
            return;
        }
    }
}

async fn drain(mut body: Incoming, limits: ServerLimits) {
    let left = body.size_hint().lower();
    if left > limits.max_drain as u64 {
        return;
    }
    let _ = tokio::time::timeout(limits.max_drain_time, async {
        let mut seen = 0usize;
        while let Some(Ok(data)) = next_data(&mut body).await {
            seen += data.len();
            if seen > limits.max_drain {
                break;
            }
        }
    })
    .await;
}

/// A response body: either all in memory or fed through a channel.
pub(crate) enum OutBody {
    /// The sender is never used: dropping it with the body is the signal.
    Full(
        Option<Bytes>,
        #[allow(dead_code)] Option<std::sync::mpsc::Sender<()>>,
    ),
    Stream {
        rx: mpsc::Receiver<io::Result<Bytes>>,
        left: Option<u64>,
        done: bool,
    },
}

impl OutBody {
    pub(crate) fn empty() -> OutBody {
        OutBody::Full(None, None)
    }

    pub(crate) fn stream(length: Option<u64>) -> (mpsc::Sender<io::Result<Bytes>>, OutBody) {
        let (tx, rx) = mpsc::channel(CHANNEL_DEPTH);
        let body = OutBody::Stream {
            rx,
            left: length,
            done: false,
        };
        (tx, body)
    }
}

impl Body for OutBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        match self.get_mut() {
            OutBody::Full(data, _) => Poll::Ready(
                data.take()
                    .filter(|d| !d.is_empty())
                    .map(|d| Ok(Frame::data(d))),
            ),
            OutBody::Stream { rx, left, done } => {
                if *done {
                    return Poll::Ready(None);
                }
                match rx.poll_recv(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Some(Ok(data))) => {
                        if let Some(left) = left {
                            *left = left.saturating_sub(data.len() as u64);
                        }
                        Poll::Ready(Some(Ok(Frame::data(data))))
                    }
                    // An error aborts the connection, so a cut-short body is
                    // never mistaken for a complete one.
                    Poll::Ready(Some(Err(e))) => {
                        *done = true;
                        Poll::Ready(Some(Err(e)))
                    }
                    Poll::Ready(None) => {
                        *done = true;
                        Poll::Ready(None)
                    }
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            OutBody::Full(data, _) => data.as_ref().is_none_or(Bytes::is_empty),
            OutBody::Stream { done, .. } => *done,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            OutBody::Full(data, _) => {
                SizeHint::with_exact(data.as_ref().map_or(0, |d| d.len() as u64))
            }
            OutBody::Stream { left, .. } => left.map_or_else(SizeHint::new, SizeHint::with_exact),
        }
    }
}
