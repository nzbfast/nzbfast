//! The write-side bound: hyper has none of its own.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant, Sleep};

use crate::types::ServerLimits;

/// Maximum silence from the peer while lingering on shutdown before we stop
/// waiting for its EOF.
const LINGER_IDLE: Duration = Duration::from_millis(200);

/// A socket whose writes fail when the peer stops taking bytes, or takes
/// them below a sustained floor. Only time spent blocked is counted, so a
/// response that is waiting for its own data costs nothing.
pub(crate) struct BoundedIo {
    inner: TcpStream,
    grace: Duration,
    min_rate: u64,
    linger_for: Duration,
    max_linger: usize,
    since: Option<Instant>,
    timer: Pin<Box<Sleep>>,
    blocked: Duration,
    moved: u64,
    /// Set once our side is shut; ends the lingering read.
    linger: Option<Pin<Box<Sleep>>>,
    linger_deadline: Option<Instant>,
}

impl BoundedIo {
    pub(crate) fn new(inner: TcpStream, limits: &ServerLimits) -> BoundedIo {
        BoundedIo {
            inner,
            grace: limits.write_grace,
            min_rate: limits.min_write_rate,
            linger_for: limits.max_drain_time,
            max_linger: limits.max_drain,
            linger: None,
            linger_deadline: None,
            since: None,
            timer: Box::pin(tokio::time::sleep(Duration::ZERO)),
            blocked: Duration::ZERO,
            moved: 0,
        }
    }

    fn bound(
        &mut self,
        cx: &mut Context<'_>,
        polled: Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        match polled {
            Poll::Ready(result) => {
                if let Some(since) = self.since.take() {
                    self.blocked += since.elapsed();
                }
                if let Ok(n) = result {
                    self.moved += n as u64;
                }
                Poll::Ready(result)
            }
            Poll::Pending => {
                if self.since.is_none() {
                    let allowed = self.grace
                        + Duration::from_secs_f64(self.moved as f64 / self.min_rate.max(1) as f64);
                    let patience = allowed.saturating_sub(self.blocked).min(self.grace);
                    let now = Instant::now();
                    self.since = Some(now);
                    self.timer.as_mut().reset(now + patience);
                }
                match self.timer.as_mut().poll(cx) {
                    Poll::Ready(()) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "client below the minimum sustained read rate",
                    ))),
                    Poll::Pending => Poll::Pending,
                }
            }
        }
    }
}

impl AsyncRead for BoundedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for BoundedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.bound(cx, polled)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.bound(cx, polled)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    /// A lingering close. Closing a socket with unread bytes on it sends a
    /// reset, which can destroy a reply the client has not read yet - the
    /// refusal of an upload, say. So: send FIN, then discard what arrives
    /// until the client closes, within the drain bounds.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.linger.is_none() {
            std::task::ready!(Pin::new(&mut this.inner).poll_shutdown(cx))?;
            let now = Instant::now();
            let deadline = now + this.linger_for;
            this.linger_deadline = Some(deadline);
            this.linger = Some(Box::pin(tokio::time::sleep_until(
                (now + LINGER_IDLE).min(deadline),
            )));
        }
        let mut scrap = [0u8; 8 * 1024];
        while this.max_linger > 0 {
            if let Some(timer) = &mut this.linger
                && timer.as_mut().poll(cx).is_ready()
            {
                break;
            }
            let mut buf = ReadBuf::new(&mut scrap);
            match Pin::new(&mut this.inner).poll_read(cx, &mut buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) if !buf.filled().is_empty() => {
                    this.max_linger = this.max_linger.saturating_sub(buf.filled().len());
                    if let (Some(timer), Some(deadline)) = (&mut this.linger, this.linger_deadline)
                    {
                        timer
                            .as_mut()
                            .reset((Instant::now() + LINGER_IDLE).min(deadline));
                    }
                }
                Poll::Ready(_) => break,
            }
        }
        Poll::Ready(Ok(()))
    }
}
