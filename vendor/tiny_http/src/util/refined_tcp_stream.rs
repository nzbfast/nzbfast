use std::io::Result as IoResult;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr};

use crate::connection::Connection;
#[cfg(any(feature = "ssl-openssl", feature = "ssl-rustls"))]
use crate::ssl::SslStream;

pub(crate) enum Stream {
    Http(Connection),
    #[cfg(any(feature = "ssl-openssl", feature = "ssl-rustls"))]
    Https(SslStream),
}

impl Stream {
    /// nzbfast patch 8 (see VENDORING.md): fallible split.
    ///
    /// This used to be `impl Clone`, whose signature cannot fail, so it
    /// spelled the `dup` as `try_clone().unwrap()`. `RefinedTcpStream::new`
    /// calls it on every accepted socket, from the server's ONE accept thread.
    /// Descriptor exhaustion is reachable without authenticating - just hold
    /// connections open - and it lands exactly here: `accept()` takes the last
    /// free descriptor and succeeds, then the `dup` fails with EMFILE and the
    /// unwrap panics the accept thread. HTTP never accepts again, even after
    /// the descriptors are released, and the transient-accept-error recovery
    /// (patch 3) cannot help because `accept()` itself did not fail.
    fn try_split(&self) -> IoResult<Self> {
        Ok(match self {
            Stream::Http(tcp_stream) => Stream::Http(tcp_stream.try_clone()?),
            #[cfg(any(feature = "ssl-openssl", feature = "ssl-rustls"))]
            Stream::Https(ssl_stream) => Stream::Https(ssl_stream.clone()),
        })
    }
}

impl From<Connection> for Stream {
    fn from(tcp_stream: Connection) -> Self {
        Stream::Http(tcp_stream)
    }
}

impl Stream {
    fn secure(&self) -> bool {
        match self {
            Stream::Http(_) => false,
            #[cfg(any(feature = "ssl-openssl", feature = "ssl-rustls"))]
            Stream::Https(_) => true,
        }
    }

    fn peer_addr(&mut self) -> IoResult<Option<SocketAddr>> {
        match self {
            Stream::Http(tcp_stream) => tcp_stream.peer_addr(),
            #[cfg(any(feature = "ssl-openssl", feature = "ssl-rustls"))]
            Stream::Https(ssl_stream) => ssl_stream.peer_addr(),
        }
    }

    fn shutdown(&mut self, how: Shutdown) -> IoResult<()> {
        match self {
            Stream::Http(tcp_stream) => tcp_stream.shutdown(how),
            #[cfg(any(feature = "ssl-openssl", feature = "ssl-rustls"))]
            Stream::Https(ssl_stream) => ssl_stream.shutdown(how),
        }
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        match self {
            Stream::Http(tcp_stream) => tcp_stream.read(buf),
            #[cfg(any(feature = "ssl-openssl", feature = "ssl-rustls"))]
            Stream::Https(ssl_stream) => ssl_stream.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        match self {
            Stream::Http(tcp_stream) => tcp_stream.write(buf),
            #[cfg(any(feature = "ssl-openssl", feature = "ssl-rustls"))]
            Stream::Https(ssl_stream) => ssl_stream.write(buf),
        }
    }

    fn flush(&mut self) -> IoResult<()> {
        match self {
            Stream::Http(tcp_stream) => tcp_stream.flush(),
            #[cfg(any(feature = "ssl-openssl", feature = "ssl-rustls"))]
            Stream::Https(ssl_stream) => ssl_stream.flush(),
        }
    }
}

pub struct RefinedTcpStream {
    stream: Stream,
    close_read: bool,
    close_write: bool,
}

impl RefinedTcpStream {
    /// Split an accepted socket into its read and write halves.
    ///
    /// Fallible (patch 8): the split dups the descriptor, which fails under
    /// FD exhaustion, and the caller is the accept thread - it must be able to
    /// drop this one connection and keep listening.
    pub(crate) fn new<S>(stream: S) -> IoResult<(RefinedTcpStream, RefinedTcpStream)>
    where
        S: Into<Stream>,
    {
        let stream: Stream = stream.into();

        // nzbfast patch 22: the READ half keeps the accepted handle and the
        // write half takes the dup, so a [`Connection::share`] of the accepted
        // socket is a handle on exactly what the reads block in (the drain's
        // timeout clamp, patch 15).
        let (write, read) = (stream.try_split()?, stream);

        let read = RefinedTcpStream {
            stream: read,
            close_read: true,
            close_write: false,
        };

        let write = RefinedTcpStream {
            stream: write,
            close_read: false,
            close_write: true,
        };

        Ok((read, write))
    }

    /// Returns true if this struct wraps around a secure connection.
    #[inline]
    pub(crate) fn secure(&self) -> bool {
        self.stream.secure()
    }

    pub(crate) fn peer_addr(&mut self) -> IoResult<Option<SocketAddr>> {
        self.stream.peer_addr()
    }
}

impl Drop for RefinedTcpStream {
    fn drop(&mut self) {
        if self.close_read {
            self.stream.shutdown(Shutdown::Read).ok();
        }

        if self.close_write {
            self.stream.shutdown(Shutdown::Write).ok();
        }
    }
}

impl Read for RefinedTcpStream {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        self.stream.read(buf)
    }
}

impl Write for RefinedTcpStream {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        self.stream.write(buf)
    }

    fn flush(&mut self) -> IoResult<()> {
        self.stream.flush()
    }
}

/// nzbfast patch 22: the drop-drain clamps `SO_RCVTIMEO` through a handle taken
/// at accept, and that only bounds anything if it is the handle the READ half
/// blocks in. On Windows a dup is not (windows-unit, 18 Nov 2026: the 2 s drain
/// bound held for 30 s), so the read half must keep the accepted handle.
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    use std::time::{Duration, Instant};

    fn accepted() -> (Connection, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (sock, _) = l.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        (Connection::from(sock), peer)
    }

    impl RefinedTcpStream {
        fn raw_handle(&self) -> u64 {
            match &self.stream {
                Stream::Http(c) => c.raw_handle(),
                #[cfg(any(feature = "ssl-openssl", feature = "ssl-rustls"))]
                Stream::Https(_) => unreachable!(),
            }
        }
    }

    #[test]
    fn the_read_half_is_the_handle_a_share_taken_at_accept_names() {
        let (sock, _peer) = accepted();
        let drain = sock.share();
        let (read, write) = RefinedTcpStream::new(sock).unwrap();
        assert_eq!(read.raw_handle(), drain.raw_handle());
        assert_ne!(write.raw_handle(), drain.raw_handle());
    }

    /// The behaviour that handle identity buys, on every platform: a short
    /// timeout set through the share bounds a read on the read half against a
    /// peer that sends nothing.
    #[test]
    fn a_timeout_set_through_the_share_bounds_the_read_half() {
        let (sock, _peer) = accepted();
        let drain = sock.share();
        let (mut read, _write) = RefinedTcpStream::new(sock).unwrap();
        drain
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let t = Instant::now();
        let mut buf = [0u8; 16];
        assert!(read.read(&mut buf).is_err(), "a silent peer sent nothing");
        assert!(
            t.elapsed() < Duration::from_secs(10),
            "the read waited {:?}: the clamp missed the read half",
            t.elapsed()
        );
    }
}
