// nzbfast patch 13 (see VENDORING.md): ported from the upstream rustls 0.20
// implementation to rustls 0.23, and re-shaped so the CALLER hands in a fully
// built `rustls::ServerConfig` (via `crate::SslConfig`) instead of PEM bytes.
// Certificate parsing, validation and error wording live with the caller,
// which can name the files involved; this module only accepts connections.

use crate::connection::Connection;
use crate::util::refined_tcp_stream::Stream as RefinedStream;
use std::error::Error;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// nzbfast patch 25 (see VENDORING.md): the most wall time one `read`,
/// `write` or `flush` on a TLS stream may spend reading the socket.
///
/// rustls's `StreamOwned::read` loops `complete_io` while `wants_read()`, and
/// a handshake loops `complete_io` until it is done, so ONE call here keeps
/// reading the socket until a whole TLS record (up to ~16 KiB) has arrived.
/// Each socket read resets patch 4's 30 s `SO_RCVTIMEO`, so a peer that
/// trickles a partial record one byte every 20 s holds the call for days, and
/// every clock above it (patch 10's per-byte header deadline, the body rate
/// floor) is consulted only BETWEEN calls, so none of them ever runs. The
/// budget is checked before each socket read, so one call is bounded by this
/// plus at most one socket read timeout, and the layers above then see the
/// call return and apply their own bounds as they do on a plain socket.
///
/// 30 s is the figure patch 4 already grants one blocking read: a whole
/// record inside it needs ~550 B/s, an order of magnitude under the body rate
/// floor patch 10 requires, and an idle keep-alive wait for the next request
/// is still ended by the socket timeout first, exactly as before.
pub(crate) const TLS_CALL_BUDGET: Duration = Duration::from_secs(30);

/// The socket under a rustls stream, refusing to START a read once the
/// current call's budget is spent.
///
/// The error kind is `TimedOut` and never `WouldBlock`: rustls reads
/// `WouldBlock` after a partial read as "come back later", and the
/// `prepare_read` loop above it would simply ask again.
pub(crate) struct BudgetedSocket {
    inner: Connection,
    deadline: Option<Instant>,
}

impl BudgetedSocket {
    fn new(inner: Connection) -> Self {
        BudgetedSocket {
            inner,
            deadline: None,
        }
    }
}

impl Read for BudgetedSocket {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if let Some(deadline) = self.deadline {
            if Instant::now() >= deadline {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "TLS peer took too long to complete a record",
                ));
            }
        }
        self.inner.read(buf)
    }
}

impl Write for BudgetedSocket {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

type Tls = rustls::StreamOwned<rustls::ServerConnection, BudgetedSocket>;

/// A wrapper around an owned Rustls connection and corresponding stream.
///
/// Uses an internal Mutex to permit disparate reader & writer threads to access the stream independently.
pub(crate) struct RustlsStream {
    tls: Arc<Mutex<Tls>>,
    budget: Duration,
}

impl RustlsStream {
    fn new(connection: rustls::ServerConnection, sock: Connection, budget: Duration) -> Self {
        RustlsStream {
            tls: Arc::new(Mutex::new(rustls::StreamOwned::new(
                connection,
                BudgetedSocket::new(sock),
            ))),
            budget,
        }
    }

    pub(crate) fn peer_addr(&mut self) -> std::io::Result<Option<SocketAddr>> {
        self.tls
            .lock()
            .expect("Failed to lock SSL stream mutex")
            .sock
            .inner
            .peer_addr()
    }

    pub(crate) fn shutdown(&mut self, how: Shutdown) -> std::io::Result<()> {
        self.tls
            .lock()
            .expect("Failed to lock SSL stream mutex")
            .sock
            .inner
            .shutdown(how)
    }

    /// Runs one call on the stream under a fresh budget. The mutex is held for
    /// the whole call, so the read and write halves never see each other's
    /// deadline.
    fn budgeted<T>(&self, call: impl FnOnce(&mut Tls) -> std::io::Result<T>) -> std::io::Result<T> {
        let mut tls = self.tls.lock().expect("Failed to lock SSL stream mutex");
        tls.sock.deadline = Some(Instant::now() + self.budget);
        let result = call(&mut tls);
        tls.sock.deadline = None;
        result
    }
}

impl Clone for RustlsStream {
    fn clone(&self) -> Self {
        Self {
            tls: self.tls.clone(),
            budget: self.budget,
        }
    }
}

impl Read for RustlsStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.budgeted(|tls| tls.read(buf))
    }
}

impl Write for RustlsStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.budgeted(|tls| tls.write(buf))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.budgeted(|tls| tls.flush())
    }
}

pub(crate) struct RustlsContext(Arc<rustls::ServerConfig>);

impl RustlsContext {
    pub(crate) fn from_config(config: crate::SslConfig) -> Self {
        Self(config.server_config)
    }

    pub(crate) fn accept(
        &self,
        stream: Connection,
    ) -> Result<RustlsStream, Box<dyn Error + Send + Sync + 'static>> {
        self.accept_with_budget(stream, TLS_CALL_BUDGET)
    }

    fn accept_with_budget(
        &self,
        stream: Connection,
        budget: Duration,
    ) -> Result<RustlsStream, Box<dyn Error + Send + Sync + 'static>> {
        let connection = rustls::ServerConnection::new(self.0.clone())?;
        Ok(RustlsStream::new(connection, stream, budget))
    }
}

impl From<RustlsStream> for RefinedStream {
    fn from(stream: RustlsStream) -> Self {
        Self::Https(stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    /// Never offers a certificate. The trickle test never finishes a
    /// ClientHello, so no certificate is ever asked for, and a config needs a
    /// resolver to build at all.
    #[derive(Debug)]
    struct NoCert;

    impl rustls::server::ResolvesServerCert for NoCert {
        fn resolve(
            &self,
            _hello: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            None
        }
    }

    fn context() -> RustlsContext {
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(NoCert));
        RustlsContext(Arc::new(config))
    }

    /// An accepted socket with the shipped 30 s `SO_RCVTIMEO`, so the only
    /// thing that can end a trickled read early is the call budget.
    fn accepted() -> (Connection, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (sock, _) = l.accept().unwrap();
        sock.set_read_timeout(Some(crate::connection::SOCKET_TIMEOUT))
            .unwrap();
        (Connection::from(sock), peer)
    }

    /// Item 53 of the 30 Nov 2026 sweep: a peer that opens a 16 KiB handshake
    /// record and then sends one byte of it every 50 ms never lets a socket
    /// read time out, and before patch 25 held this single `read` for as long
    /// as it kept trickling (15 s here; 819 s to finish the record).
    #[test]
    fn a_trickled_partial_record_cannot_hold_one_read_past_the_budget() {
        let (sock, mut peer) = accepted();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_peer = stop.clone();
        let trickler = thread::spawn(move || {
            // Handshake record, TLS 1.0 framing, 16384-byte payload.
            if peer.write_all(&[0x16, 0x03, 0x01, 0x40, 0x00]).is_err() {
                return;
            }
            let until = Instant::now() + Duration::from_secs(15);
            while Instant::now() < until && !stop_peer.load(Ordering::Relaxed) {
                if peer.write_all(&[0x01]).is_err() {
                    return;
                }
                thread::sleep(Duration::from_millis(50));
            }
        });

        let mut stream = context()
            .accept_with_budget(sock, Duration::from_millis(500))
            .unwrap();
        let t = Instant::now();
        let mut buf = [0u8; 64];
        let result = stream.read(&mut buf);
        let took = t.elapsed();
        stop.store(true, Ordering::Relaxed);
        trickler.join().unwrap();

        let err = result.expect_err("a partial record yields no plaintext");
        assert!(
            took < Duration::from_secs(5),
            "one read was held {:?} by a trickling peer (budget 500 ms): {}",
            took,
            err
        );
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut, "{}", err);
    }

    /// The budget refuses to START a read and consumes nothing, and with no
    /// deadline armed the socket reads straight through.
    #[test]
    fn a_spent_budget_refuses_the_read_without_consuming_bytes() {
        let (sock, mut peer) = accepted();
        peer.write_all(b"ab").unwrap();
        let mut s = BudgetedSocket::new(sock);
        let mut buf = [0u8; 8];

        s.deadline = Some(Instant::now());
        let err = s.read(&mut buf).expect_err("spent budget");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);

        s.deadline = Some(Instant::now() + Duration::from_secs(30));
        let mut got = 0;
        while got < 2 {
            got += s.read(&mut buf[got..]).unwrap();
        }
        assert_eq!(&buf[..2], b"ab");
    }

    /// Each call gets its own budget: the deadline is cleared when a call
    /// returns, so time spent between calls is never charged to the next one.
    #[test]
    fn the_budget_is_per_call_and_cleared_after_it() {
        let (sock, _peer) = accepted();
        let stream = context()
            .accept_with_budget(sock, Duration::from_millis(10))
            .unwrap();
        stream
            .budgeted(|tls| {
                assert!(tls.sock.deadline.is_some());
                Ok(())
            })
            .unwrap();
        assert!(stream.tls.lock().unwrap().sock.deadline.is_none());
    }
}
