//! The daemon's HTTP server.
//!
//! Parsing, framing, TLS, keep-alive and HTTP/2 are `hyper`'s, running on a
//! small Tokio runtime this server owns. Handlers stay ordinary blocking
//! code: they pull a [`Request`] with [`Server::recv_timeout`] and answer it
//! with [`Request::respond`]. No thread is held per connection, and a
//! response held in memory is handed to the runtime and written from there,
//! so a slow reader costs a connection slot and never a handler.
//!
//! The runtime is the server's own, not the downloader's, so a saturated
//! download cannot delay the dashboard.
//!
//! What a connection or request may cost is in [`ServerLimits`].

mod body;
mod io;
mod request;
mod server;
mod types;

pub use request::{Request, TestRequest};
pub use server::{ListenAddr, Server, SslConfig};
pub use types::{
    AsciiString, Header, HeaderField, HttpVersion, Method, Response, ServerLimits, StatusCode,
};
