//! `/api?mode=dashboard&stream=1`: the dashboard poll, pushed.
//!
//! The same payload as the poll, as server-sent events once a second, with
//! the server carrying the cursors the page would have sent back. It is a
//! `fetch` stream and not an `EventSource` on the page's side, so the key
//! and the CSRF token stay in headers.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;

use super::*;

const PERIOD: Duration = Duration::from_secs(1);

/// Answer `req` with the stream and return at once.
///
/// `authorised` is asked before every event, so a rotated key or a signed-out
/// session ends the stream within a second of the change.
pub(super) fn stream_dashboard(
    req: nzbfast_http::Request,
    d: &Arc<Daemon>,
    cfg_path: PathBuf,
    mut params: HashMap<String, String>,
    cors: Vec<nzbfast_http::Header>,
    authorised: impl Fn(&Daemon) -> bool + Send + 'static,
) {
    let headers = [
        ("Content-Type", "text/event-stream"),
        ("Cache-Control", "no-cache"),
        // nginx buffers a response by default, which would hold every event.
        ("X-Accel-Buffering", "no"),
    ]
    .into_iter()
    .filter_map(|(k, v)| nzbfast_http::Header::from_bytes(k, v).ok())
    .chain(cors)
    .collect();
    // Weak: an open tab must not keep a stopped daemon alive.
    let weak = Arc::downgrade(d);
    req.respond_events(headers, PERIOD, move || {
        let d = weak.upgrade()?;
        if !authorised(&d) {
            return None;
        }
        let payload = api::queue::dashboard_payload(&d, &params, &cfg_path);
        advance(&mut params, &payload);
        Some(format!("data: {payload}\n\n").into_bytes())
    });
}

/// What the page does with an answer before it asks again.
fn advance(params: &mut HashMap<String, String>, payload: &Value) {
    for (param, field) in [
        ("queue_rev", "queue_revision"),
        ("history_rev", "history_revision"),
        ("events", "events_seq"),
    ] {
        if let Some(n) = payload.get(field).and_then(Value::as_u64) {
            params.insert(param.to_string(), n.to_string());
        }
    }
}
