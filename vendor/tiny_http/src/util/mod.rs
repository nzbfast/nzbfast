// nzbfast patch 24 (see VENDORING.md): a bounded chunked body decoder.
pub use self::chunked::ChunkedDecoder;
pub use self::custom_stream::CustomStream;
// nzbfast patch 10 (see VENDORING.md): total-cost bounds for one request.
pub use self::deadline::{DeadlineReader, DeadlineWriter, DesyncGuard};
pub use self::equal_reader::EqualReader;
pub use self::fused_reader::FusedReader;
pub use self::messages_queue::MessagesQueue;
pub use self::refined_tcp_stream::RefinedTcpStream;
pub use self::sequential::{SequentialReader, SequentialReaderBuilder};
// `SequentialWriter` is only named by the un-vendored TLS paths; keep the
// re-export for API fidelity with upstream.
#[allow(unused_imports)]
pub use self::sequential::{SequentialWriter, SequentialWriterBuilder};
pub use self::task_pool::TaskPool;

use std::str::FromStr;

mod chunked;
mod custom_stream;
mod deadline;
mod equal_reader;
mod fused_reader;
mod messages_queue;
pub(crate) mod refined_tcp_stream;
mod sequential;
mod task_pool;

/// Parses a the value of a header.
/// Suitable for `Accept-*`, `TE`, etc.
///
/// For example with `text/plain, image/png; q=1.5` this function would
/// return `[ ("text/plain", 1.0), ("image/png", 1.5) ]`
pub fn parse_header_value(input: &str) -> Vec<(&str, f32)> {
    input
        .split(',')
        .filter_map(|elem| {
            let mut params = elem.split(';');

            let t = params.next()?;

            let mut value = 1.0_f32;

            for p in params {
                if p.trim_start().starts_with("q=") {
                    // nzbfast patch 23 (see VENDORING.md): a weight is a
                    // qvalue, 0 to 1 (RFC 9110 12.4.2). `f32::from_str` also
                    // takes `NaN`, `inf` and `1e9`, and a NaN made the
                    // caller's sort comparator non-total. Anything outside
                    // 0..=1 is ignored exactly as an unparseable weight
                    // always was here, so the element keeps the default.
                    if let Ok(val) = f32::from_str(p.trim_start()[2..].trim()) {
                        if (0.0..=1.0).contains(&val) {
                            value = val;
                            break;
                        }
                    }
                }
            }

            Some((t.trim(), value))
        })
        .collect()
}

#[cfg(test)]
mod test {
    #[test]
    #[allow(clippy::float_cmp)]
    fn test_parse_header() {
        let result =
            super::parse_header_value("text/html, text/plain; q=0.5 , image/png ; q=0.25");

        assert_eq!(result.len(), 3);
        assert_eq!(result[0].0, "text/html");
        assert_eq!(result[0].1, 1.0);
        assert_eq!(result[1].0, "text/plain");
        assert_eq!(result[1].1, 0.5);
        assert_eq!(result[2].0, "image/png");
        assert_eq!(result[2].1, 0.25);
    }

    /// Patch 23: a weight outside 0..=1 is not a qvalue (RFC 9110 12.4.2).
    /// Upstream's own case above used `q=1.5` and `q=2.0`, which are now
    /// ignored like any unreadable weight; it was moved to in-range values.
    #[test]
    #[allow(clippy::float_cmp)]
    fn a_weight_that_is_not_a_qvalue_is_ignored() {
        let result = super::parse_header_value(
            "a;q=NaN, b;q=nan, c;q=inf, d;q=-inf, e;q=1.5, f;q=-0.5, g;q=1e9, h;q=0, i;q=1",
        );
        let got: Vec<(&str, f32)> = result.into_iter().collect();
        assert_eq!(
            got,
            vec![
                ("a", 1.0),
                ("b", 1.0),
                ("c", 1.0),
                ("d", 1.0),
                ("e", 1.0),
                ("f", 1.0),
                ("g", 1.0),
                ("h", 0.0),
                ("i", 1.0),
            ]
        );
    }
}
