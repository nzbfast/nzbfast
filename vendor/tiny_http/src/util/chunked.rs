//! nzbfast patch 24 (see VENDORING.md): a BOUNDED `Transfer-Encoding: chunked`
//! request-body decoder, in place of `chunked_transfer::Decoder`.
//!
//! `chunked_transfer` 1.5.0 pushed every byte of a chunk-size line into a
//! `Vec` until `\r` or `;`, and skipped extension bytes one at a time until
//! `\r`, with no limit on either. Every body cap above it counts DECODED
//! bytes, so none engaged while the decoder was still reading a size line:
//! an endless `0000...` line grew that `Vec` for as long as the body's own
//! time ceiling allowed (an hour), before any handler saw a byte and before
//! authentication. Here the size line, extensions included, is capped at
//! [`MAX_CHUNK_LINE`], a size that does not fit `usize` is an error, CRLF is
//! required where the grammar puts it, and the trailer section is accepted,
//! discarded and capped at [`MAX_TRAILER_BYTES`].
//!
//! For valid input the decoded bytes are exactly `chunked_transfer`'s. Two
//! deliberate differences for INVALID input: a body that ends mid-chunk is an
//! `UnexpectedEof` error (upstream returned `Ok(0)`, so a truncated body read
//! as a complete one), and a trailer section - valid HTTP/1.1, RFC 9112 7.1.2 -
//! is read and discarded where upstream refused it.

use std::io::{Error as IoError, ErrorKind, Read, Result as IoResult};

/// The longest chunk-size line accepted, extensions included, CRLF excluded.
///
/// A real size line is a few hex digits: 16 already covers every `u64`, and
/// no client we serve sends extensions at all. 4 KiB is generous for any
/// extension a proxy might add, and it is half the 8 KiB cap the request
/// parser already applies to a single header line (`max_header_line`), so a
/// size line can never cost more than a header line does.
pub const MAX_CHUNK_LINE: usize = 4 * 1024;

/// The most trailer-section bytes accepted after the last chunk, CRLFs
/// included. One `max_header_line`'s worth: trailers are header fields, and
/// nothing here reads them.
pub const MAX_TRAILER_BYTES: usize = 8 * 1024;

enum State {
    /// Expecting a chunk-size line.
    Size,
    /// Inside a chunk with this many data bytes left.
    Data(usize),
    /// The terminating chunk and its trailers have been read.
    Done,
}

/// Reads an HTTP/1.1 chunked body from `source` and yields the payload.
pub struct ChunkedDecoder<R> {
    source: R,
    state: State,
    max_line: usize,
}

fn bad(what: &str) -> IoError {
    IoError::new(
        ErrorKind::InvalidInput,
        format!("Error while decoding chunks: {}", what),
    )
}

impl<R: Read> ChunkedDecoder<R> {
    pub fn new(source: R) -> Self {
        Self::with_line_cap(source, MAX_CHUNK_LINE)
    }

    /// As [`Self::new`] with a different size-line cap (tests only).
    pub(crate) fn with_line_cap(source: R, max_line: usize) -> Self {
        ChunkedDecoder {
            source,
            state: State::Size,
            max_line,
        }
    }

    fn byte(&mut self) -> IoResult<u8> {
        let mut b = [0u8; 1];
        loop {
            match self.source.read(&mut b) {
                Ok(0) => {
                    return Err(IoError::new(
                        ErrorKind::UnexpectedEof,
                        "Error while decoding chunks: body ended early",
                    ))
                }
                Ok(_) => return Ok(b[0]),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// The LF after a CR the caller has just consumed.
    fn line_feed(&mut self) -> IoResult<()> {
        match self.byte()? {
            b'\n' => Ok(()),
            _ => Err(bad("CR not followed by LF")),
        }
    }

    /// `chunk-size [ BWS ] *( ";" chunk-ext ) CRLF`, at most `max_line`
    /// bytes before the CRLF.
    fn chunk_size(&mut self) -> IoResult<usize> {
        let mut size: usize = 0;
        let mut digits = 0usize;
        let mut used = 0usize;
        // 0: digits, 1: whitespace after the digits, 2: extensions.
        let mut phase = 0u8;
        loop {
            let b = self.byte()?;
            if b == b'\r' {
                self.line_feed()?;
                break;
            }
            used += 1;
            if used > self.max_line {
                return Err(bad("chunk-size line too long"));
            }
            match (phase, b) {
                (_, b'\n') => return Err(bad("bare LF in a chunk-size line")),
                (0, _) if b.is_ascii_hexdigit() => {
                    let d = (b as char).to_digit(16).unwrap_or(0) as usize;
                    size = size
                        .checked_mul(16)
                        .and_then(|s| s.checked_add(d))
                        .ok_or_else(|| bad("chunk size too large"))?;
                    digits += 1;
                }
                (0, b' ' | b'\t') | (1, b' ' | b'\t') if digits > 0 => phase = 1,
                (0 | 1, b';') if digits > 0 => phase = 2,
                (2, _) => {}
                _ => return Err(bad("malformed chunk-size line")),
            }
        }
        if digits == 0 {
            return Err(bad("empty chunk size"));
        }
        Ok(size)
    }

    /// The trailer section after the last chunk: field lines, then CRLF.
    fn trailers(&mut self) -> IoResult<()> {
        let mut used = 0usize;
        let mut line_len = 0usize;
        loop {
            let b = self.byte()?;
            used += 1;
            if used > MAX_TRAILER_BYTES {
                return Err(bad("trailer section too long"));
            }
            match b {
                b'\r' => {
                    self.line_feed()?;
                    used += 1;
                    if line_len == 0 {
                        return Ok(());
                    }
                    line_len = 0;
                }
                b'\n' => return Err(bad("bare LF in the trailer section")),
                _ => line_len += 1,
            }
        }
    }
}

impl<R: Read> Read for ChunkedDecoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            match self.state {
                State::Done => return Ok(0),
                State::Size => {
                    let size = self.chunk_size()?;
                    if size == 0 {
                        self.trailers()?;
                        self.state = State::Done;
                        return Ok(0);
                    }
                    self.state = State::Data(size);
                }
                State::Data(left) => {
                    let want = buf.len().min(left);
                    let n = self.source.read(&mut buf[..want])?;
                    if n == 0 {
                        return Err(IoError::new(
                            ErrorKind::UnexpectedEof,
                            "Error while decoding chunks: body ended inside a chunk",
                        ));
                    }
                    if n == left {
                        match self.byte()? {
                            b'\r' => self.line_feed()?,
                            _ => return Err(bad("chunk data not followed by CRLF")),
                        }
                        self.state = State::Size;
                    } else {
                        self.state = State::Data(left - n);
                    }
                    return Ok(n);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ChunkedDecoder, MAX_CHUNK_LINE, MAX_TRAILER_BYTES};
    use std::io::{ErrorKind, Read};

    fn decode(wire: &[u8]) -> std::io::Result<Vec<u8>> {
        let mut out = Vec::new();
        ChunkedDecoder::new(wire).read_to_end(&mut out)?;
        Ok(out)
    }

    /// Counts what the decoder pulled from its source.
    struct Counting<R> {
        inner: R,
        read: usize,
    }
    impl<R: Read> Read for Counting<R> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.inner.read(buf)?;
            self.read += n;
            Ok(n)
        }
    }

    /// An endless supply of one byte.
    struct Endless(u8);
    impl Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            buf.fill(self.0);
            Ok(buf.len())
        }
    }

    /// Valid bodies decode to exactly what `chunked_transfer` 1.5.0 yields
    /// for them (its own doc example and test cases among them).
    #[test]
    fn valid_bodies_decode_identically() {
        assert_eq!(
            decode(b"3\r\nhel\r\nb\r\nlo world!!!\r\n0\r\n\r\n").unwrap(),
            b"hello world!!!"
        );
        assert_eq!(decode(b"0\r\n\r\n").unwrap(), b"");
        // Upper and lower case hex, leading zeros.
        assert_eq!(
            decode(b"A\r\n0123456789\r\n000a\r\nabcdefghij\r\n0\r\n\r\n").unwrap(),
            b"0123456789abcdefghij"
        );
        // Extensions, with and without BWS before the ';'.
        assert_eq!(
            decode(b"5;name=value\r\nhello\r\n1 ;a;b=\"c\"\r\n!\r\n0;last\r\n\r\n").unwrap(),
            b"hello!"
        );
        // Trailers are read and dropped.
        assert_eq!(
            decode(b"2\r\nok\r\n0\r\nX-Sum: 1\r\nX-Other: 2\r\n\r\n").unwrap(),
            b"ok"
        );
        // Many chunks, read through a one-byte buffer.
        let mut wire = Vec::new();
        let mut want = Vec::new();
        for i in 1..40u8 {
            let data: Vec<u8> = (0..i).map(|j| b'a' + (j % 26)).collect();
            wire.extend_from_slice(format!("{:x}\r\n", i).as_bytes());
            wire.extend_from_slice(&data);
            wire.extend_from_slice(b"\r\n");
            want.extend_from_slice(&data);
        }
        wire.extend_from_slice(b"0\r\n\r\n");
        let mut d = ChunkedDecoder::new(&wire[..]);
        let mut got = Vec::new();
        let mut one = [0u8; 1];
        while d.read(&mut one).unwrap() == 1 {
            got.push(one[0]);
        }
        assert_eq!(got, want);
        assert_eq!(decode(&wire).unwrap(), want);
    }

    /// Differential: on valid trailer-free bodies (upstream refuses
    /// trailers), every read size gives byte-for-byte upstream's output.
    #[test]
    fn valid_bodies_match_chunked_transfer() {
        let mut bodies: Vec<Vec<u8>> = vec![
            b"3\r\nhel\r\nb\r\nlo world!!!\r\n0\r\n\r\n".to_vec(),
            b"0\r\n\r\n".to_vec(),
            b"5;a=b\r\nhello\r\nA\r\n0123456789\r\n0\r\n\r\n".to_vec(),
        ];
        let mut big = Vec::new();
        for i in 0..200usize {
            let n = (i * 131) % 1000 + 1;
            big.extend_from_slice(format!("{:X}\r\n", n).as_bytes());
            big.extend((0..n).map(|j| (i + j) as u8));
            big.extend_from_slice(b"\r\n");
        }
        big.extend_from_slice(b"0\r\n\r\n");
        bodies.push(big);
        for body in &bodies {
            for step in [1usize, 7, 64, 4096] {
                let ours = read_in_steps(ChunkedDecoder::new(&body[..]), step);
                let theirs = read_in_steps(chunked_transfer::Decoder::new(&body[..]), step);
                assert_eq!(ours, theirs, "step {}", step);
            }
        }
    }

    fn read_in_steps<R: Read>(mut r: R, step: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = vec![0u8; step];
        loop {
            let n = r.read(&mut buf).expect("valid input");
            if n == 0 {
                return out;
            }
            out.extend_from_slice(&buf[..n]);
        }
    }

    #[test]
    fn malformed_framing_is_refused() {
        for wire in [
            &b"\r\n"[..],
            b"x\r\n",
            b"3\nabc\r\n0\r\n\r\n",
            b"3\r\nabcX\r\n0\r\n\r\n",
            b"3\r\nabc\r\n0\r\n",
            b"3\r\nab",
            b"-3\r\nabc\r\n0\r\n\r\n",
            b"3 3\r\nabc\r\n0\r\n\r\n",
            b"0\r\nX: 1\n\r\n",
        ] {
            assert!(decode(wire).is_err(), "{:?}", String::from_utf8_lossy(wire));
        }
        // Ending inside a chunk is not a short, successful body.
        let e = decode(b"5\r\nab").unwrap_err();
        assert_eq!(e.kind(), ErrorKind::UnexpectedEof);
    }

    /// A size that does not fit `usize` is an error, not a wrap.
    #[test]
    fn an_overflowing_size_is_refused() {
        let wire = format!("1{}\r\n", "0".repeat(std::mem::size_of::<usize>() * 2));
        assert!(decode(wire.as_bytes()).is_err());
        let max = format!("{:x}", usize::MAX);
        let mut d = ChunkedDecoder::new(std::io::Cursor::new(format!("{}\r\n", max)));
        // The largest size parses; the data simply is not there.
        let mut buf = [0u8; 8];
        assert_eq!(d.read(&mut buf).unwrap_err().kind(), ErrorKind::UnexpectedEof);
    }

    /// An endless size line - digits or extension - is refused after at most
    /// the cap, without growing anything.
    #[test]
    fn an_endless_size_line_errors_after_reading_at_most_the_cap() {
        for fill in [b'0', b'a'] {
            let mut src = Counting { inner: Endless(fill), read: 0 };
            let mut out = [0u8; 64];
            let err = ChunkedDecoder::new(&mut src).read(&mut out).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(
                src.read <= MAX_CHUNK_LINE + 1,
                "read {} bytes of a size line",
                src.read
            );
        }
        // The same through an extension.
        let mut src = Counting {
            inner: (&b"1;"[..]).chain(Endless(b'x')),
            read: 0,
        };
        let mut out = [0u8; 64];
        assert!(ChunkedDecoder::new(&mut src).read(&mut out).is_err());
        assert!(src.read <= MAX_CHUNK_LINE + 1, "read {}", src.read);
        // A line exactly at the cap is still accepted.
        let mut wire = b"1;".to_vec();
        wire.resize(MAX_CHUNK_LINE, b'x');
        wire.extend_from_slice(b"\r\nz\r\n0\r\n\r\n");
        assert_eq!(decode(&wire).unwrap(), b"z");
    }

    #[test]
    fn an_endless_trailer_section_is_refused_at_its_cap() {
        let mut src = Counting {
            inner: (&b"0\r\n"[..]).chain(Endless(b'x')),
            read: 0,
        };
        let mut out = [0u8; 64];
        assert!(ChunkedDecoder::new(&mut src).read(&mut out).is_err());
        assert!(src.read <= 3 + MAX_TRAILER_BYTES + 1, "read {}", src.read);
    }

    /// `with_line_cap` is honoured, so a cap is a parameter and not a literal.
    #[test]
    fn the_line_cap_is_the_one_applied() {
        let mut d = ChunkedDecoder::with_line_cap(&b"0001\r\nz\r\n0\r\n\r\n"[..], 3);
        let mut out = [0u8; 4];
        assert!(d.read(&mut out).is_err());
    }
}
