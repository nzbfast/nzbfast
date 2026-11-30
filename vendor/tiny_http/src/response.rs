use crate::common::{HTTPVersion, Header, StatusCode};
use httpdate::HttpDate;
use std::sync::mpsc::Receiver;

use std::io::Result as IoResult;
use std::io::{self, Cursor, Read, Write};

use std::fs::File;

use std::str::FromStr;
use std::time::SystemTime;

/// Object representing an HTTP response whose purpose is to be given to a `Request`.
///
/// Some headers cannot be changed. Trying to define the value
/// of one of these will have no effect:
///
///  - `Connection`
///  - `Trailer`
///  - `Transfer-Encoding`
///  - `Upgrade`
///
/// Some headers have special behaviors:
///
///  - `Content-Encoding`: If you define this header, the library
///     will assume that the data from the `Read` object has the specified encoding
///     and will just pass-through.
///
///  - `Content-Length`: The length of the data should be set manually
///     using the `Reponse` object's API. Attempting to set the value of this
///     header will be equivalent to modifying the size of the data but the header
///     itself may not be present in the final result.
///
///  - `Content-Type`: You may only set this header to one value at a time. If you
///     try to set it more than once, the existing value will be overwritten. This
///     behavior differs from the default for most headers, which is to allow them to
///     be set multiple times in the same response.
///
pub struct Response<R> {
    reader: R,
    status_code: StatusCode,
    headers: Vec<Header>,
    data_length: Option<usize>,
    chunked_threshold: Option<usize>,
}

/// A `Response` without a template parameter.
pub type ResponseBox = Response<Box<dyn Read + Send>>;

/// Transfer encoding to use when sending the message.
/// Note that only *supported* encoding are listed here.
#[derive(Copy, Clone)]
enum TransferEncoding {
    Identity,
    Chunked,
}

impl FromStr for TransferEncoding {
    type Err = ();

    fn from_str(input: &str) -> Result<TransferEncoding, ()> {
        if input.eq_ignore_ascii_case("identity") {
            Ok(TransferEncoding::Identity)
        } else if input.eq_ignore_ascii_case("chunked") {
            Ok(TransferEncoding::Chunked)
        } else {
            Err(())
        }
    }
}

/// nzbfast patch 18: a writer that swallows everything once `dead` is set, so
/// a chunked encoder dropped after a failed body cannot seal it.
struct Poisonable<'a, W: Write> {
    inner: &'a mut W,
    dead: &'a std::cell::Cell<bool>,
}

impl<W: Write> Write for Poisonable<'_, W> {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        if self.dead.get() {
            return Ok(buf.len());
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> IoResult<()> {
        if self.dead.get() {
            return Ok(());
        }
        self.inner.flush()
    }
}

/// Builds a Date: header with the current date.
fn build_date_header() -> Header {
    let d = HttpDate::from(SystemTime::now());
    Header::from_bytes(&b"Date"[..], &d.to_string().into_bytes()[..]).unwrap()
}

fn write_message_header<W>(
    mut writer: W,
    http_version: &HTTPVersion,
    status_code: &StatusCode,
    headers: &[Header],
) -> IoResult<()>
where
    W: Write,
{
    // writing status line
    write!(
        &mut writer,
        "HTTP/{}.{} {} {}\r\n",
        http_version.0,
        http_version.1,
        status_code.0,
        status_code.default_reason_phrase()
    )?;

    // writing headers
    for header in headers.iter() {
        writer.write_all(header.field.as_str().as_ref())?;
        write!(&mut writer, ": ")?;
        writer.write_all(header.value.as_str().as_ref())?;
        write!(&mut writer, "\r\n")?;
    }

    // separator between header and data
    write!(&mut writer, "\r\n")?;

    Ok(())
}

fn choose_transfer_encoding(
    status_code: StatusCode,
    request_headers: &[Header],
    http_version: &HTTPVersion,
    entity_length: &Option<usize>,
    has_additional_headers: bool,
    chunked_threshold: usize,
) -> TransferEncoding {
    use crate::util;

    // HTTP 1.0 doesn't support other encoding
    if *http_version <= (1, 0) {
        return TransferEncoding::Identity;
    }

    // Per section 3.3.1 of RFC7230:
    // A server MUST NOT send a Transfer-Encoding header field in any response with a status code
    // of 1xx (Informational) or 204 (No Content).
    if status_code.0 < 200 || status_code.0 == 204 {
        return TransferEncoding::Identity;
    }

    // parsing the request's TE header
    let user_request = request_headers
        .iter()
        // finding TE
        .find(|h| h.field.equiv("TE"))
        // getting its value
        .map(|h| h.value.clone())
        // getting the corresponding TransferEncoding
        .and_then(|value| {
            // getting list of requested elements
            let mut parse = util::parse_header_value(value.as_str()); // TODO: remove conversion

            // sorting elements by most priority
            //
            // nzbfast patch 23 (see VENDORING.md): `total_cmp`, not
            // `partial_cmp(..).unwrap_or(Equal)`. A NaN weight compared Equal
            // to everything, which is not a total order, and `sort_by` may
            // panic on one - inside `respond`, on a worker, from any
            // unauthenticated request's `TE` header. The parser now refuses
            // NaN too; this keeps the sort total whatever it is handed.
            parse.sort_by(|a, b| b.1.total_cmp(&a.1));

            // trying to parse each requested encoding
            for value in parse.iter() {
                // q=0 are ignored
                if value.1 <= 0.0 {
                    continue;
                }

                // nzbfast patch 17 (see VENDORING.md): `identity` is NOT
                // honoured from the client. In HTTP/1.1 `TE` lists codings the
                // client accepts IN ADDITION to chunked, so it is never a reason
                // to give chunked up - and choosing identity for a body of
                // unknown length made `raw_print` buffer the whole of it in
                // memory first, which a `TE: identity` header could ask for on
                // a live remux or a multi-GiB stream.
                if let Ok(TransferEncoding::Chunked) = TransferEncoding::from_str(value.0) {
                    return Some(TransferEncoding::Chunked);
                }
            }

            // encoding not found
            None
        });

    if let Some(user_request) = user_request {
        return user_request;
    }

    // if we have additional headers, using chunked
    if has_additional_headers {
        return TransferEncoding::Chunked;
    }

    // if we don't have a Content-Length, or if the Content-Length is too big, using chunks writer
    if entity_length
        .as_ref()
        .map_or(true, |val| *val >= chunked_threshold)
    {
        return TransferEncoding::Chunked;
    }

    // Identity by default
    TransferEncoding::Identity
}

impl<R> Response<R>
where
    R: Read,
{
    /// Creates a new Response object.
    ///
    /// The `additional_headers` argument is a receiver that
    ///  may provide headers even after the response has been sent.
    ///
    /// All the other arguments are straight-forward.
    pub fn new(
        status_code: StatusCode,
        headers: Vec<Header>,
        data: R,
        data_length: Option<usize>,
        additional_headers: Option<Receiver<Header>>,
    ) -> Response<R> {
        let mut response = Response {
            reader: data,
            status_code,
            headers: Vec::with_capacity(16),
            data_length,
            chunked_threshold: None,
        };

        for h in headers {
            response.add_header(h)
        }

        // dummy implementation
        if let Some(additional_headers) = additional_headers {
            for h in additional_headers.iter() {
                response.add_header(h)
            }
        }

        response
    }

    /// Set a threshold for `Content-Length` where we chose chunked
    /// transfer. Notice that chunked transfer might happen regardless of
    /// this threshold, for instance when the request headers indicate
    /// it is wanted or when there is no `Content-Length`.
    pub fn with_chunked_threshold(mut self, length: usize) -> Response<R> {
        self.chunked_threshold = Some(length);
        self
    }

    /// Convert the response into the underlying `Read` type.
    ///
    /// This is mainly useful for testing as it must consume the `Response`.
    pub fn into_reader(self) -> R {
        self.reader
    }

    /// The current `Content-Length` threshold for switching over to
    /// chunked transfer. The default is 32768 bytes. Notice that
    /// chunked transfer is mutually exclusive with sending a
    /// `Content-Length` header as per the HTTP spec.
    pub fn chunked_threshold(&self) -> usize {
        self.chunked_threshold.unwrap_or(32768)
    }

    /// Adds a header to the list.
    /// Does all the checks.
    pub fn add_header<H>(&mut self, header: H)
    where
        H: Into<Header>,
    {
        let header = header.into();

        // ignoring forbidden headers
        if header.field.equiv("Connection")
            || header.field.equiv("Trailer")
            || header.field.equiv("Transfer-Encoding")
            || header.field.equiv("Upgrade")
        {
            return;
        }

        // if the header is Content-Length, setting the data length
        if header.field.equiv("Content-Length") {
            if let Ok(val) = usize::from_str(header.value.as_str()) {
                self.data_length = Some(val)
            }

            return;
        // if the header is Content-Type and it's already set, overwrite it
        } else if header.field.equiv("Content-Type") {
            if let Some(content_type_header) = self
                .headers
                .iter_mut()
                .find(|h| h.field.equiv("Content-Type"))
            {
                content_type_header.value = header.value;
                return;
            }
        }

        self.headers.push(header);
    }

    /// Returns the same request, but with an additional header.
    ///
    /// Some headers cannot be modified and some other have a
    ///  special behavior. See the documentation above.
    #[inline]
    pub fn with_header<H>(mut self, header: H) -> Response<R>
    where
        H: Into<Header>,
    {
        self.add_header(header.into());
        self
    }

    /// Returns the same request, but with a different status code.
    #[inline]
    pub fn with_status_code<S>(mut self, code: S) -> Response<R>
    where
        S: Into<StatusCode>,
    {
        self.status_code = code.into();
        self
    }

    /// Returns the same request, but with different data.
    pub fn with_data<S>(self, reader: S, data_length: Option<usize>) -> Response<S>
    where
        S: Read,
    {
        Response {
            reader,
            headers: self.headers,
            status_code: self.status_code,
            data_length,
            chunked_threshold: self.chunked_threshold,
        }
    }

    /// Prints the HTTP response to a writer.
    ///
    /// This function is the one used to send the response to the client's socket.
    /// Therefore you shouldn't expect anything pretty-printed or even readable.
    ///
    /// The HTTP version and headers passed as arguments are used to
    ///  decide which features (most notably, encoding) to use.
    ///
    /// Note: does not flush the writer.
    pub fn raw_print<W: Write>(
        mut self,
        mut writer: W,
        http_version: HTTPVersion,
        request_headers: &[Header],
        do_not_send_body: bool,
        upgrade: Option<&str>,
    ) -> IoResult<()> {
        let mut transfer_encoding = Some(choose_transfer_encoding(
            self.status_code,
            request_headers,
            &http_version,
            &self.data_length,
            false, /* TODO */
            self.chunked_threshold(),
        ));

        // add `Date` if not in the headers
        if !self.headers.iter().any(|h| h.field.equiv("Date")) {
            self.headers.insert(0, build_date_header());
        }

        // add `Server` if not in the headers
        if !self.headers.iter().any(|h| h.field.equiv("Server")) {
            self.headers.insert(
                0,
                Header::from_bytes(&b"Server"[..], &b"tiny-http (Rust)"[..]).unwrap(),
            );
        }

        // handling upgrade
        if let Some(upgrade) = upgrade {
            self.headers.insert(
                0,
                Header::from_bytes(&b"Upgrade"[..], upgrade.as_bytes()).unwrap(),
            );
            self.headers.insert(
                0,
                Header::from_bytes(&b"Connection"[..], &b"upgrade"[..]).unwrap(),
            );
            transfer_encoding = None;
        }

        // nzbfast patch 17 (see VENDORING.md): upstream BUFFERED a body of
        // unknown length in memory here, to learn a Content-Length for an
        // identity response - the whole body, even on HEAD, for any HTTP/1.0
        // client. That is unbounded: a live remux, or a >= 4 GiB `/stream`
        // whose length a 32-bit `usize` cannot carry. Identity with no length
        // is now delimited by closing the connection instead (RFC 9112 6.3,
        // item 8), which `Request::respond` arranges; it only arises for
        // HTTP/1.0 and for the bodiless 1xx/204 statuses.
        let (mut reader, data_length): (Box<dyn Read>, _) = (Box::new(self.reader), self.data_length);

        // checking whether to ignore the body of the response
        let do_not_send_body = do_not_send_body
            || match self.status_code.0 {
                // status code 1xx, 204 and 304 MUST not include a body
                100..=199 | 204 | 304 => true,
                _ => false,
            };

        // preparing headers for transfer
        match transfer_encoding {
            Some(TransferEncoding::Chunked) => self
                .headers
                .push(Header::from_bytes(&b"Transfer-Encoding"[..], &b"chunked"[..]).unwrap()),

            Some(TransferEncoding::Identity) => {
                // patch 17: no length means close-delimited, which is no header.
                if let Some(data_length) = data_length {
                    self.headers.push(
                        Header::from_bytes(
                            &b"Content-Length"[..],
                            format!("{}", data_length).as_bytes(),
                        )
                        .unwrap(),
                    )
                }
            }

            _ => (),
        };

        // sending headers
        write_message_header(
            writer.by_ref(),
            &http_version,
            &self.status_code,
            &self.headers,
        )?;

        // sending the body
        if !do_not_send_body {
            match transfer_encoding {
                Some(TransferEncoding::Chunked) => {
                    use chunked_transfer::Encoder;

                    // nzbfast patch 18 (see VENDORING.md): the encoder writes
                    // the terminating `0\r\n\r\n` from its `Drop`, so a body
                    // whose READER failed part-way (a live file revoked for
                    // repair) used to be sealed as complete, and the client took
                    // a truncated file for the whole one. On an error the
                    // encoder's remaining output is discarded, so the response
                    // stays visibly unterminated and the connection is closed.
                    let dead = std::cell::Cell::new(false);
                    let mut enc = Encoder::new(Poisonable {
                        inner: &mut writer,
                        dead: &dead,
                    });
                    if let Err(e) = io::copy(&mut reader, &mut enc) {
                        dead.set(true);
                        drop(enc);
                        return Err(e);
                    }
                }

                Some(TransferEncoding::Identity) => match data_length {
                    // nzbfast patch 18: exactly the declared length. A
                    // reader that runs long would put bytes on the wire past
                    // the Content-Length, which the client reads as the next
                    // response; one that runs short leaves the client waiting
                    // on bytes that never come. The short case is an error, so
                    // `Request::respond` closes the connection.
                    Some(data_length) if data_length >= 1 => {
                        let want = data_length as u64;
                        let sent = io::copy(&mut reader.by_ref().take(want), &mut writer)?;
                        if sent != want {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "response body ended before its Content-Length",
                            ));
                        }
                    }
                    Some(_) => {}
                    // patch 17: close-delimited.
                    None => {
                        io::copy(&mut reader, &mut writer)?;
                    }
                },

                _ => (),
            }
        }

        Ok(())
    }

    /// Retrieves the current value of the `Response` status code
    pub fn status_code(&self) -> StatusCode {
        self.status_code
    }

    /// Retrieves the current value of the `Response` data length
    pub fn data_length(&self) -> Option<usize> {
        self.data_length
    }

    /// Retrieves the current list of `Response` headers
    pub fn headers(&self) -> &[Header] {
        &self.headers
    }
}

impl<R> Response<R>
where
    R: Read + Send + 'static,
{
    /// Turns this response into a `Response<Box<Read + Send>>`.
    pub fn boxed(self) -> ResponseBox {
        Response {
            reader: Box::new(self.reader) as Box<dyn Read + Send>,
            status_code: self.status_code,
            headers: self.headers,
            data_length: self.data_length,
            chunked_threshold: self.chunked_threshold,
        }
    }
}

impl Response<File> {
    /// Builds a new `Response` from a `File`.
    ///
    /// The `Content-Type` will **not** be automatically detected,
    ///  you must set it yourself.
    pub fn from_file(file: File) -> Response<File> {
        // nzbfast patch 18: a length a 32-bit `usize` cannot hold is unknown,
        // not truncated - `as usize` declared 4 GiB less than was sent.
        let file_size = file
            .metadata()
            .ok()
            .and_then(|v| <usize as std::convert::TryFrom<u64>>::try_from(v.len()).ok());

        Response::new(
            StatusCode(200),
            Vec::with_capacity(0),
            file,
            file_size,
            None,
        )
    }
}

impl Response<Cursor<Vec<u8>>> {
    pub fn from_data<D>(data: D) -> Response<Cursor<Vec<u8>>>
    where
        D: Into<Vec<u8>>,
    {
        let data = data.into();
        let data_len = data.len();

        Response::new(
            StatusCode(200),
            Vec::with_capacity(0),
            Cursor::new(data),
            Some(data_len),
            None,
        )
    }

    pub fn from_string<S>(data: S) -> Response<Cursor<Vec<u8>>>
    where
        S: Into<String>,
    {
        let data = data.into();
        let data_len = data.len();

        Response::new(
            StatusCode(200),
            vec![
                Header::from_bytes(&b"Content-Type"[..], &b"text/plain; charset=UTF-8"[..])
                    .unwrap(),
            ],
            Cursor::new(data.into_bytes()),
            Some(data_len),
            None,
        )
    }
}

impl Response<io::Empty> {
    /// Builds an empty `Response` with the given status code.
    pub fn empty<S>(status_code: S) -> Response<io::Empty>
    where
        S: Into<StatusCode>,
    {
        Response::new(
            status_code.into(),
            Vec::with_capacity(0),
            io::empty(),
            Some(0),
            None,
        )
    }

    /// DEPRECATED. Use `empty` instead.
    pub fn new_empty(status_code: StatusCode) -> Response<io::Empty> {
        Response::empty(status_code)
    }
}

impl Clone for Response<io::Empty> {
    fn clone(&self) -> Response<io::Empty> {
        Response {
            reader: io::empty(),
            status_code: self.status_code,
            headers: self.headers.clone(),
            data_length: self.data_length,
            chunked_threshold: self.chunked_threshold,
        }
    }
}

#[cfg(test)]
mod nzbfast_tests {
    //! nzbfast patches 17, 18 and 23 (see VENDORING.md).
    use super::*;

    /// Patch 23: a `TE` header carrying NaN weights among many elements
    /// neither panics the sort in `choose_transfer_encoding` nor changes the
    /// answer - the in-range `chunked` is still honoured over a small body
    /// that would otherwise go out with a Content-Length.
    #[test]
    fn nan_weights_in_a_long_te_header_do_not_panic_the_sort() {
        let mut elems = Vec::new();
        for i in 0..40 {
            let q = match i % 5 {
                0 => "NaN".to_string(),
                1 => format!("0.{}", (i * 7) % 10),
                2 => "nan".to_string(),
                3 => format!("0.{:03}", (i * 37) % 1000),
                _ => "1".to_string(),
            };
            elems.push(format!("x-coding-{i};q={q}"));
        }
        elems.insert(17, "chunked;q=0.5".to_string());
        let header = elems.join(", ");
        let (res, out) = print(
            Response::from_string("abc"),
            (1, 1),
            &[te(&header)],
            false,
        );
        assert!(res.is_ok());
        assert!(out.contains("Transfer-Encoding: chunked"), "{:?}", out);
    }

    /// A reader that must never be read.
    struct Untouchable;
    impl Read for Untouchable {
        fn read(&mut self, _: &mut [u8]) -> IoResult<usize> {
            panic!("the body was read");
        }
    }

    /// `n` bytes, then the error `kind`.
    struct FailsAfter(usize, io::ErrorKind);
    impl Read for FailsAfter {
        fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
            if self.0 == 0 {
                return Err(io::Error::new(self.1, "revoked"));
            }
            let n = self.0.min(buf.len());
            buf[..n].fill(b'x');
            self.0 -= n;
            Ok(n)
        }
    }

    fn te(v: &str) -> Header {
        Header::from_str(&format!("TE: {v}")).unwrap()
    }

    fn print<R: Read>(
        r: Response<R>,
        version: (u8, u8),
        req: &[Header],
        head: bool,
    ) -> (IoResult<()>, String) {
        let mut out = Vec::new();
        let res = r.raw_print(&mut out, HTTPVersion::from(version), req, head, None);
        (res, String::from_utf8_lossy(&out).to_string())
    }

    /// Patch 17: an HTTP/1.0 body of unknown length is sent as it is read,
    /// with no Content-Length (close-delimited) - not buffered whole first -
    /// and a HEAD never reads it at all.
    #[test]
    fn an_http10_body_of_unknown_length_is_not_buffered() {
        let (res, out) = print(
            Response::new(StatusCode(200), vec![], FailsAfter(5, io::ErrorKind::Other), None, None),
            (1, 0),
            &[],
            false,
        );
        // The reader fails after 5 bytes; upstream's read_to_end failed
        // BEFORE the headers went out. Sent as it is read, the 5 bytes are
        // on the wire ahead of the error.
        assert!(res.is_err());
        assert!(out.ends_with("xxxxx"), "{:?}", out);
        assert!(!out.contains("Content-Length"), "{:?}", out);

        let (res, out) = print(
            Response::new(StatusCode(200), vec![], Untouchable, None, None),
            (1, 0),
            &[],
            true,
        );
        assert!(res.is_ok());
        assert!(!out.contains("Content-Length"), "{:?}", out);
    }

    /// Patch 17: `TE: identity` does not turn a body of unknown length into
    /// an identity response (which upstream buffered whole to measure).
    #[test]
    fn te_identity_does_not_give_up_chunked() {
        let (res, out) = print(
            Response::new(StatusCode(200), vec![], Cursor::new(b"abc".to_vec()), None, None),
            (1, 1),
            &[te("identity")],
            false,
        );
        assert!(res.is_ok());
        assert!(out.contains("Transfer-Encoding: chunked"), "{:?}", out);
    }

    /// Patch 18: an identity body is exactly its Content-Length. Short is an
    /// error; long is cut at the declared end.
    #[test]
    fn an_identity_body_is_exactly_its_content_length() {
        let (res, _) = print(
            Response::new(StatusCode(200), vec![], Cursor::new(b"abc".to_vec()), Some(10), None),
            (1, 1),
            &[],
            false,
        );
        assert_eq!(res.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);

        let (res, out) = print(
            Response::new(StatusCode(200), vec![], Cursor::new(b"abcdef".to_vec()), Some(3), None),
            (1, 1),
            &[],
            false,
        );
        assert!(res.is_ok());
        assert!(out.ends_with("\r\n\r\nabc"), "{:?}", out);
    }

    /// Patch 18: a chunked body whose reader fails part-way is NOT sealed
    /// with the terminating chunk, so the client cannot take it as complete.
    #[test]
    fn a_failed_chunked_body_is_left_unterminated() {
        let (res, out) = print(
            Response::new(
                StatusCode(200),
                vec![],
                FailsAfter(5, io::ErrorKind::ConnectionAborted),
                None,
                None,
            ),
            (1, 1),
            &[],
            false,
        );
        assert!(res.is_err());
        assert!(!out.ends_with("0\r\n\r\n"), "sealed a failed body: {:?}", out);

        // ...while a body that ends normally still is.
        let (res, out) = print(
            Response::new(StatusCode(200), vec![], Cursor::new(b"abc".to_vec()), None, None),
            (1, 1),
            &[],
            false,
        );
        assert!(res.is_ok());
        assert!(out.ends_with("0\r\n\r\n"), "{:?}", out);
    }
}
