use alloc::vec::Vec;

use crate::{
    ByteReader, DICT_SIZE_MAX, Read,
    decoder::LzmaDecoder,
    error_eof, error_invalid_data, error_invalid_input, error_other, error_out_of_memory,
    error_unsupported,
    filter::{FilterConfig, StreamFilter},
    lz::LzDecoder,
    range_dec::{RangeCoderState, RangeDecoder, SliceRangeReader},
    stream::{Action, Status, StreamResult},
};

/// Calculates the memory usage in KiB required for LZMA decompression from properties byte.
pub fn get_memory_usage_by_props(dict_size: u32, props_byte: u8) -> crate::Result<u32> {
    if dict_size > DICT_SIZE_MAX {
        return Err(error_invalid_input("dict size too large"));
    }
    if props_byte > (4 * 5 + 4) * 9 + 8 {
        return Err(error_invalid_input("invalid props byte"));
    }
    let props = props_byte % (9 * 5);
    let lp = props / 9;
    let lc = props - lp * 9;
    get_memory_usage(dict_size, lc as u32, lp as u32)
}

/// Calculates the memory usage in KiB required for LZMA decompression.
pub fn get_memory_usage(dict_size: u32, lc: u32, lp: u32) -> crate::Result<u32> {
    if lc > 8 || lp > 4 {
        return Err(error_invalid_input("invalid lc or lp"));
    }
    Ok(10 + get_dict_size(dict_size)? / 1024 + ((2 * 0x300) << (lc + lp)) / 1024)
}

fn get_dict_size(dict_size: u32) -> crate::Result<u32> {
    if dict_size > DICT_SIZE_MAX {
        return Err(error_invalid_input("dict size too large"));
    }
    let dict_size = dict_size.max(4096);
    Ok((dict_size + 15) & !15)
}

/// A single-threaded LZMA decompressor.
///
/// # Examples
/// ```
/// use std::io::Read;
///
/// use lzma_rust2::LzmaReader;
///
/// let compressed: Vec<u8> = vec![
///     93, 0, 0, 128, 0, 255, 255, 255, 255, 255, 255, 255, 255, 0, 36, 25, 73, 152, 111, 22, 2,
///     140, 232, 230, 91, 177, 71, 198, 206, 183, 99, 255, 255, 60, 172, 0, 0,
/// ];
/// let mut reader = LzmaReader::new_mem_limit(compressed.as_slice(), u32::MAX, None).unwrap();
/// let mut buf = [0; 1024];
/// let mut out = Vec::new();
/// loop {
///     let n = reader.read(&mut buf).unwrap();
///     if n == 0 {
///         break;
///     }
///     out.extend_from_slice(&buf[..n]);
/// }
/// assert_eq!(out, b"Hello, world!");
/// ```
pub struct LzmaReader<R> {
    lz: LzDecoder,
    rc: RangeDecoder<ErrLatch<R>>,
    lzma: LzmaDecoder,
    end_reached: bool,
    relaxed_end_cond: bool,
    remaining_size: u64,
}

impl<R> LzmaReader<R> {
    /// Unwraps the reader, returning the underlying reader.
    pub fn into_inner(self) -> R {
        self.rc.into_inner().inner
    }

    /// Returns a reference to the inner reader.
    pub fn inner(&self) -> &R {
        &self.rc.inner().inner
    }

    /// Returns a mutable reference to the inner reader.
    pub fn inner_mut(&mut self) -> &mut R {
        &mut self.rc.inner_mut().inner
    }
}

/// nzbfast (README-nzbfast.md item 15): the byte source under an
/// [`LzmaReader`], holding on to the first error it returned.
///
/// The range decoder's per-byte read is infallible on purpose - a failed
/// read becomes the byte `1`, which keeps the hot loop free of a branch
/// (upstream measured 10%). For a slice that is sound: `1` past the end
/// trips a distance check soon enough. For a `Read` it meant the inner
/// reader's error was never seen at all: a short pack stream, an `EIO`
/// or the 7z chase refusing bytes it no longer holds all turned into a
/// decode of synthetic bytes that ran on until a distance check happened
/// to trip ("dist overflow", which a caller files as corruption or a bad
/// password) or the declared size was reached, so a CRC-less member was
/// returned as a full-length success. The latch keeps the byte path as it
/// was and lets [`LzmaReader::read`] look once per decode call instead.
///
/// Only `read_exact` latches, because that is the only method the range
/// decoder's byte path calls; `read` forwards untouched, so a caller's own
/// `Interrupted` retry loop over it is not disturbed. And only once ARMED,
/// after construction: the constructor's init reads are fallible and hand
/// their error straight back, and a caller classifies that error by its
/// payload (nzbkit's 7z probe tells an unreachable header from a corrupt
/// one that way), so it must arrive as itself and not as the stand-in. An honest stream
/// never reads past its own end - the encoder's five flush bytes are
/// exactly what the decoder's last normalize consumes - so the latch
/// cannot fail a well-formed member.
pub(crate) struct ErrLatch<R> {
    inner: R,
    err: Option<crate::Error>,
    armed: bool,
}

impl<R> ErrLatch<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            err: None,
            armed: false,
        }
    }
}

impl<R: Read> Read for ErrLatch<R> {
    fn read(&mut self, buf: &mut [u8]) -> crate::Result<usize> {
        self.inner.read(buf)
    }

    fn read_exact(&mut self, buf: &mut [u8]) -> crate::Result<()> {
        match self.inner.read_exact(buf) {
            Ok(()) => Ok(()),
            Err(error) if !self.armed => Err(error),
            Err(error) => {
                if self.err.is_none() {
                    self.err = Some(error);
                }
                Err(error_other("LZMA input failed"))
            }
        }
    }
}

impl<R: Read> LzmaReader<R> {
    fn construct1(
        reader: R,
        uncomp_size: u64,
        mut props: u8,
        dict_size: u32,
        preset_dict: Option<&[u8]>,
    ) -> crate::Result<Self> {
        if props > (4 * 5 + 4) * 9 + 8 {
            return Err(error_invalid_input("invalid props byte"));
        }
        let pb = props / (9 * 5);
        props -= pb * 9 * 5;
        let lp = props / 9;
        let lc = props - lp * 9;
        if dict_size > DICT_SIZE_MAX {
            return Err(error_invalid_input("dict size too large"));
        }
        Self::construct2(
            reader,
            uncomp_size,
            lc as _,
            lp as _,
            pb as _,
            dict_size,
            preset_dict,
        )
    }

    fn construct2(
        reader: R,
        uncomp_size: u64,
        lc: u32,
        lp: u32,
        pb: u32,
        dict_size: u32,
        preset_dict: Option<&[u8]>,
    ) -> crate::Result<Self> {
        if lc > 8 || lp > 4 || pb > 4 {
            return Err(error_invalid_input("invalid lc or lp or pb"));
        }
        let mut dict_size = get_dict_size(dict_size)?;

        let preset_size = preset_dict
            .map(|dict| dict.len().min(dict_size as usize) as u64)
            .unwrap_or(0);
        let min_history_size = uncomp_size.saturating_add(preset_size);

        if uncomp_size <= u64::MAX / 2 && dict_size as u64 > min_history_size {
            dict_size = get_dict_size(min_history_size as u32)?;
        }

        let rc = RangeDecoder::new_stream(ErrLatch::new(reader));
        let mut rc = match rc {
            Ok(r) => r,
            Err(e) => {
                return Err(e);
            }
        };
        rc.inner_mut().armed = true;
        let lz = LzDecoder::new(get_dict_size(dict_size)? as _, preset_dict);
        let lzma = LzmaDecoder::new(lc, lp, pb);
        Ok(Self {
            // reader,
            lz,
            rc,
            lzma,
            end_reached: false,
            relaxed_end_cond: true,
            remaining_size: uncomp_size,
        })
    }

    /// Creates a new .lzma file format decompressor with an optional memory usage limit.
    /// - `mem_limit_kb` - memory usage limit in kibibytes (KiB). `u32::MAX` means no limit.
    /// - `preset_dict` - preset dictionary or None to use no preset dictionary.
    pub fn new_mem_limit(
        mut reader: R,
        mem_limit_kb: u32,
        preset_dict: Option<&[u8]>,
    ) -> crate::Result<Self> {
        let props = reader.read_u8()?;
        let dict_size = reader.read_u32()?;

        let uncomp_size = reader.read_u64()?;
        let need_mem = get_memory_usage_by_props(dict_size, props)?;
        if mem_limit_kb < need_mem {
            return Err(error_out_of_memory(
                "needed memory too big for mem_limit_kb",
            ));
        }
        Self::construct1(reader, uncomp_size, props, dict_size, preset_dict)
    }

    /// Creates a new input stream that decompresses raw LZMA data (no .lzma header) from `reader` optionally with a preset dictionary.
    /// - `reader` - the reader to read compressed data from.
    /// - `uncomp_size` - the uncompressed size of the data to be decompressed.
    /// - `props` - the LZMA properties byte.
    /// - `dict_size` - the LZMA dictionary size.
    /// - `preset_dict` - preset dictionary or None to use no preset dictionary.
    pub fn new_with_props(
        reader: R,
        uncomp_size: u64,
        props: u8,
        dict_size: u32,
        preset_dict: Option<&[u8]>,
    ) -> crate::Result<Self> {
        Self::construct1(reader, uncomp_size, props, dict_size, preset_dict)
    }

    /// Creates a new input stream that decompresses raw LZMA data (no .lzma header) from `reader` optionally with a preset dictionary.
    /// - `reader` - the input stream to read compressed data from.
    /// - `uncomp_size` - the uncompressed size of the data to be decompressed.
    /// - `lc` - the number of literal context bits.
    /// - `lp` - the number of literal position bits.
    /// - `pb` - the number of position bits.
    /// - `dict_size` - the LZMA dictionary size.
    /// - `preset_dict` - preset dictionary or None to use no preset dictionary.
    pub fn new(
        reader: R,
        uncomp_size: u64,
        lc: u32,
        lp: u32,
        pb: u32,
        dict_size: u32,
        preset_dict: Option<&[u8]>,
    ) -> crate::Result<Self> {
        Self::construct2(reader, uncomp_size, lc, lp, pb, dict_size, preset_dict)
    }

    fn read_decode(&mut self, buf: &mut [u8]) -> crate::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.end_reached {
            return Ok(0);
        }

        self.lz.ensure_capacity()?;

        let mut size: u64 = 0;
        let mut len = buf.len() as u64;
        let mut off: u64 = 0;
        while len > 0 {
            let mut copy_size_max = len;
            if self.remaining_size <= u64::MAX / 2 && self.remaining_size < len {
                copy_size_max = self.remaining_size;
            }
            self.lz.set_limit(copy_size_max as usize);

            let decoded = self.lzma.decode(&mut self.lz, &mut self.rc);
            // nzbfast: an input failure under this decode wins over whatever
            // the decode made of the synthetic bytes it was fed - see
            // `ErrLatch`. Checked before the error arm, so the caller sees
            // the I/O error and not the "dist overflow" it caused.
            if let Some(error) = self.rc.inner_mut().err.take() {
                return Err(error);
            }
            match decoded {
                Ok(_) => {}
                Err(error) => {
                    if self.remaining_size != u64::MAX || !self.lzma.end_marker_detected() {
                        return Err(error);
                    }
                    self.end_reached = true;
                    self.rc.normalize();
                    // The end-marker path reads one more byte.
                    if let Some(error) = self.rc.inner_mut().err.take() {
                        return Err(error);
                    }
                }
            }

            let copied_size = self.lz.flush(buf, off as _)? as u64;
            off = off.saturating_add(copied_size);
            len = len.saturating_sub(copied_size);
            size = size.saturating_add(copied_size);
            if self.remaining_size <= u64::MAX / 2 {
                self.remaining_size = self.remaining_size.saturating_sub(copied_size);
                if self.remaining_size == 0 {
                    self.end_reached = true;
                }
            }

            if self.end_reached {
                if self.lz.has_pending()
                    || (!self.relaxed_end_cond && !self.rc.is_stream_finished())
                {
                    return Err(error_invalid_data("end reached but not decoder finished"));
                }
                return Ok(size as _);
            }
        }
        Ok(size as _)
    }
}

impl<R: Read> Read for LzmaReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> crate::Result<usize> {
        self.read_decode(buf)
    }
}

/// Minimum number of input bytes needed to safely decode one LZMA symbol.
///
/// The worst case is a match with the maximum length at the maximum distance:
/// 22 probability-coded bits plus 26 direct bits, which together can consume at
/// most 20 input bytes.
const IN_REQUIRED: usize = 20;

/// Capacity of the carry buffer: up to 19 bytes left over from the last call,
/// plus 20 fresh ones.
///
/// Those 20 are what lets a pass use up the leftovers and carry on decoding
/// straight out of the caller's buffer.
const CARRY_CAP: usize = 2 * IN_REQUIRED;

/// Bytes the range coder needs to initialise: one zero byte and `code` as four
/// big endian bytes. An LZMA2 chunk spends these out of its compressed size.
pub(crate) const RC_INIT_SIZE: usize = 5;

/// How much one drain out of the dictionary moves at most.
const DRAIN_SIZE_MAX: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
enum LzmaState {
    Header,
    RcInit,
    Decode,
    DrainOutput,
    Finished,
}

/// Output space the decoder may fill before it has to stop.
fn room_for(lz: &LzDecoder, remaining_size: u64) -> usize {
    let mut room = lz.available_space();
    if remaining_size <= u64::MAX / 2 {
        room = room.min(remaining_size.min(usize::MAX as u64) as usize);
    }
    room
}

/// What a decode pass is allowed to do, and what it has already done.
///
/// This is the caller's, not the core's: an LZMA2 chunk restarts the range
/// coder but goes on counting against the dictionary it shares with every other
/// chunk.
pub(crate) struct Limits {
    /// Uncompressed bytes still to produce. `u64::MAX` means unknown.
    pub(crate) remaining_size: u64,
    /// Compressed bytes still allowed. `None` means unbounded, which is what
    /// LZMA1 wants: it is the declared uncompressed size or the end of payload
    /// marker that ends such a stream, not a byte count.
    pub(crate) compressed_left: Option<u64>,
    /// Whether the stream may end with an end of payload marker rather than by
    /// running out of declared size.
    pub(crate) allow_end_marker: bool,
    /// Set once the end of the stream has been seen.
    pub(crate) end_reached: bool,
}

/// Whether anything follows the input a decode pass was given, and if not, what
/// said so.
///
/// The two ends are not the same failure. A caller that has run out of bytes
/// may simply have been handed a stream that was cut short, while a length
/// field that does not cover its own payload is part of a stream that arrived
/// whole and disagrees with itself.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum InputEnd {
    /// More input can still follow.
    More,
    /// The caller said this is the last of the input.
    Caller,
    /// A length field in the stream says the payload ends here.
    Length,
}

/// The part of an LZMA1 decode that has to survive between `process()` calls,
/// minus the dictionary and the probability model it works on.
///
/// Decoding straight out of the caller's slice means stopping before a symbol
/// could run off the end of it, so whatever is left over has to be carried into
/// the next call and stitched to the bytes that arrive then. That, plus the
/// range coder state, is all this holds; the decoders are passed in, because
/// LZMA2 needs the same machinery over a dictionary that outlives any single
/// chunk.
pub(crate) struct LzmaCore {
    rc: RangeCoderState,
    /// Bytes taken from the caller that were too few to start a symbol from.
    carry: [u8; CARRY_CAP],
    carry_len: usize,
}

impl LzmaCore {
    pub(crate) fn new() -> Self {
        Self {
            rc: RangeCoderState::default(),
            carry: [0; CARRY_CAP],
            carry_len: 0,
        }
    }

    /// Forgets the current range coder run. An LZMA2 chunk starts a new one over
    /// the dictionary the previous chunk left behind.
    pub(crate) fn reset(&mut self) {
        self.rc = RangeCoderState::default();
        self.carry_len = 0;
    }

    /// Incremental equivalent of [`RangeDecoder::new_stream`]: the first byte
    /// must be zero, the next four are `code` in big endian order.
    pub(crate) fn init_rc(&mut self, bytes: &[u8; 5]) -> crate::Result<()> {
        if bytes[0] != 0x00 {
            return Err(error_invalid_input("range decoder first byte is not zero"));
        }
        self.rc = RangeCoderState {
            range: 0xFFFF_FFFF,
            code: u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]),
        };
        Ok(())
    }

    /// True when the range coder ended on zero, as a well formed stream does.
    pub(crate) fn rc_finished(&self) -> bool {
        self.rc.code == 0
    }

    /// Bytes that were taken in but never decoded. Never more than 40.
    pub(crate) fn unused_input(&self) -> &[u8] {
        &self.carry[..self.carry_len]
    }

    /// Runs one decode pass over `input`, returning `(bytes consumed from
    /// input, bytes decoded into the dictionary)`.
    ///
    /// `input_end` says whether anything follows this slice, and if not, who
    /// said so. The last bytes of the slice are then decoded against zero
    /// padding, and a symbol that reaches into that padding is an error of
    /// whichever kind the end came from.
    pub(crate) fn feed(
        &mut self,
        lz: &mut LzDecoder,
        lzma: &mut LzmaDecoder,
        input: &[u8],
        limits: &mut Limits,
        input_end: InputEnd,
    ) -> crate::Result<(usize, usize)> {
        let input_ends_here = input_end != InputEnd::More;
        // Clamp before anything decides where a symbol may start, so no symbol
        // can reach a byte the budget does not cover. An LZMA2 chunk is
        // followed by the next chunk's header, and `SliceRangeReader` cannot
        // un-consume read-ahead the way a buffered reader can.
        let input = match limits.compressed_left {
            Some(left) => &input[..input.len().min(left.min(usize::MAX as u64) as usize)],
            None => input,
        };

        let mut in_pos = 0;
        let mut produced = 0;

        // No more input will ever arrive, so go straight to the finish tail
        // rather than pointlessly re-running the carry.
        let finish_now = input_ends_here && input.is_empty();

        // Set when the carry could not be drained. The caller's remaining input
        // cannot be decoded in place until it has been.
        let mut carry_blocked = false;

        // Decode across the boundary between the bytes carried over from an
        // earlier call and the fresh input.
        if self.carry_len > 0 && !finish_now {
            let carry_len = self.carry_len;
            let m = (input.len() - in_pos).min(CARRY_CAP - carry_len);
            let filled = carry_len + m;

            let mut scratch = self.carry;
            scratch[carry_len..filled].copy_from_slice(&input[in_pos..in_pos + m]);

            let symbol_limit = filled.saturating_sub(IN_REQUIRED - 1);
            let (pos, decoded) =
                self.run(lz, lzma, limits, &scratch[..filled], filled, symbol_limit)?;
            produced += decoded;

            if pos >= carry_len {
                // The carry is drained. Un-consume the scratch residue so the
                // direct path below can pick it up in place.
                in_pos += pos - carry_len;
                self.carry_len = 0;
            } else {
                // Only reachable when `m < IN_REQUIRED`, i.e. the caller did
                // not hand us enough to complete even one symbol. The residue
                // can be as large as `CARRY_CAP - 1`.
                let residue = filled - pos;
                self.carry[..residue].copy_from_slice(&scratch[pos..filled]);
                self.carry_len = residue;
                in_pos += m;
                carry_blocked = true;
            }
        }

        // Decode in place over the caller's buffer, zero copy.
        if !carry_blocked && !limits.end_reached {
            let avail = input.len() - in_pos;
            if avail >= IN_REQUIRED {
                // A symbol may start only while `pos + IN_REQUIRED <= avail`,
                // that is while `pos < avail - (IN_REQUIRED - 1)`.
                let symbol_limit = avail - (IN_REQUIRED - 1);
                let (pos, decoded) =
                    self.run(lz, lzma, limits, &input[in_pos..], avail, symbol_limit)?;
                produced += decoded;
                in_pos += pos;
            }
        }

        // What is left is too short to start a symbol from, so take it into the
        // carry.
        if !carry_blocked && !limits.end_reached {
            let rest = input.len() - in_pos;
            if rest > 0 && rest < IN_REQUIRED {
                debug_assert_eq!(self.carry_len, 0);
                self.carry[..rest].copy_from_slice(&input[in_pos..]);
                self.carry_len = rest;
                in_pos = input.len();
            }
        }

        // Bytes taken into the carry count against the budget too: they were
        // read out of the caller's slice and belong to this decode unit.
        if let Some(left) = limits.compressed_left.as_mut() {
            *left -= in_pos as u64;
        }

        // Decode the carry against zero padding and require the stream to end
        // inside the real bytes.
        if input_ends_here && !limits.end_reached && in_pos >= input.len() {
            produced += self.decode_finish_tail(lz, lzma, limits, input_end)?;
        }

        Ok((in_pos, produced))
    }

    /// Decodes what is left of the carry with padding zeros behind it, so the
    /// decoder still sees the 20 bytes it needs to start one more symbol.
    ///
    /// The carry bytes were counted as consumed when they were taken in, so this
    /// adds nothing to `bytes_consumed`.
    fn decode_finish_tail(
        &mut self,
        lz: &mut LzDecoder,
        lzma: &mut LzmaDecoder,
        limits: &mut Limits,
        input_end: InputEnd,
    ) -> crate::Result<usize> {
        if room_for(lz, limits.remaining_size) == 0 {
            // No output space, so we cannot yet tell whether the stream really
            // ends here. The caller has to drain first.
            return Ok(0);
        }

        let carry_len = self.carry_len;

        // One symbol may start at `pos == carry_len` and read up to
        // `IN_REQUIRED` bytes from there, so at least that many zeros follow.
        let mut scratch = [0u8; CARRY_CAP + IN_REQUIRED + 1];
        scratch[..carry_len].copy_from_slice(&self.carry[..carry_len]);
        let padded_len = carry_len + IN_REQUIRED + 1;
        let (pos, produced) = self.run(
            lz,
            lzma,
            limits,
            &scratch[..padded_len],
            carry_len,
            carry_len + 1,
        )?;

        if pos > carry_len {
            // The decoder had to read padding to get here, so a symbol runs
            // past the end of the input. What that means depends on who said
            // where the end was.
            return Err(match input_end {
                // A length field in the stream. Everything it declared is
                // here, and the data inside it does not fit, so the data is
                // wrong rather than missing.
                InputEnd::Length => error_invalid_data("LZMA symbol runs past the compressed size"),
                // The caller. More bytes would have finished the symbol, so
                // the stream was cut short.
                _ => error_eof("truncated LZMA stream"),
            });
        }

        // Padding bytes must never be written back into the carry.
        self.carry.copy_within(pos..carry_len, 0);
        self.carry_len = carry_len - pos;

        Ok(produced)
    }

    /// Decodes as much as fits from `buf`, returning `(read position, bytes
    /// decoded into the dictionary)`.
    fn run(
        &mut self,
        lz: &mut LzDecoder,
        lzma: &mut LzmaDecoder,
        limits: &mut Limits,
        buf: &[u8],
        real_len: usize,
        symbol_limit: usize,
    ) -> crate::Result<(usize, usize)> {
        let room = room_for(lz, limits.remaining_size);
        if room == 0 {
            return Ok((0, 0));
        }

        let pos_before = lz.get_pos();
        lz.set_limit(room);

        let mut rc =
            RangeDecoder::from_parts(SliceRangeReader::new(buf, real_len, symbol_limit), self.rc);
        let decode_result = lzma.decode(lz, &mut rc);

        // Must be read before anything can flush: `flush_partial` wraps `pos`
        // back to zero once the dictionary is full and fully drained.
        let produced = lz.get_pos() - pos_before;

        let mut error = None;
        if let Err(decode_error) = decode_result {
            // An end of payload marker surfaces as an error, because the decoder
            // calls `lz.repeat(0xFFFF_FFFF, len)`, which fails with "dist
            // overflow". Anything else is genuine corruption. Check the order:
            // `end_marker_detected()` is only meaningful right after a failed
            // `repeat`.
            if !limits.allow_end_marker || !lzma.end_marker_detected() {
                error = Some(decode_error);
            } else {
                if rc.can_normalize() {
                    rc.normalize();
                }
                // Only once the stream is known to end cleanly, or a caller that
                // calls again after the error is told it did.
                if rc.is_stream_finished() {
                    limits.end_reached = true;
                } else {
                    error = Some(error_invalid_data("LZMA stream not properly terminated"));
                }
            }
        }

        // The reported position is only ever compared against buffer bounds:
        // the assembly `decode_direct_bits` advances `pos` past what a symbol
        // logically needed and clamps its reads instead of signalling.
        let pos = rc.inner().pos().min(buf.len());
        self.rc = rc.state();

        if let Some(error) = error {
            return Err(error);
        }

        if limits.remaining_size <= u64::MAX / 2 {
            limits.remaining_size -= produced as u64;
            if limits.remaining_size == 0 {
                limits.end_reached = true;
            }
        }

        if limits.end_reached && lz.has_pending() {
            return Err(error_invalid_data("end reached but not decoder finished"));
        }

        Ok((pos, produced))
    }
}

/// A sans-I/O LZMA1 stream decoder.
///
/// Unlike [`LzmaReader`] this pulls no bytes on its own: call [`process()`] with
/// an input slice and an output slice until it returns [`Status::StreamEnd`].
///
/// Every call consumes the whole `input` slice unless the output buffer filled
/// first or the stream ended, so the caller never has to re-present bytes.
///
/// [`process()`]: LzmaStream::process
///
/// # Examples
/// ```
/// use lzma_rust2::{Action, LzmaStream, Status};
///
/// let compressed: Vec<u8> = vec![
///     93, 0, 0, 128, 0, 255, 255, 255, 255, 255, 255, 255, 255, 0, 36, 25, 73, 152, 111, 22, 2,
///     140, 232, 230, 91, 177, 71, 198, 206, 183, 99, 255, 255, 60, 172, 0, 0,
/// ];
///
/// let mut stream = LzmaStream::new_mem_limit(u32::MAX, None);
/// let mut buf = [0; 1024];
/// let mut out = Vec::new();
/// let mut consumed = 0;
/// loop {
///     let result = stream
///         .process(&compressed[consumed..], &mut buf, Action::Finish)
///         .unwrap();
///     consumed += result.bytes_consumed;
///     out.extend_from_slice(&buf[..result.bytes_produced]);
///     if result.status == Status::StreamEnd {
///         break;
///     }
/// }
/// assert_eq!(out, b"Hello, world!");
/// ```
pub struct LzmaStream {
    state: LzmaState,
    /// `None` until the dictionary size is known (header mode).
    lz: Option<LzDecoder>,
    /// `None` until the properties byte is known (header mode).
    lzma: Option<LzmaDecoder>,
    core: LzmaCore,
    limits: Limits,
    /// Header and range-coder-init bytes.
    accum: Vec<u8>,
    accum_needed: usize,
    /// The pre-filter the decoded output runs through, if one was set.
    filter: Option<StreamFilter>,
    /// Decoded bytes waiting for the filter and the caller. Stays empty, and so
    /// unallocated, as long as no filter is set.
    filter_buf: Vec<u8>,
    /// How much of `filter_buf` the caller has been handed already.
    filter_pos: usize,
    mem_limit_kb: u32,
    preset_dict: Option<Vec<u8>>,
    /// Set once `process()` has returned an error. A failed stream stays failed.
    failed: bool,
    total_in: u64,
    total_out: u64,
}

impl LzmaStream {
    fn with_parts(
        state: LzmaState,
        lz: Option<LzDecoder>,
        lzma: Option<LzmaDecoder>,
        accum_needed: usize,
        remaining_size: u64,
        mem_limit_kb: u32,
        preset_dict: Option<&[u8]>,
    ) -> Self {
        Self {
            state,
            lz,
            lzma,
            core: LzmaCore::new(),
            limits: Limits {
                remaining_size,
                // LZMA1 has no compressed size to go by.
                compressed_left: None,
                // A stream of unknown size is the only one that may end with an
                // end of payload marker.
                allow_end_marker: remaining_size == u64::MAX,
                end_reached: false,
            },
            accum: Vec::new(),
            accum_needed,
            filter: None,
            filter_buf: Vec::new(),
            filter_pos: 0,
            mem_limit_kb,
            preset_dict: preset_dict.map(|dict| dict.to_vec()),
            failed: false,
            total_in: 0,
            total_out: 0,
        }
    }

    /// Creates a decompressor for the .lzma file format, including its 13 byte
    /// header, with an optional memory usage limit.
    /// - `mem_limit_kb` - memory usage limit in kibibytes (KiB). `u32::MAX` means no limit.
    /// - `preset_dict` - preset dictionary or None to use no preset dictionary.
    ///
    /// The header is parsed on the first [`process()`] call, so malformed
    /// headers and memory limit violations surface from there rather than here.
    ///
    /// [`process()`]: LzmaStream::process
    pub fn new_mem_limit(mem_limit_kb: u32, preset_dict: Option<&[u8]>) -> Self {
        Self::with_parts(
            LzmaState::Header,
            None,
            None,
            13,
            u64::MAX,
            mem_limit_kb,
            preset_dict,
        )
    }

    /// Creates a decompressor for raw LZMA data (no .lzma header) optionally
    /// with a preset dictionary.
    /// - `uncomp_size` - the uncompressed size of the data to be decompressed.
    /// - `props` - the LZMA properties byte.
    /// - `dict_size` - the LZMA dictionary size.
    /// - `preset_dict` - preset dictionary or None to use no preset dictionary.
    pub fn new_with_props(
        uncomp_size: u64,
        mut props: u8,
        dict_size: u32,
        preset_dict: Option<&[u8]>,
    ) -> crate::Result<Self> {
        if props > (4 * 5 + 4) * 9 + 8 {
            return Err(error_invalid_input("invalid props byte"));
        }
        let pb = props / (9 * 5);
        props -= pb * 9 * 5;
        let lp = props / 9;
        let lc = props - lp * 9;
        if dict_size > DICT_SIZE_MAX {
            return Err(error_invalid_input("dict size too large"));
        }
        Self::new(
            uncomp_size,
            lc as _,
            lp as _,
            pb as _,
            dict_size,
            preset_dict,
        )
    }

    /// Creates a decompressor for raw LZMA data (no .lzma header) optionally
    /// with a preset dictionary.
    /// - `uncomp_size` - the uncompressed size of the data to be decompressed.
    /// - `lc` - the number of literal context bits.
    /// - `lp` - the number of literal position bits.
    /// - `pb` - the number of position bits.
    /// - `dict_size` - the LZMA dictionary size.
    /// - `preset_dict` - preset dictionary or None to use no preset dictionary.
    pub fn new(
        uncomp_size: u64,
        lc: u32,
        lp: u32,
        pb: u32,
        dict_size: u32,
        preset_dict: Option<&[u8]>,
    ) -> crate::Result<Self> {
        let (lz, lzma) = build_decoders(uncomp_size, lc, lp, pb, dict_size, preset_dict)?;
        Ok(Self::with_parts(
            LzmaState::RcInit,
            Some(lz),
            Some(lzma),
            5,
            uncomp_size,
            u32::MAX,
            preset_dict,
        ))
    }

    /// Decode through a pre-filter, such as a BCJ or delta filter.
    ///
    /// At most one filter is supported. [`FilterType::Lzma2`] is not a
    /// pre-filter and is rejected, as this type is the LZMA1 stage. An empty
    /// slice leaves the stream unfiltered.
    ///
    /// Must be called before decoding starts.
    ///
    /// [`FilterType::Lzma2`]: crate::FilterType::Lzma2
    pub fn set_filters(&mut self, filters: &[FilterConfig]) -> crate::Result<()> {
        if self.total_in != 0 {
            return Err(error_invalid_input("filters set after decoding started"));
        }
        if filters.len() > 1 {
            return Err(error_unsupported("only one filter is supported"));
        }
        let Some(config) = filters.first() else {
            self.filter = None;
            return Ok(());
        };
        self.filter = Some(StreamFilter::new(config)?);
        Ok(())
    }

    /// Total bytes consumed from input across all `process()` calls.
    pub fn total_in(&self) -> u64 {
        self.total_in
    }

    /// Total bytes produced to output across all `process()` calls.
    pub fn total_out(&self) -> u64 {
        self.total_out
    }

    /// Returns true if the LZMA stream has been fully decoded.
    pub fn is_finished(&self) -> bool {
        self.state == LzmaState::Finished
    }

    /// Returns true if there is decoded output waiting to be flushed.
    pub fn has_output(&self) -> bool {
        self.lz.as_ref().is_some_and(|lz| lz.has_output()) || self.filter_pos < self.settled_end()
    }

    /// Bytes that were absorbed from the caller but turned out not to belong to
    /// the LZMA stream.
    ///
    /// Only meaningful once [`Status::StreamEnd`] has been returned; before
    /// that it is always empty. Never more than 40 bytes.
    ///
    /// Since `process()` always takes the whole input, a container format with
    /// more data behind the LZMA stream gets it back as `unused_input()` plus
    /// anything past `bytes_consumed` in the last slice it passed.
    ///
    /// Note that for a stream with a known uncompressed size the decoder may
    /// consume one extra byte for the final range coder normalisation, exactly
    /// as [`LzmaReader`] does.
    pub fn unused_input(&self) -> &[u8] {
        if self.state == LzmaState::Finished {
            self.core.unused_input()
        } else {
            &[]
        }
    }

    /// Process available LZMA data from `input` into `output`.
    pub fn process(
        &mut self,
        input: &[u8],
        output: &mut [u8],
        action: Action,
    ) -> crate::Result<StreamResult> {
        if self.failed {
            return Err(error_invalid_data("LZMA stream already failed"));
        }

        let result = self.process_inner(input, output, action);
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn process_inner(
        &mut self,
        input: &[u8],
        output: &mut [u8],
        action: Action,
    ) -> crate::Result<StreamResult> {
        let mut in_pos = 0;
        let mut out_pos = 0;
        // Set when a decode pass could make no progress at all. Without this
        // the loop spins forever on an empty input or a full output buffer.
        let mut stalled = false;

        loop {
            // Whatever the state, settled bytes in the staging buffer go out
            // first. They are already decoded and filtered, so holding them
            // back would look like a stall to the caller.
            if self.filter_pos < self.settled_end() && out_pos < output.len() {
                self.emit_filtered(output, &mut out_pos);
                continue;
            }

            match self.state {
                LzmaState::Finished => {
                    // Nothing follows the last decoded byte, so the tail the
                    // filter held back is settled now and still has to be
                    // handed over.
                    self.finish_filter();
                    if self.filter_pos < self.settled_end() {
                        if out_pos >= output.len() {
                            return Ok(StreamResult {
                                bytes_consumed: in_pos,
                                bytes_produced: out_pos,
                                status: Status::Ok,
                            });
                        }
                        continue;
                    }
                    return Ok(StreamResult {
                        bytes_consumed: in_pos,
                        bytes_produced: out_pos,
                        status: Status::StreamEnd,
                    });
                }

                LzmaState::Header => {
                    if let Some(result) = self.accumulate(input, action, &mut in_pos, out_pos)? {
                        return Ok(result);
                    }
                    self.parse_header()?;
                }

                LzmaState::RcInit => {
                    if let Some(result) = self.accumulate(input, action, &mut in_pos, out_pos)? {
                        return Ok(result);
                    }
                    self.init_range_coder()?;
                }

                LzmaState::Decode => {
                    if stalled {
                        return Ok(StreamResult {
                            bytes_consumed: in_pos,
                            bytes_produced: out_pos,
                            status: Status::Ok,
                        });
                    }

                    // A stream whose declared size is zero is already over; no
                    // decode pass will ever set this for us.
                    if self.limits.remaining_size == 0 {
                        self.limits.end_reached = true;
                    }

                    let space = {
                        let lz = self.lz_mut()?;
                        lz.ensure_capacity()?;
                        lz.available_space()
                    };

                    if self.limits.end_reached || space == 0 {
                        self.state = LzmaState::DrainOutput;
                        continue;
                    }

                    let (consumed, produced) = self.decode_pass(input, &mut in_pos, action)?;
                    if consumed == 0 && produced == 0 && !self.limits.end_reached {
                        stalled = true;
                    }
                    self.state = LzmaState::DrainOutput;
                }

                LzmaState::DrainOutput => {
                    if out_pos >= output.len() {
                        return Ok(StreamResult {
                            bytes_consumed: in_pos,
                            bytes_produced: out_pos,
                            status: Status::Ok,
                        });
                    }

                    if self.filter.is_some() {
                        self.drain_and_filter()?;
                    } else if !self.flush_output(output, &mut out_pos)? {
                        return Ok(StreamResult {
                            bytes_consumed: in_pos,
                            bytes_produced: out_pos,
                            status: Status::Ok,
                        });
                    }
                }
            }
        }
    }

    /// Hands decoded bytes straight to the caller, returning false when the
    /// output buffer filled before the dictionary ran dry.
    fn flush_output(&mut self, output: &mut [u8], out_pos: &mut usize) -> crate::Result<bool> {
        let (flushed, has_output) = {
            let lz = self.lz_mut()?;
            let flushed = lz.flush_partial(&mut output[*out_pos..]);
            (flushed, lz.has_output())
        };
        *out_pos += flushed;
        self.total_out += flushed as u64;

        if has_output {
            return Ok(false);
        }
        self.finish_drain();
        Ok(true)
    }

    /// Where the settled bytes of the staging buffer end.
    ///
    /// A BCJ filter can not classify the last bytes of what it was given before
    /// it knows what follows them, so those stay behind until the next drain or
    /// the end of the stream.
    fn settled_end(&self) -> usize {
        self.filter_buf.len() - self.filter_held_back()
    }

    fn filter_held_back(&self) -> usize {
        self.filter.as_ref().map_or(0, |filter| filter.held_back())
    }

    fn finish_filter(&mut self) {
        if let Some(filter) = self.filter.as_mut() {
            filter.finish();
        }
    }

    /// Decodes into the staging buffer and runs the filter over what arrived.
    ///
    /// The bytes are counted as produced once they reach the caller in
    /// [`Self::emit_filtered`], not here.
    fn drain_and_filter(&mut self) -> crate::Result<()> {
        let filter_start = self.settled_end();

        let has_output = {
            let Self {
                lz,
                filter,
                filter_buf,
                ..
            } = self;
            let lz = lz
                .as_mut()
                .ok_or_else(|| error_invalid_data("LZMA decoder not initialized"))?;

            let drained = Self::flush_to_buf(lz, filter_buf, DRAIN_SIZE_MAX);
            if drained > 0 {
                // The held back tail was never filtered, so it goes through
                // again together with what now follows it.
                let unfiltered = &mut filter_buf[filter_start..];
                if let Some(filter) = filter.as_mut() {
                    filter.decode(unfiltered);
                }
            }
            lz.has_output()
        };

        if !has_output {
            self.finish_drain();
        }
        Ok(())
    }

    /// Hands the settled bytes of the staging buffer to the caller.
    fn emit_filtered(&mut self, output: &mut [u8], out_pos: &mut usize) {
        let settled_end = self.settled_end();
        let n = (settled_end - self.filter_pos).min(output.len() - *out_pos);
        output[*out_pos..*out_pos + n]
            .copy_from_slice(&self.filter_buf[self.filter_pos..self.filter_pos + n]);
        *out_pos += n;
        self.total_out += n as u64;
        self.filter_pos += n;

        if self.filter_pos == settled_end {
            self.compact_filter_buf();
        }
    }

    /// Drops what the caller has taken, keeping the held back tail.
    fn compact_filter_buf(&mut self) {
        let held_back = self.filter_held_back();
        let tail_start = self.filter_buf.len() - held_back;
        if tail_start > 0 {
            self.filter_buf.copy_within(tail_start.., 0);
            self.filter_buf.truncate(held_back);
        }
        self.filter_pos = 0;
    }

    /// Moves decoded bytes into `buf`, up to `limit` of them. The caller decides
    /// whether they count towards `total_out`.
    fn flush_to_buf(lz: &mut LzDecoder, buf: &mut Vec<u8>, limit: usize) -> usize {
        let mut tmp = [0u8; DRAIN_SIZE_MAX];
        let cap = limit.min(tmp.len());
        let n = lz.flush_partial(&mut tmp[..cap]);
        if n > 0 {
            buf.extend_from_slice(&tmp[..n]);
        }
        n
    }

    /// Where a finished drain leaves the stream: over, or back to decoding.
    fn finish_drain(&mut self) {
        self.state = if self.limits.end_reached {
            LzmaState::Finished
        } else {
            LzmaState::Decode
        };
    }

    fn lz_mut(&mut self) -> crate::Result<&mut LzDecoder> {
        self.lz
            .as_mut()
            .ok_or_else(|| error_invalid_data("LZMA decoder not initialized"))
    }

    /// Fills `accum` up to `accum_needed` bytes, returning a result to hand back
    /// to the caller when the input ran dry first.
    fn accumulate(
        &mut self,
        input: &[u8],
        action: Action,
        in_pos: &mut usize,
        out_pos: usize,
    ) -> crate::Result<Option<StreamResult>> {
        while self.accum.len() < self.accum_needed {
            if *in_pos >= input.len() {
                if action == Action::Finish {
                    return Err(error_eof("unexpected end of LZMA stream"));
                }
                return Ok(Some(StreamResult {
                    bytes_consumed: *in_pos,
                    bytes_produced: out_pos,
                    status: Status::Ok,
                }));
            }
            let need = self.accum_needed - self.accum.len();
            let to_copy = need.min(input.len() - *in_pos);
            self.accum
                .extend_from_slice(&input[*in_pos..*in_pos + to_copy]);
            *in_pos += to_copy;
            self.total_in += to_copy as u64;
        }
        Ok(None)
    }

    /// Parses the 13 byte .lzma header: `props: u8`, `dict_size: u32` little
    /// endian, `uncomp_size: u64` little endian. Note that LZMA2 chunk headers
    /// are big endian; these are not.
    fn parse_header(&mut self) -> crate::Result<()> {
        let props = self.accum[0];
        let dict_size =
            u32::from_le_bytes([self.accum[1], self.accum[2], self.accum[3], self.accum[4]]);
        let uncomp_size = u64::from_le_bytes([
            self.accum[5],
            self.accum[6],
            self.accum[7],
            self.accum[8],
            self.accum[9],
            self.accum[10],
            self.accum[11],
            self.accum[12],
        ]);

        // Check the memory limit before allocating anything.
        let need_mem = get_memory_usage_by_props(dict_size, props)?;
        if self.mem_limit_kb < need_mem {
            return Err(error_out_of_memory(
                "needed memory too big for mem_limit_kb",
            ));
        }

        let mut props = props;
        let pb = props / (9 * 5);
        props -= pb * 9 * 5;
        let lp = props / 9;
        let lc = props - lp * 9;
        if dict_size > DICT_SIZE_MAX {
            return Err(error_invalid_input("dict size too large"));
        }

        let (lz, lzma) = build_decoders(
            uncomp_size,
            lc as _,
            lp as _,
            pb as _,
            dict_size,
            self.preset_dict.as_deref(),
        )?;
        self.lz = Some(lz);
        self.lzma = Some(lzma);
        self.limits.remaining_size = uncomp_size;
        self.limits.allow_end_marker = uncomp_size == u64::MAX;

        self.accum.clear();
        self.accum_needed = 5;
        self.state = LzmaState::RcInit;
        Ok(())
    }

    fn init_range_coder(&mut self) -> crate::Result<()> {
        let bytes: [u8; 5] = self.accum[..]
            .try_into()
            .map_err(|_| error_invalid_input("range coder init needs five bytes"))?;
        self.core.init_rc(&bytes)?;
        self.accum.clear();
        self.accum_needed = 0;
        self.state = LzmaState::Decode;
        Ok(())
    }

    /// Runs one decode pass, returning `(bytes consumed from input, bytes
    /// decoded into the dictionary)`.
    fn decode_pass(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        action: Action,
    ) -> crate::Result<(usize, usize)> {
        let Self {
            lz,
            lzma,
            core,
            limits,
            ..
        } = self;

        let (lz, lzma) = match (lz.as_mut(), lzma.as_mut()) {
            (Some(lz), Some(lzma)) => (lz, lzma),
            _ => return Err(error_invalid_data("LZMA decoder not initialized")),
        };

        // For LZMA1 the caller is the only one who knows whether more input is
        // coming, and `Action::Finish` is how it says so.
        let input_end = if action == Action::Finish {
            InputEnd::Caller
        } else {
            InputEnd::More
        };

        let (consumed, produced) = core.feed(lz, lzma, &input[*in_pos..], limits, input_end)?;
        *in_pos += consumed;
        self.total_in += consumed as u64;

        Ok((consumed, produced))
    }
}

/// Shared by both the raw constructors and the header parser. Mirrors
/// `LzmaReader::construct2`, including the dictionary shrink for known sizes.
fn build_decoders(
    uncomp_size: u64,
    lc: u32,
    lp: u32,
    pb: u32,
    dict_size: u32,
    preset_dict: Option<&[u8]>,
) -> crate::Result<(LzDecoder, LzmaDecoder)> {
    if lc > 8 || lp > 4 || pb > 4 {
        return Err(error_invalid_input("invalid lc or lp or pb"));
    }
    let mut dict_size = get_dict_size(dict_size)?;

    let preset_size = preset_dict
        .map(|dict| dict.len().min(dict_size as usize) as u64)
        .unwrap_or(0);
    let min_history_size = uncomp_size.saturating_add(preset_size);

    if uncomp_size <= u64::MAX / 2 && dict_size as u64 > min_history_size {
        dict_size = get_dict_size(min_history_size as u32)?;
    }

    let lz = LzDecoder::new(get_dict_size(dict_size)? as _, preset_dict);
    let lzma = LzmaDecoder::new(lc, lp, pb);
    Ok((lz, lzma))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "Hello, world!" as a raw LZMA stream: five range coder init bytes and
    /// then nineteen bytes of payload, ended by an end of payload marker. The
    /// properties are `lc = 3`, `lp = 0`, `pb = 2`.
    const RAW: [u8; 24] = [
        0, 36, 25, 73, 152, 111, 22, 2, 140, 232, 230, 91, 177, 71, 198, 206, 183, 99, 255, 255,
        60, 172, 0, 0,
    ];

    fn parts() -> (LzDecoder, LzmaDecoder, LzmaCore) {
        let (mut lz, lzma) = build_decoders(u64::MAX, 3, 0, 2, 0x0080_0000, None).unwrap();
        lz.ensure_capacity().unwrap();
        let mut core = LzmaCore::new();
        core.init_rc(&[RAW[0], RAW[1], RAW[2], RAW[3], RAW[4]])
            .unwrap();
        (lz, lzma, core)
    }

    fn limits(compressed_left: Option<u64>) -> Limits {
        Limits {
            remaining_size: u64::MAX,
            compressed_left,
            allow_end_marker: true,
            end_reached: false,
        }
    }

    #[test]
    fn compressed_budget_stops_the_core() {
        let (mut lz, mut lzma, mut core) = parts();
        let mut limits = limits(Some(4));

        // Four bytes of a nineteen byte payload on offer: only four may be
        // taken, and they are too few to start a symbol from.
        let (consumed, produced) = core
            .feed(&mut lz, &mut lzma, &RAW[5..], &mut limits, InputEnd::More)
            .unwrap();
        assert_eq!(consumed, 4);
        assert_eq!(produced, 0);
        assert_eq!(limits.compressed_left, Some(0));

        // A used up budget stops the core dead, however much input is left.
        let (consumed, produced) = core
            .feed(&mut lz, &mut lzma, &RAW[9..], &mut limits, InputEnd::More)
            .unwrap();
        assert_eq!(consumed, 0);
        assert_eq!(produced, 0);
    }

    #[test]
    fn no_budget_decodes_the_whole_payload() {
        let (mut lz, mut lzma, mut core) = parts();
        let mut limits = limits(None);

        let (consumed, produced) = core
            .feed(&mut lz, &mut lzma, &RAW[5..], &mut limits, InputEnd::Caller)
            .unwrap();
        assert_eq!(consumed, RAW.len() - 5);
        assert_eq!(produced, 13);
        assert!(limits.end_reached);

        let mut out = [0u8; 13];
        assert_eq!(lz.flush_partial(&mut out), 13);
        assert_eq!(&out, b"Hello, world!");
    }
    /// nzbfast item 15: raw LZMA1 of `len` compressible bytes, no end
    /// marker, the way a 7z LZMA folder carries it.
    #[cfg(all(feature = "std", feature = "encoder"))]
    fn raw_lzma1(len: usize) -> (Vec<u8>, Vec<u8>, u8, u32) {
        use crate::{LzmaOptions, LzmaWriter, Write};
        let mut plain = Vec::with_capacity(len);
        let mut x: u32 = 0x9e37_79b9;
        while plain.len() < len {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            if x >> 30 == 0 {
                plain.extend_from_slice(&x.to_le_bytes());
            } else {
                plain.extend_from_slice(b"one-pass lzma1 member text ");
            }
        }
        plain.truncate(len);
        let mut options = LzmaOptions::with_preset(6);
        options.dict_size = 1 << 20;
        let mut packed = Vec::new();
        let mut w = LzmaWriter::new_no_header(&mut packed, &options, false).unwrap();
        let props = w.props();
        w.write_all(&plain).unwrap();
        w.finish().unwrap();
        (packed, plain, props, options.dict_size)
    }

    /// Hands out `ok` bytes, then fails every read with `kind` (or ends,
    /// when `kind` is `None`).
    #[cfg(feature = "std")]
    struct FailAfter<'a> {
        data: &'a [u8],
        ok: usize,
        kind: Option<std::io::ErrorKind>,
    }

    #[cfg(feature = "std")]
    impl std::io::Read for FailAfter<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.ok == 0 {
                return match self.kind {
                    Some(kind) => Err(std::io::Error::new(kind, "injected")),
                    None => Ok(0),
                };
            }
            let n = buf.len().min(self.ok).min(self.data.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            self.ok -= n;
            Ok(n)
        }
    }

    #[cfg(all(feature = "std", feature = "encoder"))]
    fn decode_failing(kind: Option<std::io::ErrorKind>) -> (std::io::Result<()>, usize, usize) {
        use std::io::Read as _;
        let (packed, plain, props, dict) = raw_lzma1(1 << 20);
        let src = FailAfter {
            data: &packed,
            ok: packed.len() / 2,
            kind,
        };
        let mut reader =
            LzmaReader::new_with_props(src, plain.len() as u64, props, dict, None).unwrap();
        let mut out = Vec::new();
        let mut buf = vec![0u8; 64 << 10];
        let result = loop {
            match reader.read(&mut buf) {
                Ok(0) => break Ok(()),
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) => break Err(e),
            }
        };
        (result, out.len(), plain.len())
    }

    /// nzbfast item 15 (B177): the inner reader's error reaches the caller.
    /// Before the latch it became the byte `1` and the decode ran on.
    #[test]
    #[cfg(all(feature = "std", feature = "encoder"))]
    fn an_inner_read_error_surfaces_as_itself() {
        let (result, got, want) = decode_failing(Some(std::io::ErrorKind::ConnectionAborted));
        let error = result.expect_err("a failing source decoded to success");
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionAborted, "{error}");
        assert!(got < want, "decoded {got} of {want} bytes off half a stream");
    }

    /// The same for a source that simply ends early.
    #[test]
    #[cfg(all(feature = "std", feature = "encoder"))]
    fn an_early_end_of_input_surfaces_as_unexpected_eof() {
        let (result, got, want) = decode_failing(None);
        let error = result.expect_err("a truncated source decoded to success");
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof, "{error}");
        assert!(got < want);
    }

    /// Control: the whole stream through the same harness decodes exactly,
    /// so the latch does not fire on an honest stream's last normalize.
    #[test]
    #[cfg(all(feature = "std", feature = "encoder"))]
    fn an_honest_stream_through_the_latch_decodes_exactly() {
        use std::io::Read as _;
        for len in [1usize, 13, 4096, 1 << 20] {
            let (packed, plain, props, dict) = raw_lzma1(len);
            let src = FailAfter {
                data: &packed,
                ok: packed.len(),
                kind: Some(std::io::ErrorKind::ConnectionAborted),
            };
            let mut reader =
                LzmaReader::new_with_props(src, plain.len() as u64, props, dict, None).unwrap();
            let mut out = Vec::new();
            reader.read_to_end(&mut out).unwrap_or_else(|e| panic!("len {len}: {e}"));
            assert!(out == plain, "len {len}: {} bytes, expected {}", out.len(), plain.len());
        }
    }

}
