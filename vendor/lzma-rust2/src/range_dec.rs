use alloc::vec::Vec;

use crate::{
    BIT_MODEL_TOTAL_BITS, ByteReader, MOVE_BITS, RC_BIT_MODEL_OFFSET, Read, SHIFT_BITS, error_eof,
    error_invalid_data, error_invalid_input, error_other,
};

pub(crate) struct RangeDecoder<R> {
    inner: R,
    range: u32,
    code: u32,
}

/// The persistent part of a range decoder: everything except the byte source.
///
/// A sans-I/O decoder cannot own its byte source: the input is a slice borrowed
/// from the caller, and only for one `process()` call. Keeping `{range, code}`
/// apart from it lets such a decoder build a fresh [`RangeDecoder`] each call.
#[derive(Clone, Copy, Default)]
pub(crate) struct RangeCoderState {
    pub(crate) range: u32,
    pub(crate) code: u32,
}

impl<R> RangeDecoder<R> {
    pub(crate) fn from_parts(inner: R, state: RangeCoderState) -> Self {
        Self {
            inner,
            range: state.range,
            code: state.code,
        }
    }

    pub(crate) fn state(&self) -> RangeCoderState {
        RangeCoderState {
            range: self.range,
            code: self.code,
        }
    }

    pub(crate) fn into_inner(self) -> R {
        self.inner
    }

    pub(crate) fn inner(&self) -> &R {
        &self.inner
    }

    pub(crate) fn inner_mut(&mut self) -> &mut R {
        &mut self.inner
    }
}

impl RangeDecoder<RangeDecoderBuffer> {
    pub(crate) fn new_buffer(size: usize) -> Self {
        Self {
            inner: RangeDecoderBuffer::new(size - 5),
            code: 0,
            range: 0,
        }
    }
}

impl<R: RangeReader> RangeDecoder<R> {
    pub(crate) fn new_stream(mut inner: R) -> crate::Result<Self> {
        let b = inner.try_read_u8()?;
        if b != 0x00 {
            return Err(error_invalid_input("range decoder first byte is not zero"));
        }
        let code = inner.read_u32_be()?;
        Ok(Self {
            inner,
            code,
            range: 0xFFFFFFFFu32,
        })
    }

    pub(crate) fn is_stream_finished(&self) -> bool {
        self.code == 0
    }

    /// See [`RangeReader::can_start_symbol`].
    #[inline(always)]
    pub(crate) fn can_start_symbol(&self) -> bool {
        self.inner.can_start_symbol()
    }

    /// See [`RangeReader::can_normalize`].
    #[inline(always)]
    pub(crate) fn can_normalize(&self) -> bool {
        self.inner.can_normalize()
    }
}

impl<R: RangeReader> RangeDecoder<R> {
    #[inline(always)]
    pub(crate) fn normalize(&mut self) {
        if self.range < 0x0100_0000 {
            let b = self.inner.read_u8() as u32;
            self.code = (self.code << SHIFT_BITS) | b;
            self.range <<= SHIFT_BITS;
        }
    }

    #[inline(always)]
    pub(crate) fn decode_bit(&mut self, prob: &mut u16) -> i32 {
        self.normalize();
        let bound = (self.range >> BIT_MODEL_TOTAL_BITS) * (*prob as u32);

        // This mask will be 0 for bit 0, and 0xFFFFFFFF for bit 1.
        let mask = 0u32.wrapping_sub((self.code >= bound) as u32);

        self.range = (bound & !mask) | ((self.range - bound) & mask);
        self.code -= bound & mask;

        let p = *prob as u32;
        let offset = RC_BIT_MODEL_OFFSET & !mask;
        *prob = p.wrapping_sub((p.wrapping_add(offset)) >> MOVE_BITS) as u16;

        (mask & 1) as i32
    }

    /// Decode a bit tree over a probability array whose size is known at
    /// compile time.
    ///
    /// nzbfast: `N` is a constant at every call site (8 for a length coder's
    /// low/mid tree, 64 for the distance slots, 256 for a length coder's high
    /// tree), so the trip count `N.trailing_zeros()` is a constant too and the
    /// whole tree unrolls to a straight line of `decode_bit`s, the way
    /// 7-Zip's `LzmaDec.c` writes them out by hand. That is what takes the
    /// bounds check and the loop-carried length compare out of the per-bit
    /// path; the range coder itself is untouched.
    #[inline(always)]
    pub(crate) fn decode_bit_tree_fixed<const N: usize>(&mut self, probs: &mut [u16; N]) -> u32 {
        debug_assert!(N.is_power_of_two() && N >= 2);
        let mut symbol = 1usize;
        for _ in 0..N.trailing_zeros() {
            // SAFETY: `symbol` starts at 1 and at most doubles (plus one) per
            // step, so before step `k` of `log2(N)` it is below `2^k <= N/2`.
            // The index is therefore always inside `probs`.
            let bit = self.decode_bit(unsafe { probs.get_unchecked_mut(symbol) }) as usize;
            symbol = (symbol << 1) | bit;
        }
        (symbol - N) as u32
    }

    /// Decode a reverse bit tree over a compile-time-sized probability array.
    ///
    /// nzbfast: the fixed-size twin of [`Self::decode_reverse_bit_tree`], used
    /// for the 4-bit alignment tree. See that function for the bound.
    #[inline(always)]
    pub(crate) fn decode_reverse_bit_tree_fixed<const N: usize>(
        &mut self,
        probs: &mut [u16; N],
    ) -> u32 {
        debug_assert!(N.is_power_of_two() && N >= 2);
        let mut symbol = 1usize;
        let mut result = 0u32;
        for i in 0..N.trailing_zeros() {
            // SAFETY: as in `decode_bit_tree_fixed`, `symbol` is below `N`
            // whenever it is used as an index.
            let bit = self.decode_bit(unsafe { probs.get_unchecked_mut(symbol) }) as u32;
            symbol = (symbol << 1) | bit as usize;
            result |= bit << i;
        }
        result
    }

    /// Decode a reverse bit tree over a run-time-sized probability slice.
    ///
    /// nzbfast: the distance-special tables are slices of 2 to 32 entries
    /// chosen by the distance slot, so this one keeps a real loop; only the
    /// per-bit bounds check goes.
    #[inline]
    pub(crate) fn decode_reverse_bit_tree(&mut self, probs: &mut [u16]) -> u32 {
        let len = probs.len();
        if len < 2 {
            return 0;
        }
        let mut symbol = 1usize;
        let mut result = 0u32;
        let mut i = 0u32;
        loop {
            // SAFETY: `symbol` is 1 on entry and `len >= 2`, and the loop
            // exits as soon as it reaches `len`, so it is always a valid index
            // here.
            let bit = self.decode_bit(unsafe { probs.get_unchecked_mut(symbol) }) as u32;
            symbol = (symbol << 1) | bit as usize;
            result |= bit << i;
            i += 1;
            if symbol >= len {
                break;
            }
        }
        result
    }

    /// The pre-fastpath bit tree, kept as the differential test's oracle.
    #[cfg(test)]
    pub(crate) fn decode_bit_tree_reference(&mut self, probs: &mut [u16]) -> i32 {
        let mut symbol = 1;
        loop {
            symbol = (symbol << 1) | self.decode_bit(&mut probs[symbol as usize]);
            if symbol >= probs.len() as i32 {
                break;
            }
        }
        symbol - probs.len() as i32
    }

    /// The pre-fastpath reverse bit tree, kept as the differential test's
    /// oracle.
    #[cfg(test)]
    pub(crate) fn decode_reverse_bit_tree_reference(&mut self, probs: &mut [u16]) -> i32 {
        let mut symbol = 1;
        let mut i = 0;
        let mut result = 0;
        loop {
            let bit = self.decode_bit(&mut probs[symbol as usize]);
            symbol = (symbol << 1) | bit;
            result |= bit << i;
            i += 1;
            if symbol >= probs.len() as i32 {
                break;
            }
        }
        result
    }

    /*
        /// This was the original function, which can't be optimized well
        /// by the x86_64 backend. aarch64 on the other hand optimizes it fine.
        pub(crate) fn decode_direct_bits(&mut self, count: u32) -> i32 {
            let mut result = 0;

            for _ in 0..count {
                self.normalize();
                self.range >>= 1;
                let t = (self.code.wrapping_sub(self.range)) >> 31;
                self.code -= self.range & (t.wrapping_sub(1));
                result = (result << 1) | (1u32.wrapping_sub(t));
            }

            result as _
        }
    */

    pub(crate) fn decode_direct_bits(&mut self, count: u32) -> i32 {
        #[cfg(all(feature = "optimization", target_arch = "aarch64"))]
        {
            if self.inner.is_buffer() && count > 0 {
                return self.decode_direct_bits_aarch64(count);
            }
        }

        #[cfg(all(feature = "optimization", target_arch = "x86_64"))]
        {
            if self.inner.is_buffer() && count > 0 {
                return self.decode_direct_bits_x86_64(count);
            }
        }

        // The following loop is the original function structured in a way,
        // that hopefully the compiler can optimize better.
        let mut result = 0;
        let mut count = count;

        'outer: loop {
            // Fast Path
            while self.range >= 0x0100_0000 {
                if count == 0 {
                    break 'outer;
                }
                count -= 1;

                self.range >>= 1;
                let t = self.code.wrapping_sub(self.range) >> 31;
                self.code -= self.range & t.wrapping_sub(1);
                result = (result << 1) | (1 - t);
            }

            if count == 0 {
                break 'outer;
            }

            // Slow Path
            let b = self.inner.read_u8() as u32;
            self.code = (self.code << SHIFT_BITS) | b;
            self.range <<= SHIFT_BITS;
        }

        result as _
    }

    #[cfg(all(feature = "optimization", target_arch = "aarch64"))]
    #[inline(always)]
    fn decode_direct_bits_aarch64(&mut self, count: u32) -> i32 {
        // Safety: It is critical that we clamp the reading from the buffer inside it bounds.
        // We also give the "nostack, readonly, pure" guarantees that we must not (and are not)
        // violate.
        unsafe {
            let mut result: i32 = 0;
            let mut pos = self.inner.pos();

            let buf = self.inner.buf();
            let buf_ptr = buf.as_ptr();
            let limit = buf.len() - 1;

            core::arch::asm!(r#"
                    // Setup constants
                    mov    {top_value_reg:w}, #{top_value}
                    mov    {one:w}, #1

                2:
                    // Calculate result = result << 1
                    lsl    {result:w}, {result:w}, #1

                    // Then, calculate the value for "bit == 1" case
                    orr    {result_bit1:w}, {result:w}, #1

                    // Normalize if range is below the top value
                    cmp    {range:w}, {top_value_reg:w}
                    b.hs   3f
                    lsl    {code:w}, {code:w}, #{shift_bits}
                    lsl    {range:w}, {range:w}, #{shift_bits}

                    // To prevent reading past the buffer, we clamp the read index
                    cmp    {pos}, {limit}
                    csel   {clamped_pos}, {limit}, {pos}, hi

                    // Read byte and update code using indexed addressing.
                    // nzbfast: past the end the byte is 1, as the scalar
                    // `read_u8` gives (ldrb leaves the flags alone).
                    ldrb   {tmp:w}, [{buf_ptr}, {clamped_pos}]
                    csel   {tmp:w}, {one:w}, {tmp:w}, hi
                    orr    {code:w}, {code:w}, {tmp:w}
                    add    {pos}, {pos}, #1

                3:
                    // Halve the range and check if code < new_range
                    // using a subtraction and flags
                    lsr    {range:w}, {range:w}, #1
                    subs   {tmp:w}, {code:w}, {range:w}

                    // Use CSEL to update code and result without branching
                    csel   {code:w}, {tmp:w}, {code:w}, hs
                    csel   {result:w}, {result_bit1:w}, {result:w}, hs

                    // Decrement loop counter and loop
                    subs   {count:w}, {count:w}, #1
                    b.ne   2b
                "#,
                // Main state registers (inputs and outputs)
                range = inout(reg) self.range,
                code = inout(reg) self.code,
                pos = inout(reg) pos,
                count = inout(reg) count => _,
                result = inout(reg) result,
                // Read-only inputs
                buf_ptr = in(reg) buf_ptr,
                limit = in(reg) limit,
                // Scratch registers
                top_value_reg = out(reg) _,
                one = out(reg) _,
                clamped_pos = out(reg) _,
                result_bit1 = out(reg) _,
                tmp = out(reg) _,
                // Constants
                top_value = const 0x0100_0000,
                shift_bits = const SHIFT_BITS,
                // Compiler hints
                options(nostack, readonly, pure)
            );

            // nzbfast: NOT clamped back to `buf.len()`. Upstream did, which
            // made an overrun read as a cleanly consumed chunk to
            // `is_finished()` (`pos == buf.len()`). The scalar `read_u8`
            // advances past the end one byte at a time, and `count <= 32`
            // bounds the overshoot, so this leaves `pos` exactly where the
            // scalar loop would. README-nzbfast.md item 16.
            self.inner.set_pos(pos);

            result
        }
    }

    #[cfg(all(feature = "optimization", target_arch = "x86_64"))]
    #[inline(always)]
    fn decode_direct_bits_x86_64(&mut self, count: u32) -> i32 {
        // Safety: It is critical that we clamp the reading from the buffer inside it bounds.
        // We also give the "nostack, readonly, pure" guarantees that we must not (and are not)
        // violate.
        unsafe {
            let mut result: i32 = 0;
            let mut pos = self.inner.pos();

            let buf = self.inner.buf();
            let buf_ptr = buf.as_ptr();
            let limit = buf.len() - 1;

            core::arch::asm!(r#"
                    mov    {one:e}, 1
                2:
                    // First, calculate result = result << 1
                    shl    {result:e}, 1

                    // Then, calculate the value for "bit == 1" case
                    lea    {result_bit1:e}, [{result:e} + 1]

                    // Normalize if range is below the top value
                    cmp    {range:e}, {top_value}
                    jae    3f
                    shl    {code:e}, {shift_bits}
                    shl    {range:e}, {shift_bits}

                    // To prevent reading past the buffer, clamp the read index.
                    // nzbfast: UNSIGNED (cmova); upstream's signed cmovg
                    // was only right while pos stayed below 2^63.
                    mov    {clamped_pos}, {pos}
                    cmp    {clamped_pos}, {limit}
                    cmova  {clamped_pos}, {limit}

                    // Read byte and update code. nzbfast: past the end the
                    // byte is 1, as the scalar `read_u8` gives (movzx
                    // leaves the flags alone).
                    movzx  {tmp_byte:e}, byte ptr [{buf_ptr} + {clamped_pos}]
                    cmova  {tmp_byte:e}, {one:e}
                    or     {code:e}, {tmp_byte:e}
                    inc    {pos}

                3:
                    // Halve the range and check if code < new_range
                    // using a subtraction and the sign flag (SF).
                    shr    {range:e}, 1
                    mov    {tmp_code:e}, {code:e}
                    sub    {code:e}, {range:e}

                    // Use CMOV to update code and result without branching
                    cmovs  {code:e}, {tmp_code:e}
                    cmovns {result:e}, {result_bit1:e}

                    // Decrement loop counter and loop
                    dec    {count:e}
                    jnz    2b
                "#,
                // Main state registers (inputs and outputs)
                range = inout(reg) self.range,
                code = inout(reg) self.code,
                pos = inout(reg) pos,
                count = inout(reg) count => _,
                result = inout(reg) result,
                // Read-only inputs
                buf_ptr = in(reg) buf_ptr,
                limit = in(reg) limit,
                // Scratch registers for temporaries
                tmp_code = out(reg) _,
                one = out(reg) _,
                result_bit1 = out(reg) _,
                clamped_pos = out(reg) _,
                tmp_byte = out(reg) _,
                // Constants
                top_value = const 0x0100_0000,
                shift_bits = const SHIFT_BITS,
                // Compiler hints
                options(nostack, readonly, pure)
            );

            // nzbfast: NOT clamped back to `buf.len()`. Upstream did, which
            // made an overrun read as a cleanly consumed chunk to
            // `is_finished()` (`pos == buf.len()`). The scalar `read_u8`
            // advances past the end one byte at a time, and `count <= 32`
            // bounds the overshoot, so this leaves `pos` exactly where the
            // scalar loop would. README-nzbfast.md item 16.
            self.inner.set_pos(pos);

            result
        }
    }
}

pub(crate) struct RangeDecoderBuffer {
    buf: Vec<u8>,
    pos: usize,
}

impl RangeDecoder<RangeDecoderBuffer> {
    pub(crate) fn prepare<R: Read + ByteReader>(
        &mut self,
        mut reader: R,
        len: usize,
    ) -> crate::Result<()> {
        if len < 5 {
            return Err(error_invalid_input("buffer len must >= 5"));
        }

        let b = reader.read_u8()?;
        if b != 0x00 {
            return Err(error_invalid_input("first byte is 0"));
        }
        self.code = reader.read_u32_be()?;

        self.range = 0xFFFFFFFFu32;
        let len = len - 5;
        self.inner.grow_to(len);
        let pos = self.inner.buf.len() - len;
        let end = pos + len;
        self.inner.pos = pos;
        reader.read_exact(&mut self.inner.buf[pos..end])
    }

    pub(crate) fn prepare_from_slice(&mut self, data: &[u8]) -> crate::Result<()> {
        if data.len() < 5 {
            return Err(error_invalid_input("buffer len must >= 5"));
        }

        if data[0] != 0x00 {
            return Err(error_invalid_input("first byte is 0"));
        }
        self.code = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);

        self.range = 0xFFFFFFFFu32;
        let payload = &data[5..];
        let len = payload.len();
        self.inner.grow_to(len);
        let pos = self.inner.buf.len() - len;
        self.inner.pos = pos;
        self.inner.buf[pos..pos + len].copy_from_slice(payload);
        Ok(())
    }

    #[inline]
    pub(crate) fn is_finished(&self) -> bool {
        self.inner.pos == self.inner.buf.len() && self.code == 0
    }
}

impl RangeDecoderBuffer {
    /// nzbfast (README-nzbfast.md item 17): `_len` is the largest chunk
    /// the caller will prepare, and is no longer reserved up front. The
    /// buffer grows to the largest chunk actually prepared, the payload
    /// always sitting at its END, so a reader that never sees a
    /// compressed chunk (a run of stored chunks, which the MT reader
    /// turns into one reader per unit) costs no allocation at all.
    /// Upstream zero-filled the whole 64 KiB here, per reader.
    pub(crate) fn new(_len: usize) -> Self {
        Self {
            buf: Vec::new(),
            pos: 0,
        }
    }

    fn grow_to(&mut self, len: usize) {
        if self.buf.len() < len {
            self.buf.resize(len, 0);
        }
    }
}

/// A [`RangeReader`] over a borrowed input slice that knows where it must stop.
///
/// A symbol can be up to 20 bytes long, and we can't stop decoding a symbol
/// halfway, so we may only start while 20 bytes are left. A symbol may start
/// only while `pos < symbol_limit`.
///
/// When a stream has less than 20 bytes at the end, the caller passes the last
/// real bytes followed by padding bytes. `real_len` stores the size of actual
/// data. If the reader reads those padding bytes, we know that the stream is
/// truncated.
pub(crate) struct SliceRangeReader<'a> {
    buf: &'a [u8],
    pos: usize,
    real_len: usize,
    symbol_limit: usize,
}

impl<'a> SliceRangeReader<'a> {
    /// `real_len` must not exceed `buf.len()`, and `symbol_limit` must leave
    /// room for a whole symbol: the last position one may start at is
    /// `symbol_limit - 1`, and a symbol reads up to 20 bytes, so
    /// `symbol_limit + 19 <= buf.len()`. A `symbol_limit` of 0 is fine too and
    /// means no symbol may start at all.
    pub(crate) fn new(buf: &'a [u8], real_len: usize, symbol_limit: usize) -> Self {
        debug_assert!(!buf.is_empty());
        debug_assert!(real_len <= buf.len());
        Self {
            buf,
            pos: 0,
            real_len,
            symbol_limit,
        }
    }

    pub(crate) fn pos(&self) -> usize {
        self.pos
    }
}

impl RangeReader for SliceRangeReader<'_> {
    #[inline(always)]
    fn read_u8(&mut self) -> u8 {
        // Out of bound reads return an 1, which is fine, since the
        // LZMA reader will then throw a "dist overflow" error. With a correct
        // `symbol_limit` this can't be reached from inside a symbol anyway.
        let byte = *self.buf.get(self.pos).unwrap_or(&1);
        self.pos += 1;
        byte
    }

    fn try_read_u8(&mut self) -> crate::Result<u8> {
        let byte = self
            .buf
            .get(self.pos)
            .copied()
            .ok_or_else(|| error_eof("unexpected end of range coder input"))?;
        self.pos += 1;
        Ok(byte)
    }

    #[inline(always)]
    fn read_u32_be(&mut self) -> crate::Result<u32> {
        let array: [u8; 4] = self
            .buf
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| error_invalid_data("not enough data for reading u32 BE bytes"))?
            .try_into()
            .map_err(|_| error_other("slice doesn't match array size for u32 BE bytes"))?;
        self.pos += 4;
        Ok(u32::from_be_bytes(array))
    }

    #[inline(always)]
    fn can_start_symbol(&self) -> bool {
        self.pos < self.symbol_limit
    }

    #[inline(always)]
    fn can_normalize(&self) -> bool {
        self.pos < self.real_len
    }

    #[inline(always)]
    fn is_buffer(&self) -> bool {
        // This check is what keeps the assembly paths safe. They compute
        // `buf.len() - 1`, which would wrap around on an empty slice, so an
        // empty buffer has to go down the plain Rust path instead. Do not
        // replace this with a plain `true`: `new()` only checks for an empty
        // buffer in debug builds.
        !self.buf.is_empty()
    }

    #[inline(always)]
    fn pos(&self) -> usize {
        self.pos
    }

    #[inline(always)]
    fn set_pos(&mut self, pos: usize) {
        self.pos = pos;
    }

    #[inline(always)]
    fn buf(&self) -> &[u8] {
        self.buf
    }
}

pub(crate) trait RangeReader {
    fn read_u8(&mut self) -> u8;

    fn try_read_u8(&mut self) -> crate::Result<u8>;

    fn read_u32_be(&mut self) -> crate::Result<u32>;

    /// True when there is enough input left to decode a whole symbol.
    ///
    /// Only a reader over a borrowed slice can run out in the middle of one.
    /// Every other reader can always get another byte, so it returns a constant
    /// `true` and the check disappears from the hot loop.
    #[inline(always)]
    fn can_start_symbol(&self) -> bool {
        true
    }

    /// True when the lookahead read after the last symbol may take a byte.
    ///
    /// A reader over a borrowed slice says no once it has used up its input.
    /// Every other reader always has another byte to give.
    #[inline(always)]
    fn can_normalize(&self) -> bool {
        true
    }

    #[inline(always)]
    fn is_buffer(&self) -> bool {
        false
    }

    #[inline(always)]
    fn pos(&self) -> usize {
        unimplemented!("not a buffer reader")
    }

    #[inline(always)]
    fn set_pos(&mut self, _pos: usize) {
        unimplemented!("not a buffer reader")
    }

    #[inline(always)]
    fn buf(&self) -> &[u8] {
        unimplemented!("not a buffer reader")
    }
}

impl<T: Read> RangeReader for T {
    #[inline(always)]
    fn read_u8(&mut self) -> u8 {
        // Out of bound reads return an 1, which is fine, since the
        // LZMA reader will then throw a "dist overflow" error.
        // Not returning an error results in code that can be better
        // optimized in the hot path and overall 10% better decoding
        // performance.
        let mut buf = [0; 1];
        match self.read_exact(&mut buf) {
            Ok(_) => buf[0],
            Err(_) => 1,
        }
    }

    fn try_read_u8(&mut self) -> crate::Result<u8> {
        let mut buf = [0; 1];
        self.read_exact(&mut buf)?;
        Ok(buf[0])
    }

    #[inline(always)]
    fn read_u32_be(&mut self) -> crate::Result<u32> {
        let mut buf = [0; 4];
        self.read_exact(buf.as_mut())?;
        Ok(u32::from_be_bytes(buf))
    }
}

impl RangeReader for RangeDecoderBuffer {
    #[inline(always)]
    fn read_u8(&mut self) -> u8 {
        // Out of bound reads return an 1, which is fine, since the
        // LZMA reader will then throw a "dist overflow" error.
        // Not returning an error results in code that can be better
        // optimized in the hot path and overall 10% better decoding
        // performance.
        let byte = *self.buf.get(self.pos).unwrap_or(&1);
        self.pos += 1;
        byte
    }

    fn try_read_u8(&mut self) -> crate::Result<u8> {
        // nzbfast: advance past the byte, as every other `RangeReader`'s
        // `try_read_u8` and this type's own `read_u8` do. Upstream returned
        // the byte and left `pos` where it was, so `new_stream` over this
        // reader would have read its first code byte twice. No caller in
        // this crate reaches that today (`new_stream` is only handed a
        // `Read`), which is why it never showed; README-nzbfast.md item 10.
        let byte = self
            .buf
            .get(self.pos)
            .copied()
            .ok_or_else(|| error_eof("unexpected end of range coder input"))?;
        self.pos += 1;
        Ok(byte)
    }

    #[inline(always)]
    fn read_u32_be(&mut self) -> crate::Result<u32> {
        let array: [u8; 4] = self
            .buf
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| error_invalid_data("not enough data for reading u32 BE bytes"))?
            .try_into()
            .map_err(|_| error_other("slice doesn't match array size for u32 BE bytes"))?;
        let b = u32::from_be_bytes(array);
        self.pos += 4;
        Ok(b)
    }

    #[inline(always)]
    fn is_buffer(&self) -> bool {
        // nzbfast: the assembly paths compute `buf.len() - 1`, and a fresh
        // LZMA2 reader's buffer is now empty until its first compressed
        // chunk (README-nzbfast.md items 16 and 17), so an empty buffer
        // takes the plain Rust path, as `SliceRangeReader` already does.
        !self.buf.is_empty()
    }

    #[inline(always)]
    fn pos(&self) -> usize {
        self.pos
    }

    #[inline(always)]
    fn set_pos(&mut self, pos: usize) {
        self.pos = pos;
    }

    #[inline(always)]
    fn buf(&self) -> &[u8] {
        self.buf.as_slice()
    }
}

/// nzbfast: README-nzbfast.md item 10.
#[cfg(test)]
mod try_read_u8_tests {
    use super::{RangeDecoder, RangeDecoderBuffer, RangeReader};

    /// `try_read_u8` must consume the byte it returns. NEGATIVE CONTROL,
    /// run: drop the `self.pos += 1` from `RangeDecoderBuffer::try_read_u8`
    /// and both assertions fail - the second read returns the first byte
    /// again, and `new_stream` folds the zero lead byte into `code`.
    #[test]
    fn the_buffer_reader_advances_past_the_byte_it_returns() {
        let mut r = RangeDecoderBuffer {
            buf: vec![0x11, 0x22],
            pos: 0,
        };
        assert_eq!(r.try_read_u8().unwrap(), 0x11);
        assert_eq!(r.try_read_u8().unwrap(), 0x22);
        assert!(r.try_read_u8().is_err(), "past the end is an error");

        let rc = RangeDecoder::new_stream(RangeDecoderBuffer {
            buf: vec![0x00, 0xAA, 0xBB, 0xCC, 0xDD],
            pos: 0,
        })
        .unwrap();
        assert_eq!(
            rc.code, 0xAABB_CCDD,
            "the lead byte is not part of the code"
        );
    }
}

/// nzbfast: README-nzbfast.md item 16 (19 Nov 2026 Neon sweep, N-UNP-29).
#[cfg(test)]
mod direct_bits_overrun_tests {
    use super::{RangeDecoder, RangeDecoderBuffer, RangeReader, SliceRangeReader};

    /// The same bytes as a `RangeDecoderBuffer`, but with `is_buffer()`
    /// left at the trait's `false`, so `decode_direct_bits` takes the
    /// plain Rust loop. That loop is the reference: it is what every
    /// target without the assembly (armv7, and any build without the
    /// `optimization` feature) runs.
    struct Scalar(RangeDecoderBuffer);

    impl RangeReader for Scalar {
        fn read_u8(&mut self) -> u8 {
            self.0.read_u8()
        }
        fn try_read_u8(&mut self) -> crate::Result<u8> {
            self.0.try_read_u8()
        }
        fn read_u32_be(&mut self) -> crate::Result<u32> {
            self.0.read_u32_be()
        }
    }

    fn buffer(bytes: &[u8], pos: usize) -> RangeDecoderBuffer {
        RangeDecoderBuffer {
            buf: bytes.to_vec(),
            pos,
        }
    }

    /// Every state the fast path can be handed near the end of its
    /// buffer, the overrun cases included, must come out identical to the
    /// reference: the same result, the same `code` and `range`, and the
    /// same `pos`. A `pos` past the end is the only thing `is_finished()`
    /// can see an overrun by. NEGATIVE CONTROL, run: with the upstream
    /// assembly (an overrun re-reads the LAST byte instead of
    /// synthesising `1`, and `pos` is clamped back to `buf.len()`) this
    /// fails on the first overrunning case on both aarch64 and x86_64.
    /// On a target without the assembly both sides are the same loop and
    /// the test is vacuous, which is correct.
    #[test]
    fn the_fast_path_matches_the_reference_past_the_end_of_its_buffer() {
        let mut seed = 0x2545_F491_4F6C_DD1Du64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut overran = 0usize;
        for case in 0..20_000usize {
            let len = 1 + case % 9;
            let mut bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            // The interesting tail: a zero last byte is what the old
            // clamp could not tell from a real one.
            if case % 2 == 0 {
                *bytes.last_mut().unwrap() = 0;
            }
            let pos = (next() as usize) % (len + 1);
            // A real range coder never holds `range` below 2^16 between
            // bits (one 8-bit normalize lifts it back over 2^24), and the
            // assembly relies on that by normalizing at most once per bit,
            // as xz's own decoder does. So the states stay in that domain.
            let range = ((next() as u32) >> (next() as u32 % 16)).max(0x0001_0000);
            let code = (next() as u32) % range;
            let count = 1 + (next() as u32) % 32;

            let mut fast = RangeDecoder {
                inner: buffer(&bytes, pos),
                range,
                code,
            };
            let mut slow = RangeDecoder {
                inner: Scalar(buffer(&bytes, pos)),
                range,
                code,
            };
            let a = fast.decode_direct_bits(count);
            let b = slow.decode_direct_bits(count);
            let ctx = format!(
                "case {case}: bytes {bytes:02x?} pos {pos} range {range:#x} code {code:#x} count {count}"
            );
            assert_eq!(a, b, "result differs, {ctx}");
            assert_eq!(fast.code, slow.code, "code differs, {ctx}");
            assert_eq!(fast.range, slow.range, "range differs, {ctx}");
            assert_eq!(fast.inner.pos, slow.inner.0.pos, "pos differs, {ctx}");
            if slow.inner.0.pos > len {
                overran += 1;
                assert!(
                    !fast.is_finished(),
                    "an overrun must never read as a finished chunk, {ctx}"
                );
            }
        }
        assert!(
            overran > 1000,
            "the cases must reach the overrun ({overran})"
        );
    }

    /// The slice reader takes the same assembly, so it is held to the
    /// same reference. Its buffer is padded in production so a symbol
    /// never overruns it, but the routine itself must not depend on that.
    #[test]
    fn the_slice_reader_fast_path_matches_the_reference_too() {
        let bytes = [0x12u8, 0x34, 0x00];
        for pos in 0..=bytes.len() {
            let mut fast = RangeDecoder {
                inner: SliceRangeReader {
                    buf: &bytes,
                    pos,
                    real_len: bytes.len(),
                    symbol_limit: 0,
                },
                range: 0x00FF_FFFF,
                code: 0x0012_3456,
            };
            let mut slow = RangeDecoder {
                inner: Scalar(buffer(&bytes, pos)),
                range: 0x00FF_FFFF,
                code: 0x0012_3456,
            };
            assert_eq!(fast.decode_direct_bits(32), slow.decode_direct_bits(32));
            assert_eq!(fast.code, slow.code, "pos {pos}");
            assert_eq!(fast.inner.pos, slow.inner.0.pos, "pos {pos}");
        }
    }

    /// nzbfast item 17 (N-UNP-28): a fresh LZMA2 reader's buffer costs
    /// nothing until a compressed chunk arrives, and then only that
    /// chunk's size. It used to be a 64 KiB zero-fill per reader, and the
    /// MT reader builds one per unit - per four input bytes for a stream
    /// of stored dictionary resets. NEGATIVE CONTROL, run: with
    /// `vec![0; len]` back in `RangeDecoderBuffer::new` the first
    /// assertion fails.
    #[test]
    fn the_lzma2_buffer_is_allocated_by_the_chunk_not_the_reader() {
        let mut rc = RangeDecoder::new_buffer(65536);
        assert_eq!(rc.inner.buf.capacity(), 0, "nothing before the first chunk");
        assert!(rc.is_finished(), "an empty reader holds nothing to decode");
        let chunk = [0x00, 0x11, 0x22, 0x33, 0x44, 0xA1, 0xA2, 0xA3];
        rc.prepare(&chunk[..], chunk.len()).unwrap();
        assert_eq!(rc.inner.buf.len(), 3, "the payload and no more");
        assert_eq!(rc.inner.pos, 0);
        assert_eq!(rc.code, 0x1122_3344);
        assert_eq!(rc.inner.read_u8(), 0xA1);
        // A smaller chunk later reuses the buffer, payload at its end.
        let small = [0x00, 0, 0, 0, 1, 0xB1];
        rc.prepare_from_slice(&small).unwrap();
        assert_eq!(rc.inner.buf.len(), 3);
        assert_eq!(rc.inner.pos, 2);
        assert_eq!(rc.inner.read_u8(), 0xB1);
        assert!(!rc.is_finished(), "code is 1");
    }

    /// An empty `RangeDecoderBuffer` must not reach the assembly, which
    /// computes `buf.len() - 1`. Item 17 makes an empty buffer the state
    /// a fresh LZMA2 reader is in.
    #[test]
    fn an_empty_buffer_is_not_a_buffer_for_the_fast_path() {
        assert!(!buffer(&[], 0).is_buffer());
        assert!(buffer(&[0], 0).is_buffer());
    }
}
