# lzma-rust2, vendored

lzma-rust2 0.20.0 from crates.io, Apache-2.0, vendored under
`[patch.crates-io]` in the root `Cargo.toml`. sevenz-rust2 hands every
LZMA and LZMA2 folder to this crate, and nzbkit's zip reader uses it for
zip method 14, so it is on the hot path of every compressed 7z member we
unpack.

**This file is the whole list of what differs from upstream.** Re-apply
each item on the next bump, or drop it if upstream took it. That claim
is only as good as the last person to add a change: items 7 and 8 were
added on 16 Sep 2026, item 7 for a `work_queue.rs` fix that had been
vendored and unlisted since `aca8dbade`. Adding the entry is part of
making the change, not a tidy-up afterwards. To see the diff for
yourself:

```sh
diff -ru ~/.cargo/registry/src/*/lzma-rust2-0.20.0/src vendor/lzma-rust2/src
```

## 1. `src/lzma2_reader_mt.rs` - the worker-spawn condition

`send_work_unit` spawned another worker only when every already-spawned
worker had marked itself ACTIVE. A worker marks itself active *after* it
pops a unit, and the dispatcher outruns a decode by two orders of
magnitude, so units queued behind workers that had not popped yet and a
16-block stream decoded on one or two threads. The condition is now
"work is queued and the cap is not reached".

Measured on a driver over the raw pack stream, 1 GiB of LZMA2
(`research/RAR-PERF-AUDIT-2026-09-02.md`, round 11): 9.93 s
single-threaded, 8.13 s "multi-threaded" before, 2.70 s after. End to
end, byte-compared: an M1 Ultra 9.5 -> 2.7-2.8 s, an 8-vCPU EPYC
9.9 -> 2.4-2.9, a six-core i5 8.1-9.1 -> 1.93-2.82.

## 2. `Cargo.toml` - the target sections whose files were not vendored

Upstream's manifest declares `[[test]]`, `[[bench]]` and `[[example]]`
targets and the dev-dependencies they need (criterion, liblzma). None of
those source files are in the published crate we vendored, so `cargo
test -p lzma-rust2` refused the package outright ("requires
dev-dependencies"). Those sections are dropped here. The crate is a
member of the workspace, so its `--lib` tests run in the ordinary sweep:

```sh
cargo test -p lzma-rust2 --lib
```

## 3. `src/filter/bcj.rs` - eight upstream tests marked `#[ignore]`

The eight `test_bcj_*_roundtrip` tests read `tests/data/wget-<arch>`.
Upstream's manifest carries `exclude = ["/tests/data"]`, so those files
are not in the published crate and never were in our copy - the tests
could only ever fail here. They are marked `#[ignore]` with the reason at
the site rather than deleted, so the next bump still shows what upstream
covers. The BCJ path is covered from our side by the `mx9_code_bcj`
fixture in `decoder::differential`, which decodes a real 7-Zip
BCJ+LZMA2 stream.

## 4. `src/decoder.rs` + `src/range_dec.rs` - the bit-tree fastpath

`decode_bit_tree_fixed` / `decode_reverse_bit_tree_fixed` take a
compile-time-sized `[u16; N]`, so `N.trailing_zeros()` is a constant and
the 3-, 6- and 8-bit trees unroll to a straight line with the bounds
check and the loop-carried length compare lifted out of the per-bit
path; the run-time-sized reverse tree over the distance-special slices
keeps its loop and loses only the check. With it, the coder state is
read once per symbol rather than once per `is_*` table, and the four
per-symbol helpers are `#[inline(always)]`.

Measured on an 8-vCPU EPYC over a 1 GiB LZMA2 stream, 8 interleaved
reps, median of the per-rep paired difference: **10.51 -> 10.22 s/GiB
(-2.41%)**, 70.90 G -> 70.00 G retired instructions. No effect on either
aarch64 box. Dropping the `inline(always)` hints alone costs 3.2%.

**Do not "finish the port" by unrolling the literal chains** the way
7-Zip's `LzmaDec.c` does. That was measured: it removes 6.1% of the
retired instructions and is no faster on x86 and 2.4% slower on aarch64,
because the range coder's per-bit dependency chain binds rather than
instruction count. The comment on `LiteralSubDecoder::decode` carries
the numbers, and `research/RAR-PERF-AUDIT-2026-09-02.md`, round 20, has
every arm.

## 5. `src/decoder.rs` - the differential test harness

`LzmaDecoder`'s pre-fastpath decode path is kept beside the shipping one
as `decode_reference` (and `decode_bit_tree_reference` /
`decode_reverse_bit_tree_reference` in `range_dec.rs`), selected by a
`#[cfg(test)]` thread-local switch, the way `vendor/rars` keeps its old
kernels. `decoder::differential` decodes each fixture both ways and
compares byte for byte.

The fixtures in `testdata/` are raw LZMA2 pack streams lifted out of
one-folder `.7z` archives built by 7-Zip itself (`7zz a -t7z -mx1/-mx5/
-mx9 -m0=LZMA2`, plus one `-m0=BCJ -m1=LZMA2`), so they carry the real
encoder's symbol mix rather than this crate's encoder's. The packed
streams run from byte 32 of the archive to byte 32 + NextHeaderOffset
(bytes 12..20 of the signature header). Expected lengths and CRC-32s
come from liblzma via Python, not from this crate, so they are an
independent anchor. Both plaintexts are synthesised by the generator
(log-like text, and synthetic x86-64 code with real E8/E9 rel32 targets
so the BCJ arm has something to filter), so nothing third-party is
embedded here - `vendor/` ships publicly. Two more arms feed truncated
and bit-flipped streams through both decoders, which is where a lifted
bounds check would show as a wrong answer rather than a panic. The
generator is recorded in `research/RAR-PERF-AUDIT-2026-09-02.md`,
round 20.

## 6. `src/lzma2_reader_mt.rs` - the dispatcher's read-ahead

Item 1 above got the reader off one thread; it did not make it scale.
This is the rest of that item, and it is the larger half.

**What was wrong.** `get_next_uncompressed_chunk` read more input only
while `self.work_queue.is_empty()`, and the blocking wait underneath it
was an inner `loop` whose `Timeout` arm went straight back into
`recv_timeout` without ever re-reading the queue. So the dispatcher
pushed ONE work unit, found the queue non-empty on the very next turn,
dropped into that wait, and stayed there until that unit came back
decoded. No second unit could be read in the meantime, whatever the
worker count. Whether the reader ran one decode at a time or two came
down to a race: if a worker had already popped the unit by the time
`is_empty()` ran microseconds later, the dispatcher read on; if not, it
parked. That race is why the same binary on the same idle box measured
2.6 s and 8.2 s for the same GiB.

**What it is now.** The dispatcher budgets on units IN FLIGHT -
dispatched minus returned to the consumer (item 15; it read "minus
received" until then, which let parked out-of-order results escape the
budget), a quantity a worker cannot empty out from under it - and reads
ahead until `max_workers + 1` are outstanding. Every
arm of the wait returns to the outer loop, so the read-ahead gets another
look. Worker spawning moved onto the same quantity for the same reason.
The result channel's bound went from 1 to `max_workers`, so a worker that
finishes while the caller is consuming an earlier unit takes the next one
instead of parking in `send` (the memory is the same either way: a
blocked sender holds its output buffer just as a queued one does, and the
in-flight budget is what bounds how many can be live). `active_workers`
is gone - nothing reads it any more. Work units now also carry the
decoded length the chunk headers declare, so a 64 MiB unit is one
allocation rather than a chain of doublings.

**Measured**, 1 GiB of LZMA2 in 8 independent blocks (the 7zl shape),
through a driver on the raw pack stream, arms interleaved, output digests
identical at every worker count. Single-threaded is untouched and reads
the same in both arms. A 20-core M1 Ultra at load 3.0-3.4, 5 reps:
at 8 workers **4.80-8.07 s/GiB before (median 6.97), 2.53-2.56 after
(median 2.55)**, and with the driver's own hashing pass off, 3.50-4.77
before against **1.23-1.28** after - 6.9x over the same binary's
single-threaded 8.79. The before-arm's spread is 68% of its median and
the after-arm's is 1.1%: the thing that was being measured before was the
race, not a rate. An instrumented build agrees on the mechanism directly:
over 8 units with 8 threads spawned, the peak number of workers decoding
at once is **2 before and 8 after**.

Full arms, the x86 column and the end-to-end leg:
`research/RAR-PERF-AUDIT-2026-09-02.md`, round 32.

**The tests it is carried by** are in the file, beside the code:
`lzma2_reader_mt::tests` decodes the same 7-Zip fixtures
`decoder::differential` uses, plus streams synthesised with 1, 2, 5, 9
and 17 independent blocks, through `Lzma2ReaderMt` at 1, 2, 3, 4, 8, 16
and 64 workers and at consumer read sizes from 1 byte to 1 MiB, and
byte-compares every one against `Lzma2Reader` over the identical stream -
never against a stored digest, because the failure a scheduling change
invites is reassembly in the wrong order. Corrupt and truncated streams
are asked of both readers and must reach the same outcome. All 32 pass
under AddressSanitizer.

## 7. `src/work_queue.rs` - `close()` racing a parking worker

Upstream stored `closed` and notified the condvar while holding NOTHING,
which left the two unordered against `steal()`, whose `closed` check and
`condvar.wait()` are both under the queue mutex. A worker could read
`closed` as false, `close()` could then run in full against no registered
waiter, and the worker would park with nobody alive to wake it.
`Lzma2ReaderMt::drop` detaches its workers rather than joining them, so
that lost wakeup leaked a thread - and its decode buffer - for the life
of the process, once per reader that hit the window.

The store now happens under the queue mutex; the notify stays outside it
so a woken worker does not immediately block on the closer. Regression
test `work_queue::tests::a_close_racing_a_parking_worker_is_never_lost`,
which reproduces on its first round without the change (`aca8dbade`).

## 8. `src/lzma2_reader_mt.rs` - two bounds on what a work unit may cost

Both from a 16 Sep 2026 adversarial read of the untrusted-input parsers.

- **The worker's preallocation is capped** (`prealloc_for`, 64 MiB). It
  was `Vec::with_capacity(decoded_len)`, and `decoded_len` is summed from
  chunk headers INSIDE the packed payload that no header-level gate can
  see; a compressed chunk costs six input bytes and may declare 2 MiB, so
  ~1 MiB of crafted payload declares ~350 GB, and a reservation that
  cannot be met calls `handle_alloc_error` - an abort. The decode is also
  held to what the headers declared, where `read_to_end` took no bound.
- **The worker COUNT follows the dictionary size**
  (`workers_for_dict`, a 512 MiB total budget). Every worker builds its
  own `Lzma2Reader` and so its own window, while the gates above charge
  the declared dictionary once.
- **An empty pack stream no longer wedges.** With nothing dispatched,
  `saturating_sub(1)` named a unit nobody sent and the reader waited
  forever on a channel whose sender it owns.

## 9. `src/lzma2_reader_mt.rs` - the declared-size accumulator is `u64`

`current_work_unit_decoded`, the third field of `WorkUnit`, and
`prealloc_for`'s argument were all `usize`. That quantity is a sum of
sizes the LZMA2 stream declares ABOUT ITSELF, so its magnitude is set by
untrusted input and not by the target: a compressed chunk costs six bytes
on the wire and may declare 2 MiB, so ~12 KB of crafted stream sums past
2^32.

On 64-bit nothing showed. On 32-bit, with the pinned `overflow-checks`,
it PANICKED - found by nightly `armv7-cross` run `35256109460`, which is
the only PRODUCT defect that job has ever reported. In a release build,
where overflow checks are off, the same input WRAPS instead: the
dispatcher then hands a wrapped, far-too-small length on as the unit's
decoded size, and that length is the bound the worker's `Read::take`
holds the decode to and the figure its overrun check compares against.

All three are `u64` now and both accumulation sites `saturating_add`.
`u64` is what makes the figure target-independent, which is the property
this class wants; the saturation is what makes the sum total rather than
merely wide. Capping is harmless here because the only two consumers are
a reservation already clamped to `PREALLOC_CAP` and an upper bound no
`Vec` length can reach - so nothing downstream reads the accumulator as a
true total. Refusing a large declaration outright was considered and
REJECTED: a work unit is a whole 7-Zip solid block, which is legitimately
unbounded, so any refusal threshold would refuse real archives.

## 10. `src/range_dec.rs` - `RangeDecoderBuffer::try_read_u8` advances

Upstream's `try_read_u8` on the buffer reader returned the byte at `pos`
without moving `pos`, unlike its own `read_u8` and unlike the slice and
`Read` readers' `try_read_u8`. `RangeDecoder::new_stream` over that reader
would therefore have read the zero lead byte into `code`. Nothing in this
crate hands `new_stream` a buffer reader today (the LZMA2 path primes the
buffer through `prepare` / `prepare_from_slice`), so it was a latent
contract break rather than a live decode bug. Found by the 14 Oct 2026
Gemini sweep (L7). Regression test
`range_dec::try_read_u8_tests::the_buffer_reader_advances_past_the_byte_it_returns`,
which fails with the advance removed.

## 11. `src/filter/bcj2.rs` - the remaining-size clamp compares in `u64`

`Bcj2Reader::read` clamped the caller's buffer with
`self.uncompressed_size as usize`, a `u64` the archive declares. On a
32-bit target that is the size modulo 4 GiB, so a BCJ2 stream over
4 GiB was clamped to its low word and, once the remainder reached an
exact 4 GiB, read as EOF - a short member. `clamp_to_remaining` compares
in `u64` and narrows only a figure already below the buffer length.
Test `filter::bcj2::clamp_tests`, which asserts the 4 GiB cases on every
target (it is the 32-bit build where the old cast fails them). Found by
the 14 Oct 2026 Gemini sweep (H14); the sevenz-rust2 half is that
crate's README item 5.

## 12. `src/lzma2_reader_mt.rs` - a panicking worker reports instead of wedging

A worker that panicked in the decode never sent its unit's result, and
the dispatcher waits on a channel whose sender it owns itself, so it is
never `Disconnected`; its only other exit is the error store it polls
every `ERROR_CHECK_INTERVAL`, which nothing filled. The read hung forever,
on the 7z chase thread. `worker_thread_logic` now arms a `ReportPanic`
guard once per thread, whose `Drop` writes an error into the store while
the thread unwinds (poison-tolerant, since a second panic there would
abort). A test build makes a worker panic on demand through one preset
dictionary value, `tests::WORKER_PANIC_DICT`, checked once per unit and
compiled out of every other build. Test
`tests::a_panicking_worker_errors_instead_of_wedging`, watchdog-shaped;
without the guard it times out at 20 s. Found by the 9 Nov 2026 sweep.

## 13. `src/lzma2_reader_mt.rs` - an oversized work unit decodes serially

A worker decodes its whole work unit into one `Vec` before the consumer
sees byte 1, and a unit is everything between two dictionary resets,
which the STREAM places. A 7-Zip archive written without multi-threading
(`-mmt=off`, or py7zr) is one unit for the whole folder, so on a 64-bit
multi-core host a legitimate 20 GiB member was materialised as a 20 GiB
`Vec` (and its compressed bytes as another buffer up to the same size) -
and a few hundred KB of crafted dependent chunks declared tens of GiB
the same way, ahead of every downstream bomb guard (Gemini4 sweep VC-09,
10 Nov 2026).

The dispatcher now watches the unit's declared decoded size
(`current_work_unit_decoded`, item 9) and, past `WORK_UNIT_DECODED_CAP`
(256 MiB - 7-Zip's own multi-threaded blocks are 4 x the dictionary, so
at `-mx9` they still parallelise), stops dispatching: the units already
in flight drain in order, then the held-back unit's bytes are replayed
into an ordinary `Lzma2Reader` chained onto the rest of the input, which
yields output in 1 MiB steps on the calling thread. The unit begins on a
dictionary reset, as every unit does, so a fresh reader decodes it
exactly as a worker would. `inner` became an `Option` so the fallback
can take it, and the cap is a field (`unit_cap`) so tests can lower it.
Tests `tests::an_oversized_work_unit_decodes_serially_and_matches`
(every fixture, three worker counts, three consumer read sizes, against
`Lzma2Reader`; fails without the fallback) and
`tests::units_dispatched_before_an_oversized_one_drain_first` (two
blocks, the second over the cap).

## 14. Four small decoder fixes (Gemini4 sweep, 10 Nov 2026)

- **`src/filter/bcj2.rs` - dry inputs are an error, not EOF (VC-11).**
  When every sub-stream ran dry with output still declared,
  `Bcj2Reader::read` returned `Ok(0)`, which `ArchiveReader::read_file`
  took for a clean end and delivered the member truncated (nzbfast's own
  extractors compare the length and were not exposed). It now answers
  `bcj2 unexpected EOF`. Test `filter::bcj2::eof_tests`. Also
  `bcj2/decode.rs`: the three `self.ip +=` are `wrapping_add`, as the
  x86 address arithmetic they feed already wraps; checked, they panicked
  past 4 GiB of output under overflow checks.
- **`src/filter/bcj/riscv.rs` - the PC wraps (VC-12).** `(self.pos + i)`
  was a checked add, unlike every sibling BCJ filter, so a start
  position near `usize::MAX` (or 4 GiB of output on 32-bit) panicked.
  Test `filter::bcj::tests::large_start_pos_does_not_panic_riscv` (fails
  without the change).
- **`src/decoder.rs` - rep distances are not sign-extended (VC-13).**
  `reps` holds distances as `i32` (shared with the encoder), and
  `as usize` sign-extended a distance in `2 GiB..4 GiB - 2` to a huge
  offset on a 64-bit target, failing a legitimate archive with a
  dictionary over 2 GiB as "dist overflow". The four use sites go through
  `rep_dist`, which zero-extends through `u32`; the end-marker test on
  `-1` is unchanged. Changing the field's type was rejected because the
  encoder shares it.
- **`src/lzma2_reader.rs` - a zero dictionary is floored (VC-14 (1)).**
  `Lzma2Reader::new(r, 0, None)` built a zero-length window and panicked
  in `reset` on `buf_size - 1`; it is floored at `DICT_SIZE_MIN` as
  `Lzma2Stream::new` already was. The rest of VC-14 is in feature-off
  code (`xz`, `lzip`) and was not changed.
  Tests `decoder::nzbfast_item14_tests`.

## 15. Four bounds on hostile streams (Mythos sweep, 18 Nov 2026)

- **`src/lzma2_reader_mt.rs` - the read-ahead counts to the RETURN
  (B176).** `in_flight()` was dispatched minus results RECEIVED, so a
  result that arrived out of order and was parked in
  `out_of_order_chunks` gave its slot back while its decoded bytes stayed
  alive. Behind one slow head unit the dispatcher kept reading, the fast
  tail units kept parking, and the map grew at the workers' decode rate
  without bound - which also falsified the "bound on how many decoded
  buffers can be alive" claim in item 6. It is now dispatched minus
  RETURNED, so a parked unit holds its slot until the consumer takes it;
  the head unit is always among the in-flight units, so it cannot wedge.
  Test `tests::parked_results_hold_their_read_ahead_slot` (unit 0 held
  back 500 ms through a test hook, 200 fast stored units behind it; the
  old accounting parks ~200 at once and fails the `<= dispatch_target`
  assertion). The same parking shape in `xz/reader_mt.rs` and
  `work_pool.rs` is NOT changed: both are behind the `xz` / `lzip`
  features, which nzbfast's build leaves off (`cargo tree -e features`).
- **`src/lzma2_reader_mt.rs` - a unit's window follows what it decodes
  (B175).** Every unit built its `Lzma2Reader` at the stream's declared
  dictionary, and the first read zero-fills the whole window, so a
  one-byte unit under a 64 MiB dictionary cost a 64 MiB memset and a
  stream of `01 00 00 xx` chunks (each a dictionary reset, so each its
  own unit) pinned every worker for hours on a few MiB. A unit starts on
  a reset and is held to `decoded_len` by `Read::take`, so no match can
  reach further back than the unit has produced: `unit_window` clamps
  the window to `decoded_len` (kept whole when a preset dictionary sits
  ahead of the unit; 7z never sets one). Tests
  `tests::the_unit_window_follows_what_the_unit_decodes` and
  `tests::one_byte_units_do_not_allocate_the_declared_dictionary` (4096
  one-byte units, 64 MiB dictionary, the largest window a worker asked
  for read through a test hook; against the old code it reads 64 MiB and
  the test took 230 s on the dev Mac, against ~1 s).
- **`src/lzma2_reader_mt.rs` - the COMPRESSED unit is capped too
  (B174).** Item 13's fallback watched only the DECLARED decoded size, so
  compressed chunks each declaring one decoded byte while carrying 64 KiB
  grew `current_work_unit` to the whole pack stream, 1:1 with the input
  and outside every budget, before anything was dispatched. The same
  `unit_cap` now also applies to the unit's compressed length; an honest
  unit's compressed size never exceeds its decoded size by more than
  chunk overhead. Test
  `tests::a_unit_growing_only_in_compressed_bytes_is_held_to_the_cap`
  (counts the input taken: the old code takes all ~4 MiB).
- **`src/lzma_reader.rs` - LZMA1 input errors surface (B177).** The
  stream range decoder's per-byte read turns any failure into the byte
  `1` (upstream's deliberate hot-path trade), and `LzmaReader` had no
  other read site, so a short pack stream, an `EIO` or the 7z chase
  refusing bytes decoded on over synthetic bytes until a distance check
  happened to trip ("dist overflow", filed as corruption or a bad
  password) or the declared size was reached - a CRC-less member came
  back a full-length success. The inner reader is now wrapped in
  `ErrLatch`, whose `read_exact` keeps the first error, and
  `LzmaReader::read` checks it once per decode call and returns it. The
  byte path is unchanged. An honest stream never reads past its own end
  (the decoder's last normalize consumes exactly the encoder's flush
  bytes), which `tests::an_honest_stream_through_the_latch_decodes_exactly`
  pins with a source that ERRORS past its last byte. Tests
  `tests::an_inner_read_error_surfaces_as_itself` and
  `tests::an_early_end_of_input_surfaces_as_unexpected_eof` (both fail
  with the check disabled). The LZMA2 path is not affected: it reads
  from a `RangeDecoderBuffer` it filled itself.

## 16. `src/range_dec.rs` - the assembly direct-bits path keeps an overrun visible (Neon sweep, 19 Nov 2026, N-UNP-29)

`decode_direct_bits_aarch64` and `decode_direct_bits_x86_64` (the
`optimization` feature, which sevenz-rust2 turns on) clamped a read past
the end of the chunk buffer to the LAST byte, and then clamped `pos` back
down to `buf.len()`. The scalar path reads the byte `1` past the end and
lets `pos` run on, and `Lzma2Reader` relies on that: `is_finished()` is
`pos == buf.len() && code == 0`, so a chunk whose last direct bits
normalized past its end, with a zero final byte and `code` landing on 0,
read as cleanly consumed on x86_64 and aarch64 and as corrupt everywhere
else. Both routines now select `1` for an out-of-range read and leave
`pos` where the scalar loop would (the overshoot is at most 32, one per
bit). The x86_64 compare is now unsigned (`cmova`; upstream's `cmovg` was
signed). `RangeDecoderBuffer::is_buffer` is `!buf.is_empty()`, as
`SliceRangeReader`'s already was, because item 17 makes an empty buffer
a real state and the assembly computes `buf.len() - 1`.

Tests in `range_dec::direct_bits_overrun_tests`: a 20,000-case
differential of the fast path against the scalar loop over the same
bytes near and past the end of the buffer (result, `code`, `range` and
`pos`), the same for `SliceRangeReader`, and the empty-buffer check. Run
on aarch64 natively and on x86_64 under Rosetta
(`cargo test -p lzma-rust2 --lib --target x86_64-apple-darwin`); with
the upstream assembly the differential fails on both. The generated
states keep `range >= 2^16`, which every real range-coder state does; the
assembly normalizes at most once per bit, as xz's decoder does, and below
2^16 it would differ from the scalar loop for that reason alone.

## 17. `src/range_dec.rs` + `src/lzma2_reader_mt.rs` - per-unit allocations follow the unit (Neon sweep, 19 Nov 2026, N-UNP-28)

Item 15 (B175) clamped the per-unit window, but every MT work unit still
cost a flat `Vec::with_capacity(1 MiB)` on the dispatcher and a 64 KiB
zero-filled `RangeDecoderBuffer` in the worker's `Lzma2Reader::new`. A
stream of `01 00 00 xx` chunks (each a dictionary reset, so each its own
unit) paid both per four input bytes; on musl 1 MiB is past the heap
bins, so that was an mmap and munmap per unit.

- The next unit's buffer is sized from the unit just sent, capped at the
  old 1 MiB, so an honest stream of large units keeps the reservation it
  always had. Test `tests::tiny_units_do_not_reserve_a_megabyte_each`.
- `RangeDecoderBuffer::new` allocates nothing. `prepare` and
  `prepare_from_slice` grow the buffer to the chunk being prepared (the
  payload still sits at its END, so `pos` and `is_finished()` keep their
  meaning), so a reader that only sees stored chunks costs nothing and
  one that sees compressed chunks costs the largest of them. Test
  `range_dec::direct_bits_overrun_tests::the_lzma2_buffer_is_allocated_by_the_chunk_not_the_reader`.

What is left per unit is the `LzDecoder` window, floored at
`DICT_SIZE_MIN` (4 KiB) and allocated lazily on first use; that floor is
upstream's and was left alone.
