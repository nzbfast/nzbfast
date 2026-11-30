#![no_main]
//! Fuzz the RAR reader + decompressor on arbitrary bytes (untrusted
//! archives from a completed download). The window and output are bounded
//! so a decompression bomb can't OOM/hang the fuzzer - we are hunting
//! panics / OOB in the parse + decode paths, not memory pressure.
use libfuzzer_sys::fuzz_target;
use std::cell::Cell;
use std::io::Write;
use std::rc::Rc;

use rars::{ArchiveReadOptions, ArchiveReader};

/// Discards output but caps the total so a bomb terminates the run.
///
/// 8 MiB, not the 64 MiB this started with. The original figure was chosen
/// against OOM, and it does prevent that - but libFuzzer also enforces a
/// per-input WALL CLOCK limit (`-timeout=10`), and 64 MiB of decode does not
/// fit inside it once the target is built with coverage instrumentation.
///
/// Measured on the input that caught this (a 1,112-byte RAR15 that expands
/// 60,409x, found by the first CI run on 4 Aug): 67,174,400 bytes out, 528ms
/// uninstrumented at ~127 MB/s - a perfectly ordinary decode rate, no
/// pathology - but **14,466ms** under `__sanitizer_cov_trace_*`, a 27x
/// multiplier, which blew the 10s limit and failed the job.
///
/// Lowering the cap is the right lever rather than raising `-timeout`: this
/// target hunts panics and OOB in the parse and decode paths, and 8 MiB of
/// output exercises those just as well as 64 MiB, while keeping `-timeout=10`
/// meaningful as a genuine hang detector instead of a bomb detector.
///
/// 2 MiB, not 8, since 14 Nov 2026, for the same reason one codec over: the
/// 8 MiB figure was measured on LZ, and PPMd costs several times more per
/// output byte. The in-tree fixture `rar15_40/ppmd/farmanager170.rar`
/// (996,166 bytes, a real solid RAR 2.9 PPMd archive of 290 files, 3.34 MB
/// out) fits under 8 MiB whole, so every burst decoded all of it - 255 ms
/// uninstrumented (unrar takes 170 ms; the decode is linear and per-file
/// cost is flat), but 10-13 s on the ubuntu runner under ASan plus
/// coverage, where `__sanitizer_cov_trace_*` sits in the PPMd inner loop.
/// It is replayed unmutated at INITED (`MS: 0`, the largest seed, so last),
/// and it reddened fuzz-smoke on six nightly runs of main between 2 and
/// 10 Nov, plus dependabot PRs - same head sha green one day and red the
/// next, so a margin flake rather than a regression. At 2 MiB its replay
/// costs 1.39 user-s against 3.06 on the dev Mac, and INITED over the whole
/// fixture tree keeps every edge (cov 6496 at both caps; ft about 16,490
/// -> 16,420, 0.4%). 1 MiB was measured too and buys almost no further
/// saving. The RAR 2.9 decoder flushes in at most 1 MiB chunks
/// (`rar29::STREAM_CHUNK`), so one of its streams stops within about
/// 3 MiB of output.
///
/// The budget is PER ARCHIVE, not per entry. It used to live inside the
/// sink, and `open` builds a fresh sink for every member - so an archive
/// of 400 members each decoding 8 MiB passed the cap 400 times over and
/// produced 3.2 GiB of output, which is exactly the libFuzzer timeout the
/// cap was lowered to 8 MiB to prevent. One counter, shared by every
/// sink the run opens.
const OUTPUT_CAP: usize = 2 * 1024 * 1024;

/// Discards output and fails the write once the run passes `OUTPUT_CAP`.
struct CapSink(Rc<Cell<usize>>);
impl Write for CapSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.set(self.0.get().saturating_add(buf.len()));
        if self.0.get() > OUTPUT_CAP {
            return Err(std::io::Error::other("output cap"));
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fuzz_target!(|data: &[u8]| {
    let opts = || {
        ArchiveReadOptions::new()
            .with_rar50_max_window(1 << 20)
            .with_rar50_buffered_decode_limit(1 << 20)
    };
    if let Ok(archive) = ArchiveReader::read_with_options(data, opts()) {
        let spent = Rc::new(Cell::new(0usize));
        let _ = archive.extract_to_with_options(opts(), |_meta| {
            Ok(Box::new(CapSink(spent.clone())) as Box<dyn Write>)
        });
    }
});
