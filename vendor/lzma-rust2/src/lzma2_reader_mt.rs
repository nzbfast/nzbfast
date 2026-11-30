use std::{
    collections::BTreeMap,
    io,
    io::{Cursor, Read},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender},
    },
    thread,
    time::Duration,
};

/// Interval for checking worker errors while waiting for results.
const ERROR_CHECK_INTERVAL: Duration = Duration::from_millis(100);

/// nzbfast: ceiling on what a worker will RESERVE up front for one work
/// unit's decoded output.
///
/// The declared size is what the preallocation exists for and it is also
/// attacker-controlled (see the worker's own comment), so the two are
/// separated here: a legitimate unit is a 7-Zip block, ~256 MiB at
/// `-mx9` and smaller everywhere else, and 64 MiB of it is reserved in
/// one go while the rest grows by doubling - two or three copies on a
/// unit whose decode already costs far more than that. A declaration
/// past the cap buys the archive nothing.
const PREALLOC_CAP: usize = 64 << 20;

/// nzbfast: total DICTIONARY memory this reader will commit across its
/// workers.
///
/// Every worker builds its own `Lzma2Reader`, so every worker allocates
/// and zero-fills its own window of `dict_size`: the cost is
/// `workers x dict`, while a caller's admission gate charges the declared
/// dictionary ONCE (nzbkit's 7z content gate does, and so does
/// sevenz-rust2's own `max_mem_limit_kb`). A crafted archive declaring a
/// 64 MiB dictionary - free under that gate - whose stream is thirty tiny
/// INDEPENDENT blocks therefore committed 20 x 64 MiB of zeroed pages on
/// a 20-core box for a few KB of input, and the props byte allows a
/// declaration up to 4 GiB.
///
/// So the worker count follows the dictionary. Parallelism is what gives
/// way, never correctness: a single worker decodes exactly what twenty
/// do, and a dictionary that large already makes each unit's decode
/// dominate its dispatch.
const WORKER_DICT_BUDGET: u64 = 512 << 20;

/// nzbfast: the worker count that fits `dict_size` inside
/// [`WORKER_DICT_BUDGET`], never below one and never above what was
/// asked for. A function so the rule is testable directly - the shape it
/// guards against is a memory figure, which no decode assertion carries.
fn workers_for_dict(asked: u32, dict_size: u32) -> u32 {
    let asked = asked.clamp(1, 256);
    if dict_size == 0 {
        return asked;
    }
    let affordable = (WORKER_DICT_BUDGET / u64::from(dict_size)).max(1);
    asked.min(u32::try_from(affordable).unwrap_or(u32::MAX))
}

/// nzbfast: how much a worker reserves up front for a unit that DECLARES
/// `decoded_len` bytes of output.
///
/// A function rather than an inline `.min()` so the rule is testable on
/// every platform. The end-to-end shape cannot carry it: a reservation
/// too large to meet aborts the process on Linux but is granted lazily on
/// macOS, so a test that decodes a hostile stream passes on this fleet's
/// own boxes with the cap removed.
///
/// `u64` IN, `usize` OUT, and that asymmetry is the point: the argument
/// is a figure the STREAM declares about itself, which no target's
/// pointer width bounds, while the return is a real reservation on this
/// target and is capped well inside it.
const fn prealloc_for(decoded_len: u64) -> usize {
    if decoded_len < PREALLOC_CAP as u64 {
        decoded_len as usize
    } else {
        PREALLOC_CAP
    }
}

/// nzbfast (README-nzbfast.md item 15): the dictionary window a worker
/// allocates for one work unit.
///
/// Every worker builds a fresh `Lzma2Reader` per unit, and its first read
/// reserves and zero-fills the whole window. At the stream's declared
/// dictionary that made a unit of ONE byte cost a 64 MiB memset, and a
/// stream of `01 00 00 xx` chunks - four input bytes each, every one its
/// own unit because a `0x01` chunk resets the dictionary - pinned every
/// worker for hours on a few MiB of input.
///
/// A unit starts on a dictionary reset and its decode is held to
/// `decoded_len` (the worker's `Read::take`), so no match inside it can
/// reach further back than the bytes the unit itself has produced: a
/// window of `decoded_len` is all it can use. A preset dictionary sits in
/// the window ahead of the unit's own bytes, so with one the declared size
/// is kept whole (7z never sets one). `Lzma2Reader::new` floors the result
/// at `DICT_SIZE_MIN`.
fn unit_window(dict_size: u32, decoded_len: u64, has_preset: bool) -> u32 {
    if has_preset {
        return dict_size;
    }
    dict_size.min(u32::try_from(decoded_len).unwrap_or(u32::MAX))
}

/// nzbfast (README-nzbfast.md item 13): the most a single work unit may
/// declare it decodes to before the reader stops parallelising.
///
/// A worker materialises its whole unit in RAM before the consumer sees
/// byte 1, and a unit is everything between two dictionary resets, which
/// a stream sets wherever it likes: a 7-Zip archive written without
/// multi-threading (or by py7zr) is ONE unit for the whole folder, so a
/// legitimate 20 GiB member was decoded into a 20 GiB `Vec`, and a few
/// hundred KB of crafted dependent chunks declared tens of GiB the same
/// way, past every downstream bomb guard. Past this figure the reader
/// drains what it already dispatched and decodes the rest of the stream
/// on the calling thread with an ordinary `Lzma2Reader`, which yields
/// output as it goes. 7-Zip's own multi-threaded blocks are 4 x the
/// dictionary (256 MiB at `-mx9`), so they keep the parallel path.
const WORK_UNIT_DECODED_CAP: u64 = 256 << 20;

/// nzbfast: the serial fallback's reader - the held-back unit's bytes,
/// then the rest of the input.
type SerialReader<R> = Lzma2Reader<io::Chain<Cursor<Vec<u8>>, R>>;

/// How much the serial fallback decodes per hand-off to `read`.
const SERIAL_CHUNK: usize = 1 << 20;

use crate::{
    Lzma2Reader, set_error,
    work_queue::{WorkStealingQueue, WorkerHandle},
};

/// A work unit for a worker thread.
/// Contains the sequence number, the raw compressed bytes for a series of
/// chunks, and the exact decoded length those chunks declare.
///
/// nzbfast: the decoded length is ours. Every LZMA2 chunk header carries its
/// own uncompressed size, so the dispatcher already knows what a unit decodes
/// to and the worker can size its output buffer once instead of letting
/// `read_to_end` double a 64 MiB `Vec` out of a 1 MiB seed.
type WorkUnit = (u64, Vec<u8>, u64);

/// A result unit from a worker thread.
/// Contains the sequence number and the decompressed data.
type ResultUnit = (u64, Vec<u8>);

enum State {
    /// Actively reading from the inner reader and sending work to threads.
    Reading,
    /// The inner reader has reached EOF. We are now waiting for the remaining
    /// work to be completed by the worker threads.
    Draining,
    /// All data has been decompressed and returned. The stream is exhausted.
    Finished,
    /// A fatal error occurred in either the reader or a worker thread.
    Error,
    /// nzbfast: a work unit outgrew `WORK_UNIT_DECODED_CAP`; the rest of
    /// the stream decodes on the calling thread through `serial`.
    Serial,
}

/// A multi-threaded LZMA2 decompressor.
pub struct Lzma2ReaderMt<R: Read> {
    /// nzbfast: an `Option` only so the serial fallback can take it;
    /// `Some` until then. See `inner()`.
    inner: Option<R>,
    /// nzbfast: the oversized unit's compressed bytes so far, waiting for
    /// the dispatched units ahead of it to drain; then `serial` replays
    /// them followed by the rest of `inner`.
    serial_prefix: Option<Vec<u8>>,
    serial: Option<Box<SerialReader<R>>>,
    /// nzbfast: `WORK_UNIT_DECODED_CAP`, a field so a test can lower it.
    unit_cap: u64,
    result_rx: Receiver<ResultUnit>,
    result_tx: SyncSender<ResultUnit>,
    current_work_unit: Vec<u8>,
    /// nzbfast: decoded length declared by the chunks in `current_work_unit`.
    ///
    /// `u64` and NOT `usize`: this is a sum of sizes the LZMA2 stream
    /// declares about ITSELF, so its magnitude is set by the input rather
    /// than by the target. See the accumulation sites in
    /// `read_and_dispatch_chunk` for what a `usize` did on a 32-bit one.
    current_work_unit_decoded: u64,
    next_sequence_to_dispatch: u64,
    next_sequence_to_return: u64,
    /// nzbfast: how many results have come back off the channel, in any
    /// order. Diagnostic only since item 15: the read-ahead is budgeted on
    /// units not yet RETURNED (`in_flight`), because a received unit parked
    /// out of order still holds its decoded bytes.
    results_received: u64,
    last_sequence_id: Option<u64>,
    out_of_order_chunks: BTreeMap<u64, Vec<u8>>,
    current_chunk: Cursor<Vec<u8>>,
    shutdown_flag: Arc<AtomicBool>,
    error_store: Arc<Mutex<Option<io::Error>>>,
    state: State,
    work_queue: WorkStealingQueue<WorkUnit>,
    max_workers: u32,
    /// nzbfast: read-ahead budget, in work units dispatched but not yet
    /// returned to the consumer (`in_flight`). `max_workers + 1` so that a
    /// worker finishing has a unit already queued rather than waiting for
    /// the dispatcher to read one.
    dispatch_target: u64,
    /// Test-only: the most results ever parked out of order at once.
    #[cfg(test)]
    max_parked: usize,
    /// Test-only hooks the workers read (README-nzbfast.md item 15).
    #[cfg(test)]
    hooks: Arc<tests::Hooks>,
    dict_size: u32,
    preset_dict: Option<Arc<Vec<u8>>>,
    worker_handles: Vec<thread::JoinHandle<()>>,
}

impl<R: Read> Lzma2ReaderMt<R> {
    /// Creates a new multi-threaded LZMA2 reader.
    ///
    /// - `inner`: The reader to read compressed data from.
    /// - `dict_size`: The dictionary size in bytes, as specified in the stream properties.
    /// - `preset_dict`: An optional preset dictionary.
    /// - `num_workers`: The maximum number of worker threads for decompression. Currently capped at 256 Threads.
    pub fn new(inner: R, dict_size: u32, preset_dict: Option<&[u8]>, num_workers: u32) -> Self {
        // nzbfast: the dictionary is per WORKER, so the worker count is
        // bounded by it - see `workers_for_dict`.
        let max_workers = workers_for_dict(num_workers, dict_size);

        let work_queue = WorkStealingQueue::new();
        // nzbfast: bound the result channel by the worker count, not by 1.
        // At 1, a worker that finished while the caller was consuming an
        // earlier unit parked in `send` instead of taking the next unit, so
        // the pipeline drained to one decode per consumer read. The memory is
        // the same either way - a blocked sender holds its output buffer just
        // as a queued one does - and the read-ahead budget below is what
        // actually bounds how many outputs can be live at once.
        let (result_tx, result_rx) = mpsc::sync_channel::<ResultUnit>(max_workers.max(1) as usize);
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let error_store = Arc::new(Mutex::new(None));
        let preset_dict = preset_dict.map(|s| s.to_vec()).map(Arc::new);

        let mut reader = Self {
            inner: Some(inner),
            serial_prefix: None,
            serial: None,
            unit_cap: WORK_UNIT_DECODED_CAP,
            result_rx,
            result_tx,
            // nzbfast (item 17): grown by the first unit, then sized from
            // the previous one in `send_work_unit`.
            current_work_unit: Vec::new(),
            current_work_unit_decoded: 0,
            next_sequence_to_dispatch: 0,
            next_sequence_to_return: 0,
            results_received: 0,
            last_sequence_id: None,
            out_of_order_chunks: BTreeMap::new(),
            current_chunk: Cursor::new(Vec::new()),
            shutdown_flag,
            error_store,
            state: State::Reading,
            work_queue,
            max_workers,
            dispatch_target: max_workers.max(1) as u64 + 1,
            #[cfg(test)]
            max_parked: 0,
            #[cfg(test)]
            hooks: Arc::default(),
            dict_size,
            preset_dict,
            worker_handles: Vec::new(),
        };

        reader.spawn_worker_thread();

        reader
    }

    fn spawn_worker_thread(&mut self) {
        let worker_handle = self.work_queue.worker();
        let result_tx = self.result_tx.clone();
        let shutdown_flag = Arc::clone(&self.shutdown_flag);
        let error_store = Arc::clone(&self.error_store);
        let preset_dict = self.preset_dict.clone();
        let dict_size = self.dict_size;
        #[cfg(test)]
        let hooks = Arc::clone(&self.hooks);

        let handle = thread::spawn(move || {
            worker_thread_logic(
                worker_handle,
                result_tx,
                dict_size,
                preset_dict,
                shutdown_flag,
                error_store,
                #[cfg(test)]
                hooks,
            );
        });

        self.worker_handles.push(handle);
    }

    /// The count of independent chunks found inside the compressed file.
    /// This is effectively tha maximum parallelization possible.
    pub fn chunk_count(&self) -> u64 {
        self.next_sequence_to_return
    }

    fn inner(&mut self) -> &mut R {
        self.inner
            .as_mut()
            .expect("the inner reader is only taken by the serial fallback, which never dispatches")
    }

    /// nzbfast: the current unit has declared more than `unit_cap`. Hold
    /// its bytes back, stop dispatching, and let the units already in
    /// flight drain in order; `get_next_uncompressed_chunk` then hands the
    /// rest of the stream to a serial `Lzma2Reader`. The unit starts on a
    /// dictionary reset (every unit does), so a fresh reader decodes it
    /// exactly as a worker would.
    fn begin_serial(&mut self) {
        self.serial_prefix = Some(core::mem::take(&mut self.current_work_unit));
        self.current_work_unit_decoded = 0;
        if self.next_sequence_to_dispatch == 0 {
            // Nothing ahead of it to drain.
            self.state = State::Finished;
        } else {
            self.last_sequence_id = Some(self.next_sequence_to_dispatch - 1);
            self.state = State::Draining;
        }
    }

    /// Reads one LZMA2 chunk from the inner reader and appends it to the current work unit.
    /// If the chunk is an independent block, it dispatches the current work unit.
    ///
    /// Returns `Ok(false)` on clean EOF, `Ok(true)` on success, and `Err` on I/O error.
    fn read_and_dispatch_chunk(&mut self) -> io::Result<bool> {
        let mut control_buf = [0u8; 1];
        match self.inner().read_exact(&mut control_buf) {
            Ok(_) => (),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                // Clean end of stream.
                return Ok(false);
            }
            Err(error) => return Err(error),
        }

        let control = control_buf[0];

        if control == 0x00 {
            // End of stream marker.
            self.current_work_unit.push(0x00);
            self.send_work_unit();
            return Ok(false);
        }

        let is_independent_chunk = control >= 0xE0 || control == 0x01;

        // Split work units before independent chunks (but not for the very first chunk).
        if is_independent_chunk && !self.current_work_unit.is_empty() {
            self.current_work_unit.push(0x00);
            self.send_work_unit();
        }

        self.current_work_unit.push(control);

        let chunk_data_size = if control >= 0x80 {
            // Compressed chunk. Read header to find size.
            let header_len = if control >= 0xC0 { 5 } else { 4 };
            let mut header_buf = [0; 5];
            self.inner().read_exact(&mut header_buf[..header_len])?;
            self.current_work_unit
                .extend_from_slice(&header_buf[..header_len]);
            // nzbfast: the chunk's own declared decoded size. Control bits
            // 0..4 are bits 16..20 of `unpackSize - 1`; the first two header
            // bytes are its low half, big-endian.
            //
            // ACCUMULATED IN u64 AND SATURATING, because this is untrusted
            // input: a compressed chunk costs six bytes on the wire and may
            // declare 2 MiB, so a crafted stream reaches 2^32 in ~12 KB of
            // input. As a `usize` that was a 32-bit PANIC under the pinned
            // `overflow-checks` (armv7-cross, run 35256109460) and, worse,
            // a silent WRAP in a release build - `send_work_unit` would
            // then hand a wrapped, far-too-SMALL length on as the unit's
            // decoded size, which is the bound the worker's `Read::take`
            // holds the decode to. `u64` is what makes the figure the same
            // on every target; the saturation is what makes the sum total
            // rather than merely wide, and capping is harmless because the
            // only two consumers are a reservation already clamped to
            // `PREALLOC_CAP` and an upper bound no `Vec` length can reach.
            self.current_work_unit_decoded = self.current_work_unit_decoded.saturating_add(
                (u64::from(control & 0x1F) << 16)
                    + u64::from(u16::from_be_bytes([header_buf[0], header_buf[1]]))
                    + 1,
            );
            u16::from_be_bytes([header_buf[2], header_buf[3]]) as usize + 1
        } else if control == 0x01 || control == 0x02 {
            // Uncompressed chunk.
            let mut size_buf = [0u8; 2];
            self.inner().read_exact(&mut size_buf)?;
            self.current_work_unit.extend_from_slice(&size_buf);
            let size = u16::from_be_bytes(size_buf) as usize + 1;
            // Same rule as the compressed arm above, same reason.
            self.current_work_unit_decoded =
                self.current_work_unit_decoded.saturating_add(size as u64);
            size
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid LZMA2 control byte: {control:X}"),
            ));
        };

        // Read the chunk data itself.
        if chunk_data_size > 0 {
            let start_len = self.current_work_unit.len();
            self.current_work_unit
                .resize(start_len + chunk_data_size, 0);
            let inner = self
                .inner
                .as_mut()
                .expect("the inner reader is only taken by the serial fallback");
            inner.read_exact(&mut self.current_work_unit[start_len..])?;
        }

        // nzbfast (item 15): the COMPRESSED unit is held to the same cap.
        // The decoded figure alone let a stream of compressed chunks that
        // each declare ONE decoded byte while carrying 64 KiB of payload
        // grow `current_work_unit` to the whole pack stream before anything
        // was dispatched - 1:1 with the input, outside every memory budget,
        // ~17 TiB before the decoded cap would trip. An honest unit's
        // compressed size never exceeds its decoded size by more than chunk
        // overhead, so this changes nothing for one that fits; the serial
        // reader decodes in steps and refuses a chunk that does not decode
        // to what it declares.
        if self.current_work_unit_decoded > self.unit_cap
            || self.current_work_unit.len() as u64 > self.unit_cap
        {
            self.begin_serial();
        }

        Ok(true)
    }

    /// Sends the current work unit to the workers.
    fn send_work_unit(&mut self) {
        if self.current_work_unit.is_empty() {
            return;
        }

        // nzbfast (README-nzbfast.md item 17): the next unit's buffer is
        // sized from the unit just sent, capped at upstream's 1 MiB. A flat
        // 1 MiB was one allocation per unit whatever its size, and a stream
        // of `01 00 00 xx` chunks is a unit every four input bytes - on
        // musl, where 1 MiB is past the heap bins, an mmap and munmap per
        // four bytes. An honest stream's units are large and alike, so it
        // keeps the same reservation it always had.
        let next_cap = self.current_work_unit.len().min(1024 * 1024);
        let work_unit =
            core::mem::replace(&mut self.current_work_unit, Vec::with_capacity(next_cap));
        let decoded_len = core::mem::take(&mut self.current_work_unit_decoded);

        if !self
            .work_queue
            .push((self.next_sequence_to_dispatch, work_unit, decoded_len))
        {
            // Queue is closed, this indicates shutdown.
            self.state = State::Error;
            set_error(
                io::Error::new(io::ErrorKind::BrokenPipe, "worker threads have shut down"),
                &self.error_store,
                &self.shutdown_flag,
            );
        }

        self.next_sequence_to_dispatch += 1;

        // nzbfast: one worker per unit in flight, up to the cap. Upstream
        // asked the QUEUE how much work was waiting, and round 11 asked
        // whether every spawned worker was already ACTIVE; both read a state
        // that a worker empties microseconds after the push, so whether a
        // worker was spawned came down to a race with the condvar wake.
        // In-flight (dispatched but not yet returned) is the quantity that
        // does not evaporate under us.
        let spawned_workers = self.worker_handles.len() as u64;
        if spawned_workers < self.max_workers as u64 && spawned_workers < self.in_flight() {
            self.spawn_worker_thread();
        }
    }

    /// nzbfast: work units dispatched but not yet RETURNED to the consumer -
    /// queued, decoding, waiting in the channel or parked out of order. This
    /// is the read-ahead budget's unit of account and so the bound on how
    /// many decoded buffers can be alive at once (README-nzbfast.md item 15).
    ///
    /// It used to subtract results RECEIVED, so a unit that arrived out of
    /// order and was parked in `out_of_order_chunks` gave its slot back
    /// while its decoded bytes stayed alive: behind one slow head unit the
    /// dispatcher kept reading, the fast tail units kept parking, and the
    /// map grew at the workers' decode rate with no bound at all. Counting
    /// to the return keeps a parked unit's slot taken until the consumer
    /// has it. It cannot wedge: whenever anything is in flight the head
    /// unit is one of those units, and every wait arm returns on any
    /// result or on `ERROR_CHECK_INTERVAL`.
    fn in_flight(&self) -> u64 {
        self.next_sequence_to_dispatch
            .saturating_sub(self.next_sequence_to_return)
    }

    /// nzbfast: parks a result that arrived ahead of its turn.
    fn park(&mut self, seq: u64, result: Vec<u8>) {
        self.out_of_order_chunks.insert(seq, result);
        #[cfg(test)]
        {
            self.max_parked = self.max_parked.max(self.out_of_order_chunks.len());
        }
    }

    fn get_next_uncompressed_chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            // Always check for already-received chunks first.
            if let Some(result) = self
                .out_of_order_chunks
                .remove(&self.next_sequence_to_return)
            {
                self.next_sequence_to_return += 1;
                return Ok(Some(result));
            }

            // Check for a globally stored error.
            if let Some(err) = self.error_store.lock().unwrap().take() {
                self.state = State::Error;
                return Err(err);
            }

            match self.state {
                State::Reading => {
                    // First, always try to receive a result without blocking.
                    // This keeps the pipeline moving and avoids unnecessary blocking on I/O.
                    match self.result_rx.try_recv() {
                        Ok((seq, result)) => {
                            self.results_received += 1;
                            if seq == self.next_sequence_to_return {
                                self.next_sequence_to_return += 1;
                                return Ok(Some(result));
                            } else {
                                self.park(seq, result);
                                continue; // Loop again to check the out_of_order_chunks
                            }
                        }
                        Err(mpsc::TryRecvError::Disconnected) => {
                            // All workers are done.
                            self.state = State::Draining;
                            continue;
                        }
                        Err(mpsc::TryRecvError::Empty) => {
                            // No results are ready. Now, we can consider reading more input.
                        }
                    }

                    // nzbfast: read ahead until `dispatch_target` units are in
                    // flight. Upstream's condition here was
                    // `self.work_queue.is_empty()`, which is the whole reason
                    // this reader did not scale: it dispatched ONE unit, found
                    // the queue non-empty on the very next turn of this loop,
                    // and dropped into the blocking wait below - which never
                    // re-checked the queue, because its `Timeout` arm loops on
                    // `recv_timeout` rather than breaking out. So the
                    // dispatcher read the next unit only after a result came
                    // back, and at most one worker could ever be decoding.
                    // Whether it was one or two came down to whether a worker
                    // had already stolen the unit by the time `is_empty()`
                    // ran, which is why the same binary on the same box
                    // measured 2.6 s and 8.2 s for the same GiB.
                    if self.in_flight() < self.dispatch_target {
                        match self.read_and_dispatch_chunk() {
                            Ok(true) => {
                                // Successfully read and dispatched a chunk, loop to continue.
                                continue;
                            }
                            Ok(false) => {
                                // Clean EOF from inner reader.
                                // Send any remaining data as the final work unit.
                                self.send_work_unit();
                                // nzbfast: an EMPTY pack stream dispatches
                                // nothing at all - a 7z folder may declare
                                // pack_size 0, so the very first control byte
                                // is already EOF and `send_work_unit` is a
                                // no-op on an empty unit. `saturating_sub(1)`
                                // then made the last sequence id 0, a unit
                                // that was never sent; `Draining` compared
                                // `next_sequence_to_return` (0) against it,
                                // found 0 > 0 false, and waited on a result
                                // channel whose sender THIS reader owns, so
                                // it never disconnects, with the one
                                // pre-spawned worker parked in `steal()`.
                                // The read wedged permanently - on the 7z
                                // chase thread, which has no catch_unwind and
                                // would not have been helped by one.
                                //
                                // Nothing dispatched means nothing to drain.
                                // (The single-threaded `Lzma2Reader` answers
                                // UnexpectedEof on the same input; a wedge is
                                // strictly worse than either that or an empty
                                // read.)
                                if self.next_sequence_to_dispatch == 0 {
                                    self.state = State::Finished;
                                    continue;
                                }
                                self.last_sequence_id =
                                    Some(self.next_sequence_to_dispatch - 1);
                                self.state = State::Draining;
                                continue;
                            }
                            Err(error) => {
                                set_error(error, &self.error_store, &self.shutdown_flag);
                                self.state = State::Error;
                                continue;
                            }
                        }
                    }

                    // The read-ahead budget is full, so we MUST wait for a
                    // result to make progress.
                    //
                    // nzbfast: every arm here returns to the OUTER loop, where
                    // upstream had an inner `loop` that only left on a result.
                    // That is what pinned the dispatcher: its `Timeout` arm
                    // went straight back into `recv_timeout` without ever
                    // re-reading the queue, so once the reader had dispatched
                    // one unit it stayed here until that unit came back, and
                    // no second unit could be read in the meantime. Coming
                    // back out costs one turn of the outer loop per 100 ms.
                    match self.result_rx.recv_timeout(ERROR_CHECK_INTERVAL) {
                        Ok((seq, result)) => {
                            self.results_received += 1;
                            if seq == self.next_sequence_to_return {
                                self.next_sequence_to_return += 1;
                                return Ok(Some(result));
                            }
                            self.park(seq, result);
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            if let Some(err) = self.error_store.lock().unwrap().take() {
                                self.state = State::Error;
                                return Err(err);
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Disconnected) => {
                            // All workers are done.
                            self.state = State::Draining;
                        }
                    }
                }
                State::Draining => {
                    if let Some(last_seq) = self.last_sequence_id {
                        if self.next_sequence_to_return > last_seq {
                            self.state = State::Finished;
                            continue;
                        }
                    }

                    // In Draining state, we only wait for results.
                    loop {
                        match self.result_rx.recv_timeout(ERROR_CHECK_INTERVAL) {
                            Ok((seq, result)) => {
                                self.results_received += 1;
                                if seq == self.next_sequence_to_return {
                                    self.next_sequence_to_return += 1;
                                    return Ok(Some(result));
                                } else {
                                    self.park(seq, result);
                                    break;
                                }
                            }
                            Err(mpsc::RecvTimeoutError::Timeout) => {
                                if let Some(err) = self.error_store.lock().unwrap().take() {
                                    self.state = State::Error;
                                    return Err(err);
                                }
                            }
                            Err(mpsc::RecvTimeoutError::Disconnected) => {
                                // All workers finished, and channel is empty. We are done.
                                self.state = State::Finished;
                                break;
                            }
                        }
                    }
                }
                State::Finished => {
                    if let Some(prefix) = self.serial_prefix.take() {
                        let inner = self
                            .inner
                            .take()
                            .expect("the serial fallback takes the inner reader once");
                        self.serial = Some(Box::new(Lzma2Reader::new(
                            Cursor::new(prefix).chain(inner),
                            self.dict_size,
                            self.preset_dict.as_deref().map(|v| v.as_slice()),
                        )));
                        // The workers have nothing more to do.
                        self.work_queue.close();
                        self.state = State::Serial;
                        continue;
                    }
                    return Ok(None);
                }
                State::Serial => {
                    let serial = self
                        .serial
                        .as_mut()
                        .expect("State::Serial always has its reader");
                    let mut chunk = vec![0u8; SERIAL_CHUNK];
                    let mut filled = 0;
                    while filled < chunk.len() {
                        match serial.read(&mut chunk[filled..]) {
                            Ok(0) => break,
                            Ok(n) => filled += n,
                            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                            Err(error) => {
                                self.state = State::Error;
                                return Err(error);
                            }
                        }
                    }
                    if filled == 0 {
                        self.state = State::Finished;
                        return Ok(None);
                    }
                    chunk.truncate(filled);
                    return Ok(Some(chunk));
                }
                State::Error => {
                    // The error was already logged, now we just propagate it.
                    return Err(self.error_store.lock().unwrap().take().unwrap_or_else(|| {
                        io::Error::other("decompression failed with an unknown error")
                    }));
                }
            }
        }
    }
}

/// nzbfast: records a worker panic in the error store while the worker
/// unwinds, so the dispatcher's next poll returns an error instead of
/// waiting for a unit that will never arrive. Poison-tolerant on purpose:
/// a second panic during unwinding would abort the process.
struct ReportPanic {
    error_store: Arc<Mutex<Option<io::Error>>>,
    shutdown_flag: Arc<AtomicBool>,
}

impl Drop for ReportPanic {
    fn drop(&mut self) {
        if thread::panicking() {
            let mut guard = self
                .error_store
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.is_none() {
                *guard = Some(io::Error::other("LZMA2 decoder worker panicked"));
            }
            self.shutdown_flag.store(true, Ordering::Release);
        }
    }
}

/// The logic for a single worker thread.
fn worker_thread_logic(
    worker_handle: WorkerHandle<WorkUnit>,
    result_tx: SyncSender<ResultUnit>,
    dict_size: u32,
    preset_dict: Option<Arc<Vec<u8>>>,
    shutdown_flag: Arc<AtomicBool>,
    error_store: Arc<Mutex<Option<io::Error>>>,
    #[cfg(test)] hooks: Arc<tests::Hooks>,
) {
    // nzbfast: the `active_workers` counter upstream maintained here is
    // gone. Nothing reads it any more - the dispatcher budgets on units in
    // flight instead, which is the quantity a worker cannot empty out from
    // under it - and a count that only becomes true after a worker pops is
    // what round 11 already had to work around.
    //
    // nzbfast: a worker that PANICS must still report. The dispatcher waits
    // on a result channel whose sender it owns itself, so a unit that never
    // comes back is never `Disconnected` either; its only other way out is
    // the error store it polls every `ERROR_CHECK_INTERVAL`. Without this
    // guard a panic in the decode (a decoder bug reachable from hostile
    // input) left the reader waiting forever on the 7z chase thread. The
    // guard costs nothing on the hot path: it is armed once per thread.
    let _report_panic = ReportPanic {
        error_store: Arc::clone(&error_store),
        shutdown_flag: Arc::clone(&shutdown_flag),
    };
    while !shutdown_flag.load(Ordering::Acquire) {
        let Some((seq, work_unit_data, decoded_len)) = worker_handle.steal() else {
            // No more work available and queue is closed
            break;
        };
        #[cfg(test)]
        if preset_dict.as_deref().map(Vec::as_slice) == Some(tests::WORKER_PANIC_DICT) {
            panic!("test-only worker panic");
        }

        // nzbfast (item 15): the window this unit can actually use. See
        // `unit_window`.
        let window = unit_window(dict_size, decoded_len, preset_dict.is_some());
        #[cfg(test)]
        hooks.max_window.fetch_max(window, Ordering::Relaxed);
        let mut reader = Lzma2Reader::new(
            work_unit_data.as_slice(),
            window,
            preset_dict.as_deref().map(|v| v.as_slice()),
        );

        // nzbfast: the exact size the chunk headers declared, so a 64 MiB
        // unit is one allocation rather than six doublings and five copies.
        //
        // CAPPED by `prealloc_for`, because `decoded_len` is summed from
        // chunk headers INSIDE the packed payload and no header-level
        // gate can see it: `nameprobe`'s 7z content gate charges the
        // declared dictionary and PPMd window only, and sevenz-rust2's
        // own admission is a dictionary-size check. A compressed chunk
        // costs six input bytes and may declare 2 MiB, so ~6 KiB of
        // crafted payload declares 2 GB and ~1 MiB declares ~350 GB.
        // That reached `Vec::with_capacity` raw, and a reservation that
        // cannot be met calls `handle_alloc_error`, which ABORTS the
        // process rather than returning an error a caller could refuse
        // the archive on. Past the cap the Vec grows the ordinary way,
        // which costs a handful of copies on a unit already big enough
        // for the decode itself to dominate.
        //
        // The comment here used to say "a wrong declaration only costs a
        // `Vec` growth". That is true of an UNDER-declaration and false
        // of the hostile direction.
        let mut decompressed_data = Vec::with_capacity(prealloc_for(decoded_len));
        // And the decode is held TO that declaration. LZMA2 states each
        // chunk's decoded size exactly (control bits 0..4 plus the first
        // two header bytes for a compressed chunk, the length word for an
        // uncompressed one), so the sum is the unit's output for any
        // well-formed stream. `read_to_end` alone took no bound at all,
        // and the whole unit is materialized here before the consumer
        // sees one byte of it, so a write-side bomb guard is not what can
        // stop it.
        let result = match Read::take(&mut reader, decoded_len.saturating_add(1))
            .read_to_end(&mut decompressed_data)
        {
            Ok(_) if decompressed_data.len() as u64 > decoded_len => {
                set_error(
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "LZMA2 work unit decoded past the size its chunk headers declared",
                    ),
                    &error_store,
                    &shutdown_flag,
                );
                return;
            }
            Ok(_) => decompressed_data,
            Err(error) => {
                set_error(error, &error_store, &shutdown_flag);
                return;
            }
        };

        #[cfg(test)]
        if seq == 0 {
            let ms = hooks.head_delay_ms.load(Ordering::Relaxed);
            if ms > 0 {
                thread::sleep(std::time::Duration::from_millis(ms));
            }
        }

        if result_tx.send((seq, result)).is_err() {
            return;
        }
    }
}

impl<R: Read> Read for Lzma2ReaderMt<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        let bytes_read = self.current_chunk.read(buf)?;

        if bytes_read > 0 {
            return Ok(bytes_read);
        }

        let chunk_data = self.get_next_uncompressed_chunk()?;

        let Some(chunk_data) = chunk_data else {
            // This is the clean end of the stream.
            return Ok(0);
        };

        self.current_chunk = Cursor::new(chunk_data);

        // Recursive call to read the new chunk data.
        self.read(buf)
    }
}

impl<R: Read> Drop for Lzma2ReaderMt<R> {
    fn drop(&mut self) {
        self.shutdown_flag.store(true, Ordering::Release);
        self.work_queue.close();
        // Worker threads will exit when the work queue is closed.
        // JoinHandles will be dropped, which is fine since we set the shutdown flag,
    }
}

// ---------------------------------------------------------------------------
// nzbfast: the multi-threaded arm of `decoder::differential`. That module
// proves the symbol loop; this one proves the READER around it - that the
// dispatcher's read-ahead, the out-of-order reassembly and the worker cap
// deliver exactly the bytes the single-threaded reader does, on the same
// 7-Zip fixtures and on streams with more independent blocks than there are
// workers (and fewer).
//
// A scheduling change is only ever as good as the thing that would catch it
// reordering output, so every assert here is a byte comparison against
// `Lzma2Reader` over the identical stream, never against a stored digest.
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;

    /// The same fixtures `decoder::differential` uses: raw LZMA2 pack streams
    /// lifted out of one-folder `.7z` archives built by 7-Zip. Each is a
    /// single independent block, which is the shape a 7-Zip archive written
    /// without multi-threading has, and the case where the MT reader must
    /// still be exactly right with nothing to parallelise.
    const FIXTURES: &[(&str, &[u8])] = &[
        ("mx1_text", include_bytes!("../testdata/mx1_text.lzma2")),
        ("mx5_text", include_bytes!("../testdata/mx5_text.lzma2")),
        ("mx9_text", include_bytes!("../testdata/mx9_text.lzma2")),
        ("mx1_code", include_bytes!("../testdata/mx1_code.lzma2")),
        ("mx9_code", include_bytes!("../testdata/mx9_code.lzma2")),
        (
            "mx9_code_bcj",
            include_bytes!("../testdata/mx9_code_bcj.lzma2"),
        ),
    ];

    /// Every fixture plaintext is under 2 MiB, so a 2 MiB window is always at
    /// least the window the encoder used.
    const DICT: u32 = 1 << 21;

    fn decode_st(stream: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        Lzma2Reader::new(stream, DICT, None).read_to_end(&mut out)?;
        Ok(out)
    }

    fn decode_mt(stream: &[u8], workers: u32) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        Lzma2ReaderMt::new(stream, DICT, None, workers).read_to_end(&mut out)?;
        Ok(out)
    }

    /// Drains through a fixed, deliberately awkward buffer size. The read-ahead
    /// budget is spent and refilled from inside `read()`, so how fast the
    /// caller pulls is part of the scheduling under test: a one-byte consumer
    /// and a 4 MiB one walk different paths through the dispatcher.
    fn decode_mt_in_reads(stream: &[u8], workers: u32, read_size: usize) -> io::Result<Vec<u8>> {
        let mut reader = Lzma2ReaderMt::new(stream, DICT, None, workers);
        let mut out = Vec::new();
        let mut buf = vec![0u8; read_size];
        loop {
            match reader.read(&mut buf)? {
                0 => return Ok(out),
                n => out.extend_from_slice(&buf[..n]),
            }
        }
    }

    /// Builds an LZMA2 stream of `blocks` independent blocks by encoding each
    /// slice on its own and concatenating, which is structurally what 7-Zip
    /// emits when it compresses multi-threaded: every block opens with a
    /// dict-reset control (>= 0xE0) and so starts a new work unit.
    #[cfg(feature = "encoder")]
    fn many_block_stream(blocks: usize, block_len: usize) -> (Vec<u8>, Vec<u8>) {
        use crate::{Lzma2Options, Lzma2Writer, Write};

        let mut plain = Vec::with_capacity(blocks * block_len);
        let mut x: u32 = 0x1234_5678;
        while plain.len() < blocks * block_len {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            match x >> 29 {
                0..=2 => plain.extend_from_slice(b"the quick brown fox jumps over"),
                3..=4 => plain.extend(core::iter::repeat_n(b'=', (x >> 8) as usize % 200)),
                5 => {
                    let from = plain.len().saturating_sub(4096);
                    let take = ((x >> 4) as usize % 300).min(plain.len() - from);
                    let slice = plain[from..from + take].to_vec();
                    plain.extend_from_slice(&slice);
                }
                _ => plain.extend_from_slice(&x.to_le_bytes()),
            }
        }
        plain.truncate(blocks * block_len);

        let mut stream = Vec::new();
        for block in plain.chunks(block_len) {
            let mut options = Lzma2Options::with_preset(6);
            options.lzma_options.dict_size = DICT;
            let mut packed = Vec::new();
            let mut writer = Lzma2Writer::new(&mut packed, options);
            writer.write_all(block).unwrap();
            writer.finish().unwrap();
            // Drop this block's end-of-stream marker; one terminates the whole
            // concatenation below.
            assert_eq!(packed.pop(), Some(0x00), "expected an LZMA2 end marker");
            assert!(
                packed[0] >= 0xE0,
                "block does not open with a dict reset: {:#04x}",
                packed[0]
            );
            stream.extend_from_slice(&packed);
        }
        stream.push(0x00);
        (stream, plain)
    }

    #[test]
    fn mt_matches_single_threaded_on_the_7zip_fixtures() {
        for (name, stream) in FIXTURES {
            let want = decode_st(stream).expect("single-threaded decode failed");
            for workers in [1u32, 2, 3, 4, 8, 16] {
                let got = decode_mt(stream, workers).unwrap_or_else(|error| {
                    panic!("{name} at {workers} workers: {error}");
                });
                assert!(
                    got == want,
                    "{name} at {workers} workers: {} bytes, expected {}",
                    got.len(),
                    want.len()
                );
            }
        }
    }

    fn decode_mt_capped(
        stream: &[u8],
        workers: u32,
        cap: u64,
        read_size: usize,
    ) -> (Vec<u8>, bool) {
        let mut reader = Lzma2ReaderMt::new(stream, DICT, None, workers);
        reader.unit_cap = cap;
        let mut out = Vec::new();
        let mut buf = vec![0u8; read_size];
        loop {
            match reader.read(&mut buf).expect("capped MT decode failed") {
                0 => break,
                n => out.extend_from_slice(&buf[..n]),
            }
        }
        (out, reader.serial.is_some())
    }

    /// nzbfast item 13 (VC-09): a work unit declaring more than the cap is
    /// not materialised by a worker; the reader decodes it on the calling
    /// thread instead, and the bytes must be exactly the single-threaded
    /// reader's.
    #[test]
    fn an_oversized_work_unit_decodes_serially_and_matches() {
        for (name, stream) in FIXTURES {
            let want = decode_st(stream).expect("single-threaded decode failed");
            for workers in [1u32, 2, 8] {
                for read_size in [1usize, 4093, 1 << 22] {
                    let (got, serial) = decode_mt_capped(stream, workers, 4096, read_size);
                    assert!(serial, "{name}: the capped unit never took the serial path");
                    assert!(
                        got == want,
                        "{name} at {workers} workers, reads of {read_size}: {} bytes, expected {}",
                        got.len(),
                        want.len()
                    );
                }
            }
        }
    }

    /// The fallback arrives AFTER units already dispatched: those drain in
    /// order first, and only then does the serial reader take over.
    #[test]
    fn units_dispatched_before_an_oversized_one_drain_first() {
        let (_, small) = FIXTURES
            .iter()
            .min_by_key(|(_, s)| decode_st(s).unwrap().len())
            .unwrap();
        let (_, large) = FIXTURES
            .iter()
            .max_by_key(|(_, s)| decode_st(s).unwrap().len())
            .unwrap();
        assert_eq!(small.last(), Some(&0x00), "fixture ends on the end marker");
        assert!(
            large[0] >= 0xE0 || large[0] == 0x01,
            "fixture opens on a reset"
        );
        // Two independent blocks: `small` without its end marker, then `large`.
        let mut stream = small[..small.len() - 1].to_vec();
        stream.extend_from_slice(large);
        let small_len = decode_st(small).unwrap().len() as u64;
        let large_len = decode_st(large).unwrap().len() as u64;
        assert!(small_len < large_len);
        let want = decode_st(&stream).unwrap();
        for workers in [1u32, 2, 8] {
            let (got, serial) = decode_mt_capped(&stream, workers, small_len, 4093);
            assert!(serial, "the second unit never took the serial path");
            assert!(
                got == want,
                "at {workers} workers: {} bytes, expected {}",
                got.len(),
                want.len()
            );
            // And with the cap above both, nothing goes serial.
            let (got, serial) = decode_mt_capped(&stream, workers, large_len, 4093);
            assert!(!serial);
            assert!(got == want);
        }
    }

    /// The case the reader exists for, and the one a scheduling bug shows up
    /// in: many independent blocks, decoded out of order and reassembled.
    /// Worker counts deliberately straddle the block count in both
    /// directions - 64 workers over 5 blocks is the shape where a reader that
    /// budgets its read-ahead wrongly either spawns threads for work that
    /// does not exist or waits for a result that will never come.
    #[test]
    #[cfg(feature = "encoder")]
    fn mt_matches_single_threaded_on_many_block_streams() {
        for blocks in [1usize, 2, 5, 17] {
            let (stream, plain) = many_block_stream(blocks, 40_000);
            let want = decode_st(&stream).expect("single-threaded decode failed");
            assert!(
                want == plain,
                "{blocks} blocks: the fixture does not decode"
            );
            for workers in [1u32, 2, 3, 8, 64] {
                let got = decode_mt(&stream, workers).unwrap_or_else(|error| {
                    panic!("{blocks} blocks at {workers} workers: {error}");
                });
                assert!(
                    got == plain,
                    "{blocks} blocks at {workers} workers: {} bytes, expected {}",
                    got.len(),
                    plain.len()
                );
            }
        }
    }

    /// The consumer's pull rate is an input to the dispatcher, so vary it.
    #[test]
    #[cfg(feature = "encoder")]
    fn mt_matches_single_threaded_at_every_consumer_read_size() {
        let (stream, plain) = many_block_stream(9, 40_000);
        for read_size in [1usize, 7, 4096, 1 << 20] {
            for workers in [1u32, 4, 8] {
                let got = decode_mt_in_reads(&stream, workers, read_size).unwrap_or_else(|error| {
                    panic!("{read_size}-byte reads at {workers} workers: {error}");
                });
                assert!(
                    got == plain,
                    "{read_size}-byte reads at {workers} workers: {} bytes, expected {}",
                    got.len(),
                    plain.len()
                );
            }
        }
    }

    /// A corrupt block must reach the caller as an error, from whichever
    /// worker met it, rather than as short or wrong output - and must not
    /// wedge the dispatcher, which is the failure mode a bounded read-ahead
    /// plus a bounded result channel could introduce. Both readers are asked
    /// the same question and must give the same answer.
    #[test]
    #[cfg(feature = "encoder")]
    fn mt_and_single_threaded_agree_on_corrupt_streams() {
        let (stream, _) = many_block_stream(9, 40_000);
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for round in 0..24 {
            let mut bad = stream.clone();
            for _ in 0..1 + (next() % 8) {
                let at = (next() as usize) % bad.len();
                bad[at] ^= 1u8 << (next() % 8);
            }
            let want = decode_st(&bad);
            for workers in [2u32, 8] {
                let got = decode_mt(&bad, workers);
                assert_eq!(
                    got.is_ok(),
                    want.is_ok(),
                    "round {round} at {workers} workers: outcome differs \
                     (mt {got:?} vs st {want:?})"
                );
                if let (Ok(got), Ok(want)) = (&got, &want) {
                    assert!(
                        got == want,
                        "round {round} at {workers} workers: output differs"
                    );
                }
            }
        }
    }

    /// A truncated stream is the other half of the same question: the
    /// dispatcher reaches EOF with units still in flight.
    #[test]
    #[cfg(feature = "encoder")]
    fn mt_and_single_threaded_agree_on_truncated_streams() {
        let (stream, _) = many_block_stream(9, 40_000);
        for cut in [1usize, 2, 3, 5, 8, 13] {
            let short = &stream[..stream.len() * cut / 16];
            let want = decode_st(short);
            for workers in [2u32, 8] {
                let got = decode_mt(short, workers);
                assert_eq!(
                    got.is_ok(),
                    want.is_ok(),
                    "cut {cut}/16 at {workers} workers: outcome differs"
                );
                if let (Ok(got), Ok(want)) = (&got, &want) {
                    assert!(
                        got == want,
                        "cut {cut}/16 at {workers} workers: output differs"
                    );
                }
            }
        }
    }
    /// nzbfast: a work unit's DECLARED decoded size is attacker-controlled
    /// and no header-level gate can see it, so the worker's preallocation
    /// is capped rather than trusting the declaration.
    ///
    /// The stream below is ONE work unit: a leading dict-reset chunk
    /// followed by dependent chunks (control 0x80..0xDF, so nothing after
    /// the first splits the unit), each six or seven bytes on the wire and
    /// each declaring the format's maximum 2 MiB of output. 200,000 of
    /// them is ~1.2 MB of input declaring ~400 GB.
    ///
    /// What the DECODE asserts is the reachable half: the archive is
    /// refused (one data byte cannot feed an LZMA range decoder) rather
    /// than costing memory proportional to what its headers claimed. The
    /// reservation itself is asserted through `prealloc_for`, because an
    /// end-to-end decode CANNOT carry it - see that function's note on why
    /// removing the cap does not fail this test on a Mac.
    #[test]
    fn an_over_declared_work_unit_is_refused_without_reserving_what_it_declared() {
        // control 0xFF: dict reset + new props (5-byte header), unpack
        // bits 0x1F and unpack low half 0xFFFF -> declares 2 MiB; packed
        // 0x0000 -> one data byte; then the props byte.
        let mut stream: Vec<u8> = vec![0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00];
        // control 0x9F: compressed, no reset (4-byte header), the same
        // 2 MiB declaration, one data byte. Dependent, so the unit never
        // splits.
        for _ in 0..200_000 {
            stream.extend_from_slice(&[0x9F, 0xFF, 0xFF, 0x00, 0x00, 0x00]);
        }
        stream.push(0x00);

        // COMPUTED IN u64, AND THAT IS NOT TIDINESS. As `usize` this was
        // `200_001 * (1 << 21)`, about 419 GB, which does not fit a
        // 32-bit `usize` - so on armv7 it was a compile-time
        // `arithmetic_overflow`, a DENY-by-default lint, which failed
        // the whole `lzma-rust2` lib test target and took the workspace
        // build down with it (`armv7-cross` red on 96f56f4b, run
        // 35203995207). The 64-bit boxes never saw it, because there
        // the constant simply fits.
        //
        // Fixing the fixture then exposed the PRODUCTION half, on the
        // next armv7 run that got far enough to execute anything
        // (35256109460): the reader's own accumulator was a `usize`
        // too, so `decode_mt` below panicked on 32-bit at about the
        // 2,048th chunk instead of ever reaching a refusal. Both the
        // accumulator and `prealloc_for`'s argument are `u64` now, so
        // the claim this test computes is the claim the reader sums,
        // on every target, and no `usize::try_from` dance stands
        // between them.
        let declared_by_headers: u64 = 200_001 * (1 << 21);
        assert!(
            declared_by_headers > 16 * PREALLOC_CAP as u64,
            "the fixture must declare far more than the cap, not {declared_by_headers}"
        );
        assert_eq!(
            prealloc_for(declared_by_headers),
            PREALLOC_CAP,
            "the worker must reserve the cap, not the ~400 GB the headers claim"
        );
        for workers in [2u32, 4] {
            assert!(
                decode_mt(&stream, workers).is_err(),
                "{workers} workers: a unit with one data byte per 2 MiB claim must be refused"
            );
        }
    }

    /// The reservation rule on its own, which is the half no end-to-end
    /// decode can assert: an ordinary unit is reserved exactly, and any
    /// declaration at or past the cap is reserved at the cap.
    ///
    /// NEGATIVE CONTROL, run: making `prealloc_for` the identity fails the
    /// last two cases by name.
    #[test]
    fn the_reservation_follows_the_declaration_only_up_to_the_cap() {
        assert_eq!(prealloc_for(0), 0);
        assert_eq!(prealloc_for(1 << 20), 1 << 20, "a 1 MiB unit is exact");
        assert_eq!(
            prealloc_for(PREALLOC_CAP as u64 - 1),
            PREALLOC_CAP - 1,
            "just under the cap is still exact"
        );
        assert_eq!(prealloc_for(PREALLOC_CAP as u64), PREALLOC_CAP);
        assert_eq!(
            prealloc_for(u64::MAX),
            PREALLOC_CAP,
            "the largest declaration expressible must still reserve the cap"
        );
        // And the saturation ceiling the accumulator can actually hand
        // it, which on a 32-bit target is past `usize::MAX` - the case
        // that used to be unrepresentable rather than merely untested.
        assert_eq!(prealloc_for(usize::MAX as u64), PREALLOC_CAP);
    }
    /// nzbfast: an EMPTY LZMA2 pack stream. A 7z folder may declare
    /// `pack_size` 0, so the very first control byte read is already EOF
    /// and no work unit is ever dispatched.
    ///
    /// That used to WEDGE: `last_sequence_id` became `Some(0)` through a
    /// `saturating_sub(1)` on a dispatch counter still at zero, naming a
    /// unit nobody sent, and `Draining` then waited on a channel whose
    /// sender the reader itself owns (so never `Disconnected`) with its
    /// one pre-spawned worker parked in `steal()`. Permanently, on a
    /// chase thread with no `catch_unwind` - which would not have helped
    /// anyway, since nothing panicked.
    ///
    /// NEGATIVE CONTROL, run: restore the `saturating_sub(1)` arm and
    /// this test hangs instead of failing. It is written with a watchdog
    /// thread for exactly that reason - a wedge does not fail a test, it
    /// stops the suite, and nextest reports a retried timeout as "flaky".
    #[test]
    fn an_empty_pack_stream_ends_instead_of_wedging() {
        for workers in [1u32, 2, 8] {
            let (tx, rx) = mpsc::channel::<io::Result<Vec<u8>>>();
            let handle = thread::spawn(move || {
                let mut out = Vec::new();
                let r = Lzma2ReaderMt::new(&[][..], DICT, None, workers).read_to_end(&mut out);
                let _ = tx.send(r.map(|_| out));
            });
            match rx.recv_timeout(Duration::from_secs(20)) {
                Ok(Ok(out)) => assert!(
                    out.is_empty(),
                    "{workers} workers: an empty stream cannot decode to bytes"
                ),
                // An error is a perfectly good answer too - the
                // single-threaded reader gives UnexpectedEof here. What
                // must not happen is neither.
                Ok(Err(_)) => {}
                Err(_) => panic!(
                    "{workers} workers: the reader never returned on an empty pack stream"
                ),
            }
            handle.join().expect("the reader thread must not panic");
        }
    }

    /// The preset dictionary that makes a test build's worker panic on
    /// its first unit (`worker_thread_logic`).
    pub(super) const WORKER_PANIC_DICT: &[u8] = b"nzbfast test: panic in the worker";

    /// nzbfast, 9 Nov 2026 sweep: a worker that panicked never sent its
    /// unit's result, and the dispatcher, which owns a sender of that
    /// channel itself, waited forever. It must now return an error.
    /// Watchdog-shaped like the test above, because the failure mode is a
    /// hang. NEGATIVE CONTROL, run: without `ReportPanic` this times out.
    #[test]
    fn a_panicking_worker_errors_instead_of_wedging() {
        for workers in [1u32, 4] {
            let (tx, rx) = mpsc::channel::<io::Result<Vec<u8>>>();
            let handle = thread::spawn(move || {
                let mut out = Vec::new();
                let r = Lzma2ReaderMt::new(&[0x00u8][..], DICT, Some(WORKER_PANIC_DICT), workers)
                    .read_to_end(&mut out);
                let _ = tx.send(r.map(|_| out));
            });
            match rx.recv_timeout(Duration::from_secs(20)) {
                Ok(Err(e)) => assert!(e.to_string().contains("panicked"), "{e}"),
                Ok(Ok(_)) => panic!("{workers} workers: a panicked unit cannot decode"),
                Err(_) => panic!("{workers} workers: the reader wedged on a panicked worker"),
            }
            handle.join().expect("the reader thread must not panic");
        }
    }

    /// The same shape one layer in: a stream that is nothing but the
    /// end-of-stream marker, which `read_and_dispatch_chunk` takes
    /// through its `control == 0x00` arm rather than through EOF. That
    /// one DOES dispatch (the marker byte makes the unit non-empty), so
    /// it is the control arm for the fix above.
    #[test]
    fn a_marker_only_stream_still_decodes_to_nothing() {
        let mut out = Vec::new();
        Lzma2ReaderMt::new(&[0x00u8][..], DICT, None, 2)
            .read_to_end(&mut out)
            .expect("a bare end marker is a valid empty stream");
        assert!(out.is_empty());
    }
    /// nzbfast: every worker builds its own `Lzma2Reader` and so its own
    /// dictionary, while the admission gates above this reader charge the
    /// declared dictionary once. A crafted archive declaring 64 MiB - free
    /// under nzbkit's 7z content gate - committed `workers x 64 MiB` of
    /// zeroed pages for a few KB of input, and the props byte allows a
    /// declaration up to 4 GiB.
    ///
    /// NEGATIVE CONTROL, run: restore `num_workers.clamp(1, 256)` and the
    /// last three cases fail by name.
    #[test]
    fn the_worker_count_follows_the_dictionary_size() {
        // An ordinary dictionary costs the caller nothing: it gets every
        // worker it asked for.
        assert_eq!(workers_for_dict(20, 1 << 20), 20, "1 MiB x 20 is affordable");
        assert_eq!(workers_for_dict(8, 64 << 20), 8, "64 MiB x 8 is the budget");
        assert_eq!(workers_for_dict(1, u32::MAX), 1, "never below one");
        // ...and the shapes that do not fit give up PARALLELISM, not
        // correctness.
        assert_eq!(
            workers_for_dict(20, 64 << 20),
            8,
            "64 MiB x 20 is 1.3 GB of zeroed pages; the budget affords eight"
        );
        assert_eq!(
            workers_for_dict(256, 1 << 30),
            1,
            "a 1 GiB dictionary affords exactly one worker"
        );
        assert_eq!(
            workers_for_dict(256, u32::MAX),
            1,
            "the largest dictionary the props byte allows affords one"
        );
        // The asked-for count is still a ceiling, and the hard cap holds.
        assert_eq!(workers_for_dict(0, 1 << 20), 1);
        assert_eq!(workers_for_dict(u32::MAX, 4096), 256);
    }

    /// Test-only hooks a reader shares with its workers (item 15).
    #[derive(Default)]
    pub(super) struct Hooks {
        /// A worker sleeps this long before sending unit 0's result.
        pub(super) head_delay_ms: std::sync::atomic::AtomicU64,
        /// The largest window any worker asked `Lzma2Reader` for.
        pub(super) max_window: std::sync::atomic::AtomicU32,
    }

    /// `units` independent stored units of `len` bytes each (`0x01`
    /// chunks, so every one is a dictionary reset and its own work unit),
    /// then the end marker, and the plaintext.
    fn stored_units(units: usize, len: usize) -> (Vec<u8>, Vec<u8>) {
        assert!((1..=1 << 16).contains(&len));
        let mut stream = Vec::new();
        let mut plain = Vec::new();
        for u in 0..units {
            let size = (len - 1) as u16;
            stream.push(0x01);
            stream.extend_from_slice(&size.to_be_bytes());
            for i in 0..len {
                let b = (u.wrapping_mul(31) ^ i) as u8;
                stream.push(b);
                plain.push(b);
            }
        }
        stream.push(0x00);
        (stream, plain)
    }

    /// nzbfast item 15 (B176): a result parked out of order keeps its
    /// read-ahead slot until the consumer takes it. Unit 0 is held back
    /// 500 ms; before the fix the dispatcher read on behind it and every
    /// fast tail unit parked, so `max_parked` reached the tail's length.
    /// NEGATIVE CONTROL, run: with `in_flight` subtracting
    /// `results_received` again this reports ~200 parked.
    #[test]
    fn parked_results_hold_their_read_ahead_slot() {
        let (stream, plain) = stored_units(201, 1 << 16);
        let mut reader = Lzma2ReaderMt::new(stream.as_slice(), DICT, None, 4);
        reader.hooks.head_delay_ms.store(500, Ordering::Relaxed);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert!(out == plain, "{} bytes, expected {}", out.len(), plain.len());
        assert!(
            reader.max_parked as u64 <= reader.dispatch_target,
            "{} results parked at once against a read-ahead of {}",
            reader.max_parked,
            reader.dispatch_target
        );
    }

    /// nzbfast item 15 (B175): the window follows what the unit can use.
    #[test]
    fn the_unit_window_follows_what_the_unit_decodes() {
        const BIG: u32 = 64 << 20;
        assert_eq!(unit_window(BIG, 1, false), 1);
        assert_eq!(unit_window(BIG, 0, false), 0);
        assert_eq!(unit_window(BIG, 1 << 20, false), 1 << 20);
        assert_eq!(unit_window(BIG, 1 << 40, false), BIG);
        assert_eq!(unit_window(BIG, u64::MAX, false), BIG);
        assert_eq!(unit_window(BIG, 1, true), BIG, "a preset keeps its window");
    }

    /// ...and the workers ask for it. Four thousand one-byte units under a
    /// 64 MiB dictionary cost a 64 MiB memset each before the fix.
    /// NEGATIVE CONTROL, run: with the worker passing `dict_size` again the
    /// largest window reads 64 MiB.
    #[test]
    fn one_byte_units_do_not_allocate_the_declared_dictionary() {
        const BIG: u32 = 64 << 20;
        let (stream, plain) = stored_units(4096, 1);
        let mut want = Vec::new();
        Lzma2Reader::new(stream.as_slice(), BIG, None)
            .read_to_end(&mut want)
            .unwrap();
        assert!(want == plain);
        let mut reader = Lzma2ReaderMt::new(stream.as_slice(), BIG, None, 4);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert!(out == plain, "{} bytes, expected {}", out.len(), plain.len());
        let window = reader.hooks.max_window.load(Ordering::Relaxed);
        assert!(window <= crate::DICT_SIZE_MIN, "a one-byte unit asked for a {window}-byte window");
    }

    /// nzbfast item 17 (19 Nov 2026 Neon sweep, N-UNP-28): the
    /// dispatcher's next unit buffer is sized from the unit it just sent,
    /// not a flat 1 MiB. A stream of `01 00 00 xx` chunks is a unit every
    /// four bytes, and the flat reservation was a 1 MiB allocation per
    /// four input bytes (an mmap and munmap each on musl).
    /// NEGATIVE CONTROL, run: with `Vec::with_capacity(1024 * 1024)` back
    /// in `send_work_unit` the capacity reads 1 MiB.
    #[test]
    fn tiny_units_do_not_reserve_a_megabyte_each() {
        let (stream, plain) = stored_units(64, 1);
        let mut reader = Lzma2ReaderMt::new(stream.as_slice(), DICT, None, 2);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert!(out == plain);
        let cap = reader.current_work_unit.capacity();
        assert!(cap < 4096, "the next unit reserved {cap} bytes after a 5-byte unit");
    }

    /// Counts the bytes taken from the input.
    struct Counting<'a> {
        data: &'a [u8],
        taken: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Read for Counting<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.data.read(buf)?;
            self.taken.fetch_add(n, Ordering::Relaxed);
            Ok(n)
        }
    }

    /// nzbfast item 15 (B174): a unit that grows only in COMPRESSED bytes -
    /// chunks declaring one decoded byte each while carrying 64 KiB - is
    /// held to the cap too. Before the fix the dispatcher read the whole
    /// pack stream into one unit before dispatching anything.
    /// NEGATIVE CONTROL, run: without the compressed half of the check the
    /// whole ~4 MiB is taken.
    #[test]
    fn a_unit_growing_only_in_compressed_bytes_is_held_to_the_cap() {
        const CAP: u64 = 256 << 10;
        const CHUNK: usize = 5 + (1 << 16);
        let mut stream = vec![0x01, 0x00, 0x00, b'x'];
        for _ in 0..64 {
            stream.extend_from_slice(&[0x80, 0x00, 0x00, 0xFF, 0xFF]);
            stream.extend(core::iter::repeat_n(0u8, 1 << 16));
        }
        let taken = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let src = Counting {
            data: &stream,
            taken: Arc::clone(&taken),
        };
        let mut reader = Lzma2ReaderMt::new(src, DICT, None, 2);
        reader.unit_cap = CAP;
        let mut out = Vec::new();
        let result = reader.read_to_end(&mut out);
        let taken = taken.load(Ordering::Relaxed);
        assert!(result.is_err(), "a crafted stream decoded to {} bytes", out.len());
        assert!(
            taken as u64 <= CAP + 3 * CHUNK as u64,
            "{taken} of {} input bytes taken against a cap of {CAP}",
            stream.len()
        );
    }

}
