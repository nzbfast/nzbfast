//! The 7-Zip and ZIP container paths: attach, the worker threads that
//! drive `sevenz_rust2` / the zip reader, the split-set join and its
//! fallbacks, and the trim that shortens an over-declared set.
//!
//! Split out of the 19,920-line `extract.rs` under the TODO 43 recipe:
//! a verbatim move of the methods, not a redesign.

use super::*;
use crate::sync::MutexExt;

impl Extractor {
    /// TODO 118.2 (b): would [`Self::try_attach_sevenz`] act on this head
    /// if only the slot's size were trusted? True for a 7z-shaped slot -
    /// a continuation part by name, or a start header behind
    /// `archive_base` - that the chase gates admit and whose `size` is
    /// still a bare, unrepeated claim ([`Slot::size_agreed`] is 0: an
    /// agreed claim suffices here, for the reason given there). The 7z
    /// reader seeks to the container's END to
    /// open it and a split's whole geometry is `part 1's size`, so unlike
    /// the RAR chase this one cannot run open-ended and must not run on a
    /// claim the poster may have randomized; the caller parks the head
    /// until the ladder closes ([`Extractor::resniff_parked_head`]).
    /// A slot with NO claim at all is not parked: the attach refuses it
    /// today and nothing would ever release it.
    pub(super) fn sevenz_awaits_size(
        &self,
        inner: &Inner,
        slot: usize,
        data: &[u8],
        archive_base: u64,
    ) -> bool {
        let s = &inner.slots[slot];
        if (self.depth == 0 && !inner.top_sevenz_on)
            || !inner.nested_on
            || !inner.sevenz_on
            || inner.protect_sources
            || s.size == 0
            || s.size_agreed() != 0
            || inner.self_weak.upgrade().is_none()
        {
            return false;
        }
        if matches!(sevenz_part_name(&s.name), Some((_, idx)) if idx > 1) {
            return true;
        }
        usize::try_from(archive_base)
            .ok()
            .and_then(|b| data.get(b..))
            .and_then(sevenz_start_header)
            .is_some()
    }

    /// Attach the 7z chase (phase 3) to a child slot whose offset-0
    /// sniff found 7z magic: parse the start header for the end-header
    /// (footer) range, flip the slot to SevenZ, seed a frontier buffer
    /// with everything held so far, and spawn the worker - which first
    /// asks the chain above to front-load the footer's articles (tail
    /// prefetch), then parses and decodes through a blocking Read+Seek
    /// view as bytes arrive. Returns false when ineligible - the slot
    /// then classifies Plain and materializes exactly as before.
    ///
    /// TODO 37 step 1: this runs at depth 0 too, so a POSTED single-file
    /// `.7z` joins the chase and its payload streams out while the
    /// archive downloads. Nothing about the engine is depth-specific -
    /// the guard predated the root promote wiring (see
    /// [`Self::promote_slot_spans`]).
    ///
    /// TODO 37 step 3: a `.7z.001` SPLIT SET joins too. 7z multipart is
    /// a raw byte split, so the set is one container with seams in it:
    /// part 1 carries the start header, and because a 7z end header is
    /// the last thing in a container, `32 + offset + size` reads off as
    /// the size of the WHOLE set - which is how a chase that has only
    /// seen part 1 already knows how far the container runs and where
    /// its map lives. Parts `.002+` carry no signature at all and are
    /// recognized by name; they join the set their base names them into.
    ///
    /// TODO 94 C: `archive_base` is where the container starts inside the
    /// posted file - 0 for a bare `.7z`, the launcher stub's length for a
    /// self-extractor whose signature the offset-0 sniff confirmed behind
    /// it. The start header is read there, the tail range it declares is
    /// shifted by it, and the engine's view ([`ChainedSeekReader`])
    /// subtracts it, so the set, the watermark and the trim all keep
    /// speaking CONTAINER (file) offsets. A stubbed container is never a
    /// split: the signature is found in the first file, whose name is no
    /// part name.
    pub(super) fn try_attach_sevenz(
        &self,
        inner: &mut Inner,
        slot: usize,
        data: &[u8],
        archive_base: u64,
    ) -> io::Result<bool> {
        if (self.depth == 0 && !inner.top_sevenz_on)
            || !inner.nested_on
            || !inner.sevenz_on
            || inner.protect_sources
            || inner.slots[slot].size == 0
            || inner.self_weak.upgrade().is_none()
        {
            return Ok(false);
        }
        // Trusted by construction on the download path: an untrusted
        // 7z-shaped head parks in `sniff_and_route` (`sevenz_awaits_size`)
        // and comes back here only once the ladder closed. A nested
        // delivery sets the size directly from the parent's entry.
        // `trusted_size` and NOT `size`: where a witness corroborated a
        // length the poster's declaration contradicts, the declaration
        // stays on the slot for the completion census and the container
        // is opened at the truth.
        let size = inner.slots[slot].trusted_size();
        let part = sevenz_part_name(&inner.slots[slot].name);
        // A continuation part: no signature to sniff, so its name is the
        // only thing that identifies it. It joins the container open
        // under its base, or opens a PENDING one - nothing guarantees
        // `.001` classifies first, and a part that materialized because
        // it arrived early can never be taken back.
        if let Some((base, idx)) = part.clone()
            && idx > 1
        {
            let ctl = match inner.sevenz_sets.get(&base) {
                Some(c) => c.clone(),
                None => {
                    let c = Arc::new(SevenZCtl::pending(base.clone()));
                    inner.sevenz_sets.insert(base, c.clone());
                    c
                }
            };
            // TODO 37 step 4: the container was direct-mapped while this
            // part was still unclassified - take the map, not a
            // frontier. A false here (no map, or a part size that does
            // not fit the split) falls through to the frontier exactly
            // as before.
            if self.direct_attach(inner, slot, &ctl, idx)? {
                return Ok(true);
            }
            // EE-04: a set that WAS direct-mapped has no frontier worker
            // left to join - `sevenz_run` returned once the map took
            // over - so a part the map refused cannot fall through to a
            // frontier nobody reads. Its bytes would be held there and
            // dropped at the finish. The part does not fit the split the
            // map was built on, so the set is refused whole and the disk
            // post-pass joins it, which is what a misfit part means on
            // the frontier path too (`sevenz_join_set`'s register).
            if ctl.direct.lock_ok().is_some() {
                let why = format!(
                    "{} split parts do not line up",
                    inner.slots[slot].container_fmt.noun()
                );
                self.sevenz_fallback_set(inner, &ctl, &why)?;
                return Ok(false);
            }
            return self.sevenz_join_set(inner, slot, ctl, idx);
        }
        let Some(head) = usize::try_from(archive_base)
            .ok()
            .and_then(|b| data.get(b..))
        else {
            return Ok(false);
        };
        let Some((ho, hs)) = sevenz_start_header(head) else {
            return Ok(false);
        };
        let tail = 32u64
            .checked_add(archive_base)
            .and_then(|s| s.checked_add(ho))
            .and_then(|s| s.checked_add(hs).map(|e| (s, e)));
        let Some((tail_start, tail_end)) = tail else {
            return Ok(false);
        };
        if hs == 0 {
            return Ok(false);
        }
        // Split only when the end header genuinely lies past this file:
        // a `.7z.001` whose map fits inside itself is a self-contained
        // container that merely got a part-numbered name.
        let split = matches!(part, Some((_, 1))) && tail_end > size && archive_base == 0;
        // A split's whole geometry comes from ONE attacker-controlled
        // start header, so bound it before anything downstream trusts
        // it. 7-Zip's own naming tops out well below this; a header
        // declaring a container of 2^62 would otherwise park every
        // `.7z.NNN` in the job in RAM until the retention cap tripped.
        if split && tail_end.div_ceil(size.max(1)) > SEVENZ_MAX_PARTS as u64 {
            return Ok(false);
        }
        if !split && tail_end > size {
            // Not a split (no part name) and the map is past the end:
            // truncated, or not a container we can drive. Materialize.
            return Ok(false);
        }
        let (part_size, total) = if split {
            (size, tail_end)
        } else {
            (size, size)
        };
        let key = if split {
            part.as_ref().map(|(b, _)| b.clone()).unwrap_or_default()
        } else {
            String::new()
        };
        // Parts that arrived ahead of this one are already waiting under
        // the base name; resolving their set is what turns them from
        // bytes-on-trust into a mapped container.
        let ctl = match inner.sevenz_sets.get(&key) {
            Some(c) if !key.is_empty() => {
                let c = c.clone();
                if !c.set.resolve(part_size, total) {
                    self.sevenz_fallback_set(inner, &c, "7z split parts do not line up")?;
                    return Ok(false);
                }
                c
            }
            _ => {
                let c = Arc::new(SevenZCtl {
                    set: Arc::new(SevenZSet::new(part_size, total)),
                    key: key.clone(),
                    archive_base,
                    low_water: Arc::new(AtomicU64::new(0)),
                    tail: Mutex::new(None),
                    trim_ok: std::sync::atomic::AtomicBool::new(false),
                    worker: Mutex::new(None),
                    sink_slots: Mutex::new(Vec::new()),
                    outcome: Mutex::new(None),
                    direct: Mutex::new(None),
                    pw_finish: Default::default(),
                });
                if !key.is_empty() {
                    inner.sevenz_sets.insert(key.clone(), c.clone());
                }
                c
            }
        };
        *ctl.tail.lock_ok() = Some((tail_start, tail_end));
        // Commit part 1. The worker starts now: it has the whole map's
        // location, and blocks on the parts it has not been given yet
        // exactly as it blocks on bytes that have not arrived.
        let joined = self.sevenz_join_set(inner, slot, ctl.clone(), 1)?;
        if !joined {
            if !ctl.key.is_empty() {
                inner.sevenz_sets.remove(&ctl.key);
            }
            return Ok(false);
        }
        let weak = inner.self_weak.clone();
        let pw = inner.password.clone();
        let ctl2 = ctl.clone();
        let handle = std::thread::Builder::new()
            .name("nzb-7z-chase".into())
            .spawn(move || Self::sevenz_worker(weak, ctl2, (tail_start, tail_end), pw))
            .map_err(io::Error::other)?;
        *ctl.worker.lock_ok() = Some(handle);
        Ok(true)
    }
    /// Attach `slot` to a 7z container as its part `idx`: flip the slot
    /// to SevenZ, seed a frontier buffer with everything held so far,
    /// and register it with the set. Shared by the single-part case
    /// (which is just part 1 of a one-part container) and the split one.
    pub(super) fn sevenz_join_set(
        &self,
        inner: &mut Inner,
        slot: usize,
        ctl: Arc<SevenZCtl>,
        idx: u32,
    ) -> io::Result<bool> {
        // `trusted_size`, for the reason `sevenz_try_attach` gives.
        let size = inner.slots[slot].trusted_size();
        let buf = Arc::new(FrontierBuffer::new_gated(
            size,
            self.chase_gate(inner, slot),
            // No scratch: the 7z reader peeks at arbitrary offsets, so
            // "beyond the gap" is not provably cold - the stalled-chase
            // spill stays a RAR-only bargain. No pager for the same
            // reason.
            None,
            None,
        ));
        if !ctl.set.register(
            idx,
            SetPart {
                buf: buf.clone(),
                slot,
                size,
            },
        ) {
            // Not a uniform split after all - a part of the wrong size,
            // a duplicate, or an index past the container's end. Refuse
            // the whole set rather than guess at the mapping; the disk
            // post-pass joins the parts and extracts them.
            let why = format!(
                "{} split parts do not line up",
                inner.slots[slot].container_fmt.noun()
            );
            self.sevenz_fallback_set(inner, &ctl, &why)?;
            return Ok(false);
        }
        inner.slots[slot].mode = SlotMode::SevenZ;
        inner.slots[slot].pre_bytes = 0;
        let mut stored = 0usize;
        // The holds are OUT of the slot now, so a reclaim that fails
        // (a scratch read error) must uncharge what it did not read:
        // dropping the rest of the vec frees the memory but leaves the
        // budget - and the scratch reservation - charged for it.
        let mut rest = std::mem::take(&mut inner.slots[slot].holds).into_iter();
        let mut failed = None;
        for (off, span) in rest.by_ref() {
            match Self::reclaim_span(inner, span) {
                Ok(bytes) => stored = buf.write_span(off, &bytes),
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            }
        }
        // Installed BEFORE the failure return, exactly as the RAR attach
        // does and for the same reason: the slot is already in
        // `SlotMode::SevenZ`, so a bail-out that leaves `chase` at None
        // sends every later span for it into `chase_span`'s impossible
        // arm, which debug-asserts and silently drops the bytes in
        // release. The set handle goes with it so a later demotion still
        // takes down the whole container.
        inner.budget.add(stored);
        inner.slots[slot].chase = Some(ChaseSlot {
            buf: buf.clone(),
            charged: stored,
            dropped: Vec::new(),
            dropped_as: String::new(),
        });
        inner.slots[slot].sevenz = Some(ctl.clone());
        if let Some(e) = failed {
            for (_, span) in rest {
                Self::uncharge_span(inner, &span);
            }
            // Bytes this part will never hold now: fail the frontier so
            // a blocked read errors instead of waiting for them.
            buf.abort("held bytes could not be reclaimed");
            return Err(e);
        }
        // See the RAR attach: held spans that disagree with each other
        // mean a repair already landed, and nothing has decoded yet
        // (nor been read, so ask for any rewrite, not a served one).
        let seeded_rewrite = buf.rewritten();
        // Tail prefetch for a part that joined after the worker started:
        // on a split set the end header lives in the LAST part, which is
        // usually the last to classify, so the promote that matters most
        // is this one rather than the worker's opening call. QUEUED, not
        // called: the promote walk takes every level's routing lock on
        // the way up and we are holding this one.
        let tail = *ctl.tail.lock_ok();
        if let Some((a, b)) = tail {
            // EVERY part carrying the tail, not just this one. Filtering
            // to `slot` stranded the common case: on a split container
            // the end header lives in the LAST part, and if that part
            // classified before `.7z.001` did, it joined a set that had
            // no tail range yet - and part 1's own join then skipped it.
            // The map never parsed, the trim never armed, and the whole
            // set demoted on the retention cap. Re-promoting a range is
            // harmless: the ladder ranks by first occurrence.
            for (s, ls, le) in ctl.set.map_range(a, b) {
                inner.pending_promote.push((s, vec![(ls, le)], true));
            }
        }
        if let Some(low) = seeded_rewrite {
            // Seeded from the slot's pre-attach holds, which are article
            // deliveries: two of them disagreed (N-UNP-09). Latched for
            // settle as `chase_span` latches a live one; where a repair
            // was among them a recovery set covers the slot, so the
            // PAR2-less refusal that reads this never sees it.
            Self::note_article_conflict(inner, slot, low, 1);
            self.sevenz_fallback_set(inner, &ctl, "repair rewrote chased bytes")?;
            return Ok(true);
        }
        if inner.budget.over() {
            self.sevenz_trim_set(inner, &ctl)?;
        }
        if Self::breach_stands(inner) {
            // Same shared budget as the holds cap, so the reason carries
            // the same substring: the caller keys volume-level remediation
            // off "held-bytes cap", and the bare wording this used to have
            // matched nothing, demoting the volumes and then shipping the
            // job with no payload and exit 0.
            self.sevenz_fallback_set(inner, &ctl, HELD_BYTES_CAP_CHASE)?;
        }
        Ok(true)
    }
    /// Demote a whole 7z container: every part that has registered
    /// materializes as its own `.7z.NNN` on disk, which is precisely
    /// what the disk post-pass joins and extracts. One part failing is
    /// the container failing - there is no useful half of a byte split.
    ///
    /// The member outputs the worker had already decoded go with it,
    /// except on the held-bytes-cap forfeit, where they are kept for the
    /// disk pass to resume from - see [`Self::sevenz_teardown_sinks`].
    pub(super) fn sevenz_fallback_set(
        &self,
        inner: &mut Inner,
        ctl: &Arc<SevenZCtl>,
        reason: &str,
    ) -> io::Result<()> {
        if !ctl.key.is_empty() {
            inner.sevenz_sets.remove(&ctl.key);
        }
        ctl.set.abort();
        self.sevenz_teardown_sinks(inner, ctl, reason);
        for member in ctl.set.member_slots() {
            self.fallback_slot_or_group(inner, member, reason)?;
        }
        Ok(())
    }
    /// The 7z chase worker: front-load the footer, then let the engine
    /// parse the archive map and decode block by block behind the
    /// arrival frontier, each entry streaming into a fresh child slot
    /// (the routing seam - a store RAR inside the 7z keeps streaming).
    /// The extractor is reached weakly so a cancelled job can drop; the
    /// outcome is recorded for finish() to act on, with error wording
    /// the parent's nested-reason fold understands.
    fn sevenz_worker(
        me: Weak<Extractor>,
        ctl: Arc<SevenZCtl>,
        tail: (u64, u64),
        password: Option<std::sync::Arc<str>>,
    ) {
        // The tail promote is raised by each PART as it joins the set
        // (`sevenz_join_set`), not from here. On a split container the
        // end header lives in the last part, which is typically the last
        // to classify, so a single call at open would reach only the
        // parts already registered - and would double up with theirs.
        let _ = tail;
        let result = Self::sevenz_run(&me, &ctl, password)
            .map_err(|e| sevenz_worker_reason(e, ctl.set.bytes_refused()));
        let mut st = ctl.outcome.lock_ok();
        *st = Some(result);
    }
    /// Does this archive's coder map need bytes BEHIND the read frontier,
    /// i.e. must the chase keep everything it has retained?
    ///
    /// Measured on sevenz-rust2 0.21.3 + lzma-rust2 0.16.5 through this
    /// exact call path: for LZMA2, Copy, BZip2, PPMd, Delta chains and
    /// AES256, solid and non-solid, plain / encoded / encrypted headers,
    /// payload reads ascend strictly from offset 32 to the tail header
    /// and never revisit - zero bytes of history, independent of archive
    /// size. BCJ2 is the sole exception and it is total: its four pack
    /// streams are served by four concurrent cursors, the range coder's
    /// at the block's far end read first, needing 100.0% of a 256 MiB
    /// fixture behind the frontier and scaling with size.
    ///
    /// So the test is exactly "is there a BCJ2 coder", and those archives
    /// keep the retain-everything behaviour (and stay bound by the cap).
    /// BCJ2 is an x86-executable filter and the shape census says posted
    /// payload is overwhelmingly already-compressed video, so this should
    /// almost never fire.
    pub(super) fn sevenz_needs_history(archive: &sevenz_rust2::Archive) -> bool {
        archive.blocks.iter().any(|b| {
            b.coders
                .iter()
                .any(|c| c.encoder_method_id() == sevenz_rust2::EncoderMethod::ID_BCJ2)
        })
    }
    /// The worker's engine drive: parse blocks (the initial footer reads
    /// block only until the promoted tail lands), then decode every
    /// entry in block order through the blocking view. CRC-checked per
    /// entry by the engine.
    fn sevenz_run(
        me: &Weak<Extractor>,
        ctl: &SevenZCtl,
        password: Option<std::sync::Arc<str>>,
    ) -> Result<(), sevenz_rust2::Error> {
        let total = ctl.set.total();
        let mut src = ChainedSeekReader {
            set: ctl.set.clone(),
            pos: 0,
            base: ctl.archive_base,
            total: total.saturating_sub(ctl.archive_base),
            low_water: ctl.low_water.clone(),
        };
        // Decompression-bomb gate, the extract half of the verdict the
        // nameprobe entry points already share (TODO 156 item 5):
        // ArchiveReader::new buffers the declared end header whole and
        // decodes a packed (kEncodedHeader) one with the DECLARED sizes
        // as its only bounds, so the declaration is read through the
        // same blocking set view and judged first. These reads block
        // exactly where the parse itself would block (the promoted
        // tail), so no new wait is introduced, and on any malformed
        // shape the gate stands aside for the library's own cheap
        // error. A refusal errors the worker out, which demotes the
        // set: the parts materialize for the disk post-pass, whose
        // entry points hold the same shared gate and refuse with a
        // diagnosable reason instead of an allocation. The declared
        // variant also judges the CONTENT blocks' dictionary and PPMd
        // declarations - this call path is about to decode them, and
        // the library itself puts no bound on what they may allocate.
        if let Some(reason) = crate::nameprobe::sevenz_disk_declared_bomb(&mut src) {
            return Err(sevenz_rust2::Error::Other(reason.into()));
        }
        io::Seek::seek(&mut src, io::SeekFrom::Start(0))?;
        // `proven` is the password a header-encrypted container's end
        // header DECRYPTED under (None for a plain header): the one fact
        // that lets the direct map below take an AES + Copy chain.
        let (mut reader, proven) = Self::sevenz_open(me, ctl, src, password)?;
        // The gate's content half again, over the PARSED header and
        // before any payload byte is read: on a header-encrypted
        // container the call above only sees ciphertext and stands
        // aside, so the decrypted declarations (which the in-stream probe
        // can now unlock with a harvested candidate) are judged here, by
        // the same rule (TODO 358 sweep, lane 3 item 1).
        if let Some(reason) = crate::nameprobe::sevenz_archive_content_bomb(
            reader.archive(),
            total.saturating_sub(ctl.archive_base),
        ) {
            return Err(sevenz_rust2::Error::Other(reason.into()));
        }
        // A container with no file entry at all (0-entry, or
        // directories only) would otherwise walk to Ok with nothing
        // written, and `sevenz_finish` then drops the container as spent:
        // "unpacked successfully" having produced nothing. The disk arm
        // (`nzbfast-unpack/src/rarfix/sevenz.rs`) and the tar chase
        // refuse this exact shape, so the chase refuses it too, and the
        // demotion lands the container for the disk arm's own verdict.
        if reader.archive().files.iter().all(|f| f.is_directory) {
            return Err(sevenz_rust2::Error::Other(
                "the 7z archive contains no files".into(),
            ));
        }
        // The library defaults to one LZMA2 worker per core, and since
        // the vendored lzma-rust2 spawn fix (98082767aa) it really runs
        // them: each holds a dictionary and a decoded block, so on a big
        // box this chase alone could take several GB. The disk opener
        // has bounded it since that fix; this path never did (sweep
        // 9 Nov 2026). Same bound - see `sevenz_decode_threads`.
        reader.set_thread_count(sevenz_decode_threads());
        // TODO 37 step 4: the direct map, at the seam between the parse
        // and the first payload read - the coder chains are known and not
        // one payload byte has been decoded. If every folder is Copy, the
        // whole container is handed to the stored-member routing path and
        // this worker is finished; see `extract::sevenz_map` for the
        // argument and for every shape that declines. A decline (either
        // half) simply keeps decoding, below.
        //
        // AHEAD of `arm_trim`, and that ORDER is load-bearing. Arming the
        // trim first opens a window - the routing thread can read
        // `trim_ok` and spill a part's consumed prefix into that part's
        // own `.7z.NNN` file - between the arm and the promote taking the
        // routing lock. A container promoted after such a spill has bytes
        // the re-feed will not find (they left the frontier) and a
        // truncated archive on disk that nothing deletes: `sevenz_finish`
        // calls `drop_slot_file` only for members still in `SevenZ` mode,
        // and a promoted set has none. Deciding the map first means
        // `trim_ok` is never true for a container that goes this way, so
        // the window does not exist rather than being narrow.
        if let Some(members) =
            sevenz_map::plan(reader.archive(), ctl.archive_base, total, proven.as_deref())
            && let Some(ex) = me.upgrade()
            && ex
                .direct_promote(ctl, members, ChaseFormat::SevenZ)
                .map_err(|e| sevenz_rust2::Error::Other(e.to_string().into()))?
        {
            return Ok(());
        }
        // Drop-behind is decided HERE and only here, between the parse
        // and the first payload read: the coder chains come from the end
        // header, so they are all known before a single payload byte is
        // touched.
        ctl.arm_trim(Self::sevenz_needs_history(reader.archive()));
        reader.for_each_entries(|entry, rd| {
            if entry.is_directory {
                return Ok(true);
            }
            let Some(ex) = me.upgrade() else {
                return Err(io::Error::other("extractor dropped").into());
            };
            // Same single-lock-hold discipline as chase_open_sink: the
            // liveness check and the sink-slot registration must be
            // atomic against a demotion draining sink_slots, or the
            // fresh slot leaks a partial grandchild output.
            let (child, cslot) = {
                let mut g = ex.inner.lock_ok();
                let inner = &mut *g;
                // Every part of the container has to still be chased: a
                // demotion takes them all together, so any one of them
                // having left SevenZ mode means this output is stale.
                let members = ctl.set.member_slots();
                if members.is_empty()
                    || !members
                        .iter()
                        .all(|&m| matches!(inner.slots[m].mode, SlotMode::SevenZ))
                {
                    return Err(io::Error::other("7z chase demoted").into());
                }
                let child = ex.ensure_child(inner);
                let cslot = child.alloc_slot();
                ctl.sink_slots.lock_ok().push(cslot);
                (child, cslot)
            };
            let mut sink = ChaseSink {
                child,
                slot: cslot,
                name: entry.name.clone(),
                size: entry.size,
                pos: 0,
            };
            if entry.size == 0 {
                // Read the empty stream FIRST: the verifying reader checks
                // a zero-length entry's CRC on its first read, and a
                // 0-byte entry declaring a non-zero CRC is damage the
                // disk arm catches (its io::copy reads) - skipping the
                // read let the chase pass it (N-UNP-30, 19 Nov 2026 Neon
                // sweep, the sevenz.rs half).
                io::copy(rd, &mut io::sink())?;
                // An explicit empty write is what creates the output
                // file - io::copy of an empty reader never calls the
                // sink, and the disk path does land empty members.
                use std::io::Write as _;
                // `write`, not `write_all`: write_all skips an empty
                // buffer without ever calling the sink.
                let n = sink.write(&[])?;
                debug_assert_eq!(n, 0);
                return Ok(true);
            }
            io::copy(rd, &mut sink)?;
            // The library hands back Ok on a packed stream that ends
            // early - CRC is only checked once the declared size is
            // reached - so a short copy here is the one thing that
            // would publish a truncated file as though it were whole.
            if sink.pos != entry.size {
                return Err(io::Error::other(format!(
                    "{} is shorter than its declared size",
                    entry.name
                ))
                .into());
            }
            Ok(true)
        })
    }
    /// A fresh blocking view of the container, for a parse that is NOT
    /// the engine's read cursor: its watermark is private, so nothing it
    /// reads can move the drop-behind trim the worker's own reader
    /// publishes.
    fn sevenz_side_reader(ctl: &SevenZCtl) -> ChainedSeekReader {
        let total = ctl.set.total();
        ChainedSeekReader {
            set: ctl.set.clone(),
            pos: 0,
            base: ctl.archive_base,
            total: total.saturating_sub(ctl.archive_base),
            low_water: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Open the container's end header, waiting for a candidate password
    /// when it is encrypted and none in hand opens it (TODO 358 item 9).
    ///
    /// Returns the reader and the password the header was PROVEN under:
    /// `Some` exactly when the end header is AES-encrypted and decrypted
    /// to bytes that passed its CRC with that password - which is what
    /// lets `sevenz_map::plan` place an AES + Copy chain directly. A plain
    /// header proves nothing (`-p` without `-mhe` opens under ANY
    /// password), so it returns None and the map keeps refusing AES.
    ///
    /// The probe is the same hook the RAR mappers park on
    /// (`Inner::pw_probe`), and the same gates apply: root level only,
    /// never over protected sources. On a miss the worker's error is the
    /// one it would have returned without the wait, so the demote reason
    /// and the finish ladder's password remediation are unchanged.
    fn sevenz_open(
        me: &Weak<Extractor>,
        ctl: &SevenZCtl,
        src: ChainedSeekReader,
        password: Option<std::sync::Arc<str>>,
    ) -> Result<
        (
            sevenz_rust2::ArchiveReader<ChainedSeekReader>,
            Option<String>,
        ),
        sevenz_rust2::Error,
    > {
        let open = |src: ChainedSeekReader, pw: Option<&str>| {
            let pw = pw.map_or_else(sevenz_rust2::Password::empty, sevenz_rust2::Password::from);
            sevenz_rust2::ArchiveReader::new(src, pw)
        };
        let hdr = |ctl: &SevenZCtl| {
            crate::nameprobe::sevenz_encrypted_header(&mut Self::sevenz_side_reader(ctl))
        };
        let err = match open(src, password.as_deref()) {
            Ok(r) => {
                // Opened. Proven only if the header needed the password at
                // all: a header-encrypted container cannot open under a
                // wrong one (bar a 2^-32 CRC collision), a plain one opens
                // under anything.
                let proven = match &password {
                    Some(p) if hdr(ctl).is_some() => Some(p.to_string()),
                    _ => None,
                };
                return Ok((r, proven));
            }
            Err(e) => e,
        };
        // Only a header that REFUSED for want of the right password is
        // worth a candidate. A wrong preset password does not always come
        // back as `MaybeBadPassword` (garbage can fail the decoder or the
        // CRC first), so with a password in hand the encrypted-header
        // scan decides; without one, `PasswordRequired` is the only
        // error an AES-encrypted header gives an empty password.
        //
        // But a read the byte space itself refused - the set sealed over a
        // hole, or aborted - is no verdict on any key, though the library
        // calls it `MaybeBadPassword` under a password: it is damage, and
        // waiting for a candidate over it would only stall (TODO 358
        // sweep, lane 3 item 4; see [`SevenZBytesUnavailable`]).
        if sevenz_bytes_unavailable(&err) || ctl.set.bytes_refused() {
            return Err(err);
        }
        let refused = match &err {
            sevenz_rust2::Error::PasswordRequired => true,
            _ => password.is_some() && hdr(ctl).is_some(),
        };
        if !refused {
            return Err(err);
        }
        match Self::sevenz_await_password(me, ctl) {
            Some(pw) => {
                let r = open(Self::sevenz_side_reader(ctl), Some(&pw))?;
                // A side reader served the parse; hand the engine one that
                // publishes the drop-behind watermark again.
                let r = sevenz_rust2::ArchiveReader::from_archive(
                    r.archive().clone(),
                    ChainedSeekReader {
                        low_water: ctl.low_water.clone(),
                        ..Self::sevenz_side_reader(ctl)
                    },
                    sevenz_rust2::Password::from(pw.as_str()),
                );
                Ok((r, Some(pw)))
            }
            // The header refused the password in hand, so say so in the
            // words the finish ladder keys its password remediation on,
            // whichever way the garbage happened to fail (a CRC miss or a
            // decoder error under a wrong key is still a wrong key).
            None => Err(match err {
                e @ (sevenz_rust2::Error::PasswordRequired
                | sevenz_rust2::Error::MaybeBadPassword(_)) => e,
                e => sevenz_rust2::Error::MaybeBadPassword(io::Error::other(e.to_string())),
            }),
        }
    }

    /// The 7z half of the in-stream candidate probe (TODO 358 item 9): a
    /// header-encrypted container's worker, refused by its end header,
    /// asks the job's candidate hook for the password instead of
    /// demoting, and re-asks on the RAR probe's cadence until a candidate
    /// verifies or the download finishes.
    ///
    /// WHEN IT CAN FIRE. A 7z end header is the LAST thing in the
    /// container, so on a split set it lives in the last part - and its
    /// packed (encrypted) stream sits just before it. The attach already
    /// front-loads the end-header window's articles; this raises a second
    /// urgent promote for the packed stream, which can lie an article
    /// earlier, then blocks until those bytes are present. So the first
    /// probe runs as soon as the TAIL of the set has arrived - typically
    /// in the first moments of the download, not at its end - and
    /// candidates from sidecars, the job name, the operator's passwords
    /// file or a password typed mid-download are all in reach then.
    ///
    /// Verification is the container's own: a candidate is VERIFIED only
    /// if it decrypts the end header to bytes that pass the header's
    /// CRC, through a side reader over bytes already retained (the trim
    /// cannot arm before the header parses), so a probe never waits on
    /// the wire once the warm-up read returned.
    ///
    /// While it waits the container's parts keep collecting into their
    /// frontiers under the shared held-bytes budget, exactly as a parked
    /// RAR set does; a breach demotes the set as it always would, to the
    /// disk pass's own password ladder. On a hit the password is applied
    /// extractor-wide through [`Extractor::apply_probed_password`], which
    /// also re-keys any parked RAR set it verifies.
    ///
    /// None when no probe is possible (a nested level, no hook,
    /// protected sources, a header the scan cannot place), when the set
    /// demoted or aborted while waiting, or when the finish signal's last
    /// probe also missed.
    fn sevenz_await_password(me: &Weak<Extractor>, ctl: &SevenZCtl) -> Option<String> {
        let hook = {
            let ex = me.upgrade()?;
            let inner = ex.inner.lock_ok();
            if ex.depth != 0 || inner.protect_sources {
                return None;
            }
            inner.pw_probe.clone()?
        };
        let hc = crate::nameprobe::sevenz_encrypted_header(&mut Self::sevenz_side_reader(ctl))?;
        // Front-load the packed header stream, then wait for it: every
        // probe after this reads only retained bytes.
        let pack_from = ctl.archive_base.checked_add(hc.pack_off)?;
        let pack_to = pack_from.checked_add(hc.pack_len)?;
        if let Some(ex) = me.upgrade() {
            for (slot, ls, le) in ctl.set.map_range(pack_from, pack_to) {
                ex.promote_slot_spans(slot, &[(ls, le)], true);
            }
        }
        {
            let mut r = Self::sevenz_side_reader(ctl);
            io::Seek::seek(&mut r, io::SeekFrom::Start(hc.pack_off)).ok()?;
            io::copy(&mut io::Read::take(&mut r, hc.pack_len), &mut io::sink()).ok()?;
        }
        let check = SevenZHeaderCheck::new(ctl, &hc.aes_props);
        loop {
            let finishing = *ctl.pw_finish.0.lock_ok();
            // Still a live chase? A demotion or an abort while we waited
            // means nobody will read these bytes through this worker.
            {
                let ex = me.upgrade()?;
                let inner = ex.inner.lock_ok();
                let parts = ctl.set.member_slots();
                if parts.is_empty()
                    || !parts
                        .iter()
                        .all(|&m| matches!(inner.slots[m].mode, SlotMode::SevenZ))
                {
                    return None;
                }
            }
            // The hook surrenders only a candidate it saw verify; the
            // container re-checks it here, because a wrong password past
            // this point would key the direct map.
            if let Some(pw) = hook(&check)
                && crate::rar::CandidateCheck::verify(&check, &pw)
                    == crate::rar::PwVerdict::Verified
            {
                let ex = me.upgrade()?;
                if ex.apply_probed_password(&pw).is_err() || ex.flush_pending_fwd().is_err() {
                    return None;
                }
                tracing::info!(
                    target: "password",
                    "🔑 candidate password unlocked a header-encrypted 7z in-stream"
                );
                return Some(pw);
            }
            if finishing {
                return None;
            }
            let (flag, cv) = &ctl.pw_finish;
            let g = flag.lock_ok();
            if !*g {
                let _ = cv.wait_timeout(g, PW_REPROBE_EVERY);
            }
        }
    }

    /// Drop-behind trim (TODO 37 step 2): release the bytes of a chased
    /// 7z slot that the decode engine has already read past, writing
    /// them into the slot's own archive file on the way out.
    ///
    /// Spilling into THAT file, rather than a temp one, is what keeps the
    /// demote path free. A demotion materializes the archive at exactly
    /// these offsets, so the spill is not a cost paid against demotion -
    /// it IS demotion, done incrementally and early. If the chase later
    /// fails, `fallback_slot` writes only what is still in RAM and finds
    /// the rest already on disk; if it succeeds, `sevenz_finish` deletes
    /// the partial file, because the payload came out the other way.
    ///
    /// Declines, leaving the caller to demote, when: the gate is off; the
    /// archive needs history behind its frontier (BCJ2); the map has not
    /// parsed yet, so the watermark means nothing; or the release would
    /// be too small to be worth a `Vec::drain` of what is still live -
    /// which is also the honest answer when arrivals have run so far
    /// ahead of decode that the live window alone fills the cap.
    pub(super) fn sevenz_trim_set(
        &self,
        inner: &mut Inner,
        ctl: &Arc<SevenZCtl>,
    ) -> io::Result<()> {
        // Acquire pairs with arm_trim's Release: seeing trim_ok true must
        // also see the watermark reset that preceded it.
        if !inner.sevenz_trim_on || !ctl.trim_ok.load(Ordering::Acquire) {
            return Ok(());
        }
        // Every part, not just the one whose span breached the budget:
        // on a split set the arrivals are typically running on a LATER
        // part than the one the engine is reading, so the bytes worth
        // releasing belong to a different slot entirely.
        for slot in ctl.set.member_slots() {
            self.sevenz_trim_part(inner, ctl, slot)?;
        }
        Ok(())
    }
    fn sevenz_trim_part(
        &self,
        inner: &mut Inner,
        ctl: &Arc<SevenZCtl>,
        slot: usize,
    ) -> io::Result<()> {
        // The watermark is a CONTAINER offset; this slot is one part of
        // that container, so translate before trimming its buffer. A
        // part the engine has read straight past releases whole.
        let Some((idx, part_size)) = ctl.set.part_of(slot) else {
            return Ok(());
        };
        let Some(buf) = inner.slots[slot].chase.as_ref().map(|ch| ch.buf.clone()) else {
            return Ok(());
        };
        let base = (idx as u64 - 1) * part_size;
        let watermark = ctl.low_water.load(Ordering::Relaxed).saturating_sub(base);
        // Half the cap: bounds the drain's memmove to a constant amount
        // of work per arriving byte, since two trims cannot be closer
        // together than that many bytes of arrival. A part the engine is
        // wholly past is released regardless of size - it is finished
        // with, and holding it buys nothing.
        let min_release = if watermark >= buf.total() {
            1
        } else {
            (inner.budget.cap() / 2) as u64
        };
        // Planned here, written off-lock by `flush_pending_spills`
        // (TODO 37 item 1); the budget is credited at plan time.
        self.queue_trim_spill(inner, slot, &buf, watermark, min_release, false)?;
        Ok(())
    }
    /// Tear down a 7z/zip container's sink outputs for a demotion
    /// carrying `reason` - the resume-aware twin of
    /// [`Self::chase_teardown`], and the only caller of
    /// [`Self::sevenz_abandon_sinks`] that ever declines to call it.
    ///
    /// A container forfeiting on the held-bytes cap KEEPS the members
    /// its worker had already decoded, truncated to the writer's
    /// contiguous prefix, so the disk pass appends instead of extracting
    /// each one from byte zero (TODO 213 item 2 - the RAR half shipped
    /// on 22 Aug 2026 and this arm was explicitly left for later).
    /// Every other reason abandons exactly as before; the test itself is
    /// [`Self::chase_resume_ok`], shared with the RAR path so the two
    /// container families cannot drift apart on what a trustworthy
    /// prefix is.
    ///
    /// One set, one teardown, whatever the container spans: a split
    /// `.7z.001` set registers every part against ONE ctl, and the sink
    /// slots hang off that ctl rather than off any part.
    pub(super) fn sevenz_teardown_sinks(&self, inner: &mut Inner, ctl: &SevenZCtl, reason: &str) {
        if !self.chase_resume_ok(reason) {
            self.sevenz_abandon_sinks(inner, ctl);
            return;
        }
        let Some(c) = inner.child.clone() else {
            return;
        };
        for cs in ctl.sink_slots.lock_ok().drain(..) {
            // `retain_slot_output` abandons the slot itself on the
            // shapes it declines, so a None here wants nothing more.
            if let Some(kept) = c.retain_slot_output(cs) {
                inner.resume_pending.push(kept);
            }
        }
    }

    /// Abandon every partial output slot a 7z chase's sink opened, so
    /// no half-decoded file survives a demotion.
    pub(super) fn sevenz_abandon_sinks(&self, inner: &mut Inner, ctl: &SevenZCtl) {
        if let Some(c) = inner.child.clone() {
            for cs in ctl.sink_slots.lock_ok().drain(..) {
                c.abandon_slot(cs);
            }
        }
    }
    /// Join every 7z chase worker before settling (mirrors
    /// [`Self::chase_finish`]): the download is over, so an incomplete
    /// buffer can never complete - abort it and the blocked worker
    /// unblocks with an error. A failed or panicked worker demotes its
    /// slot to a materialized level-N .7z (the disk post-pass input); a
    /// successful one releases the retained bytes - its outputs already
    /// live in the child chain.
    /// One CONTAINER is joined once, however many slots it spans: every
    /// part of a split set shares the ctl, so the worker is taken and
    /// joined by whichever member reaches it first and the rest settle
    /// off the same outcome.
    pub(super) fn sevenz_finish(&self) -> io::Result<()> {
        let pending: Vec<Arc<SevenZCtl>> = {
            let inner = self.inner.lock_ok();
            let mut seen: Vec<Arc<SevenZCtl>> = Vec::new();
            for s in &inner.slots {
                if let Some(c) = s.sevenz.clone()
                    && !seen.iter().any(|o| Arc::ptr_eq(o, &c))
                {
                    seen.push(c);
                }
            }
            seen
        };
        for ctl in pending {
            // Missing a part, or a part that never filled, is the same
            // thing to a byte split: the container cannot be read.
            if !ctl.set.is_complete() {
                ctl.set.abort();
            }
            // Settle has run: nothing rewrites these bytes any more, and
            // a gate cell parked at an unrepairable block never advances
            // - release so the join is bounded (see chase_finish).
            ctl.set.release_gates();
            // ...but releasing the gate is exactly what lets a
            // footer-seeking 7z/zip worker fall through to the unbounded
            // hole-wait, and `is_complete()` above is not a reliable
            // guard against it (a demoted-then-late-tail set reads
            // complete while its worker still parks on a byte the abort
            // above skipped). Seal every part: a hole read now errors and
            // the worker demotes, while a truly complete set still serves
            // its worker to a clean finish (TODO 255).
            ctl.set.seal_parts();
            // A worker waiting on a candidate password for an encrypted
            // header (TODO 358 item 9) stops waiting: one last probe,
            // then it either opens the container or reports the
            // password verdict it was holding.
            {
                let (flag, cv) = &ctl.pw_finish;
                *flag.lock_ok() = true;
                cv.notify_all();
            }
            let handle = ctl.worker.lock_ok().take();
            if let Some(h) = handle {
                // A worker panic surfaces as a join error and leaves no
                // outcome - handled below as a demotion.
                let _ = h.join();
            }
            let outcome = ctl.outcome.lock_ok().clone();
            let mut g = self.inner.lock_ok();
            let inner = &mut *g;
            if !ctl.key.is_empty() {
                inner.sevenz_sets.remove(&ctl.key);
            }
            let members = ctl.set.member_slots();
            for &m in &members {
                inner.slots[m].sevenz = None;
            }
            let live: Vec<usize> = members
                .iter()
                .copied()
                .filter(|&m| matches!(inner.slots[m].mode, SlotMode::SevenZ))
                .collect();
            if live.is_empty() {
                continue; // demoted earlier (budget breach / abandon)
            }
            match outcome {
                Some(Ok(())) => {
                    // The container decoded: this is where one-pass is
                    // earned (see the attach site's note).
                    self.shape.note(self.depth, SH_ONE_PASS);
                    for m in live {
                        if let Some(ch) = inner.slots[m].chase.take() {
                            inner.budget.sub(ch.charged);
                        }
                        // A trim may have spilled a prefix into the part's
                        // file on the way past. The payload came out the
                        // other way, so that file is a truncated archive
                        // nobody wants - shipping it beside the payload
                        // would look like a second, broken download.
                        Self::drop_slot_file(inner, m);
                    }
                }
                other => {
                    let noun = inner.slots[live[0]].container_fmt.noun();
                    let why = match other {
                        Some(Err(e)) => e,
                        // No outcome and no worker means the container
                        // never opened: a pending split set whose
                        // `.7z.001` never classified, so nothing ever
                        // learned how big it was or where its map lived.
                        None if !ctl.set.resolved() => {
                            format!("{noun} split set never found its first part")
                        }
                        _ => format!("{noun} worker panicked"),
                    };
                    self.sevenz_abandon_sinks(inner, &ctl);
                    for m in live {
                        self.fallback_slot_or_group(inner, m, &why)?;
                    }
                }
            }
        }
        Ok(())
    }
}

/// `<base>.7z.<NNN>` - a 7-Zip container split across parts. Returns the
/// shared base and the 1-based part index.
///
/// 7z multipart is a RAW BYTE SPLIT: the parts concatenate back into the
/// container with nothing added, which is what makes chasing a set the
/// same problem as chasing one file with a seam in it. (The disk
/// post-pass groups the same way, in `split_7z_part` - two copies
/// because that one lives in the daemon crate, and the rule is four
/// lines of string matching.)
pub(super) fn sevenz_part_name(name: &str) -> Option<(String, u32)> {
    let (head, tail) = name.rsplit_once('.')?;
    // 7-Zip names volumes `%s.%03d`, so a genuine part is three digits
    // (four once a set passes 999). Accepting one and two digits let
    // `foo.7z.1` parse as part 1 of the same base as `foo.7z.001`, i.e.
    // two files each claiming to be the container's first part.
    if tail.len() < 3 || tail.len() > 4 || !tail.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if !head.to_lowercase().ends_with(".7z") {
        return None;
    }
    let idx: u32 = tail.parse().ok()?;
    (idx >= 1).then(|| (head.to_lowercase(), idx))
}

/// Most parts a split container may claim. 7-Zip names volumes `%s.%03d`
/// and the live-index census topped out at 255 parts; the bound exists so
/// a corrupt or hostile part-1 start header cannot declare a container so
/// large that every `.7z.NNN` in the job is held in RAM waiting for parts
/// that do not exist.
pub(super) const SEVENZ_MAX_PARTS: u32 = 9999;

/// One part of a chased 7z container: its own frontier buffer, its own
/// slot, its declared size.
pub(super) struct SetPart {
    pub(super) buf: Arc<FrontierBuffer>,
    pub(super) slot: usize,
    pub(super) size: u64,
}

/// The byte space a 7z chase decodes over: one part for a plain `.7z`,
/// N for a `.7z.001` split set. Parts register as their slots classify,
/// in any order; [`ChainedSeekReader`] joins them and blocks on one that
/// has not arrived yet, exactly as the single-part reader blocks on
/// bytes that have not arrived yet.
///
/// Kept deliberately as a map of per-slot buffers rather than one global
/// buffer, because two seams need per-part byte records: a demotion
/// writes `take_spans()` back into that part's OWN file at that buffer's
/// own offsets, and verify/repair read-back serves `peek` in per-slot
/// offsets.
pub(super) struct SevenZSet {
    pub(super) state: Mutex<SevenZSetState>,
    pub(super) arrived: Condvar,
    /// Set the first time the byte space REFUSED a read (a sealed hole,
    /// an abort, a read behind the trim), and never cleared. The tag
    /// [`SevenZBytesUnavailable`] alone cannot carry that fact to the
    /// worker's verdict: lzma-rust2's `RangeReader::read_u8` swallows
    /// its source's error and returns 1 (`range_dec.rs`, a deliberate
    /// hot-path trade), so a hole met by the range decoder comes back as
    /// garbage, a short encoded header and an UNTAGGED
    /// `MaybeBadPassword(UnexpectedEof)`. Whether the decoder met the
    /// hole there or on a buffered read is timing, which is how the
    /// tag-only check passed on the dev Mac and failed `windows-unit`
    /// (9 Nov 2026, `a_missing_encrypted_header_article_is_not_a_password_verdict`).
    pub(super) bytes_refused: std::sync::atomic::AtomicBool,
}

#[derive(Default)]
pub(super) struct SevenZSetState {
    /// 1-based part index -> part.
    pub(super) parts: BTreeMap<u32, SetPart>,
    /// The split size: part 1's own size. `7z -v` writes every part at
    /// exactly this size except the last, so it is the whole mapping
    /// from a container offset to a part. A part that arrives claiming a
    /// different size is not a `7z -v` split, and the set forfeits
    /// rather than guess (the disk post-pass joins it instead).
    pub(super) part_size: u64,
    /// Size of the whole container. For a split set this comes from part
    /// 1's start header and nothing else: the end header is the last
    /// thing in a 7z container, so `32 + offset + size` IS the end.
    pub(super) total: u64,
    pub(super) aborted: bool,
}

impl SevenZSet {
    pub(super) fn new(part_size: u64, total: u64) -> SevenZSet {
        SevenZSet {
            state: Mutex::new(SevenZSetState {
                part_size,
                total,
                ..Default::default()
            }),
            arrived: Condvar::new(),
            bytes_refused: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// A set opened by a continuation part, before part 1 has been seen.
    /// Nothing about the container's shape is known yet - only part 1
    /// carries the start header - so parts are taken on trust and
    /// checked when [`Self::resolve`] arrives. Nothing reads from an
    /// unresolved set: the worker is spawned by part 1.
    pub(super) fn new_pending() -> SevenZSet {
        SevenZSet {
            state: Mutex::new(SevenZSetState::default()),
            arrived: Condvar::new(),
            bytes_refused: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Has the byte space refused any read of this set? See the field.
    pub(super) fn bytes_refused(&self) -> bool {
        self.bytes_refused.load(Ordering::Acquire)
    }

    pub(super) fn resolved(&self) -> bool {
        self.state.lock_ok().part_size > 0
    }

    /// Part 1 has landed: fix the split size and the container size, then
    /// re-check every part taken on trust before now. False if any of
    /// them does not fit, which forfeits the set.
    pub(super) fn resolve(&self, part_size: u64, total: u64) -> bool {
        let mut st = self.state.lock_ok();
        // Already resolved means a SECOND file is claiming to be part 1
        // - a duplicated NZB entry, or two spellings that lower-case to
        // one base. Refuse rather than re-shape a container the worker
        // is already decoding through: overwriting `part_size`/`total`
        // under a live reader re-maps every container offset mid-flight.
        if st.part_size > 0 {
            return false;
        }
        // Validate against LOCALS and commit only on success, so a set
        // that does not line up is never left half-resolved.
        let n = Self::count_of(total, part_size);
        let ok = st.parts.iter().all(|(&i, p)| {
            let expected = if i >= n {
                total - (n as u64 - 1) * part_size
            } else {
                part_size
            };
            i <= n && p.size == expected
        });
        if !ok {
            return false;
        }
        st.part_size = part_size;
        st.total = total;
        drop(st);
        self.arrived.notify_all();
        true
    }

    /// How many parts a container of `total` bytes splits into.
    pub(super) fn count_of(total: u64, part_size: u64) -> u32 {
        if part_size == 0 {
            return 1;
        }
        total.div_ceil(part_size).max(1).min(u32::MAX as u64) as u32
    }

    /// The size part `idx` must declare if this really is a `7z -v`
    /// split: the split size, or the remainder for the last part.
    pub(super) fn expected_size(&self, idx: u32) -> u64 {
        let st = self.state.lock_ok();
        let n = Self::count_of(st.total, st.part_size);
        if idx >= n {
            st.total - (n as u64 - 1) * st.part_size
        } else {
            st.part_size
        }
    }

    /// Register a part. False if it does not fit the split (wrong size,
    /// index past the end, duplicate) - the caller forfeits the set.
    pub(super) fn register(&self, idx: u32, part: SetPart) -> bool {
        let resolved = self.resolved();
        let expected = self.expected_size(idx);
        let mut st = self.state.lock_ok();
        let n = Self::count_of(st.total, st.part_size);
        if st.parts.contains_key(&idx) {
            return false;
        }
        // An unresolved set has no shape to check against yet; `resolve`
        // re-checks everything taken on trust here.
        if resolved && (idx > n || part.size != expected) {
            return false;
        }
        st.parts.insert(idx, part);
        drop(st);
        self.arrived.notify_all();
        true
    }

    /// §94 B: stop withholding bytes from the decode on every part - the
    /// finish-time release, see `FrontierBuffer::release_gate`.
    pub(super) fn release_gates(&self) {
        let bufs: Vec<Arc<FrontierBuffer>> = self
            .state
            .lock_ok()
            .parts
            .values()
            .map(|p| p.buf.clone())
            .collect();
        for b in bufs {
            b.release_gate();
        }
    }

    /// Finish seal for every part (see [`FrontierBuffer::seal`]): no more
    /// bytes will be routed, so a worker blocked on a hole errors instead
    /// of parking forever. Paired with `release_gates` in
    /// [`Extractor::sevenz_finish`]: releasing the §94 B gate is what
    /// drops a footer-seeking reader onto the unbounded hole-wait, and
    /// this is what bounds it (TODO 255). A complete set's reads all hit
    /// present bytes, so its worker still finishes clean and keeps
    /// one-pass; only a genuinely missing byte becomes the error.
    pub(super) fn seal_parts(&self) {
        let bufs: Vec<Arc<FrontierBuffer>> = self
            .state
            .lock_ok()
            .parts
            .values()
            .map(|p| p.buf.clone())
            .collect();
        for b in bufs {
            b.seal();
        }
    }

    pub(super) fn abort(&self) {
        let mut st = self.state.lock_ok();
        st.aborted = true;
        let bufs: Vec<Arc<FrontierBuffer>> = st.parts.values().map(|p| p.buf.clone()).collect();
        drop(st);
        for b in bufs {
            b.abort("7z set abandoned");
        }
        self.arrived.notify_all();
    }

    pub(super) fn total(&self) -> u64 {
        self.state.lock_ok().total
    }

    /// Block until the set's geometry is known (the zip worker's first
    /// step: a zip split resolves only once every declared part has
    /// registered its decoded size, unlike a 7z split where part 1's
    /// start header sizes the whole container up front). Returns the
    /// container total; errors when the set aborts unresolved.
    pub(super) fn wait_resolved_total(&self) -> io::Result<u64> {
        let mut st = self.state.lock_ok();
        loop {
            if st.aborted {
                return Err(io::Error::other("chase set aborted before it resolved"));
            }
            if st.part_size > 0 {
                return Ok(st.total);
            }
            st = self.arrived.wait(st).unwrap();
        }
    }

    /// Geometry of a DECLARED zip split, once every part is in:
    /// `(part 1's size, container total)`. None while parts are still
    /// missing, or when the registered indices are not exactly `1..=n`
    /// (a rogue index can register on trust before resolution - such a
    /// set never resolves and finish demotes it).
    pub(super) fn zip_geometry(&self, n: u32) -> Option<(u64, u64)> {
        let st = self.state.lock_ok();
        if st.parts.len() as u32 != n
            || st.parts.keys().next() != Some(&1)
            || st.parts.keys().next_back() != Some(&n)
        {
            return None;
        }
        let part_size = st.parts.get(&1).map(|p| p.size)?;
        // Saturating: the sizes are slot sizes, and a slot is sized from
        // the NZB's declared byte counts - untrusted arithmetic, which a
        // debug build turns into a panic on overflow.
        Some((
            part_size,
            st.parts
                .values()
                .fold(0u64, |a, p| a.saturating_add(p.size)),
        ))
    }

    /// Which part is this slot, and what is the split size? Used to turn
    /// the engine's CONTAINER-space watermark into the part-space one a
    /// drop-behind trim needs.
    pub(super) fn part_of(&self, slot: usize) -> Option<(u32, u64)> {
        let st = self.state.lock_ok();
        st.parts
            .iter()
            .find(|(_, p)| p.slot == slot)
            .map(|(&i, _)| (i, st.part_size))
    }

    /// Every registered part's slot, for demoting a set as a whole.
    pub(super) fn member_slots(&self) -> Vec<usize> {
        self.state
            .lock_ok()
            .parts
            .values()
            .map(|p| p.slot)
            .collect()
    }

    /// Have all the parts arrived AND filled? An incomplete set can
    /// never decode, so finish aborts it.
    pub(super) fn is_complete(&self) -> bool {
        let st = self.state.lock_ok();
        // Unresolved: part 1 never arrived, so the container's shape is
        // unknown and it cannot be complete by definition. Without this
        // `count_of(0, 0)` answers 1 and a lone `.7z.002` reads as a
        // whole container.
        if st.part_size == 0 {
            return false;
        }
        let n = Self::count_of(st.total, st.part_size);
        st.parts.len() as u32 == n && st.parts.values().all(|p| p.buf.is_complete())
    }

    /// The parts covering container range `[from, to)`, as
    /// `(slot, local_start, local_end)` - the tail prefetch asks in
    /// container offsets and the promote ladder answers in slot ones.
    pub(super) fn map_range(&self, from: u64, to: u64) -> Vec<(usize, u64, u64)> {
        let st = self.state.lock_ok();
        if st.part_size == 0 || from >= to {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (&i, p) in &st.parts {
            let base = (i as u64 - 1) * st.part_size;
            let a = from.max(base);
            let b = to.min(base + p.size);
            if a < b {
                out.push((p.slot, a - base, b - base));
            }
        }
        out
    }

    /// Blocking container-view read. Never crosses a part boundary in
    /// one call (the caller loops), and blocks on a part that has not
    /// registered yet as readily as on bytes that have not arrived.
    pub(super) fn read_blocking(&self, at: u64, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let (part, room, local) = {
            let mut st = self.state.lock_ok();
            loop {
                if st.aborted {
                    return Err(io::Error::other("7z set aborted"));
                }
                // Unresolved: the container's size is not known yet, so
                // "past the end" cannot be answered. Wait rather than
                // report EOF at offset 0.
                if st.part_size == 0 {
                    st = self.arrived.wait(st).unwrap();
                    continue;
                }
                if at >= st.total {
                    return Ok(0);
                }
                // Mapped INSIDE the loop, against the geometry that is
                // live now: computing it before the wait meant a read
                // issued against an unresolved set kept the placeholder
                // mapping after the set resolved underneath it.
                let idx = (at / st.part_size).checked_add(1);
                let Some(idx) = idx.and_then(|i| u32::try_from(i).ok()) else {
                    return Err(io::Error::other("7z container offset has no part"));
                };
                let local = at % st.part_size;
                let room = (st.total - at).min(st.part_size - local);
                if let Some(p) = st.parts.get(&idx) {
                    break (p.buf.clone(), room, local);
                }
                st = self.arrived.wait(st).unwrap();
            }
        };
        let take = crate::disk::chunk_len(room, buf.len());
        part.read_covered_blocking(local, &mut buf[..take])
    }
}

impl SevenZCtl {
    /// Arm (or refuse) drop-behind now that the archive map has parsed.
    ///
    /// The watermark is RESET first, and that is the whole point of this
    /// existing as one step. The parse ends having just read the end
    /// header, so the reader's position - and therefore the published
    /// watermark - is sitting at EOF (measured: exactly `total`). Arming
    /// the trim against that value opens a window, until the engine
    /// seeks back down to the first pack stream, in which a budget
    /// breach would release the ENTIRE buffer and the next read would
    /// land behind the trim point. That forfeits the chase and demotes -
    /// safely and byte-exactly, but it defeats the feature on precisely
    /// the large archives it exists for, intermittently and only under
    /// memory pressure. Zero means "the engine needs everything from the
    /// start", which is true until it says otherwise by reading.
    ///
    /// Same thread as the reader, so the two stores cannot interleave
    /// with a read; the only other party is the routing thread, which
    /// reads both. Release on the enable / Acquire on its load is what
    /// ORDERS the pair for that thread: with both Relaxed, a
    /// weakly-ordered CPU (the arm64 targets) could observe
    /// `trim_ok == true` beside the pre-reset watermark and release the
    /// entire retained buffer - the exact spurious drain the reset
    /// exists to prevent, back intermittently under memory pressure.
    pub(super) fn arm_trim(&self, needs_history: bool) {
        self.low_water.store(0, Ordering::Relaxed);
        self.trim_ok.store(!needs_history, Ordering::Release);
    }

    /// A container opened by a continuation part, waiting for the `.001`
    /// that will say how big it is and where its map lives. No worker
    /// yet - there is nothing it could read.
    pub(super) fn pending(key: String) -> SevenZCtl {
        SevenZCtl {
            set: Arc::new(SevenZSet::new_pending()),
            key,
            archive_base: 0,
            low_water: Arc::new(AtomicU64::new(0)),
            tail: Mutex::new(None),
            trim_ok: std::sync::atomic::AtomicBool::new(false),
            worker: Mutex::new(None),
            sink_slots: Mutex::new(Vec::new()),
            outcome: Mutex::new(None),
            direct: Mutex::new(None),
            pw_finish: Default::default(),
        }
    }
}

/// Blocking Read+Seek over a chased 7z container - the view the engine
/// parses and decodes through, whether that container is one posted file
/// or a `.7z.001` split set. Reads block until the requested bytes
/// arrive (the initial footer reads block only until the promoted tail
/// lands); Seek is pure position arithmetic against the declared size,
/// so seeking never blocks.
pub(super) struct ChainedSeekReader {
    pub(super) set: Arc<SevenZSet>,
    /// ARCHIVE position, as the engine sees it: 0 is the 7z signature.
    pub(super) pos: u64,
    /// Container offset of archive position 0 - the SFX stub's length
    /// (TODO 94 C), 0 for a bare container. Added on every read and
    /// folded into the published watermark, so the set and the trim
    /// never learn that the engine is counting from somewhere else.
    pub(super) base: u64,
    /// Archive length: the container's total less `base`.
    pub(super) total: u64,
    /// Lowest CONTAINER offset the engine may still ask for - the
    /// drop-behind trim watermark, published for the routing thread.
    /// Deliberately the READ position and not decode progress: MT-LZMA2
    /// runs its source reads tens of MB ahead of what it has decoded, so
    /// a watermark keyed to decode would trim bytes the prefetcher still
    /// wants.
    ///
    /// A seek REPLACES it rather than raising it, which is what makes
    /// the open phase safe without any phase detection of its own: the
    /// parse seeks to the tail, reads the end header, then seeks back to
    /// 32, and the watermark follows it straight back down.
    ///
    /// (d1cdd2112 renamed the single-file `BlockingSeekReader` to this
    /// one and left the reasoning above behind a pointer at the retired
    /// name; the two paragraphs are its text, re-anchored.)
    pub(super) low_water: Arc<AtomicU64>,
}

/// The marker on every error [`ChainedSeekReader`] raises: the container's
/// byte space could not serve a read (the set aborted, a hole sealed at
/// finish, an offset no part covers). Display is the inner error's, so the
/// wording a demote reason carries is unchanged.
///
/// It exists because sevenz-rust2 cannot tell its source's failures from
/// its decoders': under ANY non-empty password it reports every I/O error
/// of the encoded-header decode, and of every entry read, as
/// `MaybeBadPassword` (reader.rs `bad_password` / `maybe_bad_password`).
/// A job whose password was right then demoted with "password rejected"
/// over an article that simply never arrived, and the finish ladder went
/// after the password (TODO 358 sweep, lane 3 item 4). Tagging at the one
/// reader the library is handed lets [`sevenz_bytes_unavailable`] see the
/// difference through whatever the library wrapped it in.
#[derive(Debug)]
pub(super) struct SevenZBytesUnavailable(io::Error);

impl std::fmt::Display for SevenZBytesUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for SevenZBytesUnavailable {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// The demote reason a failed 7z worker run records, which the parent's
/// nested-reason fold and the finish ladder's password remediation read.
///
/// Missing bytes, not a key, wherever the evidence says so: the tag
/// ([`SevenZBytesUnavailable`]) when it survived the library's wrapping,
/// or the set's own record that a read was refused (`refused`, see
/// [`SevenZSet::bytes_refused`]) when a decoder swallowed it. Both are
/// checked ahead of the password arms, which the library would otherwise
/// land a hole in.
pub(super) fn sevenz_worker_reason(e: sevenz_rust2::Error, refused: bool) -> String {
    match e {
        e if refused || sevenz_bytes_unavailable(&e) => format!("inner 7z decode failed: {e}"),
        sevenz_rust2::Error::PasswordRequired => "inner 7z is encrypted (no password)".to_string(),
        sevenz_rust2::Error::MaybeBadPassword(_) => {
            "inner 7z is encrypted (password rejected)".to_string()
        }
        sevenz_rust2::Error::UnsupportedCompressionMethod(m) => {
            format!("inner 7z codec unsupported: {m}")
        }
        e => format!("inner 7z decode failed: {e}"),
    }
}

/// Did this 7z error come from the byte space rather than the archive -
/// i.e. is it NOT a verdict on the password, whatever variant carries it?
pub(super) fn sevenz_bytes_unavailable(e: &sevenz_rust2::Error) -> bool {
    match e {
        sevenz_rust2::Error::Io(e, _)
        | sevenz_rust2::Error::FileOpen(e, _)
        | sevenz_rust2::Error::MaybeBadPassword(e) => e
            .get_ref()
            .is_some_and(|x| x.is::<SevenZBytesUnavailable>()),
        _ => false,
    }
}

impl io::Read for ChainedSeekReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = self
            .set
            .read_blocking(self.base + self.pos, out)
            .map_err(|e| {
                // Recorded before the tag, because the tag can be lost
                // on the way up (see `SevenZSet::bytes_refused`).
                self.set.bytes_refused.store(true, Ordering::Release);
                io::Error::new(e.kind(), SevenZBytesUnavailable(e))
            })?;
        self.pos += n as u64;
        self.low_water
            .store(self.base + self.pos, Ordering::Relaxed);
        Ok(n)
    }
}

impl io::Seek for ChainedSeekReader {
    fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
        let target = match pos {
            io::SeekFrom::Start(o) => o as i128,
            io::SeekFrom::End(d) => self.total as i128 + d as i128,
            io::SeekFrom::Current(d) => self.pos as i128 + d as i128,
        };
        if target < 0 || target > u64::MAX as i128 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek out of range",
            ));
        }
        self.pos = target as u64;
        self.low_water
            .store(self.base.saturating_add(self.pos), Ordering::Relaxed);
        Ok(self.pos)
    }
}

/// 7z container magic at offset 0.
pub(super) const SEVENZ_MAGIC: &[u8] = &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];

/// LZMA2 decode workers for the in-stream 7z chase: the bound the disk
/// opener applies (`open_sevenz` in
/// crates/nzbfast-unpack/src/rarfix/sevenz.rs, which carries the
/// measurement - eight workers peaked at 2.7 GB on a 1 GiB member with a
/// 32 MiB dictionary): the CPU worker count capped at 8, and at ~320 MiB
/// per worker of the process budget's decoder allowance.
/// A SECOND COPY of that rule, because the disk opener lives in a crate
/// above this one; the two must move together until it is hoisted here.
pub(super) fn sevenz_decode_threads() -> u32 {
    // `decoder_allowance`, not `rar_execution_policy().working_memory_limit`
    // (the same figure): the policy is behind the `rar` feature and this
    // chase is not, so reading it there broke every build without `rar`.
    let allowance = crate::mem::process_budget().decoder_allowance();
    let by_memory = (allowance / (320 << 20)).clamp(1, 8) as usize;
    crate::mem::cpu_workers().clamp(1, 8).min(by_memory) as u32
}

/// Parse the 32-byte 7z start header: `(end-header offset, size)`,
/// CRC-checked - the offsets are relative to byte 32, so the end header
/// (the archive map, which 7z keeps at the TAIL) occupies
/// `[32 + offset, 32 + offset + size)`. None for anything that is not a
/// well-formed single-container start.
pub(super) fn sevenz_start_header(data: &[u8]) -> Option<(u64, u64)> {
    if data.len() < 32 || !data.starts_with(SEVENZ_MAGIC) {
        return None;
    }
    let crc = u32::from_le_bytes(data[8..12].try_into().unwrap());
    if crc32fast::hash(&data[12..32]) != crc {
        return None;
    }
    let off = u64::from_le_bytes(data[12..20].try_into().unwrap());
    let size = u64::from_le_bytes(data[20..28].try_into().unwrap());
    Some((off, size))
}

/// A header-encrypted 7z container as a [`crate::rar::CandidateCheck`]:
/// the argument [`Extractor::sevenz_await_password`] hands the job's
/// candidate hook (TODO 358 item 9). A candidate verifies when the end
/// header decrypts under it to bytes that pass the header's CRC - the
/// archive's own word, the same weight a RAR5 stored check carries.
pub(super) struct SevenZHeaderCheck {
    set: Arc<SevenZSet>,
    base: u64,
    total: u64,
    /// The header coder's SHA-256 work-factor power (7-Zip's default is
    /// 19); 0 for the raw-key mode (`0x3F`), which derives nothing.
    depth: u8,
    /// First 16 bytes of SHA-256 over the header coder's properties.
    key: [u8; 16],
}

impl SevenZHeaderCheck {
    fn new(ctl: &SevenZCtl, props: &[u8]) -> SevenZHeaderCheck {
        use sha2::Digest as _;
        let power = props.first().map_or(0, |b| b & 0x3F);
        let digest: [u8; 32] = sha2::Sha256::digest(props).into();
        let mut key = [0u8; 16];
        key.copy_from_slice(&digest[..16]);
        let total = ctl.set.total();
        SevenZHeaderCheck {
            set: ctl.set.clone(),
            base: ctl.archive_base,
            total: total.saturating_sub(ctl.archive_base),
            depth: if power == 0x3F { 0 } else { power },
            key,
        }
    }
}

impl crate::rar::CandidateCheck for SevenZHeaderCheck {
    fn kdf_depth(&self) -> u8 {
        self.depth
    }
    fn tried_key(&self) -> [u8; 16] {
        self.key
    }
    fn verify(&self, candidate: &str) -> crate::rar::PwVerdict {
        if candidate.is_empty() {
            return crate::rar::PwVerdict::Rejected;
        }
        let mut r = ChainedSeekReader {
            set: self.set.clone(),
            pos: 0,
            base: self.base,
            total: self.total,
            low_water: Arc::new(AtomicU64::new(0)),
        };
        match sevenz_rust2::Archive::read(&mut r, &sevenz_rust2::Password::from(candidate)) {
            Ok(_) => crate::rar::PwVerdict::Verified,
            Err(_) => crate::rar::PwVerdict::Rejected,
        }
    }
}

/// One 7z chase = one inner .7z file (one child slot): the slot's
/// in-flight bytes, the worker driving the 7z engine over them, and the
/// bookkeeping the demote path needs to unwind cleanly. Single-file
/// containers only - a multipart `.7z.001` part's end header lies past
/// its own bytes, so multipart sets never attach (v1 limitation: the
/// parts materialize and the disk post-pass joins and extracts them).
pub(super) struct SevenZCtl {
    /// The container's byte space: one part for a plain `.7z`, N for a
    /// `.7z.001` split set. Every member slot of a set shares this one
    /// ctl, so the worker is spawned, joined and torn down once.
    pub(super) set: Arc<SevenZSet>,
    /// `sevenz_part_name` base that keys this in `Inner.sevenz_sets`;
    /// empty for a single-file container, which needs no key because
    /// nothing else can join it.
    pub(super) key: String,
    /// Container offset the archive starts at: an SFX stub's length
    /// (TODO 94 C), 0 otherwise. See [`ChainedSeekReader::base`].
    pub(super) archive_base: u64,
    /// Drop-behind watermark, published by [`ChainedSeekReader`]: the
    /// lowest CONTAINER offset the engine may still ask for.
    pub(super) low_water: Arc<AtomicU64>,
    /// The end header's container range, once part 1 has been read.
    /// Held here so a part joining AFTER the worker started still gets
    /// its slice of the tail front-loaded - on a split set the map
    /// lives in the last part, which is usually the last to classify.
    pub(super) tail: Mutex<Option<(u64, u64)>>,
    /// May this chase trim? False until the archive map has been parsed
    /// (before that the watermark means nothing - the open phase is
    /// still seeking around), and false forever if the map contains a
    /// BCJ2 coder. BCJ2 serves four pack streams from four concurrent
    /// cursors, one of them at the block's far end, so it needs the
    /// whole archive behind its read frontier - measured 100.0% on a
    /// 256 MiB fixture, and scaling with size. Every other coder chain
    /// measured needs exactly zero bytes of history, solid included.
    pub(super) trim_ok: std::sync::atomic::AtomicBool,
    pub(super) worker: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// Child-extractor slots the sink opened for extracted entries -
    /// abandoned (partial outputs deleted) if the chase demotes.
    pub(super) sink_slots: Mutex<Vec<usize>>,
    /// The worker's exit status, set exactly once before it returns.
    pub(super) outcome: Mutex<Option<Result<(), String>>>,
    /// TODO 37 step 4: the container's DIRECT MAP, once the end header
    /// has proved every folder is Copy and every registered part has
    /// been converted to a mapped volume (`extract::sevenz_map`).
    /// Published under the routing lock after the last install, so a
    /// part classifying later either sees a complete map and takes it,
    /// or sees None and joins the frontier as before. `None` forever on
    /// every container the map declines.
    pub(super) direct: Mutex<Option<Arc<Vec<DirectMember>>>>,
    /// TODO 358 item 9: raised (and signalled) by `sevenz_finish` before
    /// it joins the worker. A worker parked in
    /// [`Extractor::sevenz_await_password`] makes one last candidate
    /// probe - every sidecar has landed by now - and stops waiting.
    pub(super) pw_finish: (Mutex<bool>, std::sync::Condvar),
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::extract::testutil::*;

    /// A store outer wrapping an LZMA2 7z: both layers stream - the
    /// final payload lands byte-exact and NEITHER the outer volume NOR
    /// the .7z ever exists on disk. Three feed orders, including the
    /// natural one where the promoted tail arrives dead last.
    #[test]
    fn sevenz_inner_extracts_one_pass() {
        let f = payload(300_000, 101);
        let arch = sevenz_archive(&[("F.bin", &f)], None, false);
        let outer = store_outer("inner.7z", &arch);
        let art = 7000usize;
        let n_arts = outer.len().div_ceil(art);
        let orders: Vec<Vec<usize>> = vec![
            (0..n_arts).collect(),                               // tail arrives last
            (0..n_arts).rev().collect(),                         // tail first, sniff last
            (0..n_arts).map(|i| (i * 7 + 3) % n_arts).collect(), // scrambled
        ];
        for (t, order) in orders.iter().enumerate() {
            let dir = tmpdir(&format!("7z-onepass{t}"));
            let ex = Extractor::new(&dir, 1, true);
            let mut seen = vec![false; n_arts];
            for &i in order {
                if std::mem::replace(&mut seen[i], true) {
                    continue;
                }
                let s = i * art;
                let e = (s + art).min(outer.len());
                ex.write(0, "v.rar", outer.len() as u64, s as u64, &outer[s..e])
                    .unwrap();
            }
            let rep = ex.finish().unwrap();
            assert!(rep.fallbacks.is_empty(), "order {t}: {:?}", rep.fallbacks);
            assert!(
                rep.extracted
                    .iter()
                    .any(|(n, s)| n == "F.bin" && *s == f.len() as u64),
                "order {t}: {:?}",
                rep.extracted
            );
            assert_eq!(std::fs::read(dir.join("F.bin")).unwrap(), f, "order {t}");
            assert_eq!(dir_files(&dir), vec!["F.bin".to_string()], "order {t}");
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// A size-0 member lands as an output file: the library invokes the
    /// callback with an empty reader, io::copy never touches the sink,
    /// and only the explicit empty write creates the file - the same
    /// shape the zip and tar chases pin.
    #[test]
    fn sevenz_empty_member_lands() {
        let f = payload(120_000, 104);
        let arch = sevenz_archive(&[("empty.txt", &[]), ("F.bin", &f)], None, false);
        let outer = store_outer("inner.7z", &arch);
        let dir = tmpdir("7z-empty-member");
        let ex = Extractor::new(&dir, 1, true);
        let art = 7000usize;
        for (i, chunk) in outer.chunks(art).enumerate() {
            ex.write(0, "v.rar", outer.len() as u64, (i * art) as u64, chunk)
                .unwrap();
        }
        let rep = ex.finish().unwrap();
        assert!(rep.fallbacks.is_empty(), "{:?}", rep.fallbacks);
        assert_eq!(std::fs::read(dir.join("F.bin")).unwrap(), f);
        assert_eq!(std::fs::read(dir.join("empty.txt")).unwrap(), b"");
        assert_eq!(
            dir_files(&dir),
            vec!["F.bin".to_string(), "empty.txt".to_string()]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The tail-prefetch handle: classifying the inner 7z calls the
    /// installed promote hook with the archive's end-header range, and
    /// the root's output-range map resolves that same range to outer
    /// volume pieces (the composition promote_output_spans runs on) -
    /// whether the tail arrives last naturally or would have been
    /// promoted ahead.
    #[test]
    fn sevenz_tail_promote_hook() {
        let f = payload(220_000, 102);
        let arch = sevenz_archive(&[("F.bin", &f)], None, false);
        let (ho, hs) = sevenz_start_header(&arch).expect("fixture start header");
        let tail = (32 + ho, 32 + ho + hs);
        let outer = store_outer("inner.7z", &arch);
        for (t, forward) in [true, false].iter().enumerate() {
            let dir = tmpdir(&format!("7z-promote{t}"));
            let ex = Arc::new(Extractor::new(&dir, 1, true));
            type Calls = Arc<Mutex<Vec<(String, u64, Vec<(u64, u64)>, bool)>>>;
            let calls: Calls = Default::default();
            let sink = calls.clone();
            ex.set_promote_hook(Arc::new(
                move |n: &str, s: u64, sp: &[(u64, u64)], u: bool| {
                    sink.lock()
                        .unwrap()
                        .push((n.to_string(), s, sp.to_vec(), u));
                },
            ));
            let art = 6000usize;
            let n_arts = outer.len().div_ceil(art);
            let order: Vec<usize> = if *forward {
                (0..n_arts).collect()
            } else {
                (0..n_arts).rev().collect()
            };
            for i in order {
                let s = i * art;
                let e = (s + art).min(outer.len());
                ex.write(0, "v.rar", outer.len() as u64, s as u64, &outer[s..e])
                    .unwrap();
            }
            let rep = ex.finish().unwrap();
            assert!(rep.fallbacks.is_empty(), "order {t}: {:?}", rep.fallbacks);
            assert_eq!(std::fs::read(dir.join("F.bin")).unwrap(), f, "order {t}");
            // The reverse feed starts out of order, so the offset-0
            // probe fires too (its shape is pinned by its own test) -
            // this test is about the TAIL promote. Probe calls always
            // lead with the (0, 1) span; a tail range never starts at 0.
            // The tail is URGENT (the worker blocks on the footer read).
            let mut got = calls.lock().unwrap().clone();
            got.retain(|(_, _, sp, _)| sp.first() != Some(&(0, 1)));
            assert_eq!(
                got,
                vec![("inner.7z".to_string(), arch.len() as u64, vec![tail], true)],
                "order {t}"
            );
            // The main.rs half of the wiring: the hook's (name, range)
            // resolves through map_output_range to outer volume pieces.
            let pieces = ex.map_output_range("inner.7z", tail.0, tail.1);
            assert!(!pieces.is_empty(), "order {t}: tail range must map");
            let span: u64 = pieces.iter().map(|(_, vs, ve, _)| ve - vs).sum();
            assert_eq!(span, hs, "order {t}: mapped span covers the footer");
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// n-deep composition (§3b map_to_root): a 7z at depth 2 under a
    /// store RAR - the promote translates the 7z tail through the mid
    /// archive's mapping, so the root hook sees mid.rar ranges; the
    /// payload still lands one-pass.
    #[test]
    fn sevenz_promote_composes_through_levels() {
        let g = payload(150_000, 103);
        let arch = sevenz_archive(&[("G.bin", &g)], None, false);
        let (ho, hs) = sevenz_start_header(&arch).expect("fixture start header");
        let mid = store_outer("deep.7z", &arch);
        let outer = store_outer("mid.rar", &mid);
        // Where the 7z sits inside mid.rar (the translation the promote
        // walk must apply).
        let data_off = {
            let mut m = VolumeMapper::new(mid.len() as u64);
            m.feed(0, &mid);
            m.entries[0].data_off
        };
        let dir = tmpdir("7z-deep-promote");
        let ex = Arc::new(Extractor::new(&dir, 1, true));
        type Calls = Arc<Mutex<Vec<(String, u64, Vec<(u64, u64)>)>>>;
        let calls: Calls = Default::default();
        let sink = calls.clone();
        ex.set_promote_hook(Arc::new(
            move |n: &str, s: u64, sp: &[(u64, u64)], _u: bool| {
                sink.lock().unwrap().push((n.to_string(), s, sp.to_vec()));
            },
        ));
        feed(&ex, 0, "v.rar", &outer, 7000, 44);
        let rep = ex.finish().unwrap();
        assert!(rep.fallbacks.is_empty(), "{:?}", rep.fallbacks);
        assert_eq!(std::fs::read(dir.join("G.bin")).unwrap(), g);
        assert_eq!(dir_files(&dir), vec!["G.bin".to_string()]);
        // Shuffled feed: offset-0 probes (root slot and held child slots
        // alike) may fire; they always lead with the (0, 1) span, which
        // no tail range does. This test pins the tail translation.
        let mut got = calls.lock().unwrap().clone();
        got.retain(|(_, _, sp)| sp.first() != Some(&(0, 1)));
        assert_eq!(
            got,
            vec![(
                "mid.rar".to_string(),
                mid.len() as u64,
                vec![(data_off + 32 + ho, data_off + 32 + ho + hs)]
            )],
            "tail must translate through the mid archive's mapping"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Solid multi-file 7z (one block, entries decode in sequence
    /// through the same BlockDecoder pass).
    #[test]
    fn sevenz_solid_multi_file_one_pass() {
        let a = payload(180_000, 104);
        let b = payload(90_000, 105);
        let c = payload(40_000, 106);
        let arch = sevenz_archive(&[("A.bin", &a), ("B.bin", &b), ("C.bin", &c)], None, true);
        let outer = store_outer("inner.7z", &arch);
        let dir = tmpdir("7z-solid");
        let ex = Extractor::new(&dir, 1, true);
        feed(&ex, 0, "v.rar", &outer, 7000, 45);
        let rep = ex.finish().unwrap();
        assert!(rep.fallbacks.is_empty(), "{:?}", rep.fallbacks);
        assert_eq!(std::fs::read(dir.join("A.bin")).unwrap(), a);
        assert_eq!(std::fs::read(dir.join("B.bin")).unwrap(), b);
        assert_eq!(std::fs::read(dir.join("C.bin")).unwrap(), c);
        assert_eq!(
            dir_files(&dir),
            vec![
                "A.bin".to_string(),
                "B.bin".to_string(),
                "C.bin".to_string()
            ]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Copy-codec 7z (no compression - the block is an offset remap).
    #[test]
    fn sevenz_copy_codec_one_pass() {
        let f = payload(160_000, 107);
        let arch = sevenz_archive(
            &[("F.bin", &f)],
            Some(vec![sevenz_rust2::EncoderConfiguration::new(
                sevenz_rust2::EncoderMethod::COPY,
            )]),
            false,
        );
        let outer = store_outer("inner.7z", &arch);
        let dir = tmpdir("7z-copy");
        let ex = Extractor::new(&dir, 1, true);
        feed(&ex, 0, "v.rar", &outer, 7000, 46);
        let rep = ex.finish().unwrap();
        assert!(rep.fallbacks.is_empty(), "{:?}", rep.fallbacks);
        assert_eq!(std::fs::read(dir.join("F.bin")).unwrap(), f);
        assert_eq!(dir_files(&dir), vec!["F.bin".to_string()]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Header-encrypted 7z without a password: the worker fails at the
    /// parse, finish demotes, and the .7z materializes byte-exact for
    /// the disk post-pass - reported as a nested fallback whose wording
    /// never pattern-matches volume-level remediation.
    #[test]
    fn sevenz_encrypted_without_password_demotes() {
        let f = payload(120_000, 108);
        let arch = sevenz_archive(
            &[("F.bin", &f)],
            Some(vec![
                sevenz_rust2::encoder_options::AesEncoderOptions::new(
                    sevenz_rust2::Password::from("secret"),
                )
                .into(),
            ]),
            false,
        );
        let outer = store_outer("inner.7z", &arch);
        let dir = tmpdir("7z-encrypted");
        let ex = Extractor::new(&dir, 1, true);
        feed(&ex, 0, "v.rar", &outer, 7000, 47);
        let rep = ex.finish().unwrap();
        let nested: Vec<_> = rep
            .fallbacks
            .iter()
            .filter(|(_, w)| w.starts_with("nested fallback:"))
            .collect();
        assert_eq!(nested.len(), 1, "{:?}", rep.fallbacks);
        for (_, w) in &rep.fallbacks {
            assert!(
                !w.contains("compressed")
                    && !w.contains("encrypted")
                    && !w.contains("password")
                    && !w.contains("held-bytes cap")
                    && !w.contains("incomplete mapping"),
                "nested reason leaks a volume-remediation trigger: {w}"
            );
        }
        assert_eq!(std::fs::read(dir.join("inner.7z")).unwrap(), arch);
        assert!(!dir.join("F.bin").exists(), "no half-decoded output");
        assert_eq!(dir_files(&dir), vec!["inner.7z".to_string()]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// TODO 156 item 5's extract half: a chased 7z whose packed end
    /// header declares 512 MiB of decoded header out of 16 pack bytes
    /// dies at the shared gate BEFORE ArchiveReader::new decodes on the
    /// declaration's say-so, and the refusal is a demote, not a silent
    /// no - the .7z materializes byte-exact for the (equally gated)
    /// disk post-pass, with the refusal named in the fallback reason.
    /// The fixture is the checked-in bomb seed, whose meaning
    /// nameprobe's checked_in_fuzz_seeds_keep_their_meaning pins; with
    /// the gate neutered the library errors on the garbage pack bytes
    /// instead, so the reason assertion is what discriminates.
    #[test]
    fn sevenz_bomb_header_demotes_at_the_gate() {
        let arch = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../nzbkit-base/tests/fixtures/sevenz/bomb-container.7z"
        ))
        .unwrap();
        let outer = store_outer("inner.7z", &arch);
        let dir = tmpdir("7z-bomb-gate");
        let ex = Extractor::new(&dir, 1, true);
        feed(&ex, 0, "v.rar", &outer, 7000, 48);
        let rep = ex.finish().unwrap();
        assert!(
            rep.fallbacks
                .iter()
                .any(|(_, w)| w.contains("oversized decode")),
            "the gate's refusal must be the named demote reason: {:?}",
            rep.fallbacks
        );
        assert!(!dir.join("F.bin").exists(), "no decoded output");
        assert_eq!(std::fs::read(dir.join("inner.7z")).unwrap(), arch);
        assert_eq!(dir_files(&dir), vec!["inner.7z".to_string()]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Bytes never arrive: finish() aborts the still-blocked 7z worker
    /// and demotes cleanly - no hang, job Ok, the materialized .7z
    /// carries everything that DID arrive (the lost range stays an
    /// uncovered hole), partial output deleted.
    #[test]
    fn sevenz_missing_bytes_demotes() {
        // noisy: the packed 7z stays large enough that a whole article
        // sits inside its bytes.
        let f = noisy(300_000, 109);
        let arch = sevenz_archive(&[("F.bin", &f)], None, false);
        assert!(arch.len() > 10_000, "packed too small: {}", arch.len());
        let outer = store_outer("inner.7z", &arch);
        let data_off = {
            let mut m = VolumeMapper::new(outer.len() as u64);
            m.feed(0, &outer);
            m.entries[0].data_off as usize
        };
        let art = 1000usize;
        let lost = (data_off / art) + 2; // fully inside the 7z bytes
        let (ls, le) = (lost * art, ((lost + 1) * art).min(outer.len()));
        let dir = tmpdir("7z-missing");
        let ex = Extractor::new(&dir, 1, true);
        for i in 0..outer.len().div_ceil(art) {
            if i == lost {
                continue;
            }
            let s = i * art;
            let e = (s + art).min(outer.len());
            ex.write(0, "v.rar", outer.len() as u64, s as u64, &outer[s..e])
                .unwrap();
        }
        let rep = ex.finish().unwrap();
        assert!(
            rep.fallbacks
                .iter()
                .any(|(_, w)| w.starts_with("nested fallback:")),
            "{:?}",
            rep.fallbacks
        );
        assert!(!dir.join("F.bin").exists(), "partial 7z output survived");
        let got = std::fs::read(dir.join("inner.7z")).unwrap();
        let mut expect = arch.clone();
        expect[ls - data_off..le - data_off].fill(0);
        assert_eq!(got, expect);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Budget breach mid-chase: the retained 7z bytes charge the SHARED
    /// holds budget, and crossing the cap demotes to a materialized .7z
    /// - complete and byte-exact, partial output deleted.
    #[test]
    fn sevenz_budget_breach_demotes() {
        let f = noisy(2_400_000, 110);
        let arch = sevenz_archive(&[("F.bin", &f)], None, false);
        assert!(arch.len() > 900_000, "packed too small: {}", arch.len());
        let outer = store_outer("inner.7z", &arch);
        let dir = tmpdir("7z-budget");
        let ex = Extractor::new(&dir, 3, true);
        ex.set_holds_cap(1); // floors at 8 MB
        let junk = payload(65_000, 111);
        for slot in [1usize, 2] {
            for i in 0..60u64 {
                ex.write(
                    slot,
                    &format!("dummy{slot}.bin"),
                    8_000_000,
                    64_000 + i * 65_000,
                    &junk,
                )
                .unwrap();
            }
        }
        for (i, chunk) in outer.chunks(50_000).enumerate() {
            ex.write(0, "v.rar", outer.len() as u64, (i * 50_000) as u64, chunk)
                .unwrap();
        }
        let rep = ex.finish().unwrap();
        assert!(
            rep.fallbacks
                .iter()
                .any(|(_, w)| w.starts_with("nested fallback:")),
            "{:?}",
            rep.fallbacks
        );
        assert_eq!(std::fs::read(dir.join("inner.7z")).unwrap(), arch);
        assert!(!dir.join("F.bin").exists(), "partial 7z output survived");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A `.7z.001` whose siblings never turn up. The chase now opens a
    /// SET on it - part 1's start header sizes the whole container, so
    /// it knows there is more coming - and when nothing else registers,
    /// the container cannot be read and every part it holds materializes
    /// byte-exact for the disk post-pass to join. The reason is recorded
    /// where it used to be silent; the file on disk is unchanged.
    #[test]
    fn sevenz_multipart_part_without_its_siblings_materializes() {
        let f = payload(200_000, 112);
        let arch = sevenz_archive(&[("F.bin", &f)], None, false);
        let half = arch.len() / 2;
        let outer = store_outer("inner.7z.001", &arch[..half]);
        let dir = tmpdir("7z-multipart");
        let ex = Extractor::new(&dir, 1, true);
        feed(&ex, 0, "v.rar", &outer, 7000, 48);
        let rep = ex.finish().unwrap();
        assert!(
            rep.fallbacks
                .iter()
                .any(|(_, w)| w.starts_with("nested fallback:")),
            "{:?}",
            rep.fallbacks
        );
        assert_eq!(
            std::fs::read(dir.join("inner.7z.001")).unwrap(),
            &arch[..half]
        );
        assert_eq!(dir_files(&dir), vec!["inner.7z.001".to_string()]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A single-file `.7z` posted directly - no RAR around it. The chase
    /// takes it at depth 0 now, so its payload streams out and the
    /// archive itself never touches disk. Three feed orders, including
    /// the natural one where the end header arrives dead last.
    #[test]
    fn sevenz_top_level_extracts_one_pass() {
        let f = payload(280_000, 120);
        let arch = sevenz_archive(&[("F.bin", &f)], None, false);
        let art = 7000usize;
        let n_arts = arch.len().div_ceil(art);
        let orders: Vec<Vec<usize>> = vec![
            (0..n_arts).collect(),                               // tail last
            (0..n_arts).rev().collect(),                         // tail first
            (0..n_arts).map(|i| (i * 7 + 3) % n_arts).collect(), // scrambled
        ];
        for (t, order) in orders.iter().enumerate() {
            let dir = tmpdir(&format!("7z-top-onepass{t}"));
            let ex = Arc::new(Extractor::new(&dir, 1, true));
            ex.anchor();
            let mut seen = vec![false; n_arts];
            for &i in order {
                if std::mem::replace(&mut seen[i], true) {
                    continue;
                }
                let s = i * art;
                let e = (s + art).min(arch.len());
                ex.write(0, "release.7z", arch.len() as u64, s as u64, &arch[s..e])
                    .unwrap();
            }
            let rep = ex.finish().unwrap();
            assert!(rep.fallbacks.is_empty(), "order {t}: {:?}", rep.fallbacks);
            assert!(
                rep.extracted
                    .iter()
                    .any(|(n, s)| n == "F.bin" && *s == f.len() as u64),
                "order {t}: {:?}",
                rep.extracted
            );
            assert_eq!(std::fs::read(dir.join("F.bin")).unwrap(), f, "order {t}");
            // The point of the whole exercise: no materialized archive.
            assert_eq!(dir_files(&dir), vec!["F.bin".to_string()], "order {t}");
            assert_eq!(shape_of(&ex), ["7z", "one-pass"], "order {t}");
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// A directory-only 7z decodes to nothing. The chase used to report
    /// that as a clean Ok and `sevenz_finish` then dropped the container
    /// as spent, so the job read as unpacked with no payload and no
    /// archive left for the disk arm (which refuses this shape, as the
    /// tar chase does). It must demote instead, keeping the container.
    ///
    /// NEGATIVE CONTROL, run: delete the `all(|f| f.is_directory)` check
    /// in `sevenz_run` and `fallbacks` comes back empty with the
    /// container gone from the output directory.
    #[test]
    fn a_7z_with_no_files_demotes_rather_than_reporting_success() {
        let mut w = sevenz_rust2::ArchiveWriter::new(std::io::Cursor::new(Vec::new())).unwrap();
        w.push_archive_entry::<&[u8]>(
            sevenz_rust2::ArchiveEntry::new_directory("only-a-directory"),
            None,
        )
        .unwrap();
        let arch = w.finish().unwrap().into_inner();
        let dir = tmpdir("7z-no-files");
        let ex = Arc::new(Extractor::new(&dir, 1, true));
        ex.anchor();
        let art = 7000usize;
        for s in (0..arch.len()).step_by(art) {
            let e = (s + art).min(arch.len());
            ex.write(0, "release.7z", arch.len() as u64, s as u64, &arch[s..e])
                .unwrap();
        }
        let rep = ex.finish().unwrap();
        assert!(
            rep.fallbacks
                .iter()
                .any(|(_, why)| why.contains("contains no files")),
            "{:?}",
            rep.fallbacks
        );
        assert!(rep.extracted.is_empty(), "{:?}", rep.extracted);
        assert_eq!(
            std::fs::read(dir.join("release.7z")).unwrap(),
            arch,
            "the container must survive for the disk arm"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// TODO 118.2 (b): the random-`size=` poster on a posted `.7z`. The
    /// 7z reader seeks to the container's END to open it, so a chase
    /// needs the true length at attach and can never run open-ended the
    /// way the RAR chase does. It therefore does not attach on a claim
    /// at all: the offset-0 sniff PARKS until the slot's size is trusted
    /// (a second agreeing article, or the engine's exact witness), and
    /// the parked head is re-sniffed by the write that brings the trust.
    /// Every article here carries a different false claim and the exact
    /// witness rides with the last segment, in all three orders - the
    /// natural one is the worst, the head arriving first on a claim that
    /// nothing corroborates until the very end.
    #[test]
    fn sevenz_top_level_with_random_false_sizes_chases_one_pass_once_corroborated() {
        // `noisy`, not `payload`: the latter packs to a few hundred
        // bytes, ONE article, and a one-article file's exact witness
        // lands before its head - the shape under test never happens.
        let f = noisy(280_000, 122);
        let arch = sevenz_archive(&[("F.bin", &f)], None, false);
        let art = 7000usize;
        let n_arts = arch.len().div_ceil(art);
        assert!(n_arts >= 10, "want many articles, got {n_arts}");
        // A real shuffle for the third order: the `(i * 7 + 3) % n`
        // stride the sibling tests use is a permutation only when 7 and
        // `n` are coprime, and at this fixture's count it fed three
        // articles of twenty-one.
        let mut shuffled: Vec<usize> = (0..n_arts).collect();
        let mut state = 122u64;
        for i in (1..shuffled.len()).rev() {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            shuffled.swap(i, (state >> 33) as usize % (i + 1));
        }
        let orders: Vec<Vec<usize>> = vec![
            (0..n_arts).collect(),       // tail last
            (0..n_arts).rev().collect(), // tail first
            shuffled,
        ];
        for (t, order) in orders.iter().enumerate() {
            assert_eq!(
                {
                    let mut o = order.clone();
                    o.sort_unstable();
                    o
                },
                (0..n_arts).collect::<Vec<_>>(),
                "order {t} is not a permutation"
            );
            let dir = tmpdir(&format!("7z-top-random-size{t}"));
            let ex = Arc::new(Extractor::new(&dir, 1, true));
            ex.anchor();
            let mut seen = vec![false; n_arts];
            for &i in order {
                if std::mem::replace(&mut seen[i], true) {
                    continue;
                }
                let s = i * art;
                let e = (s + art).min(arch.len());
                let lie = 3_000 + ((i * 7_919) % 200_000) as u64;
                assert_ne!(lie, arch.len() as u64);
                if i + 1 == n_arts {
                    ex.corroborate_size(0, arch.len() as u64).unwrap();
                }
                ex.write(0, "release.7z", lie, s as u64, &arch[s..e])
                    .unwrap();
            }
            let rep = finish_within(&ex, 60).unwrap();
            assert!(
                rep.fallbacks.is_empty(),
                "order {t}: a random size= claim bounded the 7z chase: {:?}",
                rep.fallbacks
            );
            assert_eq!(std::fs::read(dir.join("F.bin")).unwrap(), f, "order {t}");
            assert_eq!(dir_files(&dir), vec!["F.bin".to_string()], "order {t}");
            assert_eq!(shape_of(&ex), ["7z", "one-pass"], "order {t}");
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// The root half of the tail-prefetch wiring, which never worked
    /// before: `promote_slot_spans` used to bail at the root because it
    /// looked for a parent, and `map_output_range` could not see a slot
    /// with no writer. Now the posted `.7z` reaches the installed hook
    /// by its own name, and that name resolves back to its own slot.
    #[test]
    fn sevenz_top_level_tail_promote_reaches_the_root_hook() {
        let f = payload(240_000, 121);
        let arch = sevenz_archive(&[("F.bin", &f)], None, false);
        let (ho, hs) = sevenz_start_header(&arch).expect("fixture start header");
        let tail = (32 + ho, 32 + ho + hs);
        let dir = tmpdir("7z-top-promote");
        let ex = Arc::new(Extractor::new(&dir, 1, true));
        type Calls = Arc<Mutex<Vec<(String, u64, Vec<(u64, u64)>)>>>;
        let calls: Calls = Default::default();
        let sink = calls.clone();
        ex.set_promote_hook(Arc::new(
            move |n: &str, s: u64, sp: &[(u64, u64)], _u: bool| {
                sink.lock().unwrap().push((n.to_string(), s, sp.to_vec()));
            },
        ));
        feed(&ex, 0, "release.7z", &arch, 6000, 50);
        let rep = ex.finish().unwrap();
        assert!(rep.fallbacks.is_empty(), "{:?}", rep.fallbacks);
        assert_eq!(std::fs::read(dir.join("F.bin")).unwrap(), f);
        // Shuffled feed: the offset-0 probe may fire first (same slot
        // name, spans always leading with (0, 1)); the subject here is
        // the tail promote reaching the root hook.
        let mut got = calls.lock().unwrap().clone();
        got.retain(|(_, _, sp)| sp.first() != Some(&(0, 1)));
        assert_eq!(
            got,
            vec![("release.7z".to_string(), arch.len() as u64, vec![tail])]
        );
        // The main.rs half: the hook's (name, range) resolves to this
        // slot's own bytes, identity - it IS the posted file.
        assert_eq!(
            ex.map_output_range("release.7z", tail.0, tail.1),
            vec![(0usize, tail.0, tail.1, arch.len() as u64)]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Over the retention cap at depth 0: with no drop-behind trimming
    /// the archive cannot be held, so it demotes to a materialized .7z
    /// for the disk post-pass - byte-exact, partial output swept. The
    /// demote reason keeps the "held-bytes cap" substring the caller
    /// reads, under the marker that keeps a lone .7z out of the RAR
    /// unpack ladder.
    #[test]
    fn sevenz_top_level_budget_breach_demotes() {
        let f = noisy(2_400_000, 122);
        let arch = sevenz_archive(&[("F.bin", &f)], None, false);
        assert!(arch.len() > 900_000, "packed too small: {}", arch.len());
        let dir = tmpdir("7z-top-budget");
        let ex = Arc::new(Extractor::new(&dir, 3, true));
        ex.anchor();
        ex.set_holds_cap(1); // floors at 8 MB
        let junk = payload(65_000, 123);
        for slot in [1usize, 2] {
            for i in 0..60u64 {
                ex.write(
                    slot,
                    &format!("dummy{slot}.bin"),
                    8_000_000,
                    64_000 + i * 65_000,
                    &junk,
                )
                .unwrap();
            }
        }
        for (i, chunk) in arch.chunks(50_000).enumerate() {
            ex.write(
                0,
                "release.7z",
                arch.len() as u64,
                (i * 50_000) as u64,
                chunk,
            )
            .unwrap();
        }
        let rep = ex.finish().unwrap();
        assert!(
            rep.fallbacks
                .iter()
                .any(|(_, w)| w.starts_with(SEVENZ_DISK_FALLBACK_PREFIX)
                    && w.contains("held-bytes cap: chase memory")),
            "{:?}",
            rep.fallbacks
        );
        assert_eq!(std::fs::read(dir.join("release.7z")).unwrap(), arch);
        assert!(!dir.join("F.bin").exists(), "partial 7z output survived");
        // Nothing streamed, so the badge must not claim a partial pass.
        assert_eq!(shape_of(&ex), ["7z", "on-disk"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The same lone-part case at depth 0: a set opens, nothing else
    /// joins it, and the part materializes byte-exact under the marker
    /// that keeps a lone `.7z` out of the RAR unpack ladder.
    #[test]
    fn sevenz_top_level_multipart_without_its_siblings_materializes() {
        let f = payload(200_000, 124);
        let arch = sevenz_archive(&[("F.bin", &f)], None, false);
        let half = arch.len() / 2;
        let dir = tmpdir("7z-top-multipart");
        let ex = Arc::new(Extractor::new(&dir, 1, true));
        ex.anchor();
        feed(&ex, 0, "release.7z.001", &arch[..half], 7000, 51);
        let rep = ex.finish().unwrap();
        assert!(
            rep.fallbacks
                .iter()
                .any(|(_, w)| w.starts_with(SEVENZ_DISK_FALLBACK_PREFIX)),
            "{:?}",
            rep.fallbacks
        );
        assert_eq!(
            std::fs::read(dir.join("release.7z.001")).unwrap(),
            &arch[..half]
        );
        assert_eq!(dir_files(&dir), vec!["release.7z.001".to_string()]);
        assert_eq!(shape_of(&ex), ["7z", "on-disk"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The top-level gate: NZBFAST_NO_TOP_7Z=1 parses as off, and the
    /// runtime setter drives the same latch - with it off a posted .7z
    /// materializes for the disk post-pass exactly as it did before the
    /// depth guard came off, while a NESTED .7z keeps streaming. The env
    /// PARSE is asserted on the pure helper for the same parallel-runner
    /// reason as `nested_disabled_by_env`.
    #[test]
    fn top_level_sevenz_disabled_by_env() {
        assert!(top_sevenz_env_off_value(Some("1")));
        assert!(!top_sevenz_env_off_value(Some("0")));
        assert!(!top_sevenz_env_off_value(None));

        let f = payload(150_000, 125);
        let arch = sevenz_archive(&[("F.bin", &f)], None, false);
        let dir = tmpdir("7z-top-gate");
        let ex = Arc::new(Extractor::new(&dir, 1, true));
        ex.anchor();
        assert!(
            ex.inner.lock().unwrap().top_sevenz_on,
            "gate must default on"
        );
        ex.set_top_level_sevenz(false);
        feed(&ex, 0, "release.7z", &arch, 7000, 52);
        let rep = ex.finish().unwrap();
        assert!(rep.fallbacks.is_empty(), "{:?}", rep.fallbacks);
        assert_eq!(std::fs::read(dir.join("release.7z")).unwrap(), arch);
        assert_eq!(dir_files(&dir), vec!["release.7z".to_string()]);
        std::fs::remove_dir_all(&dir).unwrap();

        // Same gate off, a .7z one level down: still streams.
        let outer = store_outer("inner.7z", &arch);
        let dir = tmpdir("7z-top-gate-nested");
        let ex = Arc::new(Extractor::new(&dir, 1, true));
        ex.anchor();
        ex.set_top_level_sevenz(false);
        feed(&ex, 0, "v.rar", &outer, 7000, 53);
        let rep = ex.finish().unwrap();
        assert!(rep.fallbacks.is_empty(), "{:?}", rep.fallbacks);
        assert_eq!(std::fs::read(dir.join("F.bin")).unwrap(), f);
        assert_eq!(dir_files(&dir), vec!["F.bin".to_string()]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A deflate-compressed 7z streams. 7z permits deflate and real
    /// archives use it, but the codec was left off the feature list even
    /// though flate2 - the decoder it needs - has always been a direct
    /// dependency for zip, so it declined for nothing.
    #[test]
    fn sevenz_top_level_deflate_extracts_one_pass() {
        let data: Vec<u8> = (0..150_000u32).map(|i| (i / 811 % 239) as u8).collect();
        let arch = sevenz_archive(
            &[("a.bin", &data)],
            Some(vec![sevenz_rust2::EncoderConfiguration::new(
                sevenz_rust2::EncoderMethod::DEFLATE,
            )]),
            false,
        );
        let dir = tmpdir("7z-deflate");
        let ex = Arc::new(Extractor::new(&dir, 1, true));
        ex.anchor();
        feed(&ex, 0, "release.7z", &arch, 7000, 63);
        let rep = ex.finish().unwrap();
        assert!(rep.fallbacks.is_empty(), "{:?}", rep.fallbacks);
        assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), data);
        assert!(!dir.join("release.7z").exists(), "container materialized");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A `.7z.001` split set streams as ONE container. Part 1's start
    /// header sizes the whole thing (a 7z end header is the last thing
    /// in a container, so `32 + offset + size` is the end), which is how
    /// a chase that has only seen part 1 knows how far the container
    /// runs and where its map lives; the other parts carry no signature
    /// at all and join by name. Feed orders include parts arriving
    /// backwards, because nothing guarantees `.001` classifies first.
    #[test]
    fn sevenz_multipart_set_extracts_one_pass() {
        let f = payload(600_000, 140);
        let arch = sevenz_archive(&[("F.bin", &f)], None, false);
        let parts = split_7z(&arch, 3);
        assert_eq!(parts.len(), 3, "fixture must really split");
        for (t, order) in [vec![0, 1, 2], vec![2, 1, 0], vec![1, 2, 0]]
            .iter()
            .enumerate()
        {
            let dir = tmpdir(&format!("7z-split{t}"));
            let ex = Arc::new(Extractor::new(&dir, 3, true));
            ex.anchor();
            for &i in order {
                feed(
                    &ex,
                    i,
                    &format!("big.7z.{:03}", i + 1),
                    &parts[i],
                    7000,
                    60 + i as u64,
                );
            }
            let rep = ex.finish().unwrap();
            assert!(rep.fallbacks.is_empty(), "order {t}: {:?}", rep.fallbacks);
            assert_eq!(std::fs::read(dir.join("F.bin")).unwrap(), f, "order {t}");
            // No part on disk: the whole set streamed.
            assert_eq!(dir_files(&dir), vec!["F.bin".to_string()], "order {t}");
            assert_eq!(shape_of(&ex), ["7z", "one-pass"], "order {t}");
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// A part missing entirely: the container has a hole in it, so it
    /// cannot be read at all and EVERY part that did arrive materializes
    /// byte-exact for the disk post-pass. Half a byte split is worth
    /// nothing on its own, which is why the demote is all-or-nothing.
    #[test]
    fn sevenz_multipart_set_missing_a_part_materializes_the_rest() {
        let f = payload(600_000, 141);
        let arch = sevenz_archive(&[("F.bin", &f)], None, false);
        let parts = split_7z(&arch, 3);
        let dir = tmpdir("7z-split-hole");
        let ex = Arc::new(Extractor::new(&dir, 3, true));
        ex.anchor();
        for i in [0usize, 2] {
            feed(
                &ex,
                i,
                &format!("big.7z.{:03}", i + 1),
                &parts[i],
                7000,
                70 + i as u64,
            );
        }
        let rep = ex.finish().unwrap();
        assert!(!rep.fallbacks.is_empty(), "the set must demote");
        assert!(!dir.join("F.bin").exists(), "partial output survived");
        assert_eq!(std::fs::read(dir.join("big.7z.001")).unwrap(), parts[0]);
        assert_eq!(std::fs::read(dir.join("big.7z.003")).unwrap(), parts[2]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A set whose parts are not a uniform `7z -v` split cannot be
    /// mapped from a container offset to a part at all, so the chase
    /// refuses the whole set rather than guess. Everything materializes
    /// and the disk post-pass joins it, which is what happened to every
    /// split set before this existed.
    #[test]
    fn sevenz_multipart_uneven_parts_refuse_the_set() {
        let f = payload(600_000, 142);
        let arch = sevenz_archive(&[("F.bin", &f)], None, false);
        let cut = arch.len() / 3;
        // Deliberately not a uniform split: part 2 is short.
        let parts = [
            arch[..cut].to_vec(),
            arch[cut..cut + cut / 2].to_vec(),
            arch[cut + cut / 2..].to_vec(),
        ];
        let dir = tmpdir("7z-split-uneven");
        let ex = Arc::new(Extractor::new(&dir, 3, true));
        ex.anchor();
        for i in 0..3 {
            feed(
                &ex,
                i,
                &format!("big.7z.{:03}", i + 1),
                &parts[i],
                7000,
                80 + i as u64,
            );
        }
        let rep = ex.finish().unwrap();
        assert!(!rep.fallbacks.is_empty(), "the set must refuse");
        assert!(!dir.join("F.bin").exists(), "partial output survived");
        for i in 0..3 {
            assert_eq!(
                std::fs::read(dir.join(format!("big.7z.{:03}", i + 1))).unwrap(),
                parts[i],
                "part {} not byte-exact",
                i + 1
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The 7z twin of
    /// `chase_tests::failed_reclaim_at_attach_leaves_the_slot_chased`:
    /// a continuation part whose seed reclaim dies (a paged hold whose
    /// scratch file is gone) must still leave a CHASED slot. The join
    /// flips the slot to `SlotMode::SevenZ` and registers it with the
    /// set BEFORE the seed loop, so a bail-out that leaves `chase` at
    /// None sends every later span for it into `chase_span`'s
    /// impossible `_ =>` arm - a debug assert here, and a silent byte
    /// drop in release. The set handle has to survive the same way, or
    /// a later demote cannot take the whole container down.
    #[test]
    fn sevenz_failed_reclaim_at_join_leaves_the_slot_chased() {
        let f = payload(300_000, 144);
        // COPY, so the parts are big enough to carry a pile of held
        // spans: an LZMA2 pack of this payload is a few hundred bytes.
        let arch = sevenz_archive(
            &[("F.bin", &f)],
            Some(vec![sevenz_rust2::EncoderConfiguration::new(
                sevenz_rust2::EncoderMethod::COPY,
            )]),
            false,
        );
        let parts = split_7z(&arch, 3);
        assert_eq!(parts.len(), 3, "fixture must really split");
        let two = &parts[1];
        assert!(two.len() > 50_000, "part too small: {}", two.len());
        let art = 7000usize;
        let n = two.len().div_ceil(art);
        let dir = tmpdir("7z-split-reclaim-fail");
        let ex = Arc::new(Extractor::new(&dir, 1, true));
        ex.anchor();
        // Everything but the head and the tail. A continuation part
        // carries no signature at all, so nothing classifies until the
        // offset-0 span arrives and these all park in the holds.
        for i in (1..n - 1).rev() {
            let s = i * art;
            let e = (s + art).min(two.len());
            ex.write(0, "big.7z.002", two.len() as u64, s as u64, &two[s..e])
                .unwrap();
        }
        // A paged hold whose scratch file is gone, first in the vec:
        // the seed loop's very first reclaim fails.
        {
            let mut g = ex.inner.lock_ok();
            let inner = &mut *g;
            let junk = vec![0x5Au8; 4096];
            let off = inner.scratch.append(&junk, u64::MAX).unwrap();
            inner.slots[0].holds.insert(
                0,
                (
                    art as u64,
                    HoldSpan::Paged {
                        off,
                        len: junk.len(),
                    },
                ),
            );
            inner.scratch.st().file = None;
        }
        // The offset-0 span joins the part to a PENDING set (nothing
        // guarantees `.7z.001` classifies first), which commits the
        // slot - and then the seed fails.
        assert!(
            ex.write(0, "big.7z.002", two.len() as u64, 0, &two[..art])
                .is_err(),
            "a dead scratch must fail the join's seed"
        );
        {
            let g = ex.inner.lock_ok();
            assert!(matches!(g.slots[0].mode, SlotMode::SevenZ));
            assert!(
                g.slots[0].chase.is_some(),
                "the join bailed out leaving a SevenZ slot with no chase"
            );
            assert!(
                g.slots[0].sevenz.is_some(),
                "the set handle went with the chase, or a demote cannot \
                 take the container down"
            );
        }
        // The span that used to hit the impossible arm.
        let s = (n - 1) * art;
        ex.write(0, "big.7z.002", two.len() as u64, s as u64, &two[s..])
            .expect("a later span for the joined slot must still route");
        let rep = ex.finish().unwrap();
        assert!(!rep.fallbacks.is_empty(), "the failed join must demote");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The case step 3 exists for, and the reason it had to wait for
    /// step 2: a split set BIGGER than the retention cap. Every part
    /// drops behind independently into its own `.7z.NNN` path, and a
    /// part the engine has read straight past releases whole. Without
    /// trimming this could only ever demote - which is why multipart was
    /// worth 0.04% of posted bytes before it and ~4% after.
    #[test]
    fn sevenz_multipart_set_over_the_cap_trims_and_streams() {
        let f = noisy(24 << 20, 143);
        let arch = sevenz_archive(
            &[("F.bin", &f)],
            Some(vec![sevenz_rust2::EncoderConfiguration::new(
                sevenz_rust2::EncoderMethod::COPY,
            )]),
            false,
        );
        let parts = split_7z(&arch, 3);
        assert_eq!(parts.len(), 3);
        let dir = tmpdir("7z-split-trim");
        let ex = Arc::new(Extractor::new(&dir, 3, true));
        ex.anchor();
        // Copy fixture: the direct map would take it and there would be
        // nothing to trim - see `sevenz_trim_streams_an_archive_over_the_cap`.
        ex.set_sevenz_direct(false);
        ex.set_holds_cap(1); // floors at 8 MB, against a 24 MB container
        let chunk = 256 << 10;
        let put = |i: usize, off: usize, end: usize| {
            ex.write(
                i,
                &format!("big.7z.{:03}", i + 1),
                parts[i].len() as u64,
                off as u64,
                &parts[i][off..end.min(parts[i].len())],
            )
            .unwrap();
        };
        // Classify every part first, then deliver the tail. On a split
        // container the end header lives in the LAST part, so the parse
        // cannot even start until that part has registered - which is
        // exactly why the promote ladder front-loads it in the field.
        for i in 0..3 {
            put(i, 0, chunk);
        }
        // Part 1's SECOND article, before the tail. Since 702718687
        // (TODO 118.2 (b)) a 7z head whose size is one bare claim parks
        // instead of attaching, and on the download path the second
        // article repeating the claim is what brings the trust. Without
        // it here part 1 is still Unknown at the wait below, which then
        // answered `None` and waited for nothing: the body feed raced
        // the parse, and while the parse sits on the end header the
        // watermark reads EOF, so the pacing below passed every chunk
        // and part 1 crossed the 8 MB cap before `arm_trim` - a correct
        // held-bytes-cap demote, then 30 s per chunk pacing a dead
        // decoder. Native hardware won that race in about a millisecond;
        // qemu-user, where the one-shot parse runs as cold translated
        // code while the hot feed loop does not, lost it every night.
        put(0, chunk, 2 * chunk);
        let last = parts[2].len();
        put(2, last.saturating_sub(chunk * 2).max(chunk), last);
        // ONE bound over the whole feed. The per-step waits below are 30 s
        // EACH, and with ~96 chunks that is ~48 minutes in aggregate against
        // a 300 s harness cap: measured at load ~63 the sweep was KILLED at
        // the cap, which reports as a timeout and reads exactly like a
        // deadlock. The honest run is under a second, so this is ~100x that
        // and still well short of the cap, and a box slow enough to trip it
        // fails HERE, saying what it was waiting for.
        let overall = std::time::Instant::now() + std::time::Duration::from_secs(120);
        let deadline = overall.min(std::time::Instant::now() + std::time::Duration::from_secs(30));
        // Part 1 MUST have attached by now, and the container must have
        // opened: a `None` here used to break out as though the wait were
        // over, which is how this guard went silently void. Everything
        // below paces against a watermark that means nothing until the
        // trim is armed.
        let opened = loop {
            let c = sevenz_ctl(&ex, 0).expect(
                "part 1 never attached - its size trust did not arrive, so \
                 the wait for the parse would pace nothing",
            );
            if c.trim_ok.load(Ordering::Relaxed) {
                break true;
            }
            if std::time::Instant::now() >= deadline {
                break false;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        };
        assert!(
            opened,
            "the container did not open (trim never armed) inside the bound"
        );
        // Now the bodies, in container order, paced against the engine's
        // read position so the decoder stays in touch with the arrivals.
        let part_size = parts[0].len();
        let mut high = 0u64;
        for i in 0..3 {
            // Part 1's first two chunks went in above.
            let mut off = if i == 0 { 2 * chunk } else { chunk };
            while off < parts[i].len() {
                put(i, off, off + chunk);
                off += chunk;
                let fed = (i * part_size + off) as u64;
                let wait = std::time::Instant::now() + std::time::Duration::from_secs(30);
                loop {
                    let Some(c) = sevenz_ctl(&ex, i) else { break };
                    // A demote leaves the ctl in place and its watermark
                    // frozen, so waiting on it only burns the bound and
                    // then blames the box. Say what happened instead.
                    let mode = ex.inner.lock().unwrap().slots[i].mode;
                    assert!(
                        !matches!(mode, SlotMode::RarFallback | SlotMode::Discard),
                        "part {} demoted mid-feed ({mode:?}) at offset {off}: {:?}",
                        i + 1,
                        ex.inner.lock().unwrap().slot_fallbacks,
                    );
                    high = high.max(
                        ex.inner.lock().unwrap().slots[0]
                            .chase
                            .as_ref()
                            .map_or(0, |ch| ch.buf.base()),
                    );
                    let low = c.low_water.load(Ordering::Relaxed);
                    if low + (2 << 20) >= fed {
                        break;
                    }
                    assert!(
                        std::time::Instant::now() < overall,
                        "feed not finished inside the overall bound: part {} offset {off} \
                         of {}, decoder read position (low_water) {low} against {fed} fed, \
                         trim watermark {high} - the box is too loaded to pace the decoder, \
                         or the decoder has stopped reading",
                        i + 1,
                        parts[i].len(),
                    );
                    if std::time::Instant::now() > wait {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            }
        }
        let rep = ex.finish().unwrap();
        assert!(rep.fallbacks.is_empty(), "{:?}", rep.fallbacks);
        assert!(
            high > 0,
            "part 1 was never trimmed - the test proved nothing"
        );
        assert_eq!(std::fs::read(dir.join("F.bin")).unwrap(), f);
        assert_eq!(
            dir_files(&dir),
            vec!["F.bin".to_string()],
            "a part survived"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Arming the trim must RESET the watermark, not just flip the flag.
    /// The parse ends having read the end header, so the reader's
    /// position is at EOF when the map becomes known - measured exactly
    /// `total` on a real fixture. Arming against that leaves a window,
    /// until the engine seeks back to the first pack stream, in which a
    /// budget breach releases the whole buffer and the next read lands
    /// behind the trim point: a forfeit, and a spurious demote of
    /// precisely the large archive drop-behind exists for.
    #[test]
    fn arming_the_trim_forgets_the_open_phase_watermark() {
        let ctl = SevenZCtl::pending("x.7z".to_string());
        ctl.low_water.store(25_165_914, Ordering::Relaxed);
        ctl.arm_trim(false);
        assert_eq!(
            ctl.low_water.load(Ordering::Relaxed),
            0,
            "an EOF watermark survived into the trim path"
        );
        assert!(ctl.trim_ok.load(Ordering::Relaxed));
        // And a coder chain that needs history is refused outright.
        ctl.low_water.store(999, Ordering::Relaxed);
        ctl.arm_trim(true);
        assert_eq!(ctl.low_water.load(Ordering::Relaxed), 0);
        assert!(!ctl.trim_ok.load(Ordering::Relaxed));
    }

    /// A forfeit raised on ONE part must take the whole container.
    ///
    /// This is the shape of a silent total-data-loss bug: routing the
    /// budget/conflict forfeits through the single-slot demote let
    /// `fallback_slot` drain the container's whole sink list (every
    /// member shares one ctl), deleting the payload, while the other
    /// members stayed in `SevenZ` with the set un-aborted. The worker
    /// read on, wrote into a slot that had become `Discard` (which
    /// swallows writes), and returned Ok - so `sevenz_finish` took the
    /// survivors' SUCCESS path, dropped their retained bytes and
    /// unlinked their spilled prefixes. What survived was one orphaned
    /// `.7z.002`, no payload, and a job reporting completion.
    ///
    /// The assertion that matters is the last one: whatever else
    /// happens, every posted byte has to be somewhere.
    #[test]
    fn sevenz_multipart_forfeit_on_one_part_demotes_the_whole_container() {
        let f = payload(600_000, 144);
        let arch = sevenz_archive(&[("F.bin", &f)], None, false);
        let parts = split_7z(&arch, 3);
        let dir = tmpdir("7z-split-forfeit");
        let ex = Arc::new(Extractor::new(&dir, 3, true));
        ex.anchor();
        ex.set_sevenz_trim(false); // force the breach to demote, not trim
        for i in 0..3 {
            feed(
                &ex,
                i,
                &format!("big.7z.{:03}", i + 1),
                &parts[i],
                7000,
                90 + i as u64,
            );
        }
        // Wait for the worker to have finished SUCCESSFULLY. That is the
        // window the bug lives in: a forfeit arriving afterwards is never
        // seen by the worker (its liveness check only runs at the start
        // of each entry), so finish() would take the success path for
        // every member that was not the one named below.
        let ctl = sevenz_ctl(&ex, 0).expect("chase attached");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while std::time::Instant::now() < deadline {
            if matches!(*ctl.outcome.lock().unwrap(), Some(Ok(()))) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(
            matches!(*ctl.outcome.lock().unwrap(), Some(Ok(()))),
            "worker did not finish - the test never reaches the window"
        );
        // Forfeit through the same route a retention-cap breach takes,
        // naming only ONE member.
        {
            let mut g = ex.inner.lock().unwrap();
            let inner = &mut *g;
            ex.chase_forfeit(inner, 1, "held-bytes cap: chase memory")
                .unwrap();
        }
        let rep = ex.finish().unwrap();
        assert!(!rep.fallbacks.is_empty(), "the container must demote");
        // Every part on disk, byte-exact: the container is recoverable
        // by the disk post-pass exactly as it was before the chase.
        // (The payload is gone - the forfeit abandoned it - which is
        // correct; what must never happen is losing the parts too.)
        for i in 0..3 {
            assert_eq!(
                std::fs::read(dir.join(format!("big.7z.{:03}", i + 1))).unwrap(),
                parts[i],
                "part {} did not materialize",
                i + 1
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The part-name rule, which is the only thing that recognizes a
    /// continuation part - they carry no signature of their own.
    #[test]
    fn sevenz_part_names_parse() {
        assert_eq!(
            sevenz_part_name("Some.Release.7z.001"),
            Some(("some.release.7z".to_string(), 1))
        );
        assert_eq!(
            sevenz_part_name("Some.Release.7Z.012"),
            Some(("some.release.7z".to_string(), 12))
        );
        // Not split parts.
        assert_eq!(sevenz_part_name("plain.7z"), None);
        assert_eq!(sevenz_part_name("movie.mkv"), None);
        assert_eq!(sevenz_part_name("set.rar.001"), None);
        assert_eq!(sevenz_part_name("set.7z.000"), None);
        assert_eq!(sevenz_part_name("set.7z.abc"), None);
        assert_eq!(sevenz_part_name("set.7z.12345"), None);
    }

    /// A `.7z` several times the retention cap streams end to end: the
    /// engine's consumed prefix is dropped out of RAM into the archive's
    /// own path as it goes, and on success that partial file is removed,
    /// so the payload is the only thing left. Before trimming, an
    /// archive this size could only demote.
    #[test]
    fn sevenz_trim_streams_an_archive_over_the_cap() {
        let f = noisy(24 << 20, 130);
        // Copy codec: no compression, so "decode" keeps up with arrival
        // the way it does on the already-compressed video that is the
        // overwhelming majority of posted payload.
        let arch = sevenz_archive(
            &[("F.bin", &f)],
            Some(vec![sevenz_rust2::EncoderConfiguration::new(
                sevenz_rust2::EncoderMethod::COPY,
            )]),
            false,
        );
        assert!(arch.len() > 24 << 20, "fixture too small: {}", arch.len());
        let dir = tmpdir("7z-trim-stream");
        let ex = Arc::new(Extractor::new(&dir, 1, true));
        ex.anchor();
        // The drop-behind trim is a CHASE mechanism, and since the 7z
        // direct map (TODO 37 step 4, `extract::sevenz_map`) a Copy
        // container never chases - its members route straight to their
        // outputs, so there is nothing retained to trim. These fixtures
        // are Copy because Copy is the only codec whose decode keeps up
        // with a paced test feed; the trim is reached here by turning
        // the map off, and in production by every container the map
        // declines (LZMA2, BZip2, PPMd, encrypted, BCJ2).
        ex.set_sevenz_direct(false);
        ex.set_holds_cap(1); // floors at 8 MB, so the archive is 3x the cap
        let high_base = feed_paced_tail_first(&ex, 0, "big.7z", &arch, 256 << 10, 2 << 20, 0);
        let rep = ex.finish().unwrap();
        assert!(rep.fallbacks.is_empty(), "{:?}", rep.fallbacks);
        assert!(
            high_base > 0,
            "nothing was ever trimmed - the test proved nothing"
        );
        assert_eq!(std::fs::read(dir.join("F.bin")).unwrap(), f);
        assert_eq!(
            dir_files(&dir),
            vec!["F.bin".to_string()],
            "spilled archive survived"
        );
        assert_eq!(shape_of(&ex), ["7z", "one-pass"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The demote path stays free. Spilling into the archive's own path
    /// rather than a temp file means a chase that trims and THEN fails
    /// finds its prefix already in the right place: `fallback_slot`
    /// writes only what is still in RAM, and the materialized archive is
    /// whole and byte-exact.
    #[test]
    fn sevenz_trim_then_demote_materializes_byte_exact() {
        let f = noisy(24 << 20, 131);
        let arch = sevenz_archive(
            &[("F.bin", &f)],
            Some(vec![sevenz_rust2::EncoderConfiguration::new(
                sevenz_rust2::EncoderMethod::COPY,
            )]),
            false,
        );
        let dir = tmpdir("7z-trim-demote");
        let ex = Arc::new(Extractor::new(&dir, 1, true));
        ex.anchor();
        // Copy fixture: the direct map would take it and there would be
        // nothing to trim - see `sevenz_trim_streams_an_archive_over_the_cap`.
        ex.set_sevenz_direct(false);
        ex.set_holds_cap(1);
        // Stop short of the end so the chase cannot complete, then feed
        // the remainder and demote: the archive must still be exact.
        let chunk = 256 << 10;
        let high_base = feed_paced_tail_first(&ex, 0, "big.7z", &arch, chunk, 2 << 20, 4);
        assert!(
            high_base > 0,
            "nothing was ever trimmed - the test proved nothing"
        );
        {
            let mut g = ex.inner.lock().unwrap();
            let inner = &mut *g;
            ex.fallback_slot_or_group(inner, 0, "held-bytes cap: chase memory")
                .unwrap();
        }
        // The body chunks the demote never saw arrive afterwards, as
        // late articles would, and land in the materialized file.
        let tail_from = arch.len().saturating_sub(chunk * 2).max(chunk);
        let gap = tail_from - chunk * 4;
        ex.write(
            0,
            "big.7z",
            arch.len() as u64,
            gap as u64,
            &arch[gap..tail_from],
        )
        .unwrap();
        let rep = ex.finish().unwrap();
        assert!(
            rep.fallbacks
                .iter()
                .any(|(_, w)| w.contains("held-bytes cap: chase memory")),
            "{:?}",
            rep.fallbacks
        );
        assert_eq!(
            std::fs::read(dir.join("big.7z")).unwrap(),
            arch,
            "the materialized archive lost the trimmed prefix"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// What a failed read-back assertion in the trim tests has to say, and
    /// a bare boolean over [`Extractor::covered`] cannot: that predicate is
    /// TWO-SIDED at the trim point, and the two sides have entirely
    /// different causes - the spill never reached the slot's archive file
    /// below it, or the frontier buffer no longer holds the bytes above it.
    /// `windows-one-process` reported this as the six words "straddling
    /// window not covered" on 15 Sep 2026 and no lane could tell which side
    /// had gone, on a failure that reproduces on no other box.
    ///
    /// Re-reads the split as well as taking the caller's: the 7z worker
    /// keeps trimming while the assertion runs, so `base` at the failure is
    /// not necessarily the one the window was cut around.
    fn trim_split_report(ex: &Extractor, slot: usize, base_then: u64, lo: u64, hi: u64) -> String {
        let (mode, base_now, frontier_ram, frontier, writer) = {
            let inner = ex.inner.lock().unwrap();
            let s = &inner.slots[slot];
            let ch = s.chase.as_ref();
            (
                format!("{:?}", s.mode),
                ch.map(|c| c.buf.base()),
                ch.map(|c| c.buf.frontier_ram_edge()),
                ch.map(|c| c.buf.frontier()),
                s.writer.as_ref().map(|w| w.covered_intervals(lo, hi - lo)),
            )
        };
        format!(
            "mode={mode} base_then={base_then} base_now={base_now:?} \
             frontier_ram={frontier_ram:?} frontier={frontier:?} \
             writer_in_window={writer:?} slot_in_window={:?}",
            ex.covered_intervals(slot, lo, hi - lo)
        )
    }

    /// PAR2 read-back has to work over a trimmed prefix, or a job whose
    /// archive is being trimmed reports its own blocks bad. The slot's
    /// coverage and read paths split at the trim point: below it the
    /// spilled archive file answers, above it the buffer does.
    #[test]
    fn sevenz_trim_keeps_the_slot_readable_across_the_split() {
        let f = noisy(24 << 20, 132);
        let arch = sevenz_archive(
            &[("F.bin", &f)],
            Some(vec![sevenz_rust2::EncoderConfiguration::new(
                sevenz_rust2::EncoderMethod::COPY,
            )]),
            false,
        );
        let dir = tmpdir("7z-trim-readback");
        let ex = Arc::new(Extractor::new(&dir, 1, true));
        ex.anchor();
        // Copy fixture: the direct map would take it and there would be
        // nothing to trim - see `sevenz_trim_streams_an_archive_over_the_cap`.
        ex.set_sevenz_direct(false);
        ex.set_holds_cap(1);
        let chunk = 256 << 10;
        let high_base = feed_paced_tail_first(&ex, 0, "big.7z", &arch, chunk, 2 << 20, 4);
        assert!(
            high_base > 0,
            "nothing was ever trimmed - the test proved nothing"
        );
        let buf = ex.inner.lock().unwrap().slots[0]
            .chase
            .as_ref()
            .unwrap()
            .buf
            .clone();
        // A window straddling the trim point needs LIVE bytes ABOVE it,
        // and the paced feed does not leave any on a starved box: the
        // engine sprints to the arrival frontier, the trim follows its
        // watermark there, and `base` ends up exactly at the end of the
        // RAM run with nothing above it but the withheld hole. That is
        // the same starvation shape
        // `sevenz_identical_redelivery_below_the_trim_point_streams_on`
        // below records, and it is how this test failed in nightly's
        // `windows-one-process` on 15 Sep 2026 (run 35024269426, 646 s
        // for a lib that is 60 s on the dev Mac) while every nextest job
        // on the same commit was green - a bare "not covered" over a
        // window whose upper half had never arrived. Reproduced the same
        // night on a 16-core Windows laptop, ten copies of this test
        // pinned to the same two cores: 1 failure in 70 runs. Piling on
        // copies does NOT do it - 48 unpinned dilated the test 3.5x and
        // reproduced nothing. The shape to recreate is the FEEDING
        // thread losing its slice to the worker inside one process,
        // which is narrow cores, not many processes.
        //
        // So BUILD the straddle instead of hoping the pacing left one.
        // Freezing the decode is the load-bearing half and delivering a
        // chunk is not enough on its own: the buffer notifies `arrived`
        // as the span lands and the engine reads it back with no
        // extractor lock, so on two cores it consumed the new chunk and
        // the same write's trim followed it straight to the new
        // frontier - 4 failures in 170 with the feed alone.
        // `set_paused` takes the buffer's own state lock and every
        // reader checks `paused` under it, so after this call the engine
        // can only ever have served bytes that arrived BEFORE the chunk
        // below. The watermark therefore stays at or under `at`, the
        // trim that runs on that write cuts no further, and no later
        // trim can run at all: the 7z trim fires only on the span path
        // (`chase_span` and the attach, both under the routing lock),
        // and this is the last write. The split is fixed and the run
        // above it is a whole chunk deep.
        buf.set_paused(true);
        let at = buf.frontier_ram_edge() as usize;
        let upto = (at + chunk).min(arch.len());
        ex.write(0, "big.7z", arch.len() as u64, at as u64, &arch[at..upto])
            .unwrap();
        let (base, ram_edge) = (buf.base(), buf.frontier_ram_edge());
        assert!(
            base >= 4096,
            "nothing was spilled below the trim point - the test proved \
             nothing: base={base}"
        );
        assert!(
            ram_edge >= base + 4096,
            "nothing live above the trim point - the test proved nothing: \
             base={base} ram_edge={ram_edge} (delivered {at}..{upto})"
        );
        // A window straddling the trim point: half off disk, half out of
        // the frontier buffer, and it has to read as the archive does.
        let lo = (base - 4096) as usize;
        let hi = (base + 4096) as usize;
        assert!(
            ex.covered(0, lo as u64, (hi - lo) as u64),
            "straddling window [{lo}, {hi}) not covered: {}",
            trim_split_report(&ex, 0, base, lo as u64, hi as u64)
        );
        let mut got = vec![0u8; hi - lo];
        ex.read_at(0, lo as u64, &mut got).unwrap();
        assert_eq!(got, arch[lo..hi], "read across the trim point differs");
        // And the very first bytes, long since spilled.
        assert!(ex.covered(0, 0, 4096));
        let mut head = vec![0u8; 4096];
        ex.read_at(0, 0, &mut head).unwrap();
        assert_eq!(head, arch[..4096]);
        // Let the worker go again before the extractor drops: a reader
        // parked on a pause nothing clears is a wedge, not a tidy-up
        // (the `Parked` arm in `frontier.rs`'s own drop test).
        buf.set_paused(false);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The trim gate: NZBFAST_NO_7Z_TRIM=1 parses as off, and with it off
    /// an archive over the cap demotes exactly as it did before trimming
    /// existed. The env PARSE is asserted on the pure helper for the same
    /// parallel-runner reason as `nested_disabled_by_env`.
    #[test]
    fn sevenz_trim_disabled_by_env() {
        assert!(sevenz_trim_env_off_value(Some("1")));
        assert!(!sevenz_trim_env_off_value(Some("0")));
        assert!(!sevenz_trim_env_off_value(None));

        let f = noisy(24 << 20, 133);
        let arch = sevenz_archive(
            &[("F.bin", &f)],
            Some(vec![sevenz_rust2::EncoderConfiguration::new(
                sevenz_rust2::EncoderMethod::COPY,
            )]),
            false,
        );
        let dir = tmpdir("7z-trim-gate");
        let ex = Arc::new(Extractor::new(&dir, 1, true));
        ex.anchor();
        // Copy fixture: the direct map would take it and there would be
        // nothing to trim - see `sevenz_trim_streams_an_archive_over_the_cap`.
        ex.set_sevenz_direct(false);
        assert!(
            ex.inner.lock().unwrap().sevenz_trim_on,
            "gate must default on"
        );
        ex.set_sevenz_trim(false);
        ex.set_holds_cap(1);
        let high_base = feed_paced_tail_first(&ex, 0, "big.7z", &arch, 256 << 10, 2 << 20, 0);
        let rep = ex.finish().unwrap();
        assert_eq!(high_base, 0, "the gate did not stop the trim");
        assert!(
            rep.fallbacks
                .iter()
                .any(|(_, w)| w.contains("held-bytes cap: chase memory")),
            "{:?}",
            rep.fallbacks
        );
        assert_eq!(std::fs::read(dir.join("big.7z")).unwrap(), arch);
        // Since TODO 213 item 2 a cap forfeit KEEPS the member's
        // committed prefix for the disk pass to resume from, so "no
        // partial survived" is no longer the test - the RAR arm's
        // invariant is, and it is the same one for both container
        // families by construction.
        assert_resume_ledger_honest(&dir, "F.bin", &rep, &f);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A span landing BELOW the trim point is judged against the DISK
    /// copy - the spill wrote those bytes at identity offsets, so the
    /// buffer's caller reads them back and compares. DIFFERING bytes
    /// are a repair rewrite: the file takes the new bytes (so the
    /// materialized archive carries them) and the chase forfeits,
    /// because anything the engine decoded from that range came from
    /// the old copy. The identical twin below pins the benign half.
    #[test]
    fn sevenz_span_below_the_trim_point_forfeits_and_corrects_the_file() {
        let f = noisy(24 << 20, 135);
        let arch = sevenz_archive(
            &[("F.bin", &f)],
            Some(vec![sevenz_rust2::EncoderConfiguration::new(
                sevenz_rust2::EncoderMethod::COPY,
            )]),
            false,
        );
        let dir = tmpdir("7z-trim-rewrite");
        let ex = Arc::new(Extractor::new(&dir, 1, true));
        ex.anchor();
        // Copy fixture: the direct map would take it and there would be
        // nothing to trim - see `sevenz_trim_streams_an_archive_over_the_cap`.
        ex.set_sevenz_direct(false);
        ex.set_holds_cap(1);
        let chunk = 256 << 10;
        let high_base = feed_paced_tail_first(&ex, 0, "big.7z", &arch, chunk, 2 << 20, 4);
        assert!(
            high_base > 0,
            "nothing was ever trimmed - the test proved nothing"
        );
        let base = ex.inner.lock().unwrap().slots[0]
            .chase
            .as_ref()
            .unwrap()
            .buf
            .base();
        // A rewrite of a long-spilled range, with DIFFERENT bytes - the
        // poster-side damage shape the conflict guard exists for.
        let at = (base / 2) as usize;
        let mut fixed = arch[at..at + 8192].to_vec();
        fixed[0] ^= 0xff;
        ex.write(0, "big.7z", arch.len() as u64, at as u64, &fixed)
            .unwrap();
        // Deliver the rest so nothing is missing but the forfeit.
        let tail_from = arch.len().saturating_sub(chunk * 2).max(chunk);
        let gap = tail_from - chunk * 4;
        ex.write(
            0,
            "big.7z",
            arch.len() as u64,
            gap as u64,
            &arch[gap..tail_from],
        )
        .unwrap();
        let rep = ex.finish().unwrap();
        assert!(
            rep.fallbacks
                .iter()
                .any(|(_, w)| w.contains("repair rewrote chased bytes")),
            "the chase did not forfeit: {:?}",
            rep.fallbacks
        );
        assert!(
            !dir.join("F.bin").exists(),
            "partial output survived the forfeit"
        );
        let mut want = arch.clone();
        want[at..at + 8192].copy_from_slice(&fixed);
        assert_eq!(
            std::fs::read(dir.join("big.7z")).unwrap(),
            want,
            "the materialized archive kept the stale bytes"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The benign twin of the case above, and the windows-unit flake of
    /// 28/30 Aug 2026 (runs 33191713092, 33320045978) pinned
    /// deterministically: a redelivery of byte-IDENTICAL data below the
    /// trim point is NOT a repair rewrite and must not forfeit the
    /// chase. The multipart streaming test predelivers the last part's
    /// tail (the promote ladder's shape) and then refeeds the same
    /// range in its body loop; on a starved runner the engine sprints
    /// to EOF and trims past the tail between two puts, so the refeed
    /// landed below `base` and the old unconditional `mark_conflict`
    /// demoted all three parts with "repair rewrote chased bytes".
    /// The spilled copy is on disk at identity offsets, so the arm can
    /// compare instead of assuming: identical bytes stream on, and the
    /// sibling above pins that differing bytes still forfeit.
    #[test]
    fn sevenz_identical_redelivery_below_the_trim_point_streams_on() {
        let f = noisy(24 << 20, 136);
        let arch = sevenz_archive(
            &[("F.bin", &f)],
            Some(vec![sevenz_rust2::EncoderConfiguration::new(
                sevenz_rust2::EncoderMethod::COPY,
            )]),
            false,
        );
        let dir = tmpdir("7z-trim-dup-refeed");
        let ex = Arc::new(Extractor::new(&dir, 1, true));
        ex.anchor();
        // Copy fixture: the direct map would take it and there would be
        // nothing to trim - see `sevenz_trim_streams_an_archive_over_the_cap`.
        ex.set_sevenz_direct(false);
        ex.set_holds_cap(1);
        let chunk = 256 << 10;
        let high_base = feed_paced_tail_first(&ex, 0, "big.7z", &arch, chunk, 2 << 20, 4);
        assert!(
            high_base > 0,
            "nothing was ever trimmed - the test proved nothing"
        );
        let base = ex.inner.lock().unwrap().slots[0]
            .chase
            .as_ref()
            .unwrap()
            .buf
            .base();
        // The same delivery as the sibling, with the ONE difference
        // that decides the verdict: the bytes agree with what the trim
        // spilled.
        let at = (base / 2) as usize;
        ex.write(
            0,
            "big.7z",
            arch.len() as u64,
            at as u64,
            &arch[at..at + 8192],
        )
        .unwrap();
        // Close the withheld gap so the decode can finish.
        let tail_from = arch.len().saturating_sub(chunk * 2).max(chunk);
        let gap = tail_from - chunk * 4;
        ex.write(
            0,
            "big.7z",
            arch.len() as u64,
            gap as u64,
            &arch[gap..tail_from],
        )
        .unwrap();
        let rep = ex.finish().unwrap();
        assert!(
            rep.fallbacks.is_empty(),
            "an identical refeed below the trim point demoted: {:?}",
            rep.fallbacks
        );
        assert_eq!(std::fs::read(dir.join("F.bin")).unwrap(), f);
        assert_eq!(
            dir_files(&dir),
            vec!["F.bin".to_string()],
            "the container survived a clean stream"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The BCJ2 opt-out reads the coder map, which is known from the end
    /// header before any payload byte is touched. The encoder half of
    /// sevenz-rust2 cannot WRITE a BCJ2 archive, so the positive case has
    /// no in-process fixture; what is pinned here is that the predicate
    /// runs against a real parsed archive and clears the ordinary chains,
    /// which is what decides whether trimming is allowed at all.
    #[test]
    fn sevenz_needs_history_clears_the_ordinary_coder_chains() {
        let f = payload(200_000, 134);
        for (tag, methods) in [
            ("lzma2", None),
            (
                "copy",
                Some(vec![sevenz_rust2::EncoderConfiguration::new(
                    sevenz_rust2::EncoderMethod::COPY,
                )]),
            ),
        ] {
            let arch = sevenz_archive(&[("F.bin", &f)], methods, false);
            let reader = sevenz_rust2::ArchiveReader::new(
                std::io::Cursor::new(arch),
                sevenz_rust2::Password::empty(),
            )
            .unwrap();
            assert!(
                !Extractor::sevenz_needs_history(reader.archive()),
                "{tag} must be trimmable"
            );
        }
    }

    /// A root that never called [`Extractor::anchor`] has no handle for
    /// a chase worker to reach it through, so a posted `.7z` declines
    /// and materializes. That is the safe direction (it is exactly the
    /// pre-TODO-37 behaviour), and pinning it here says so out loud -
    /// the alternative reading, "the guard lift did nothing", would look
    /// identical from the output directory.
    #[test]
    fn sevenz_top_level_declines_without_an_anchor() {
        let f = payload(150_000, 127);
        let arch = sevenz_archive(&[("F.bin", &f)], None, false);
        let dir = tmpdir("7z-top-unanchored");
        let ex = Extractor::new(&dir, 1, true); // no Arc, no anchor
        feed(&ex, 0, "release.7z", &arch, 7000, 55);
        let rep = ex.finish().unwrap();
        assert!(rep.fallbacks.is_empty(), "{:?}", rep.fallbacks);
        assert_eq!(dir_files(&dir), vec!["release.7z".to_string()]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A resumed run never chases: extraction is disabled wholesale, so
    /// every slot classifies Plain on its first span and the posted .7z
    /// lands on disk. That is what keeps the journal honest - chase
    /// bytes are held in RAM and never recorded as persisted, so a
    /// resumed job that re-entered the chase would re-download the whole
    /// archive to fill a buffer it then throws away.
    #[test]
    fn sevenz_top_level_never_chases_on_a_resumed_run() {
        let f = payload(160_000, 126);
        let arch = sevenz_archive(&[("F.bin", &f)], None, false);
        let dir = tmpdir("7z-top-resume");
        let ex = Arc::new(Extractor::with_resume(&dir, 1, false, true));
        ex.anchor();
        feed(&ex, 0, "release.7z", &arch, 7000, 54);
        let rep = ex.finish().unwrap();
        assert!(rep.fallbacks.is_empty(), "{:?}", rep.fallbacks);
        assert_eq!(std::fs::read(dir.join("release.7z")).unwrap(), arch);
        assert_eq!(dir_files(&dir), vec!["release.7z".to_string()]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The 7z gates: NZBFAST_NO_NESTED_7Z=1 parses as off, and the
    /// runtime setter drives the same latch - with it off, an inner .7z
    /// materializes exactly as before the 7z path existed (nested
    /// routing itself stays on). The env PARSE is asserted on the pure
    /// helper for the same parallel-runner reason as
    /// `nested_disabled_by_env`.
    #[test]
    fn sevenz_disabled_by_env() {
        assert!(sevenz_env_off_value(Some("1")));
        assert!(!sevenz_env_off_value(Some("0")));
        assert!(!sevenz_env_off_value(None));

        let f = payload(140_000, 113);
        let arch = sevenz_archive(&[("F.bin", &f)], None, false);
        let outer = store_outer("inner.7z", &arch);
        let dir = tmpdir("7z-gate");
        let ex = Extractor::new(&dir, 1, true);
        assert!(ex.inner.lock().unwrap().sevenz_on, "gate must default on");
        ex.set_nested_sevenz(false);
        feed(&ex, 0, "v.rar", &outer, 7000, 49);
        let rep = ex.finish().unwrap();
        assert!(rep.fallbacks.is_empty(), "{:?}", rep.fallbacks);
        assert_eq!(std::fs::read(dir.join("inner.7z")).unwrap(), arch);
        assert!(!dir.join("F.bin").exists());
        assert_eq!(dir_files(&dir), vec!["inner.7z".to_string()]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Cancel semantics: dropping an extractor mid-7z-chase aborts the
    /// buffer and the worker exits - the drop returns instead of
    /// hanging on bytes that will never arrive.
    #[test]
    fn sevenz_worker_exits_on_extractor_drop() {
        let f = noisy(300_000, 114);
        let arch = sevenz_archive(&[("F.bin", &f)], None, false);
        let outer = store_outer("inner.7z", &arch);
        assert!(outer.len() > 4000, "fixture too small: {}", outer.len());
        let dir = tmpdir("7z-drop");
        let ex = Extractor::new(&dir, 1, true);
        // Enough for the sniff + 7z attach, then abandon the job.
        ex.write(0, "v.rar", outer.len() as u64, 0, &outer[..4000])
            .unwrap();
        drop(ex);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// A 7z header may carry kMainStreamsInfo BLOCKS and no kFilesInfo at
/// all: the files section is optional and `read_header` accepted it.
/// `calculate_stream_map` ran only inside `read_files_info`, though, so
/// the archive parsed Ok with an EMPTY stream map, and every decode path
/// then indexed it - `block_first_pack_stream_index[block_index]` on a
/// zero-length Vec is an index-out-of-bounds PANIC, raised on the 7z
/// chase thread, which has no catch_unwind. One crafted archive.
///
/// The fixture is hand-built rather than written by the encoder, because
/// no encoder emits this shape - that is the point.
///
/// NEGATIVE CONTROL, run: remove the `else { calculate_stream_map }` arm
/// from `read_header` and this test aborts the harness with
/// "index out of bounds: the len is 0 but the index is 0".
#[cfg(test)]
mod headerless_files_tests {
    /// 7z "number" encoding, the inverse of the reader's `ReadNumber`:
    /// the first byte's top `i` bits say how many little-endian low
    /// bytes follow, and its remaining low bits carry the high part.
    fn num(v: u64) -> Vec<u8> {
        for i in 0..8u32 {
            if i == 7 || v < (1u64 << (7 * (i + 1))) {
                let high = (v >> (8 * i)) as u8;
                let flag = if i == 0 {
                    0u8
                } else {
                    ((0xFFu16 << (8 - i)) & 0xFF) as u8
                };
                let mut out = vec![flag | high];
                for b in 0..i {
                    out.push((v >> (8 * b)) as u8);
                }
                return out;
            }
        }
        unreachable!("the loop returns at i == 7 at the latest")
    }

    /// kHeader{ kMainStreamsInfo{ kPackInfo, kUnpackInfo }, kEnd } - and
    /// deliberately NO kFilesInfo.
    fn header_without_files_info(pack_size: u64, unpack_size: u64) -> Vec<u8> {
        let mut h = vec![0x01u8]; // kHeader
        h.push(0x04); // kMainStreamsInfo
        h.push(0x06); // kPackInfo
        h.extend(num(0)); // packPos
        h.extend(num(1)); // numPackStreams
        h.push(0x09); // kSize
        h.extend(num(pack_size));
        h.push(0x00); // kEnd of PackInfo
        h.push(0x07); // kUnpackInfo
        h.push(0x0B); // kFolder
        h.extend(num(1)); // numFolders
        h.push(0x00); // external = 0
        h.extend(num(1)); // numCoders in this folder
        // Coder flags: idSize 1, attributes present (0x20).
        h.push(0x21);
        h.push(0x21); // coder id 0x21 = LZMA2
        h.extend(num(1)); // propsSize
        h.push(0x18); // LZMA2 dictionary prop
        h.push(0x0C); // kCodersUnpackSize
        h.extend(num(unpack_size));
        h.push(0x00); // kEnd of UnpackInfo
        h.push(0x00); // kEnd of StreamsInfo
        h.push(0x00); // kEnd of Header
        h
    }

    /// Wraps `header` in the 32-byte signature header, with both CRCs
    /// correct so the archive is REFUSED for its content and not for
    /// being malformed.
    fn archive_with(header: &[u8], pack: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&[b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C]); // magic
        out.extend_from_slice(&[0x00, 0x04]); // version
        let start_crc_at = out.len();
        out.extend_from_slice(&[0; 4]); // startHeaderCRC, filled below
        let start_header_at = out.len();
        out.extend_from_slice(&(pack.len() as u64).to_le_bytes()); // nextHeaderOffset
        out.extend_from_slice(&(header.len() as u64).to_le_bytes()); // nextHeaderSize
        out.extend_from_slice(&crc32fast::hash(header).to_le_bytes()); // nextHeaderCRC
        let start_header = out[start_header_at..start_header_at + 20].to_vec();
        out[start_crc_at..start_crc_at + 4]
            .copy_from_slice(&crc32fast::hash(&start_header).to_le_bytes());
        out.extend_from_slice(pack);
        out.extend_from_slice(header);
        out
    }

    /// A Copy folder holding two sub-streams: a 0-byte `e.bin` whose
    /// declared CRC is `empty_crc`, and a 3-byte `a.bin`.
    fn zero_length_entry_archive(empty_crc: u32) -> Vec<u8> {
        let pack = b"abc".to_vec();
        let mut h = vec![0x01u8, 0x04]; // kHeader, kMainStreamsInfo
        h.push(0x06); // kPackInfo
        h.extend(num(0));
        h.extend(num(1));
        h.push(0x09);
        h.extend(num(3));
        h.push(0x00);
        h.push(0x07); // kUnpackInfo
        h.push(0x0B);
        h.extend(num(1));
        h.push(0x00);
        h.extend(num(1)); // one coder
        h.push(0x01); // idSize 1, no attributes
        h.push(0x00); // Copy
        h.push(0x0C);
        h.extend(num(3));
        h.push(0x00);
        h.push(0x08); // kSubStreamsInfo
        h.push(0x0D);
        h.extend(num(2));
        h.push(0x09);
        h.extend(num(0)); // first sub-stream: 0 bytes
        h.push(0x0A); // kCRC
        h.push(0x01); // all defined
        h.extend_from_slice(&empty_crc.to_le_bytes());
        h.extend_from_slice(&crc32fast::hash(b"abc").to_le_bytes());
        h.push(0x00);
        h.push(0x00); // end of StreamsInfo
        h.push(0x05); // kFilesInfo
        h.extend(num(2));
        let mut names = vec![0u8]; // external = 0
        for n in ["e.bin", "a.bin"] {
            for u in n.encode_utf16().chain([0]) {
                names.extend_from_slice(&u.to_le_bytes());
            }
        }
        h.push(0x11); // kName
        h.extend(num(names.len() as u64));
        h.extend(names);
        h.push(0x00); // end of FilesInfo
        h.push(0x00); // end of Header
        archive_with(&h, &pack)
    }

    /// N-UNP-30's chase half (19 Nov 2026 Neon sweep): `sevenz_run`
    /// answered a 0-byte entry with an empty write and never read its
    /// stream, so the verifying reader's zero-length CRC check never ran
    /// and a 0-byte entry declaring a non-zero CRC one-passed - where
    /// the disk arm, whose io::copy reads, refuses it.
    /// NEGATIVE CONTROL, run: without the drain the bad set one-passes.
    #[test]
    fn a_zero_length_entry_with_a_wrong_crc_does_not_one_pass() {
        use crate::extract::Extractor;
        use crate::extract::testutil::*;
        use std::sync::Arc;
        // The fixture itself: the library refuses it once the stream is read.
        let bad = zero_length_entry_archive(0xDEAD_BEEF);
        let mut reader = sevenz_rust2::ArchiveReader::new(
            std::io::Cursor::new(bad.clone()),
            sevenz_rust2::Password::empty(),
        )
        .unwrap();
        let read = reader.for_each_entries(|_e, r| {
            std::io::copy(r, &mut std::io::sink())?;
            Ok(true)
        });
        assert!(
            read.is_err(),
            "fixture: the library must refuse the bad CRC"
        );
        for (label, arch, ok) in [
            ("good", zero_length_entry_archive(0), true),
            ("bad", bad, false),
        ] {
            let dir = tmpdir(&format!("nunp30-zero-len-{label}"));
            let ex = Arc::new(Extractor::new(&dir, 1, true));
            ex.anchor();
            ex.write(0, "release.7z", arch.len() as u64, 0, &arch)
                .unwrap();
            let rep = finish_within(&ex, 60).unwrap();
            assert_eq!(rep.fallbacks.is_empty(), ok, "{label}: {:?}", rep.fallbacks);
            if ok {
                assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), b"abc");
                assert_eq!(std::fs::read(dir.join("e.bin")).unwrap(), b"");
            } else {
                assert!(
                    !rep.extracted.iter().any(|(n, _)| n == "e.bin"),
                    "{label}: {:?}",
                    rep.extracted
                );
            }
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn a_header_with_blocks_and_no_files_info_is_refused_not_panicked_on() {
        let pack = vec![0u8; 64];
        let arch = archive_with(&header_without_files_info(64, 4096), &pack);

        let mut reader = sevenz_rust2::ArchiveReader::new(
            std::io::Cursor::new(arch),
            sevenz_rust2::Password::empty(),
        )
        .expect("the header is well formed - it is the CONTENT that is impossible");
        // Whatever the verdict, it must BE a verdict. Before the fix
        // this line did not return at all: it panicked inside the
        // vendored reader, on a thread the chase spawns without
        // catch_unwind, so the process took the hit rather than the
        // archive being refused.
        //
        // Either answer is acceptable and both are reached: with no
        // kSubStreamsInfo the block declares no sub-streams, so the
        // decode simply yields nothing; a variant that declares some is
        // refused by the files-range guard. What must never happen is a
        // panic, and no entry may be produced out of an archive that
        // names none.
        let mut seen = 0usize;
        let outcome = reader.for_each_entries(|_e, _r| {
            seen += 1;
            Ok(true)
        });
        assert_eq!(
            seen, 0,
            "an archive whose header declares no files cannot yield one"
        );
        if let Err(e) = outcome {
            let msg = e.to_string();
            assert!(
                msg.contains("stream map") || msg.contains("sub-streams") || msg.contains("pack"),
                "an unexpected refusal reason: {msg}"
            );
        }
    }
}
