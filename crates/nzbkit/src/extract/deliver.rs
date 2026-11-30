//! Delivery: how a decoded span reaches its writer once routing has
//! decided where it belongs. The plain write-through and the chain-shared
//! output-name claim, forwarded (child) and routed delivery with the
//! re-resolve loop that survives a group merge, the off-lock flushes of
//! the pending forward/promote queues, the header-byte stash for
//! byte-exact reconstruction, and the tail-prefetch promote that walks up
//! the nesting chain one lock at a time. Split out of extract/mod.rs
//! (TODO 106 size gate) as a second `impl Extractor`; callers in the
//! parent reach the methods through `pub(super)`.

use super::*;

impl Extractor {
    /// Queue a plain write of the whole span (lock held; write happens
    /// after it drops).
    pub(super) fn plain_job(
        &self,
        inner: &mut Inner,
        slot: usize,
        offset: u64,
        data: &[u8],
        jobs: &mut Vec<WriteJob>,
    ) -> io::Result<()> {
        let w = self.ensure_plain_writer(inner, slot)?;
        jobs.push(WriteJob {
            writer: w,
            file_off: offset,
            src_start: 0,
            len: data.len(),
            crypto: None,
            repair: false,
        });
        Ok(())
    }

    pub(super) fn ensure_plain_writer(
        &self,
        inner: &mut Inner,
        slot: usize,
    ) -> io::Result<Arc<FileWriter>> {
        if inner.slots[slot].writer.is_none() {
            let s = &inner.slots[slot];
            let base = if s.name.is_empty() {
                format!("slot{slot:03}")
            } else {
                s.name.clone()
            };
            // Tree-preserving: a member path that is provably safe keeps
            // its directory structure (a VIDEO_TS tree has to stay a
            // tree to play); anything else flattens exactly as before.
            let mut fname = sanitize_out_name(&base);
            // A directory already at the name counts as taken only for
            // an EXTRACTED member (depth > 0). Level 0's plain files are
            // the posted files themselves, and a directory standing in
            // one's place stays the refusal that halts the job
            // (e2e_refused's EISDIR leg pins that on purpose).
            Self::claim_name(inner, slot, &mut fname, self.depth > 0);
            // The same two bounds as `inner_writer`, and for the same
            // reason: with nested routing on (the default) a group's inner
            // files are forwarded to the CHILD, so a non-archive inner
            // file materializes HERE, at depth > 0, with the slot size the
            // parent forwarded - i.e. the poster's declared
            // `unpacked_size`. At level 0 the slot size comes from the NZB
            // and is below the posted ceiling by construction, so the cap
            // never binds there and preallocation is untouched.
            let size = inner.slots[slot].size;
            let cap = inner.limits.prealloc_cap();
            // ANCHORED ON THE OUTPUT ROOT, not on a path: the
            // directories the member name needs are made and the
            // payload is opened inside the last of them, so no
            // component below `out_dir` is re-resolved between the
            // check and the write. See `FileWriter::create_under`.
            let w = if self.resume {
                FileWriter::create_resume_under(&self.out_dir, &fname, size, cap)?
            } else {
                FileWriter::create_under(&self.out_dir, &fname, size, cap)?
            };
            // Only a NESTED plain file is extraction output. Level 0's
            // plain files are the downloaded volumes themselves, which the
            // disk-path `BombGuardWriter` does not count either.
            //
            // The prefix hash rides the same condition: a nested plain
            // writer is what a chase sink settles into, so it is the only
            // shape `retain_slot_output` can ever hand to the resume
            // ledger - and the ledger records nothing without a hash
            // (TODO 217). Level 0 stays unhashed so the per-byte download
            // path pays nothing.
            // The job's feeding signal rides every writer this chain
            // makes (round 44) - see `Extractor::set_feeding`. Attached
            // here rather than at each caller so a member discovered
            // half way through a download inherits it with nobody
            // walking the writer table.
            let w = w.with_feeding(self.feeding.clone());
            let w = if self.depth > 0 {
                w.with_budget(inner.limits.budget.clone())
                    .with_prefix_hash()
            } else {
                w
            };
            inner.slots[slot].writer = Some(Arc::new(w));
        }
        Ok(inner.slots[slot].writer.clone().unwrap())
    }

    /// Claim an output filename in the chain-shared set, disambiguating
    /// on collision. Shared with nested children, so a child's plain file
    /// can never silently overwrite (or be overwritten by) another
    /// level's output of the same name.
    ///
    /// `member` says the name is an EXTRACTED member's, and then a
    /// DIRECTORY already standing at it under the output root is a taken
    /// name too, so the member gets the next free name exactly as a
    /// file-name collision does (TODO 358 item 6 follow-up). Without it
    /// the create-open met EISDIR (access denied on Windows), which since
    /// item 6 halts the whole job with a "check its permissions" verdict
    /// for what is a name clash inside the archive's own output - a
    /// member `Extras` beside a folder `Extras/` another member made, or
    /// one the user already had. Only a real directory counts: a symlink
    /// at the name is left to the open, which refuses it as an alias.
    /// A posted file (level 0) passes `false`, so a directory in ITS
    /// place stays the refusal it was.
    pub(super) fn claim_name(inner: &Inner, slot: usize, out: &mut String, member: bool) {
        let fold = inner.fold_names;
        let dir_at = |name: &str| {
            member
                && std::fs::symlink_metadata(crate::disk::join_out_name(&inner.out_dir, name))
                    .is_ok_and(|m| m.is_dir())
        };
        let key = name_collision_key(fold, out);
        // A name THIS slot preclaimed is already its own: the §94 A
        // replay claims a restored file's name before feeding it back
        // through `write`, and the slot's own plain writer must then be
        // allowed to adopt that very file rather than disambiguate away
        // from it (which orphaned the restored bytes and left the
        // payload under `000-<name>`).
        // ...or one a slot of the same archive GROUP preclaimed: a §94 A
        // map-mode replay claims its SOURCE files under the volume's
        // slot, and the archive re-creating that member must adopt them
        // while a foreign archive's same-named member must not (F-03).
        if let Some(&pre) = inner.preclaimed.get(&key) {
            let group = |s: usize| inner.slots.get(s).and_then(|x| x.group.clone());
            if pre == slot || (group(pre).is_some() && group(pre) == group(slot)) {
                return;
            }
        }
        let mut names = inner.names_taken.lock_ok();
        if !dir_at(out) && names.insert(key) {
            return;
        }
        let mut n = 0usize;
        loop {
            // Capped at composition: `out` is a `sanitize_out_name`
            // result and is routinely AT the component cap, so a raw
            // `000-` prefix is a name `openat` refuses at the writer.
            // See `disk::disambiguated_out_name` for why the cap cannot
            // go at the write - this string is also the claim key.
            let cand = crate::disk::disambiguated_out_name(out, slot, n);
            if !dir_at(&cand) && names.insert(name_collision_key(fold, &cand)) {
                *out = cand;
                return;
            }
            n += 1;
        }
    }

    /// Plain write-through under the lock (fallback/drain paths where the
    /// data is locally owned).
    ///
    /// TODO 211 (b): a split HEAD's offsets are its joined volume's, so
    /// its plain writes route to the part files (`split_plain_span`) -
    /// this is the seam that makes a demote materialize the N posted
    /// parts rather than one container under part 1's name.
    pub(super) fn plain_span(
        &self,
        inner: &mut Inner,
        slot: usize,
        offset: u64,
        data: &[u8],
    ) -> io::Result<()> {
        if self.split_plain_span(inner, slot, offset, data)?.is_some() {
            return Ok(());
        }
        self.plain_span_own(inner, slot, offset, data)
    }

    /// [`Self::plain_span`] to the slot's OWN file, no split routing.
    pub(super) fn plain_span_own(
        &self,
        inner: &mut Inner,
        slot: usize,
        offset: u64,
        data: &[u8],
    ) -> io::Result<()> {
        let w = self.ensure_plain_writer(inner, slot)?;
        // A STATED LIMIT, not an oversight: the plain door, so a
        // conflicting overlap that reaches a file by THIS route is not
        // latched. `plain_span` has no `repair` flag, and threading one
        // through its ~20 callers (chase, holds, settle, split) would buy
        // little: the routes that reach here are the held-bytes-cap and
        // RAR-fallback re-routes, which deliberately rewrite IDENTICAL
        // bytes and say so at their own sites, plus the materialization
        // read-back, whose destination starts empty. An ordinary plain
        // article lands through the job loop in mod.rs, which is the door
        // that checks - measured 30 Aug 2026 against the M4-14a fixture.
        w.write_at(offset, data)?;
        // A drained held span landing plain (spill/overflow/fallback
        // during a drain): file offset == volume offset by definition.
        // Direct-path fallback rewrites run with refeed_active false and
        // stay unreported HERE. That is no longer a refetch-on-resume,
        // which is what this said until TODO 252 closed it on 23 Aug
        // 2026: a parked article whose bytes reached a MATERIALIZED
        // volume by one of those routes now completes off the volume's
        // own coverage map (`materialized_span_on_disk`, joined in
        // `flush_pending_r`) rather than off this placement trail. The
        // trail stays narrow on purpose - it vouches only for writes
        // whose identity offsets this path knows - and the disk oracle
        // is the wider claim, made where the destination can be asked.
        // The word doing the work in that sentence is PARKED: the
        // RAR-fallback re-route above this call returned `Persist::No`
        // until 17 Sep 2026, so the article it rewrote here was never
        // parked and the oracle was never asked about it. Both halves
        // are needed, and only the pair closes the e2e resume rig's
        // retry count.
        if inner.refeed_active {
            inner.push_late(LatePlacement {
                slot,
                frag: Frag {
                    // The out_dir-RELATIVE name, never the bare one (30 Aug 2026
                    // sweep): the resume journal resolves a fragment's file by
                    // joining this onto out_dir, and matches it against the `S`/`M`
                    // records, which carry `sanitize_out_name`'s tree form. A bare
                    // basename sent restore to `out_dir/x.vob` for a payload living
                    // at `out_dir/VIDEO_TS/x.vob` - every article whose bytes were
                    // in it refetched, and its crypto facts unfindable.
                    file: out_name_of(&inner.out_dir, &w.path),
                    file_off: offset,
                    vol_off: offset,
                    len: data.len() as u64,
                },
                crypto: false,
            });
        }
        Ok(())
    }

    /// Deliver queued child forwards. Never called with the routing lock
    /// held - each job re-resolves its destination in
    /// [`Self::deliver_routed`], so a slot that fell back (or a child
    /// slot a merge displaced) in any window still gets its bytes.
    pub(super) fn deliver_fwd(&self, pending: Vec<FwdJob>) -> io::Result<()> {
        // Every job runs even if one fails, and the first error is
        // returned (N-UNP-10): each is ANOTHER article's held bytes, and
        // a `?` on job 0 dropped the rest for good - the
        // `flush_pending_spills` rule.
        let mut first_err: Option<io::Error> = None;
        for j in pending {
            let p = match self.deliver_routed(
                j.parent_slot,
                j.vol_off,
                &j.name,
                j.size,
                j.file_off,
                &j.bytes,
                j.repair,
                None,
            ) {
                Ok(p) => p,
                Err(e) => {
                    first_err.get_or_insert(e);
                    continue;
                }
            };
            // A re-fed (drained-hold) forward has no caller composing
            // its Persist into an article record - surface the result
            // so the article that parked these bytes can still journal.
            // A PlacedCrypto one rides the SAME trail carrying its
            // crypto flag (TODO 27.2): it is what tells the journal
            // writer to complete the article into a `D` record. The
            // invariant that refusal protected is unchanged and now
            // holds by the flag rather than by silence - a held article
            // must never complete into an `R` record over
            // plaintext-once bytes.
            let placed = match p {
                Persist::Placed(cfrags) => Some((cfrags, false)),
                Persist::PlacedCrypto(cfrags) => Some((cfrags, true)),
                Persist::No | Persist::Held(_) => None,
            };
            if j.refeed
                && let Some((cfrags, crypto)) = placed
            {
                let mut inner = self.inner.lock_ok();
                for cf in cfrags {
                    inner.push_late(LatePlacement {
                        slot: j.parent_slot,
                        frag: Frag {
                            file: cf.file,
                            file_off: cf.file_off,
                            vol_off: j.vol_off + (cf.vol_off - j.file_off),
                            len: cf.len,
                        },
                        crypto,
                    });
                }
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    /// Re-taken after a forward's write failed NotConnected (N-UNP-10):
    /// is `parent_slot`'s route for `name` still the destination that
    /// just failed? A demote (`fallback_group` flips the slot to
    /// `RarFallback`) or a merge (`merge_groups` displaces the child
    /// slot) between resolving the route and writing abandons that
    /// writer, and both leave a NEW route behind - one more pass of the
    /// loop delivers there, where returning the error failed the article
    /// and skipped the re-route. An unchanged route answers true, and the
    /// error is real.
    fn route_unchanged(
        &self,
        parent_slot: usize,
        name: &str,
        writer: Option<&Arc<FileWriter>>,
        child: Option<(&Arc<Extractor>, usize)>,
    ) -> bool {
        let inner = self.inner.lock_ok();
        let (map_slot, _) = Self::split_target(&inner, parent_slot, 0);
        if !matches!(
            inner.slots[parent_slot].mode,
            SlotMode::Rar | SlotMode::SplitPart
        ) {
            return false;
        }
        match Self::dest_for(&inner, map_slot, name) {
            Some(Dest::Writer(w)) => writer.is_some_and(|x| Arc::ptr_eq(x, &w)),
            Some(Dest::Child(c, cs)) => child.is_some_and(|(x, xs)| Arc::ptr_eq(x, &c) && xs == cs),
            None => false,
        }
    }

    /// Deliver one routed span to whatever destination the routing map
    /// names NOW, re-resolving under the lock until the write has landed
    /// somewhere still live. Between capture and delivery a group merge
    /// can displace the child slot routing picked and abandon it - a
    /// write into an abandoned slot is silently swallowed while the
    /// span's bytes were already composed into the piece CRCs, so
    /// delivering by stale slot index could let the finish gate vouch
    /// for a hole. The loop is bounded by the number of merges (each
    /// retry means the destination changed again), and duplicate
    /// deliveries land on identical offsets (routing is deterministic),
    /// so retries are harmless. Never called with the routing lock held.
    ///
    /// "Silently swallowed" is the slot half only, and holds when the
    /// abandon comes FIRST: the slot reads `Discard` and the write returns
    /// `Persist::No`. The pwrite itself runs after the lock drops, in the
    /// Writer arm below and in the child's own job loop, and an abandon
    /// in that window has already `abandon_close`d the writer (the slot's
    /// writer and its promoted `routed_plain` clone are one Arc), so the
    /// write fails `NotConnected`. Until N-UNP-10 (19 Nov 2026 Neon
    /// sweep) that was not re-resolved: the error left `write` and the
    /// engine counted the article as a write fault (sweep 9 Nov 2026
    /// recorded it as a lost article rather than a vouched hole). Now a
    /// `NotConnected` whose route has CHANGED since it was resolved
    /// ([`Self::route_unchanged`]) takes one more pass of the loop, so it
    /// lands in the materialized volume or the merged destination; one
    /// whose route still stands is a real failure and is returned.
    #[expect(clippy::too_many_arguments)]
    pub(super) fn deliver_routed(
        &self,
        parent_slot: usize,
        vol_off: u64,
        name: &str,
        size: u64,
        file_off: u64,
        bytes: &[u8],
        repair: bool,
        mut in_place: Option<&mut InPlace<'_>>,
    ) -> io::Result<Persist> {
        enum Target {
            Child(Arc<Extractor>, usize),
            Writer(Arc<FileWriter>),
            Done,
        }
        loop {
            let tgt = {
                let mut g = self.inner.lock_ok();
                let inner = &mut *g;
                // TODO 211 (b): an alias's routes live on its head; the
                // records stay the part's (`parent_slot`, `vol_off`).
                let (map_slot, _) = Self::split_target(inner, parent_slot, 0);
                match inner.slots[parent_slot].mode {
                    SlotMode::Rar | SlotMode::SplitPart => {
                        match Self::dest_for(inner, map_slot, name) {
                            Some(Dest::Child(c, cs)) => Target::Child(c, cs),
                            Some(Dest::Writer(w)) => Target::Writer(w),
                            // The routed entry vanished while the slot still
                            // maps (structurally unexpected): materialize the
                            // slot rather than drop bytes the piece CRCs
                            // already counted.
                            None => {
                                self.fallback_slot_or_group(
                                    inner,
                                    parent_slot,
                                    "routed span lost its destination",
                                )?;
                                if !matches!(inner.slots[parent_slot].mode, SlotMode::Discard) {
                                    self.plain_span(inner, parent_slot, vol_off, bytes)?;
                                }
                                Target::Done
                            }
                        }
                    }
                    SlotMode::Plain | SlotMode::RarFallback => {
                        self.plain_span(inner, parent_slot, vol_off, bytes)?;
                        Target::Done
                    }
                    // A chase-eligible slot blocks on its FIRST entry, so
                    // it can never have routed a forward while mapped -
                    // nothing to deliver.
                    SlotMode::Unknown
                    | SlotMode::RarChase
                    | SlotMode::SevenZ
                    | SlotMode::Discard => Target::Done,
                }
            };
            match tgt {
                Target::Done => return Ok(Persist::No),
                Target::Writer(w) => {
                    // A promoted routed-plain writer is a plain pwrite
                    // at `file_off` with no `src_start`: the same
                    // in-place test the parent's job loop applies.
                    // `out_name_of` and not `file_name()`, the same
                    // conversion the parent's `InPlace::matches` took as
                    // the 31 Aug 2026 read-only sweep's finding 11: the
                    // journal's `Frag::file` is out_dir-relative, so a
                    // basename test here matched nothing for a tree
                    // payload and every replayed span wrote itself back.
                    let wrote = match in_place.as_deref_mut() {
                        Some(ip)
                            if !repair
                                && ip.off == file_off
                                && out_name_of(&self.out_dir, &w.path) == ip.file =>
                        {
                            let r = w.note_covered(file_off, bytes.len() as u64);
                            if r.is_ok() {
                                ip.covered += bytes.len() as u64;
                            }
                            r
                        }
                        // Repair keeps the plain door; see the job loop
                        // in mod.rs for both halves.
                        _ if repair => w.write_at(file_off, bytes),
                        _ => w.write_article_at(file_off, bytes),
                    };
                    match wrote {
                        Ok(()) => return Ok(Persist::No),
                        Err(e)
                            if e.kind() == io::ErrorKind::NotConnected
                                && !self.route_unchanged(parent_slot, name, Some(&w), None) =>
                        {
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                }
                Target::Child(c, cs) => {
                    // No article CRC across the boundary: these are mapped
                    // sub-ranges of OUR span, and the child's own article
                    // boundaries are its own.
                    // The child's out-dir is this one, so the in-place
                    // file-name test reads the same journal name.
                    let p = match c.write_impl(
                        cs,
                        name,
                        size,
                        file_off,
                        bytes,
                        repair,
                        None,
                        in_place.as_deref_mut(),
                    ) {
                        Ok(p) => p,
                        // The child's writer was abandoned under it by a
                        // demote or merge up here: re-resolve, as the
                        // Writer arm does (N-UNP-10).
                        Err(e)
                            if e.kind() == io::ErrorKind::NotConnected
                                && !self.route_unchanged(
                                    parent_slot,
                                    name,
                                    None,
                                    Some((&c, cs)),
                                ) =>
                        {
                            continue;
                        }
                        Err(e) => return Err(e),
                    };
                    // Promotion probe BEFORE re-taking our lock (child and
                    // parent locks are never nested, in either order).
                    let promote = c.stable_plain_writer(cs);
                    let mut g = self.inner.lock_ok();
                    let inner = &mut *g;
                    let (map_slot, _) = Self::split_target(inner, parent_slot, 0);
                    match inner.slots[parent_slot].mode {
                        SlotMode::Rar | SlotMode::SplitPart => {
                            let live = matches!(
                                Self::dest_for(inner, map_slot, name),
                                Some(Dest::Child(ref c2, cs2)) if Arc::ptr_eq(c2, &c) && cs2 == cs
                            );
                            if live {
                                // The route still points at this child and
                                // its slot is stably Plain: later articles
                                // skip the whole ladder (Finding 4).
                                if let Some(w) = promote
                                    && let Some(gk) = inner.slots[map_slot].group.clone()
                                    && let Some(grp) = inner.groups.get_mut(&gk)
                                    && grp.routed.get(name) == Some(&cs)
                                {
                                    grp.routed_plain.insert(name.to_string(), (cs, w));
                                }
                                // The child parked (some of) this forward
                                // and will write it inside ITS drain,
                                // where only child-space placements
                                // exist: record the translation window
                                // now, and surface any partial child
                                // placements (already on disk) so the
                                // parked article can complete.
                                if let Persist::Held(cfrags) = &p {
                                    inner.fwd_windows.push(FwdWindow {
                                        parent_slot,
                                        parent_vol_off: vol_off,
                                        child_slot: cs,
                                        child_off: file_off,
                                        len: bytes.len() as u64,
                                    });
                                    for cf in cfrags {
                                        // A `Held` return carries PLAIN
                                        // fragments only (see
                                        // `compose_persist`), so these
                                        // are never crypto.
                                        inner.push_late(LatePlacement {
                                            slot: parent_slot,
                                            frag: Frag {
                                                file: cf.file.clone(),
                                                file_off: cf.file_off,
                                                vol_off: vol_off + (cf.vol_off - file_off),
                                                len: cf.len,
                                            },
                                            crypto: false,
                                        });
                                    }
                                }
                                return Ok(p);
                            }
                            // Displaced mid-delivery - resolve again.
                        }
                        SlotMode::Plain | SlotMode::RarFallback => {
                            self.plain_span(inner, parent_slot, vol_off, bytes)?;
                            return Ok(Persist::No);
                        }
                        _ => return Ok(Persist::No),
                    }
                }
            }
        }
    }

    /// Run the tail-prefetch promotes queued under the routing lock.
    /// Off-lock by construction: `promote_file` walks up the chain
    /// taking one level's lock at a time, so calling it from under this
    /// level's own lock self-deadlocks.
    pub(super) fn flush_pending_promote(&self) {
        let queued = std::mem::take(&mut self.inner.lock_ok().pending_promote);
        for (slot, spans, urgent) in queued {
            self.promote_slot_spans(slot, &spans, urgent);
        }
        // Same off-lock contract for the §94 D verdicts: closing a
        // child's split set raises ITS tail promote, which walks up
        // through this level's lock.
        self.flush_pending_child_decl();
        self.flush_pending_park();
    }

    /// Take and deliver any queued child forwards (public entry points
    /// that may have re-fed holds under the lock call this after it
    /// drops).
    pub(super) fn flush_pending_fwd(&self) -> io::Result<()> {
        self.flush_pending_promote();
        self.flush_pending_spills()?;
        let pending = std::mem::take(&mut self.inner.lock_ok().pending_fwd);
        if pending.is_empty() {
            return Ok(());
        }
        self.deliver_fwd(pending)
    }

    /// Keep the parts of a span not covered by any data area (header/meta
    /// bytes below the parse cursor) for byte-exact reconstruction.
    /// Returns the bytes newly stashed; they are charged to the shared
    /// holds budget here and released wherever the stash is dropped.
    pub(super) fn retain_header_bytes(
        &self,
        inner: &mut Inner,
        slot: usize,
        offset: u64,
        data: &[u8],
    ) -> usize {
        // Reuse the Inner-owned hit buffer and hold the gaps in a
        // scalar cursor rather than a `keep` vector: this runs under the
        // routing lock for EVERY article of a mapped volume, and the
        // three per-article Vecs it used to build (`map_span`'s return,
        // `covered`, `keep`) were allocator traffic inside that critical
        // section. `map_span_into` appends in data-area order - entries
        // come off a forward-only parse cursor, which its own
        // `debug_assert` pins - so the sort the `covered` copy existed
        // for was already true of the input.
        let mut hits = std::mem::take(&mut inner.hdr_scratch);
        let s = &mut inner.slots[slot];
        let Some(m) = s.mapper.as_ref() else {
            inner.hdr_scratch = hits;
            return 0;
        };
        let through = m.mapped_through();
        m.map_span_into(offset, data.len() as u64, &mut hits);
        let mut stashed = 0usize;
        let mut pos = 0u64;
        // One `keep` gap is `[pos, cs)` before each hit, plus the tail
        // past the last one; stash each as it is found.
        let mut stash = |s: &mut Slot, ks: u64, ke: u64| {
            let abs_s = offset + ks;
            if abs_s >= through {
                return; // not header - just not-yet-mapped data
            }
            let abs_e = (offset + ke).min(through);
            if abs_e > abs_s {
                let part = data[ks as usize..(abs_e - offset) as usize].to_vec();
                stashed += part.len();
                s.header_spans.push((abs_s, HoldSpan::Ram(part)));
            }
        };
        for &(_, _, span_off, len) in hits.iter() {
            if span_off > pos {
                stash(s, pos, span_off);
            }
            pos = pos.max(span_off + len);
        }
        if pos < data.len() as u64 {
            stash(s, pos, data.len() as u64);
        }
        hits.clear();
        inner.hdr_scratch = hits;
        inner.budget.add(stashed);
        stashed
    }

    /// Unlink a slot's own file and release the name it claimed. Used
    /// when a trimmed 7z chase SUCCEEDS: the spilled prefix is a
    /// truncated archive whose payload already shipped by another route.
    pub(super) fn drop_slot_file(inner: &mut Inner, slot: usize) {
        let Some(w) = inner.slots[slot].writer.take() else {
            return;
        };
        // `abandon_close`: close the shared handle before the unlink so
        // no surviving Arc clone (stream snapshot, spill list) pins the
        // unlinked inode - see the method's own doc for the incident.
        let gone = w.abandon_close();
        let _ = std::fs::remove_file(&gone);
        // Release the name the writer CLAIMED: the out_dir-relative
        // form, which for a tree-preserved member carries its
        // directories ("VIDEO_TS/x.vob") - the bare file name would
        // release somebody else's key (or nothing).
        let name = out_name_of(&inner.out_dir, &w.path);
        inner
            .names_taken
            .lock_ok()
            .remove(&name_collision_key(inner.fold_names, &name));
    }

    /// Ask the chain above to front-load the outer articles carrying
    /// `spans` of this slot's byte space (7z tail prefetch). A slot's
    /// byte space IS its level-N file's byte space, and that file is an
    /// entry of the parent's groups - so the parent handles it as a
    /// file promote. At the ROOT there is no parent and none is needed:
    /// the slot is a posted file already, so it goes straight to this
    /// level's own hook.
    pub(super) fn promote_slot_spans(&self, slot: usize, spans: &[(u64, u64)], urgent: bool) {
        let (name, size) = {
            let inner = self.inner.lock_ok();
            (inner.slots[slot].name.clone(), inner.slots[slot].size)
        };
        if name.is_empty() || size == 0 {
            return;
        }
        let name = sanitize_out_name(&name);
        match self.parent.upgrade() {
            Some(p) => p.promote_file(&name, size, spans, urgent),
            // The ROOT: a slot here is a POSTED file, so its byte space
            // is already the byte space the installed hook resolves to
            // articles - no translation left to do, hand it straight
            // over. This used to be `else { return }`, which silently
            // no-opped, which is why a top-level 7z never got its tail
            // front-loaded even after the depth guard came off.
            None => self.promote_file(&name, size, spans, urgent),
        }
    }

    /// Promote byte spans of file `name` (an inner file of one of THIS
    /// extractor's groups): the root hands them to the installed hook
    /// (the daemon's seek/promote ladder resolves them to articles);
    /// a level below the root translates them to its own slot ranges
    /// via [`Self::map_output_range`] and recurses upward - the §3b
    /// map_to_root composition. All-store levels only by construction:
    /// a chased (compressed) level yields no offset mapping, so the
    /// promote quietly stops there. Never called with any routing lock
    /// held; each level takes only its own lock, one at a time.
    pub(super) fn promote_file(&self, name: &str, size: u64, spans: &[(u64, u64)], urgent: bool) {
        let hook = self.inner.lock_ok().promote.clone();
        if let Some(h) = hook {
            h(name, size, spans, urgent);
            return;
        }
        let Some(p) = self.parent.upgrade() else {
            return;
        };
        let mut per_slot: BTreeMap<usize, Vec<(u64, u64)>> = BTreeMap::new();
        for &(s, e) in spans {
            if s >= e {
                continue;
            }
            for (slot, vs, ve, _) in self.map_output_range(name, s, e) {
                if vs < ve {
                    per_slot.entry(slot).or_default().push((vs, ve));
                }
            }
        }
        for (slot, ranges) in per_slot {
            let (sname, ssize) = {
                let inner = self.inner.lock_ok();
                (inner.slots[slot].name.clone(), inner.slots[slot].size)
            };
            if sname.is_empty() {
                continue;
            }
            p.promote_file(&sanitize_out_name(&sname), ssize, &ranges, urgent);
        }
    }
}
