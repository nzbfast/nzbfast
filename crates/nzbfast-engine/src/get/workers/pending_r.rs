//! The held-article journal join: articles parked on a
//! `Persist::Held` return, and the flush that journals each one once the
//! extractor's late placements cover its span.
//!
//! A child of `workers`, split out for the size gate (TODO 106). Its
//! tests stay in `pending_r_tests.rs`, a child of `workers`, which is why
//! the sweep-cadence fields are `pub(super)`.

use crate::*;

/// Article parked on a [`nzbkit::extract::Persist::Held`] return: some
/// of its bytes were parked in the extractor for a later re-feed
/// (typically it arrived before the offset-0 sniff established the
/// store mapper). Kept until the drained placements cover its whole
/// span, at which point it journals like any placed article - without
/// this, a mid-volume payload article that was fully written by the
/// drain never got an `R` record and every crash/ENOSPC resume
/// refetched it for no reason.
pub(in crate::get) struct ParkedR {
    pub(in crate::get) sidx: usize,
    pub(in crate::get) id: Arc<str>,
    pub(in crate::get) name: String,
    pub(in crate::get) size: u64,
    /// The article's span in volume address space.
    pub(in crate::get) off: u64,
    pub(in crate::get) len: u64,
    /// Plain fragments already on disk when the article arrived (the
    /// partially-held case; empty for a whole-span hold).
    pub(in crate::get) frags: Vec<nzbkit::extract::Frag>,
    /// X5-02's content commitment - the verified pcrc32 taken at DECODE.
    /// Carried across the park because the record is written when the
    /// hold drains, which is long after the bytes are gone from RAM.
    pub(in crate::get) crc: Option<u32>,
    /// Journals as a bare `record(id)` like the Placed arm does for the
    /// par2 main, instead of an `R` placement.
    pub(in crate::get) par2_main: bool,
}

/// Held-article journal state shared by the decode consumers and the
/// drain pass: parked articles plus the late placements drained from
/// the extractor so far, per slot.
#[derive(Default)]
pub(in crate::get) struct PendingR {
    /// Parked articles partitioned by slot index so off-sweep passes
    /// visit only slots in `fresh` instead of scanning every parked
    /// article across all slots.
    pub(in crate::get) parked: std::collections::HashMap<usize, Vec<ParkedR>>,
    /// Total number of parked articles across all slots for O(1)
    /// emptiness checks.
    pub(super) parked_count: usize,
    /// Per slot, the drained fragments indexed by `vol_off` and whether
    /// each landed as PLAINTEXT in an in-stream-decrypted file - see
    /// [`nzbkit::extract::LatePlacement::crypto`]. A `Vec` per key
    /// handles duplicate/same-start fragments cleanly while allowing
    /// O(log L + k) range lookups. The flag decides which record the
    /// completed article gets, and a `true` anywhere in a span's join
    /// makes an `R` record impossible for it.
    pub(in crate::get) late: std::collections::HashMap<
        usize,
        std::collections::BTreeMap<u64, Vec<(nzbkit::extract::Frag, bool)>>,
    >,
    /// Slots that gained a late placement since the last re-attempt
    /// pass. A parked article's fate can only change when its own slot
    /// gains placements, or when the volume file's coverage grows under
    /// it (the widening arm) - so a pass that is not a sweep re-attempts
    /// exactly these slots. See [`flush_pending_r`].
    pub(super) fresh: std::collections::HashSet<usize>,
    /// When the last SWEEP - a pass that re-attempted parked articles in
    /// slots with no new placements - ran. See [`PENDING_R_SWEEP`].
    pub(super) last_sweep: Option<std::time::Instant>,
}

impl PendingR {
    pub(in crate::get) fn push_parked(&mut self, p: ParkedR) {
        self.parked.entry(p.sidx).or_default().push(p);
        self.parked_count += 1;
    }

    pub(in crate::get) fn is_empty(&self) -> bool {
        self.parked_count == 0
    }

    #[cfg(test)]
    pub(in crate::get) fn parked_len(&self) -> usize {
        self.parked_count
    }

    #[cfg(test)]
    pub(in crate::get) fn parked_offsets(&self) -> Vec<u64> {
        self.parked
            .values()
            .flat_map(|v| v.iter().map(|p| p.off))
            .collect()
    }

    #[cfg(test)]
    pub(in crate::get) fn push_late(
        &mut self,
        slot: usize,
        frag: nzbkit::extract::Frag,
        crypto: bool,
    ) {
        self.fresh.insert(slot);
        self.late
            .entry(slot)
            .or_default()
            .entry(frag.vol_off)
            .or_default()
            .push((frag, crypto));
    }
}

/// How stale the widening arm's answer may get: a parked article whose
/// slot gained no new placements is re-attempted at most this often,
/// instead of once per decoded article.
///
/// The article-shaped cost this bounds (small-articles lane, 3 Sep 2026,
/// `research/RAR-PERF-AUDIT-2026-09-02.md` round 23): a parked entry is
/// re-evaluated by EVERY later article's flush, and each entry that
/// reaches the widening arm takes the extractor's routing lock inside
/// [`nzbkit::extract::Extractor::materialized_span_on_disk`]. A set of
/// thousands of small stored members parks about one article per member
/// - the header bytes below the parse cursor are held in RAM and, on the
/// direct-map one-pass path, never land on disk at all - so `parked`
/// grows to about the member count and the flush is O(parked) per
/// article, with a routing-lock acquisition per entry. Measured on the
/// dev Mac at 2,048 x 512 KB members: the decode threads spent 78% of
/// their samples queued on the `pending_r` mutex, and the shape cost 5.2x
/// the instructions per byte of the same bytes as one member.
///
/// Correctness does not rest on the cadence: the final flush after the
/// decoders join passes `force`, and it is also the moment the volume
/// coverage is largest, so a span the sweeps missed completes there. An
/// article still parked past that refetches on resume, which is the same
/// truthful record it had before.
const PENDING_R_SWEEP: std::time::Duration = std::time::Duration::from_millis(25);

/// Join freshly drained late placements against the parked held
/// articles and journal every article whose span the fragments now
/// fully cover. A hold is always a subrange of exactly one article's
/// span, so containment in `[off, off+len)` is the join key. Cheap when
/// nothing is parked (one uncontended lock).
///
/// A span whose fragments include a PLAINTEXT-ONCE one completes into a
/// `D` record rather than an `R` (TODO 27.2, 24 Aug 2026) - see
/// [`complete_crypto`] for what that costs it.
pub(in crate::get) fn flush_pending_r(
    pending_r: &std::sync::Mutex<PendingR>,
    extractor: &nzbkit::extract::Extractor,
    journal: &nzbkit::journal::Journal,
    force: bool,
) {
    let mut st = pending_r.lock_ok();
    if st.is_empty() {
        return;
    }
    for lp in extractor.drain_late_placements() {
        st.fresh.insert(lp.slot);
        st.late
            .entry(lp.slot)
            .or_default()
            .entry(lp.frag.vol_off)
            .or_default()
            .push((lp.frag, lp.crypto));
    }
    // Which parked articles this pass re-attempts. A SWEEP takes them
    // all, which is what every pass used to do; otherwise only the slots
    // that just gained placements, because nothing else about an
    // untouched slot has changed since the last look. See
    // [`PENDING_R_SWEEP`] for the cost this bounds and why the cadence
    // cannot lose a record.
    let sweep = force || st.last_sweep.is_none_or(|t| t.elapsed() >= PENDING_R_SWEEP);
    if !sweep && st.fresh.is_empty() {
        return;
    }
    if sweep {
        st.last_sweep = Some(std::time::Instant::now());
    }
    let PendingR {
        parked,
        parked_count,
        late,
        fresh,
        ..
    } = &mut *st;
    // The materialized-volume oracle, captured ONCE for this pass under
    // ONE routing-lock acquisition. It used to be asked per parked
    // article, and each ask took that lock - so a sweep over `parked`
    // (about one entry per member on a many-member stored set) took it a
    // couple of thousand times in a burst, while holding the `pending_r`
    // mutex every decode thread queues on at the top of this function.
    // Round 26 of research/RAR-PERF-AUDIT-2026-09-02.md read that pair as
    // the two largest waits in the whole profile. Lazy: a pass that never
    // reaches the widening arm does not take the lock at all.
    //
    // The `E`/`K`/`T` facts every `D` record leans on, drained and
    // written ONCE per pass and before the first `D` of it, so a record
    // is never orphaned ahead of the facts that restore it. Lazy: a
    // pass that completes no crypto article touches the sink at all.
    let mut pass = FlushPass {
        late,
        parked_count,
        extractor,
        journal,
        materialized: None,
        events_written: false,
        slot_done: Vec::new(),
    };
    if sweep {
        fresh.clear();
        parked.retain(|&sidx, slot_parked| {
            pass.flush_slot(sidx, slot_parked);
            !slot_parked.is_empty()
        });
    } else {
        // Off-sweep: only slots that just gained placements can have
        // changed, and re-reading the rest is the O(parked)-per-article
        // walk this gate exists to remove.
        for sidx in fresh.drain() {
            let remove = if let Some(slot_parked) = parked.get_mut(&sidx) {
                pass.flush_slot(sidx, slot_parked);
                slot_parked.is_empty()
            } else {
                false
            };
            if remove {
                parked.remove(&sidx);
            }
        }
    }
}

struct FlushPass<'a> {
    late: &'a mut std::collections::HashMap<
        usize,
        std::collections::BTreeMap<u64, Vec<(nzbkit::extract::Frag, bool)>>,
    >,
    parked_count: &'a mut usize,
    extractor: &'a nzbkit::extract::Extractor,
    journal: &'a nzbkit::journal::Journal,
    materialized: Option<nzbkit::extract::MaterializedVolumes>,
    events_written: bool,
    slot_done: Vec<(u64, u64)>,
}

impl FlushPass<'_> {
    fn flush_slot(&mut self, sidx: usize, slot_parked: &mut Vec<ParkedR>) {
        self.slot_done.clear();
        let before = slot_parked.len();
        {
            let slot_late = self.late.get(&sidx);
            slot_parked.retain(|p| {
                let end = p.off + p.len;
                // When `p.frags` is empty (the common whole-span hold), scan
                // `slot_late.range(p.off..end)` in already-sorted `vol_off`
                // order without allocating or cloning fragments unless the
                // span actually completes.
                let (crypto, gap, empty, covered_to, mut frags) = if p.frags.is_empty() {
                    let mut covered_to = p.off;
                    let mut gap = false;
                    let mut crypto = false;
                    let mut count = 0usize;
                    if let Some(sl) = slot_late {
                        for (_, bucket) in sl.range(p.off..end) {
                            for (f, c) in bucket {
                                if f.vol_off + f.len <= end {
                                    count += 1;
                                    if *c {
                                        crypto = true;
                                    }
                                    if !gap {
                                        if f.vol_off > covered_to {
                                            gap = true;
                                        } else {
                                            covered_to = covered_to.max(f.vol_off + f.len);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    let frags = if !gap && count > 0 && covered_to >= end && !p.par2_main {
                        let mut v = Vec::with_capacity(count);
                        if let Some(sl) = slot_late {
                            for (_, bucket) in sl.range(p.off..end) {
                                for (f, c) in bucket {
                                    if f.vol_off + f.len <= end {
                                        v.push((f.clone(), *c));
                                    }
                                }
                            }
                        }
                        v
                    } else {
                        Vec::new()
                    };
                    (crypto, gap, count == 0, covered_to, frags)
                } else {
                    // A `Persist::Held` return carries PLAIN fragments only
                    // (`compose_persist` filters the crypto ones out), so the
                    // article's own partial view is all `false`.
                    let mut frags: Vec<(nzbkit::extract::Frag, bool)> =
                        p.frags.iter().cloned().map(|f| (f, false)).collect();
                    if let Some(sl) = slot_late {
                        for (_, bucket) in sl.range(p.off..end) {
                            for (f, c) in bucket {
                                if f.vol_off + f.len <= end {
                                    frags.push((f.clone(), *c));
                                }
                            }
                        }
                    }
                    frags.sort_by_key(|(f, _)| f.vol_off);
                    let crypto = frags.iter().any(|(_, c)| *c);
                    let mut covered_to = p.off;
                    let mut gap = false;
                    for (f, _) in &frags {
                        if f.vol_off > covered_to {
                            gap = true; // a hole the placements do not fill
                            break;
                        }
                        covered_to = covered_to.max(f.vol_off + f.len);
                    }
                    let empty = frags.is_empty();
                    (crypto, gap, empty, covered_to, frags)
                };
                // TODO 252 (23 Aug 2026): the placement trail is not the only
                // way an article's bytes reach a MATERIALIZED volume, so where
                // it comes up short, ask the volume file itself. The demote
                // reconstruction reports every write it makes (`refeed_active`),
                // but the post-write re-route in `Extractor::write` and the
                // forward-delivery re-check both land their bytes with the flag
                // down and surface nothing - and the read-back skips any range
                // whose pwrite has not landed yet, which is the window those two
                // exist to close. The article then stayed parked for the life of
                // the job and refetched on the next run, ~8% of runs of the e2e
                // resume rig standalone here and ~40% under a loaded suite.
                // `materialized_span_on_disk` makes the same claim the slot's
                // `M` line makes, off the writer's own coverage map rather than
                // off an inference: an unwritten byte anywhere in the span
                // answers `None` and the article stays parked, which is the safe
                // direction.
                let mut on_disk = None;
                if gap || empty || covered_to < end {
                    // A crypto span does NOT inherit the widening above it, and
                    // that is a decision rather than an omission (TODO 27.2, 24
                    // Aug 2026). `materialized_span_on_disk` vouches for the
                    // slot's VOLUME file holding these bytes verbatim at their
                    // final offsets, and its answer composes ONE identity
                    // fragment naming that volume - which is an `R` claim in
                    // everything but the letter. Inheriting it would let a span
                    // whose bytes reached a plaintext-once file complete off a
                    // volume it may only partly have reached, mixing a copy
                    // restore with a re-encryption restore over the same range.
                    // A crypto span therefore completes ONLY off its own
                    // placement trail, and where the trail comes up short the
                    // article stays parked and refetches - the safe direction,
                    // and no worse than what it did before it journaled at all.
                    if crypto {
                        return true; // stays parked
                    }
                    let Some((name, size)) = self
                        .materialized
                        .get_or_insert_with(|| self.extractor.materialized_volumes())
                        .span_on_disk(p.sidx, p.off, p.len)
                    else {
                        return true; // stays parked
                    };
                    frags = vec![(nzbkit::extract::Frag::identity(&name, p.off, p.len), false)];
                    on_disk = Some((name, size));
                }
                // Every byte of the span is durably on disk (the re-feed writes
                // ran under the extractor's routing lock, before the placements
                // were surfaced) - journal it exactly like a directly-Placed
                // article.
                if p.par2_main {
                    self.journal.record(&p.id);
                } else if crypto {
                    if !complete_crypto(
                        p,
                        &frags,
                        self.extractor,
                        self.journal,
                        &mut self.events_written,
                    ) {
                        return true; // plaintext not settled yet - stays parked
                    }
                } else {
                    let mut frags: Vec<nzbkit::extract::Frag> =
                        frags.into_iter().map(|(f, _)| f).collect();
                    let widened = on_disk.is_some();
                    let slot_file = on_disk.or_else(|| self.extractor.slot_file_info(p.sidx));
                    // A parked article completing AFTER its slot demoted may mix
                    // identity fragments (the reconstruction's own writes) with
                    // fragments naming inner files the fallback just deleted -
                    // and its record lands after the slot's `M` line, past the
                    // positional rewrite. Same fact, applied at record time: the
                    // materialized volume holds every one of these bytes at its
                    // final offset.
                    // The widened arm above already composed its one fragment
                    // that way, from the same locked read that established the
                    // coverage.
                    if !widened
                        && self.extractor.slot_materialized(p.sidx)
                        && let Some((name, _)) = slot_file.as_ref()
                    {
                        for f in frags.iter_mut() {
                            f.rebase_identity(name);
                        }
                    }
                    self.journal
                        .record_placed(p.sidx, &p.id, slot_file, &p.name, p.size, &frags, p.crc);
                }
                self.slot_done.push((p.off, end));
                false
            });
        }
        *self.parked_count -= before - slot_parked.len();
        // The late fragments a journaled article consumed can never match
        // another article (spans are disjoint) - drop them from this slot's
        // BTreeMap in O(log L + k) per completed range.
        if !self.slot_done.is_empty()
            && let Some(sl) = self.late.get_mut(&sidx)
        {
            let mut empty_keys = Vec::new();
            for &(off, end) in &self.slot_done {
                for (&k, bucket) in sl.range_mut(off..end) {
                    bucket.retain(|(f, _)| f.vol_off + f.len > end);
                    if bucket.is_empty() {
                        empty_keys.push(k);
                    }
                }
                for k in empty_keys.drain(..) {
                    sl.remove(&k);
                }
            }
            if sl.is_empty() {
                self.late.remove(&sidx);
            }
        }
    }
}

/// Complete a parked article whose fragments include plaintext-once
/// bytes: a `D` record, never an `R` (TODO 27.2, 24 Aug 2026). Returns
/// false when the plaintext has not physically landed yet, which leaves
/// the article parked for a later pass exactly as a directly-placed `D`
/// waits in `pending_d`.
///
/// Two things this does that the plain arm does not, both of them the
/// reason the crypto route was left unreported until now:
///
///  * It gates on [`nzbkit::extract::Extractor::crypto_span_on_disk`].
///    A plain re-feed write has landed by the time its placement is
///    surfaced; a crypto one was handed to `CryptoState`, which can
///    still be holding a seam sliver in RAM, and a `D` for RAM-held
///    bytes would survive a kill the bytes did not.
///  * It writes the `E`/`K`/`T` facts first (once per flush pass), so
///    the record can never precede the parameters that restore it.
///
/// The mask is the OR of what the write REPORTED and what the chain
/// says NOW. The reported flag is the ground truth - it was taken at
/// the write, where the route was certain - while the chain's view is
/// what the two direct-path sites use, so taking either as enough is
/// the conservative reading: a fragment marked crypto restores by
/// re-encryption, and one whose facts are missing must FAIL on resume
/// rather than fall through to a copy.
fn complete_crypto(
    p: &ParkedR,
    frags: &[(nzbkit::extract::Frag, bool)],
    extractor: &nzbkit::extract::Extractor,
    journal: &nzbkit::journal::Journal,
    events_written: &mut bool,
) -> bool {
    let bare: Vec<nzbkit::extract::Frag> = frags.iter().map(|(f, _)| f.clone()).collect();
    if !extractor.crypto_span_on_disk(&bare) {
        return false;
    }
    if !*events_written {
        journal.record_crypto_events(&extractor.drain_crypto_events());
        *events_written = true;
    }
    let chain = extractor.crypto_frag_mask(&bare);
    let mask: Vec<bool> = frags
        .iter()
        .enumerate()
        .map(|(i, (_, reported))| *reported || chain.get(i).copied().unwrap_or(false))
        .collect();
    journal.record_placed_crypto(
        p.sidx,
        &p.id,
        extractor.slot_file_info(p.sidx),
        &p.name,
        p.size,
        &bare,
        &mask,
        p.crc,
    );
    true
}
