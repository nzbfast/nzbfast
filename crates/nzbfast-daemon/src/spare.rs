//! TODO 282 section B: the ranked SPARES a grab holds against its own
//! failure, and the admission test that refuses one which is the same
//! post.
//!
//! The promote-on-failure machinery is not here and is not new. `dupe.rs`
//! parks a duplicate paused at [`DUPE_PRIORITY`] with `held_for` naming
//! the row it is an alternative OF, and `daemon_park::park_gen` promotes
//! the BEST of those when that row fails (M14f). All this module does is
//! populate that set ON PURPOSE, at grab time, from the search that
//! produced the grab - so the existing failure path fires with no new
//! failure logic behind it.
//!
//! **A spare is an NZB and never a byte of payload.** It is enqueued
//! paused at [`DUPE_PRIORITY`], which `pick_job` never takes, and nothing
//! in this file may be talked into starting one: the only thing that
//! unpauses a spare is a promotion, and the only thing that promotes one
//! is the original failing. NZB files are kilobytes; that is the whole
//! reason this is affordable, and it stops being true the moment
//! something here fetches articles.
//!
//! # Segment overlap is effectively BINARY, and the corollary
//!
//! Two indexer results for one release are very often the SAME articles
//! re-indexed under a different NZB. Such a spare is worthless: it fails
//! identically, article for article, because it IS the failed post. That
//! is what `admits` refuses.
//!
//! The other half of that finding is the one worth writing down where it
//! will be read. When two candidates are NOT the same post, their
//! overlap is not "small", it is zero - a different poster's upload of
//! the same film is a different encode, chunked differently, yEnc'd
//! differently, and shares no article with the first. So there is no
//! middle: same ids means useless as a backup, different ids means no
//! partial reuse is possible either. **Do NOT design for "resume
//! candidate A's 90% from candidate B".** That case barely exists, and
//! §282 records it as measured and rejected. The threshold below is a
//! threshold rather than an equality test only because a REPOST may
//! carry part of an earlier set; its exact value is not load-bearing,
//! because there is nothing for it to sit between.

use super::*;

/// How many spares one grab holds WITH NO SETTING SAVED - the default
/// `alt_hold_count` is initialised from, and no longer a second answer
/// beside it.
///
/// §282 item 13's setting is the live surface and item 19 decided its
/// value; this constant is where that value is written down.
/// `altcand::AltSettings::default` reads it, the grab-time hold reads
/// the SETTING, and so the two cannot disagree - which is the whole
/// reason this stayed a constant rather than becoming a literal at
/// either end. Two is cheap: two NZB files, no payload, and two rows the
/// queue already knows how to render.
///
/// NOT `#[cfg(feature = "indexer")]`, though the only thing that ACTS on
/// it is the indexer-only grab-time hold. `AltSettings` is not gated -
/// the setting is readable and settable on a slim build like every other
/// key - so gating this would take the slim build's default with it.
pub(crate) const SPARE_HOLD_COUNT: usize = 2;

/// How many candidate NZBs one grab may FETCH while trying to fill those
/// slots.
///
/// Every fetch spends one grab from the user's metered indexer budget,
/// so this is a cost ceiling and not a retry count: a search whose next
/// six results are all re-indexes of the one post stops at six rather
/// than walking five hundred rows to find nothing. The walk says so in
/// the log when it stops early - a silent cap reads as "there were no
/// other candidates", which is a different and wrong statement.
#[cfg(feature = "indexer")]
const SPARE_FETCH_BUDGET: usize = 6;

/// Overlap at or above which two NZBs are judged to be the same post.
///
/// See the module note: the measured distribution is bimodal at 0 and 1,
/// so anything inside the open interval works and nothing sits near the
/// line. 0.30 is low enough to refuse a partial repost and high enough
/// that a handful of shared filler articles cannot condemn an
/// independent post.
const SAME_POST_OVERLAP: f64 = 0.30;

/// The message-id set of one post.
///
/// Hashed rather than kept as strings purely for size: a 23,000-segment
/// NZB is a real shape (the §282 incident's own S02E08 had 22,920), and
/// 64-bit hashes hold that in ~180 KB where the ids themselves are
/// megabytes. The hash is never persisted and never crosses a process,
/// so `DefaultHasher`'s fixed-key determinism inside one build is all it
/// has to promise. Collision risk over 23,000 ids is ~1e-11.
#[derive(Default)]
pub struct PostIds {
    ids: std::collections::HashSet<u64>,
}

impl PostIds {
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// Paired with [`PostIds::len`] because clippy asks for it on a
    /// `pub len`, and the pairing became reachable at lane 2's cut: the
    /// method was `pub(crate)` while serve was one crate with the bin,
    /// and `len_without_is_empty` only judges a PUBLIC surface.
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    /// The whole id set folded to one order-independent u64, for keying
    /// the §303 preview cache by "same post". XOR over the per-id
    /// hashes, so segment ORDER (which two indexers' NZBs of one post
    /// routinely disagree on) cannot split the key. Same in-process-only
    /// promise as the hashes it folds: never persisted, never compared
    /// across builds. A collision costs one stale preview verdict,
    /// which is advisory everywhere.
    pub fn identity(&self) -> u64 {
        self.ids.iter().fold(0, |a, h| a ^ h)
    }
}

fn hash_id(id: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    id.hash(&mut h);
    h.finish()
}

/// Every article the NZB declares, recovery volumes INCLUDED.
///
/// The recovery set is deliberately not skipped the way
/// `tasks/health.rs::sample_ids` skips it. That skip is right for a
/// PAYLOAD verdict and wrong here: the question this set answers is "is
/// this the same post", and §282's incident is a job that died on its
/// recovery set while its payload was 99.8% intact. Two NZBs that share
/// a payload and differ only in their par2 volumes are still the same
/// post, and would still die the same way.
pub fn post_ids(nzb: &nzbkit::nzb::Nzb) -> PostIds {
    PostIds {
        ids: nzb
            .files
            .iter()
            .flat_map(|f| f.segments.iter())
            .map(|s| hash_id(&s.message_id))
            .collect(),
    }
}

/// Read a spooled NZB back and parse it. `None` for anything that is not
/// readable as an NZB right now - see [`admits`] for what each caller
/// does about not knowing.
pub(crate) fn nzb_at(path: &std::path::Path) -> Option<nzbkit::nzb::Nzb> {
    let bytes = std::fs::read(path).ok()?;
    nzbkit::nzb::Nzb::parse(&bytes).ok()
}

/// How much of the SMALLER post the two share, 0.0 to 1.0. `None` when
/// either side declares no articles at all, which is not an overlap of
/// zero - it is not knowing.
///
/// Containment of the smaller in the larger, rather than Jaccard: a
/// repost of half a set is still the same articles for the half it
/// carries, and a spare that is a strict subset of the failed post is
/// exactly as useless as an identical one.
fn overlap(a: &PostIds, b: &PostIds) -> Option<f64> {
    let floor = a.len().min(b.len());
    if floor == 0 {
        return None;
    }
    let (small, large) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let shared = small.ids.iter().filter(|h| large.ids.contains(h)).count();
    Some(shared as f64 / floor as f64)
}

/// May `cand` be held as a spare for `primary`?
///
/// `unknown` is the answer for a pair we cannot compare - an unreadable
/// spool file, an NZB with no segments - and the two callers pass
/// DIFFERENT values for it, on purpose.
///
/// At ADMISSION the answer is `false`: we are creating a queue row the
/// user never asked for, so it has to be justified, and an unjustified
/// one is §4b's junk-queue class arriving by a new road. At PROMOTION
/// the answer is `true`: the rows already exist, the user could see them
/// and could promote one by hand, and refusing every candidate because a
/// spool file has gone missing would take away a promotion that worked
/// before this test existed.
pub(crate) fn admits(primary: &PostIds, cand: &PostIds, unknown: bool) -> bool {
    match overlap(primary, cand) {
        Some(o) => o < SAME_POST_OVERLAP,
        None => unknown,
    }
}

/// How much of an ADD a queue row must already carry before the add is
/// held as the same post (§292) - deliberately far above
/// [`SAME_POST_OVERLAP`], because the two sites create opposite risks.
/// Spare admission REFUSES a hold on a match, so a generous threshold
/// only skips a candidate; the add path CREATES a hold on a match, and
/// a wrong one denies the user data they asked for. On the measured
/// bimodal distribution (module note: ~0 or ~1, nothing near the line)
/// any threshold in the open interval separates the modes, so each site
/// picks the end that makes its failure direction cheap.
const SAME_POST_COVERAGE: f64 = 0.90;

/// Does `row` already carry (nearly) every article `add` declares -
/// §292's question, DIRECTIONAL where [`admits`] is not. The fraction
/// is of the ADD's ids, not of the smaller set: a queue row that is a
/// small subset of the add must never hold it (the row finishing would
/// deliver less than the add would), while an add that is a subset of
/// a row is safely held (the row covers it). `false` for a pair that
/// cannot be compared - an add is never held on not knowing, for the
/// same reason admission never holds a spare on it.
pub(crate) fn post_covers(row: &PostIds, add: &PostIds) -> bool {
    if add.is_empty() || row.is_empty() {
        return false;
    }
    let shared = add.ids.iter().filter(|h| row.ids.contains(h)).count();
    shared as f64 / add.len() as f64 >= SAME_POST_COVERAGE
}

/// Where a post was PUT: its newsgroups and its posters, lowercased.
#[derive(Default)]
pub(crate) struct PostOrigin {
    groups: std::collections::BTreeSet<String>,
    posters: std::collections::BTreeSet<String>,
}

pub(crate) fn post_origin(nzb: &nzbkit::nzb::Nzb) -> PostOrigin {
    let mut o = PostOrigin::default();
    for f in &nzb.files {
        for g in &f.groups {
            o.groups.insert(g.to_ascii_lowercase());
        }
        if !f.poster.is_empty() {
            o.posters.insert(f.poster.to_ascii_lowercase());
        }
    }
    o
}

/// §282 item 7: does this spare look like an INDEPENDENT post rather
/// than the same uploader's second go at the same one?
///
/// A weak signal and treated as one - it only ever breaks a tie between
/// two candidates the ranker scores equally, and it never admits or
/// refuses anything on its own. Sharing neither a group nor a poster is
/// evidence that the two uploads travelled different routes, which is
/// what makes a spare worth holding at all; sharing one is not evidence
/// of anything, because half of Usenet posts to the same four groups.
///
/// Unknown on either side (a post that declares no groups, or none that
/// names a poster) reads as NOT independent, so an absent field can
/// never win a tiebreak it has said nothing about.
pub(crate) fn looks_independent(a: &PostOrigin, b: &PostOrigin) -> bool {
    let disjoint = |x: &std::collections::BTreeSet<String>,
                    y: &std::collections::BTreeSet<String>| {
        !x.is_empty() && !y.is_empty() && x.intersection(y).next().is_none()
    };
    disjoint(&a.groups, &b.groups) && disjoint(&a.posters, &b.posters)
}

/// One result the spare-holder may fetch, as the caller describes it.
///
/// `token` is opaque here on purpose: this module knows nothing about
/// indexer origins, enclosure links or grab budgets, and the closure the
/// caller passes to [`Daemon::hold_spares_with`] is what turns a token
/// into bytes. That is also what makes the walk testable without a
/// network.
#[cfg(feature = "indexer")]
pub struct SpareCandidate {
    /// The release name the source listed it under.
    pub title: String,
    /// Who offered it, for the log line.
    pub source: String,
    /// Whatever the caller's fetch closure needs to get the NZB.
    pub token: String,
}

/// Pick the best held alternative of a job that just failed.
///
/// Returns an index into `cands` and the rank it won on. `cands` is
/// `(release name, spooled NZB path, §295 health band)` in the order
/// park collected them, and ties keep the earliest - which is the
/// behaviour that was there before §282 and is as good a tiebreak as
/// any. The band (see `crate::health::promote_band`) outranks
/// EVERYTHING else: a spare the prober has watched go red is promoted
/// after every healthier or unprobed one, because quality rank is a
/// statement about which copy the user would rather have and the band
/// is a statement about which copies exist - and a 2160p that is not
/// there loses to a 720p that is. Within a band the order is exactly
/// what it was before §295.
///
/// Two things are new here and both are §282 section B applied to the
/// EXISTING promote path rather than to the spares this module holds:
///
/// 1. **Item 6.** A candidate that is the same post as the failed job is
///    skipped. Before this, a byte-different NZB of an identical post
///    could be promoted, and it fails identically - the user watches the
///    same 135 missing articles arrive as the same failure, twice.
/// 2. **Item 7.** A candidate on a different group AND a different
///    poster wins a rank tie.
///
/// If the failed job's own NZB cannot be read, no candidate NZB is read
/// either and the pick degrades exactly to the pre-§282 rank order. That
/// is the `unknown = true` side of [`admits`], and it is deliberate: a
/// missing spool file must not cost the user a promotion.
pub(crate) fn best_alternative(
    failed_nzb: &std::path::Path,
    cands: &[(String, std::path::PathBuf, u32)],
) -> Option<(usize, u32)> {
    let failed = nzb_at(failed_nzb);
    let failed_ids = failed.as_ref().map(post_ids);
    let failed_origin = failed.as_ref().map(post_origin);
    let mut best: Option<(usize, u32, u32, bool)> = None;
    for (i, (name, path, band)) in cands.iter().enumerate() {
        let rank = nzbfast_meta::watchlist::quality_rank(&crate::wall::parse_release(name));
        // Only read the candidate when there is something to compare it
        // with; with no failed-job fingerprint this stays a pure rank
        // pick and touches no disk at all.
        let cand = failed_ids.as_ref().and_then(|_| nzb_at(path));
        if let (Some(f), Some(c)) = (failed_ids.as_ref(), cand.as_ref())
            && !admits(f, &post_ids(c), true)
        {
            info!(
                target: "queue",
                "{name:?} is not promoted - it is the same post as the job that \
                 just failed, so it would fail the same way"
            );
            continue;
        }
        let indep = match (failed_origin.as_ref(), cand.as_ref()) {
            (Some(f), Some(c)) => looks_independent(f, &post_origin(c)),
            _ => false,
        };
        if best.is_none_or(|(_, b, r, ind)| {
            *band < b || (*band == b && (rank > r || (rank == r && indep && !ind)))
        }) {
            best = Some((i, *band, rank, indep));
        }
    }
    best.map(|(i, _, r, _)| (i, r))
}

/// The search-fed half. A spare comes out of a search this daemon ran,
/// so the slim build - which has no indexer and no search - compiles
/// none of it; what it DOES compile is everything above, because
/// `best_alternative` is on the promote path and that path is not
/// optional.
#[cfg(feature = "indexer")]
impl Daemon {
    /// What this install would rather have, when two spares are otherwise
    /// equal.
    fn spare_rank(&self, p: &crate::wall::Parsed) -> i64 {
        nzbfast_meta::watchlist::preference_score(p, &self.quality_prefs.lock_ok())
    }

    /// §282 item 5: hold the next ranked candidates of the search that
    /// produced `primary_id`, as paused alternatives of that job.
    ///
    /// Returns how many were actually held. `fetch` turns a candidate's
    /// token into NZB bytes and owns whatever budget accounting the
    /// caller's source needs; failing it is never fatal, it just costs
    /// that candidate its slot.
    ///
    /// **Identity is the gate before anything is fetched.** A candidate
    /// whose `dupe_key` is not the primary's is not a spare for it, it is
    /// a different film, and promoting one would hand the user something
    /// they never asked for. A primary with no derivable key holds
    /// nothing at all rather than guessing - the same rule `dupe.rs`
    /// applies to a hold it did not choose.
    pub fn hold_spares_with(
        &self,
        primary_id: &str,
        cands: &[SpareCandidate],
        want: usize,
        fetch: impl Fn(&SpareCandidate) -> std::result::Result<Vec<u8>, String>,
    ) -> usize {
        if want == 0 || cands.is_empty() {
            return 0;
        }
        let primary = self.queue.lock_ok().iter().find_map(|j| {
            let g = j.lock_ok();
            (g.nzo_id == primary_id).then(|| {
                (
                    g.name.clone(),
                    g.dupe_key.clone(),
                    g.nzb_path.clone(),
                    g.category.clone(),
                )
            })
        });
        let Some((name, Some(key), nzb_path, category)) = primary else {
            info!(
                target: "queue",
                "{primary_id}: no spares held - the grab is gone, or its name \
                 carries no episode or year to identify it by"
            );
            return 0;
        };
        let Some(primary_ids) = nzb_at(&nzb_path).as_ref().map(post_ids) else {
            info!(target: "queue", "{primary_id}: no spares held - its own NZB could not be re-read");
            return 0;
        };
        let primary_group = nzbkit::release::group_of(&name).map(str::to_ascii_lowercase);
        // Same target only, then best first. `seq` keeps the order a
        // total one, so the same search grabbed twice holds the same two.
        let mut ranked: Vec<(i64, bool, usize)> = cands
            .iter()
            .enumerate()
            .filter(|(_, c)| dupe_key(&c.title).as_deref() == Some(key.as_str()))
            .map(|(seq, c)| {
                let parsed = crate::wall::parse_release(&c.title);
                // Item 7, as much of it as a NAME can carry: the poster
                // is only in the NZB, which has not been fetched yet, so
                // the group tag is the whole of the pre-fetch signal.
                // Unknown on either side reads as NOT independent, the
                // same rule `looks_independent` applies to the full form.
                let indep = match (
                    nzbkit::release::group_of(&c.title).map(str::to_ascii_lowercase),
                    primary_group.as_ref(),
                ) {
                    (Some(g), Some(p)) => g != *p,
                    _ => false,
                };
                (self.spare_rank(&parsed), indep, seq)
            })
            .collect();
        ranked.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)).then(a.2.cmp(&b.2)));
        let mut held = 0usize;
        let mut accepted: Vec<PostIds> = Vec::new();
        // The loop index IS the fetch count, and has to stay that way:
        // every candidate that reaches the body is fetched before it can
        // be judged, and the walk leaves by `break` rather than skipping
        // ahead. A `continue` added above the fetch below would quietly
        // turn a cost ceiling into a retry count.
        for (fetched, (_, _, seq)) in ranked.into_iter().enumerate() {
            if held >= want {
                break;
            }
            if fetched >= SPARE_FETCH_BUDGET {
                info!(
                    target: "queue",
                    "{primary_id}: stopped after {fetched} candidate NZB(s) - \
                     {held} spare(s) held, the rest of the search was not tried"
                );
                break;
            }
            let c = &cands[seq];
            let bytes = match fetch(c) {
                Ok(b) => b,
                Err(e) => {
                    info!(target: "queue", "{primary_id}: spare {:?} not fetched - {e}", c.title);
                    continue;
                }
            };
            let Ok(nzb) = nzbkit::nzb::Nzb::parse(&bytes) else {
                info!(target: "queue", "{primary_id}: spare {:?} is not a readable NZB", c.title);
                continue;
            };
            let ids = post_ids(&nzb);
            // The admission test, against the grab AND against every
            // spare already held: two re-indexes of one post are as
            // useless to each other as either is to the original.
            if !admits(&primary_ids, &ids, false) {
                info!(
                    target: "queue",
                    "{primary_id}: {:?} ({}) refused as a spare - it is the same \
                     post as the grab, so it would fail the same way",
                    c.title, c.source
                );
                continue;
            }
            if accepted.iter().any(|a| !admits(a, &ids, false)) {
                info!(
                    target: "queue",
                    "{primary_id}: {:?} ({}) refused as a spare - it is the same \
                     post as a spare already held",
                    c.title, c.source
                );
                continue;
            }
            match self.enqueue_as(
                None,
                &bytes,
                &c.title,
                &category,
                SAB_DEFAULT_PRIORITY,
                None,
                None,
                SPARE_ORIGIN,
                DupeExempt::Nobody,
                Some(primary_id),
            ) {
                Ok(e) => {
                    info!(
                        target: "queue",
                        "{} held as a SPARE for {primary_id}: {:?} from {}",
                        e.nzo_id, c.title, c.source
                    );
                    accepted.push(ids);
                    held += 1;
                }
                Err(e) => {
                    info!(target: "queue", "{primary_id}: spare {:?} not held - {e}", c.title);
                }
            }
        }
        held
    }
}

impl Daemon {
    /// The job that owned these spares is done with them: drop every one
    /// this daemon added for it.
    ///
    /// Runs from `daemon_park::park_gen` when the owner COMPLETED and
    /// when the user deleted it, and from [`Self::drop_stranded_spares`]
    /// when it left BOTH STORES some other way. All three are "there is
    /// nothing left for a spare to be a spare for", and a row nobody
    /// asked for that outlives its reason is §4b's junk queue - four held
    /// copies of an episode the user already has, reappearing after every
    /// restart because the spooled NZB is re-adopted.
    ///
    /// **THE PARK IS NOT A CHOKEPOINT AND WAS TREATED AS ONE FOR A
    /// FORTNIGHT** (24 Aug 2026). It sees only the owners that finish
    /// while it can still watch them; a history row reaped by retention,
    /// deleted through an API, or a QUEUED job removed with no park
    /// behind it all leave the spare here with nothing to promote,
    /// nothing to offer it and nothing to drop it. That is what the sweep
    /// exists for, and why "which event fired" is the wrong question to
    /// build a second caller on - read its doc block before adding one.
    ///
    /// Only rows this daemon added: a duplicate the USER added is theirs,
    /// carries a different origin, and keeps the behaviour it had before
    /// §282 existed. Only rows still HELD: one that was promoted is a
    /// download in its own right.
    pub(crate) fn drop_spares_for(&self, owner: &str) {
        let dropped = {
            let mut q = self.queue.lock_ok();
            take_spare_rows(&mut q, owner)
        };
        self.finish_spare_drop(&dropped);
    }

    /// [`Self::drop_spares_for`] for a caller whose reason to drop is
    /// "the owner is in NEITHER store": re-tests that under ONE hold of
    /// all three, so the decision and the queue mutation cannot be split
    /// by a mover.
    ///
    /// The sweep's three reads are each taken and released on their own,
    /// and a mover that both writes its DESTINATION store and drops its
    /// `hist_inflight` registration inside the gap between two of them is
    /// absent from every sample - a retry whose guard drops between the
    /// history read and the inflight read, a park whose history push AND
    /// guard drop both land there. `drop_spares_for` then deletes the
    /// rows and unlinks their spooled NZBs for an owner that is alive,
    /// and nothing re-verifies before the unlink, so the answer cannot be
    /// taken back: §284's offer and `promote_held_alternative` find
    /// nothing held and the alternatives have to be searched for again.
    ///
    /// Lock order is the sweep's own - queue, then history, then
    /// `hist_inflight` - and holding the three at once inverts nothing:
    /// every mover registers inflight while already holding history
    /// (`daemon_retry` at its `hist_inflight_begin`) or holds neither
    /// store lock across the registration, and nothing in `serve/` takes
    /// history and then the queue. Nothing is held across the spool work
    /// below, which is the property [`Self::drop_spares_for`] has and
    /// this must not lose: all three guards are released with the block.
    pub(crate) fn drop_spares_if_still_stranded(&self, owner: &str) {
        let dropped = {
            let mut q = self.queue.lock_ok();
            let h = self.history.lock_ok();
            let inflight = self.hist_inflight.lock_ok();
            if q.iter().any(|j| j.lock_ok().nzo_id == owner)
                || h.iter().any(|j| j.lock_ok().nzo_id == owner)
                || inflight.contains(owner)
            {
                // It came back between the sweep's reads and this one.
                // Not stranded, so there is nothing here to answer.
                return;
            }
            take_spare_rows(&mut q, owner)
        };
        if dropped.is_empty() {
            return;
        }
        info!(
            target: "queue",
            "{owner} is in neither the queue nor history - dropping the spare(s) held for it"
        );
        self.finish_spare_drop(&dropped);
    }

    /// The spool half of a spare drop, run with NO lock held.
    fn finish_spare_drop(&self, dropped: &[(String, PathBuf, String)]) {
        if dropped.is_empty() {
            return;
        }
        for (id, path, name) in dropped {
            // The spool copy goes with the row. `recover_orphaned_spool`
            // adopts any spooled NZB no record names, so leaving it
            // behind would put the dropped spare back in the queue at the
            // next start - with nothing to hold it against. `drop_spool`
            // rather than a swallowed `remove_file` (review sweep 24 Aug,
            // F-04): a REFUSED unlink leaves exactly that adoptable
            // survivor, so it is masked or emptied instead.
            drop_spool(path);
            info!(target: "queue", "{id} dropped - the job it was a spare for is done ({name:?})");
        }
        self.save_queue_soon();
    }

    /// A spare was just promoted: point the ones still held at IT.
    ///
    /// Without this a grab that held two spares only ever tries one. The
    /// remaining rows name the ORIGINAL in `held_for`, and the original
    /// has left the queue, so `held_against` can never match them again
    /// and they sit paused for good - which is the shape §282 is trying
    /// to end, not reproduce one level down.
    ///
    /// Spares only. A duplicate the user added keeps naming what it was
    /// added against, exactly as it did before.
    pub(crate) fn repoint_spares(&self, from: &str, to: &str) {
        let moved = repoint_spares_in(self.queue.lock_ok().iter(), from, to);
        if moved > 0 {
            info!(target: "queue", "{moved} spare(s) now held against {to}");
            self.save_queue_soon();
        }
    }

    /// §282 item 5's OTHER half, and the one no chokepoint could reach:
    /// drop a spare whose owner has left BOTH stores.
    ///
    /// [`Self::drop_spares_for`] is called from exactly one place -
    /// `daemon_park::park_gen` - so it fires when the owner COMPLETED or
    /// was deleted while the park could still see it. It cannot fire for
    /// a record that leaves LATER, and there are at least four roads to
    /// that: `history_enforce_retention`'s keep_count arm reaps a Failed
    /// row like any other, the SAB and dashboard history deletes remove
    /// one on request, and a QUEUED job that is not running is retained
    /// out of the queue by the delete handler with no park behind it at
    /// all. In every one of those the spare is left paused at
    /// [`DUPE_PRIORITY`] naming an id that no longer exists, where
    /// nothing promotes it (park never runs for that job again), nothing
    /// offers it (§284's offer is drawn on the history row, which is
    /// gone) and nothing drops it - and `recover_orphaned_spool` re-adopts
    /// its spooled NZB at the next start, so it survives restarts. That
    /// is §4b's junk queue arriving by the slow road.
    ///
    /// **WHY A SWEEP AND NOT A HOOK ON `history_tombstone`.** That
    /// function is the nearest thing to a chokepoint for a record leaving
    /// the store, and hooking it would be WRONG: of its eight callers,
    /// `daemon_persist`'s load-time revert and `watchlist`'s upgrade are
    /// not deletes at all, and the revert one moves the record back into
    /// the QUEUE - so a spare dropped there would be dropped for a job
    /// that is about to run. The state is what this rule is about, not
    /// the event, and a state test is also the only version that can see
    /// the fifth road. Written as "in neither store" rather than as a
    /// list of routes for exactly that reason: the revert case passes it
    /// automatically, because the job it reverted is in the queue.
    ///
    /// **THE THREE READS ARE ORDERED AND THE ORDER IS THE CORRECTNESS
    /// ARGUMENT.** Queue, then history, then `hist_inflight` LAST. Every
    /// path that moves a record between the two stores - `park_gen`,
    /// `daemon_retry`, `moveseq` - registers in `hist_inflight` BEFORE it
    /// mutates either one, so a job that vanished from the queue read
    /// after this sweep passed it had registered earlier still, and the
    /// final check sees it. Reading the inflight set first would leave
    /// the reverse window open: a retry that registered after the check
    /// could empty history before the history read and be missed by all
    /// three.
    ///
    /// **THE ORDER IS NOT ENOUGH ON ITS OWN, AND THAT IS WHY THE VERDICT
    /// IS TAKEN TWICE.** It covers a mover still REGISTERED at the last
    /// read. It does not cover one that writes its destination store AND
    /// drops its registration inside the gaps between these three
    /// separate holds: a retry whose guard drops between the history read
    /// and the inflight read is in none of the three samples, and so is a
    /// park whose history push and guard drop both land there. So these
    /// reads NOMINATE, and
    /// [`Self::drop_spares_if_still_stranded`] re-tests the same
    /// question under one combined hold of all three before it touches a
    /// row - the drop unlinks spooled NZBs and cannot be taken back.
    ///
    /// The one window it does NOT close is `sabcompat::editqueue_delete`,
    /// which retains a non-active row out of the queue and pushes it to
    /// history a few statements later with no inflight registration. A
    /// sweep landing inside it drops that job's spares - which is the
    /// answer a delete wants anyway, and the same one `park_gen`'s
    /// tombstone arm gives, so the race has no wrong outcome to reach.
    ///
    /// Lock order is queue -> history and nothing is held across
    /// [`Self::drop_spares_for`], which walks the queue and locks every
    /// row in it: the history guard is released before the first drop.
    /// Nothing in `serve/` takes history and then the queue, and this
    /// does not start.
    ///
    /// A spare with an EMPTY `held_for` is never touched. That is the
    /// pre-`held_for` shape `held_against` matches by `dupe_key`, and
    /// there is no owner id in it to ask about - so this cannot answer
    /// the question for one, and does not guess.
    pub(crate) fn drop_stranded_spares(&self) {
        // One queue walk: every id the queue holds, and the owner named
        // by every spare in it. On an install holding no spares this is
        // the only lock the sweep takes.
        let (mut owners, live): (Vec<String>, std::collections::HashSet<String>) = {
            let q = self.queue.lock_ok();
            let mut owners: Vec<String> = Vec::new();
            let mut live = std::collections::HashSet::with_capacity(q.len());
            for j in q.iter() {
                let g = j.lock_ok();
                live.insert(g.nzo_id.clone());
                // The same two guards `drop_spares_for` takes: a
                // duplicate the USER queued is theirs and keeps its
                // pre-§282 behaviour, and a spare that was promoted is a
                // download in its own right. Repeated here to keep an
                // owner off the nomination list rather than to enforce
                // them - the refusal itself is `drop_spares_for`'s, which
                // re-reads both, so loosening this line drops nothing it
                // should not.
                if !g.held_for.is_empty() && is_spare_origin(&g.origin) && is_held_alternative(&g) {
                    owners.push(g.held_for.clone());
                }
            }
            (owners, live)
        };
        owners.retain(|o| !live.contains(o));
        owners.sort();
        owners.dedup();
        if owners.is_empty() {
            return;
        }
        {
            let h = self.history.lock_ok();
            let filed: std::collections::HashSet<String> =
                h.iter().map(|j| j.lock_ok().nzo_id.clone()).collect();
            owners.retain(|o| !filed.contains(o));
        }
        if owners.is_empty() {
            return;
        }
        // LAST, per the doc above: a record in transit between the two
        // stores is absent from both for as long as its mover holds this
        // registration, and it is not stranded.
        {
            let inflight = self.hist_inflight.lock_ok();
            owners.retain(|o| !inflight.contains(o));
        }
        for owner in &owners {
            // The three reads above are a NOMINATION filter and nothing
            // more - they are taken and released one at a time, so a
            // mover can complete inside the gaps between them and be
            // missed by all three. The verdict is taken again under one
            // combined hold, next to the mutation it authorises.
            self.drop_spares_if_still_stranded(owner);
        }
    }
}

/// The live original a duplicate row was held for, when the row is the
/// SAME POST as it.
pub(crate) struct LiveOriginal {
    pub id: String,
    pub name: String,
}

impl Daemon {
    /// The row `r` duplicates BY MESSAGE-ID IDENTITY, when that row is
    /// still going to deliver the post: in the queue, not deleted, not
    /// paused, and carrying (nearly) every article `r` declares.
    ///
    /// **WHY THIS QUESTION EXISTS (21 Sep 2026).** A held alternative is
    /// only worth a download when the row it is held for can FAIL. A
    /// byte-different NZB of the very same post cannot be that: it fails
    /// identically, article for article, which is why
    /// [`best_alternative`] refuses such a candidate at promotion and
    /// [`admits`] refuses it at grab time, and why §292 holds one at add.
    /// The escape from a hold - `priority` raised to Force, which is what
    /// the dashboard's "download anyway" does - knew none of that. It
    /// released the twin whatever it was a twin OF, and the runner then
    /// started it beside its own original: 33 GB of a second copy of a
    /// 63.75 GiB post was on disk before anybody noticed, in a run where
    /// the daemon's log said nothing about why (the release is a plain
    /// priority write and logs nothing).
    ///
    /// What this deliberately does NOT ask:
    /// * a DIFFERENT post (a different release of the same film) is a
    ///   real alternative, and "download anyway" on one is an informed
    ///   choice that costs a second post's bytes on purpose. Untouched.
    /// * an original that has already COMPLETED, or FAILED, is not "live":
    ///   downloading the twin then is the user re-fetching a payload they
    ///   may have deleted from disk, which is what the documented escape
    ///   is for (`daemon_samepost`'s leg A measures exactly that).
    /// * an original the user PAUSED. Forcing the twin past a paused
    ///   original is a swap the user asked for, and refusing it would
    ///   leave nothing downloading at all.
    ///
    /// The two archives are read OUTSIDE every store lock (the #38
    /// lesson), and only after the cheap tests have said this row is a
    /// duplicate at all - so an ordinary row costs one field read.
    pub(crate) fn live_original_of_twin(&self, r: &Arc<Mutex<Job>>) -> Option<LiveOriginal> {
        let (rid, held_for, r_path) = {
            let g = r.lock_ok();
            if g.held_for.is_empty() || g.tombstone || g.library {
                return None;
            }
            (g.nzo_id.clone(), g.held_for.clone(), g.nzb_path.clone())
        };
        if held_for == rid {
            return None;
        }
        let (name, o_path) = {
            let q = self.queue.lock_ok();
            let o = q.iter().find(|j| j.lock_ok().nzo_id == held_for)?;
            let g = o.lock_ok();
            // The original must itself be a row that is going to run: a
            // held row is not delivering anything, a paused one was
            // stopped by the user, and a tombstone is mid-delete.
            if g.tombstone || g.paused || !g.held_for.is_empty() || g.state == JobState::Failed {
                return None;
            }
            (g.name.clone(), g.nzb_path.clone())
        };
        let mine = self.post_ids_of(&rid, &r_path)?;
        let theirs = self.post_ids_of(&held_for, &o_path)?;
        post_covers(&theirs, &mine).then_some(LiveOriginal { id: held_for, name })
    }

    /// One row's post-id set: the memo `enqueue` primes, else the spool
    /// (memoised on the way out). Under a demoted worker, because a large
    /// NZB parse is real work and the caller may be a runtime thread.
    /// `None` is "cannot tell", which no caller may treat as "same".
    fn post_ids_of(&self, id: &str, path: &Path) -> Option<Arc<PostIds>> {
        if let Some(ids) = self.post_ids.lock_ok().get(id) {
            return Some(Arc::clone(ids));
        }
        let nzb = crate::persist::blocking_db(|| nzb_at(path))?;
        let ids = Arc::new(post_ids(&nzb));
        self.post_ids
            .lock_ok()
            .insert(id.to_string(), Arc::clone(&ids));
        Some(ids)
    }

    /// The start door: is `r` a same-post twin of a row that is still
    /// delivering the post? If so it is REMOVED from the queue - not
    /// re-held, because a hold the user can lift again with the same
    /// click is a refusal nobody can see - and the caller must pick
    /// again. `true` means the row is gone and nothing may start it.
    ///
    /// Asked by the runner's pick and by the prefetch picker, the two
    /// places a queued row becomes a download. Everything else that can
    /// make a held row runnable (`apply_priority`, `apply_pause`, a
    /// retry) ends at one of those two doors, which is why the rule
    /// lives here and not at each release.
    pub fn refuse_twin_start(self: &Arc<Self>, r: &Arc<Mutex<Job>>) -> bool {
        let Some(orig) = self.live_original_of_twin(r) else {
            return false;
        };
        let owner_dir = self
            .queue
            .lock_ok()
            .iter()
            .find(|j| j.lock_ok().nzo_id == orig.id)
            .map(|j| j.lock_ok().out_dir.clone());
        self.drop_twin(
            r,
            &orig.id,
            &orig.name,
            "is still downloading it",
            owner_dir.as_deref(),
        )
    }

    /// The completion half: `owner` just COMPLETED, so every row still
    /// held for it that is the same post - and has been RELEASED by a
    /// Force or a resume - has nothing left to deliver.
    ///
    /// Three shapes, and one rule for all of them:
    ///
    /// * QUEUED, waiting its turn: dropped, exactly as the owner's spares
    ///   are ([`Self::drop_twin`]).
    /// * ON THE WIRE - `Downloading` and not yet in its post-network
    ///   tail, whether that is the hub, the drain slot behind a
    ///   successor, or the prefetch - wound down and removed
    ///   ([`Self::wind_down_twin`]). This is the case the start door
    ///   cannot reach (the row is already running) and the one that
    ///   costs the most: a whole second copy of the post, on the user's
    ///   account and disk, that the queued arm was written to prevent.
    ///   How it gets there is not one road: a release that lands while
    ///   the original is between its network phase and its park (the
    ///   runner has already picked, so no pick-time check ever saw it),
    ///   a twin the early start took, or a twin started while the
    ///   original was paused and then overtaken.
    ///
    /// A twin that is still HELD (paused) is left alone, deliberately:
    /// it costs nothing, and lifting the hold on one after the owner is
    /// in history is the re-download escape the start door leaves open.
    /// A twin in its own POST-NETWORK TAIL is left alone too: the wire
    /// is already idle, the articles are already paid for, and stopping
    /// a repair or an unpack saves nothing. Spares are a different rule
    /// (`drop_spares_for`) and are refused here by their origin, so the
    /// two cannot drop each other's rows.
    ///
    /// Needed beside the start door because the runner starts the next
    /// row while the owner is still in its post-network tail, when the
    /// owner is still in the queue and the door fires - but a twin the
    /// runner reaches only AFTER the owner has parked would otherwise
    /// find no live original and download in full.
    pub(crate) fn drop_released_twins_of(self: &Arc<Self>, owner: &str, owner_nzb: &Path) {
        // Before the queue lock: the sidecar mutex under queue+job would
        // be a new lock edge (see `sidecar_owner`).
        let prefetching = self.sidecar_owner().map(|(id, _)| id);
        let mut waiting: Vec<Arc<Mutex<Job>>> = Vec::new();
        let mut on_the_wire: Vec<Arc<Mutex<Job>>> = Vec::new();
        for j in self.queue.lock_ok().iter() {
            let g = j.lock_ok();
            if g.held_for != owner
                || g.paused
                || g.tombstone
                || g.library
                || is_spare_origin(&g.origin)
            {
                continue;
            }
            match g.state {
                // A prefetch serves a still-Queued record.
                JobState::Queued if prefetching.as_deref() == Some(g.nzo_id.as_str()) => {
                    on_the_wire.push(j.clone());
                }
                JobState::Queued => waiting.push(j.clone()),
                JobState::Downloading if !g.suspended && self.tail_phase(&g.nzo_id).is_none() => {
                    on_the_wire.push(j.clone());
                }
                _ => {}
            }
        }
        if waiting.is_empty() && on_the_wire.is_empty() {
            return;
        }
        // Not knowing is not a reason to delete a user's row.
        let Some(ids_o) = self.post_ids_of(owner, owner_nzb) else {
            return;
        };
        let (name, owner_dir) = self
            .history
            .lock_ok()
            .iter()
            .find_map(|j| {
                let g = j.lock_ok();
                (g.nzo_id == owner).then(|| (g.name.clone(), g.out_dir.clone()))
            })
            .map_or_else(|| (owner.to_string(), None), |(n, d)| (n, Some(d)));
        let same_post = |t: &Arc<Mutex<Job>>| -> bool {
            let (tid, tpath) = {
                let g = t.lock_ok();
                (g.nzo_id.clone(), g.nzb_path.clone())
            };
            self.post_ids_of(&tid, &tpath)
                .is_some_and(|ids_t| post_covers(&ids_o, &ids_t))
        };
        for t in waiting {
            if same_post(&t) {
                self.drop_twin(
                    &t,
                    owner,
                    &name,
                    "has just finished it",
                    owner_dir.as_deref(),
                );
            }
        }
        for t in on_the_wire {
            if same_post(&t) {
                self.wind_down_twin(&t, owner, &name, owner_dir.clone());
            }
        }
    }

    /// Stop a released same-post twin that is already TRANSFERRING, then
    /// remove it - the on-the-wire arm of [`Self::drop_released_twins_of`].
    ///
    /// Two steps, and the first is the ordinary per-job pause:
    /// `paused` is set BEFORE [`Self::suspend_matching`] (so the tail
    /// parks the row back into the queue paused, which nothing then
    /// starts, and so a Force twin is not exempted by
    /// [`runs_through_queue_pause`]), and `suspend_matching` does the
    /// rest - the graceful drain aimed at the twin BY ID on whichever
    /// slot holds it (hub, drain slot, or the prefetch), the ten-second
    /// escalation, and the re-fire loop for the launch window. It never
    /// signals a stranger: a successor holding the hub while the twin
    /// drains behind it is not touched. Graceful means in-flight
    /// articles finish and journal, so nothing the wire already paid
    /// for is dropped mid-read.
    ///
    /// The second step is a reaper: the transfer has stopped when the
    /// row is back to `Queued` with nothing on the prefetch slot, and
    /// only then is it safe to remove (a partial payload deleted under a
    /// live writer is recreated by the next positioned write and
    /// orphaned - the reason `CustodyBatch::plan` defers a running job's
    /// removal to `park()`, which a paused-and-parked twin never
    /// reaches). Bounded like every wind-down at 60 s; a twin that has
    /// not stopped by then is left PAUSED in the queue, which is safe -
    /// nothing will start it - and is logged, because a row that will
    /// not stop is a finding.
    ///
    /// A twin that FINISHES despite the drain files itself into history
    /// like any completion and leaves the queue, which the reaper takes
    /// as done; and a twin whose pause the user lifted meanwhile is the
    /// user's explicit re-download, and is left alone.
    fn wind_down_twin(
        self: &Arc<Self>,
        t: &Arc<Mutex<Job>>,
        owner: &str,
        owner_name: &str,
        owner_dir: Option<PathBuf>,
    ) {
        let (tid, tname) = {
            let mut g = t.lock_ok();
            if g.tombstone {
                return;
            }
            g.paused = true;
            (g.nzo_id.clone(), g.name.clone())
        };
        let msg = format!(
            "{tid} ({tname:?}) is the same post as {owner_name:?} ({owner}), which has just \
             finished it - stopping the copy that is still downloading and removing it, \
             because fetching it too would download the same articles twice"
        );
        info!(target: "queue", "{msg}");
        self.note_event("queue", msg);
        self.suspend_matching(true, |g| g.nzo_id == tid);
        let d = Arc::clone(self);
        let owner = owner.to_string();
        let owner_name = owner_name.to_string();
        std::thread::spawn(move || {
            for _ in 0..240 {
                std::thread::sleep(std::time::Duration::from_millis(250));
                let Some(j) = d.queue_job(&tid) else {
                    // Finished anyway, or deleted by the user: not ours.
                    return;
                };
                {
                    let g = j.lock_ok();
                    if g.tombstone || !g.paused {
                        return;
                    }
                    if g.state != JobState::Queued {
                        continue;
                    }
                }
                if d.sidecar_owner().is_some_and(|(id, _)| id == tid) {
                    continue;
                }
                if d.drop_stopped_twin(&j, &owner, &owner_name, owner_dir.as_deref()) {
                    return;
                }
            }
            warn!(
                target: "queue",
                "{tid} ({tname:?}) did not stop within 60 s of being wound down as a copy of \
                 {owner_name:?} ({owner}) - it is paused in the queue, delete it to be rid of it"
            );
        });
    }

    /// Remove a twin that has been wound down: the row, its spool copy
    /// and the partial payload it fetched. `false` when the row is no
    /// longer a plain parked one (started again, deleted, relocating).
    ///
    /// The payload goes through the queue delete's own custody batch -
    /// the reservation that keeps `dir_claim` from handing the folder to
    /// a new job mid-removal, the early-published copies taken back, the
    /// Trash setting honoured and a refusal raised as the kept-files
    /// notice - rather than a hand-copy of it, because a fourth copy of
    /// that choreography is what this repo keeps being bitten by. Except
    /// where the twin's folder IS the original's: a completed download's
    /// files are never a twin's to delete, so only the record goes.
    fn drop_stopped_twin(
        self: &Arc<Self>,
        r: &Arc<Mutex<Job>>,
        orig_id: &str,
        orig_name: &str,
        owner_dir: Option<&Path>,
    ) -> bool {
        let sidecar = self.sidecar_owner();
        let mut custody = CustodyBatch::default();
        let mut held = std::collections::HashMap::new();
        let (id, name) = {
            let mut q = self.queue.lock_ok();
            let Some(pos) = q.iter().position(|j| Arc::ptr_eq(j, r)) else {
                return false;
            };
            let mut g = r.lock_ok();
            if g.state != JobState::Queued
                || g.tombstone
                || !g.paused
                || g.relocating > 0
                || sidecar.as_ref().is_some_and(|(sid, _)| *sid == g.nzo_id)
            {
                return false;
            }
            // Tombstoned as the queue delete does for a row leaving right
            // here: a prefetch's late Ok would otherwise park it again.
            g.tombstone = true;
            let del_files = owner_dir != Some(g.out_dir.as_path());
            custody.plan(self, &mut g, sidecar.as_ref(), del_files);
            park_or_drop_spool(&mut g, del_files, false, &mut held);
            let out = (g.nzo_id.clone(), g.name.clone());
            drop(g);
            q.remove(pos);
            out
        };
        custody.settle(self, sidecar.as_ref(), &mut held);
        let msg = format!(
            "{id} ({name:?}) was stopped and removed: it is the same post as {orig_name:?} \
             ({orig_id}), which has just finished it - its partial download and queue entry \
             are gone"
        );
        info!(target: "queue", "{msg}");
        self.note_event("queue", msg);
        self.save_queue_soon();
        true
    }

    /// Remove `r` from the queue as a twin of `orig_id`, with its spool
    /// copy and whatever it already fetched. `false` (and nothing
    /// touched) when the row is no longer a plain waiting row - started,
    /// deleted, or already gone - which is the start door's cue to let
    /// the ordinary checks decide.
    ///
    /// THROUGH THE QUEUE DELETE'S CUSTODY BATCH, as
    /// [`Self::drop_stopped_twin`] is. A waiting twin is not always an
    /// empty one: a twin released while its owner was paused can fetch
    /// part of the post, be paused back to `Queued`, and then reach this
    /// door - and the row and its spool copy used to go with no
    /// tombstone and no custody, leaving its partial folder and any
    /// early-published copies on disk with nothing naming them (Gemini 4
    /// sweep 10 Nov 2026, DT-06). `owner_dir` is the original's folder
    /// when it is known, and a folder the two share is never the twin's
    /// to delete.
    fn drop_twin(
        self: &Arc<Self>,
        r: &Arc<Mutex<Job>>,
        orig_id: &str,
        orig_name: &str,
        why: &str,
        owner_dir: Option<&Path>,
    ) -> bool {
        // Before the queue lock, for the reason `sidecar_owner` gives.
        let sidecar = self.sidecar_owner();
        let rid = r.lock_ok().nzo_id.clone();
        // A row a prefetch is downloading is a Queued row with bytes
        // landing. Stopping that is the delete path's business, not a
        // silent retain, so it is left to run - the sidecar's own picker
        // is the door that keeps a twin from ever getting there.
        if sidecar.as_ref().is_some_and(|(sid, _)| *sid == rid) {
            return false;
        }
        let mut custody = CustodyBatch::default();
        let mut held = std::collections::HashMap::new();
        let (id, name) = {
            let mut q = self.queue.lock_ok();
            let Some(pos) = q.iter().position(|j| Arc::ptr_eq(j, r)) else {
                return false;
            };
            let mut g = r.lock_ok();
            if g.state != JobState::Queued || g.tombstone || g.relocating > 0 {
                return false;
            }
            // Tombstoned as the queue delete does for a row leaving right
            // here, so nothing can park or start it again.
            g.tombstone = true;
            let del_files = owner_dir != Some(g.out_dir.as_path());
            custody.plan(self, &mut g, sidecar.as_ref(), del_files);
            park_or_drop_spool(&mut g, del_files, false, &mut held);
            let out = (g.nzo_id.clone(), g.name.clone());
            drop(g);
            q.remove(pos);
            out
        };
        custody.settle(self, sidecar.as_ref(), &mut held);
        let msg = format!(
            "{id} ({name:?}) was not downloaded: it is the same post as {orig_name:?} \
             ({orig_id}), which {why} - fetching it too would download the same \
             articles twice"
        );
        info!(target: "queue", "{msg}");
        self.note_event("queue", msg);
        self.save_queue_soon();
        true
    }
}

/// The queue half of a spare drop, over a queue the caller is ALREADY
/// holding: retain the owner's held spares out of it and report what
/// left, so the caller can unlink their spool copies with no lock held.
///
/// One rule, one implementation. Both callers must agree exactly about
/// which rows a drop takes - only rows this daemon added (a duplicate
/// the USER added is theirs and keeps its pre-§282 behaviour) and only
/// rows still HELD (one that was promoted is a download in its own
/// right).
fn take_spare_rows(
    q: &mut VecDeque<Arc<Mutex<Job>>>,
    owner: &str,
) -> Vec<(String, PathBuf, String)> {
    let mut out = Vec::new();
    q.retain(|j| {
        let g = j.lock_ok();
        let mine = g.held_for == owner && is_spare_origin(&g.origin) && is_held_alternative(&g);
        if mine {
            out.push((g.nzo_id.clone(), g.nzb_path.clone(), g.name.clone()));
        }
        !mine
    });
    out
}

/// [`Daemon::repoint_spares`] over a queue the caller is ALREADY
/// holding, returning how many rows moved.
///
/// Split out for `altcand::alt_switch`, which does the whole of its
/// switch under one queue hold on purpose - "nothing can promote, delete
/// or pick either half in between" - and would deadlock on the `Daemon`
/// method, which takes that lock itself. One rule, one implementation:
/// the two callers must not be able to disagree about what a spare is or
/// about which ones a switch leaves behind.
pub(crate) fn repoint_spares_in<'a>(
    jobs: impl IntoIterator<Item = &'a Arc<Mutex<Job>>>,
    from: &str,
    to: &str,
) -> usize {
    let mut moved = 0;
    for j in jobs {
        let mut g = j.lock_ok();
        if g.held_for == from && is_spare_origin(&g.origin) && is_held_alternative(&g) {
            g.held_for = to.to_string();
            moved += 1;
        }
    }
    moved
}
