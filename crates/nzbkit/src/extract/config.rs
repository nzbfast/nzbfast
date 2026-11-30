//! Extraction knobs: the NZBFAST_NO_* env gates, the global
//! nested-depth and external-unrar settings, and the per-extractor
//! set_* configuration accessors.
//!
//! Split out of the 19,920-line `extract.rs` under the TODO 43
//! recipe: a verbatim move, not a redesign.

use super::*;
use crate::sync::MutexExt;

/// Default nesting levels an extractor chain will map. A child created at
/// this depth is built with extraction disabled, so every slot at that
/// level goes Plain (the file materializes - never a hard failure). Real
/// usenet nesting is 2-3 levels; the cap is the DoS backstop against a
/// crafted archive that unpacks to a slightly different archive forever.
/// Configurable via the daemon `nested_max_depth` setting
/// ([`set_nested_depth_cap`]) or the `NZBFAST_NESTED_MAX_DEPTH` env
/// override (tests); resolved by [`nested_depth_cap`].
pub(super) const NESTED_MAX_DEPTH_DEFAULT: usize = 5;

/// The absolute ceiling a store-only chain may raise the cap to.
///
/// Only COMPRESSING layers count against `NESTED_MAX_DEPTH_DEFAULT`,
/// because that cap is a decompression-bomb backstop and a STORED layer
/// cannot expand - its every level is the same bytes with a header on
/// the front. That is right about the BOMB and would be wrong as an open
/// licence: a store ladder a million levels deep still costs a real
/// extractor, real buffers and real scratch per level, so it is a
/// resource attack even though no byte ever inflates. This is the
/// backstop for that residue. It is deliberately far above any real post
/// - measured usenet nesting is 2-3 levels and the deepest ladder in the
/// bench corpus is 10 - so it never binds on legitimate content, and it
/// is not a knob.
///
/// PUBLIC because the exemption it bounds is enforced in TWO crates: the
/// disk post-pass twin of the in-stream ceiling test derives its ladder
/// from this number rather than spelling 64, so moving the ceiling moves
/// both tests with it instead of leaving a magic number that passes for
/// the wrong reason.
///
/// IT IS A PER-SITE CEILING AND NOT A PER-JOB ONE, which the paragraph
/// above reads as promising and does not deliver. The two sites run in
/// SEQUENCE on a job that demotes mid-ladder - the in-stream chain
/// materializes what it could not reach, and the disk post-pass then
/// starts its own count against a freshly resolved cap - so such a job
/// can traverse up to `2 * NESTED_MAX_DEPTH_HARD_CEILING - 1` levels in
/// total. The residue argument survives that, which is why the number
/// stayed 64 when it was measured (31 Aug 2026): what it bounds is a
/// real extractor, real buffers and real scratch PER LIVE LEVEL, and
/// two sequential phases never hold two ceilings' worth at once - the
/// doubling is in total work, which is still bounded and still far
/// above any real post. The same composition applies one level down to
/// the operator's own `nested_max_depth`; the argument for leaving both
/// per-site, and why threading a single depth across the demote cannot
/// be made correct, is at `nzbfast::unpack::TAIL_NESTED_ENTRY_DEPTH`
/// and in `research/NESTED-DEPTH-TWO-SITE-BUDGET-2026-08-31.md`.
pub const NESTED_MAX_DEPTH_HARD_CEILING: usize = 64;

/// The cap a child inherits across a layer PROVEN to store everything it
/// holds: one more level than its parent had, clamped to
/// [`NESTED_MAX_DEPTH_HARD_CEILING`].
///
/// THE RULE LIVES HERE BECAUSE IT IS ENFORCED AT TWO INDEPENDENT SITES.
/// The in-stream chain applies it in `Extractor::ensure_child`; the
/// disk post-pass applies it in `nzbfast::unpack::extract_nested_capped`,
/// which carries its own cap down the recursion for the resumed and
/// disk-only jobs the in-stream half never sees. `c0b1c788a` changed only the first of the
/// two and said so in its own message - TODO 15g had already recorded
/// that the two "share one nested_max_depth setting", and the point of
/// this function is that they now share the RULE and not only the
/// NUMBER. A raise spelled out a second time is a raise that can drift
/// out of step with its twin in silence, which is exactly how the disk
/// site came to charge a stored layer that the stream site did not.
///
/// THE RULE IS SHARED; THE PREMISE IS NOT, and that sentence read as
/// promising more than it delivered until 1 Sep 2026. What the two
/// sites do not share is how they establish "PROVEN to store
/// everything": `rar::volume_is_store_only` reads a whole file off
/// disk and demands `m.complete`, and says so at length. The stream
/// site has no such file - `Extractor::ensure_child` must build the
/// child the instant the first inner file routes, which is long before
/// the volume's end header arrives - so requiring completeness there
/// would not make the exemption stricter, it would delete it, and with
/// it the store-ladder win `nested_depth_cap_materializes` pins. It
/// grants on FIRST evidence and REVOKES instead: a compressed entry
/// parsing behind the stored one lowers the child's cap back and
/// switches the child off if the unraised cap does not reach it
/// (`Extractor::revoke_store_raise`).
///
/// Saturating rather than wrapping: `cap` comes from a daemon setting a
/// user types, and `usize::MAX + 1` is not a deeper ladder.
pub fn nested_cap_after_store_layer(cap: usize) -> usize {
    cap.saturating_add(1).min(NESTED_MAX_DEPTH_HARD_CEILING)
}

/// Process-global nested depth cap set from the daemon `nested_max_depth`
/// setting. 0 = unset (fall back to [`NESTED_MAX_DEPTH_DEFAULT`]). Both
/// the in-stream child chain (via the ctor default) and the disk
/// post-pass (nzbfast `extract_nested`) resolve through
/// [`nested_depth_cap`], so a single setting drives both.
pub(super) static NESTED_MAX_DEPTH_SETTING: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Daemon knob: set the nested-extraction depth cap (0 clears back to the
/// default). Clamped to >= 1 - a cap of 0 would materialize the OUTER
/// archive and extract nothing.
pub fn set_nested_depth_cap(depth: usize) {
    NESTED_MAX_DEPTH_SETTING.store(depth, std::sync::atomic::Ordering::Relaxed);
}

/// Resolve the effective nested depth cap: the `NZBFAST_NESTED_MAX_DEPTH`
/// env override (tests) wins, then the daemon setting, then the default.
/// Always >= 1.
pub fn nested_depth_cap() -> usize {
    if let Some(n) = std::env::var("NZBFAST_NESTED_MAX_DEPTH")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        return n.max(1);
    }
    match NESTED_MAX_DEPTH_SETTING.load(std::sync::atomic::Ordering::Relaxed) {
        0 => NESTED_MAX_DEPTH_DEFAULT,
        n => n.max(1),
    }
}

/// Rollout escape hatch for nested routing, latched at construction.
pub(super) fn nested_env_off() -> bool {
    nested_env_off_value(std::env::var("NZBFAST_NO_NESTED_ONEPASS").ok().as_deref())
}

/// Pure parse of the escape-hatch value (unit-testable without mutating
/// the process environment under the parallel test runner).
pub(super) fn nested_env_off_value(v: Option<&str>) -> bool {
    v == Some("1")
}

/// Soak isolation switch for the RAR chasing decompressor alone: with it
/// set, nested routing still runs (store-in-store keeps one-pass) but a
/// compressed inner RAR demotes to a materialized file exactly as it did
/// before the chase existed. Latched at construction.
///
/// RAR ONLY, by design: it does NOT gate the 7z chase (or the zip one).
/// Each chase family has its own switch - `NZBFAST_NO_NESTED_7Z`,
/// `NZBFAST_NO_NESTED_ZIP` - so a soak can isolate one decoder without
/// turning off the others; `NZBFAST_NO_NESTED_ONEPASS` is the switch
/// that takes the whole nested path down. Its doc used to say "inner
/// archive", which overstated it (TODO 37 open list, closed 23 Aug 2026).
pub(super) fn chase_env_off() -> bool {
    chase_env_off_value(std::env::var("NZBFAST_NO_NESTED_CHASE").ok().as_deref())
}

/// Pure parse of the chase escape-hatch value (same rationale as
/// [`nested_env_off_value`]).
pub(super) fn chase_env_off_value(v: Option<&str>) -> bool {
    v == Some("1")
}

/// Soak isolation switch for the 7z chase alone (phase 3), mirroring
/// `NZBFAST_NO_NESTED_CHASE`: with it set, an inner .7z demotes to a
/// materialized file exactly as it did before the 7z path existed.
/// Latched at construction.
pub(super) fn sevenz_env_off() -> bool {
    sevenz_env_off_value(std::env::var("NZBFAST_NO_NESTED_7Z").ok().as_deref())
}

/// Pure parse of the 7z escape-hatch value (same rationale as
/// [`nested_env_off_value`]).
pub(super) fn sevenz_env_off_value(v: Option<&str>) -> bool {
    v == Some("1")
}

/// Soak isolation switch for the NESTED zip chase alone, the zip twin
/// of `NZBFAST_NO_NESTED_7Z`: with it set, an inner zip demotes to a
/// materialized file exactly as it did before the depth guard came off.
/// Added with the nested lift so the two gate families stay symmetric -
/// nested 7z and nested compressed RAR both have one, and a user who
/// wants only zip's nested half off should not have to disable nested
/// one-pass routing wholesale. Latched at construction.
pub(super) fn nested_zip_env_off() -> bool {
    nested_zip_env_off_value(std::env::var("NZBFAST_NO_NESTED_ZIP").ok().as_deref())
}

/// Pure parse of the nested-zip escape-hatch value (same rationale as
/// [`nested_env_off_value`]).
pub(super) fn nested_zip_env_off_value(v: Option<&str>) -> bool {
    v == Some("1")
}

/// Soak isolation switch for the TOP-LEVEL 7z chase alone (TODO 37 step
/// 1), one level finer than `NZBFAST_NO_NESTED_7Z`: with it set, an
/// inner .7z still streams but a posted `.7z` materializes and waits for
/// the disk post-pass exactly as it did before the depth guard came off.
/// Latched at construction.
pub(super) fn top_sevenz_env_off() -> bool {
    top_sevenz_env_off_value(std::env::var("NZBFAST_NO_TOP_7Z").ok().as_deref())
}

/// Pure parse of the top-level 7z escape-hatch value (same rationale as
/// [`nested_env_off_value`]).
pub(super) fn top_sevenz_env_off_value(v: Option<&str>) -> bool {
    v == Some("1")
}

/// Soak isolation switch for the TOP-LEVEL RAR chase, one level finer
/// than `NZBFAST_NO_NESTED_CHASE` and the exact analogue of
/// `NZBFAST_NO_TOP_7Z`: with it set, an inner compressed RAR still
/// chases but a POSTED compressed RAR materializes its volumes and
/// waits for the unrar ladder exactly as it did before the depth guard
/// came off. Latched at construction.
pub(super) fn top_chase_env_off() -> bool {
    top_chase_env_off_value(std::env::var("NZBFAST_NO_TOP_RAR_CHASE").ok().as_deref())
}

/// Pure parse of the top-level RAR chase escape-hatch value (same
/// rationale as [`nested_env_off_value`]).
pub(super) fn top_chase_env_off_value(v: Option<&str>) -> bool {
    v == Some("1")
}

/// Process-global "prefer external unrar" - the daemon setting
/// (`prefer_external_unrar`, via [`set_prefer_external_unrar`]) that
/// routes RAR unpacking through the user's own unrar subprocess instead
/// of the native extractor.
pub(super) static PREFER_EXTERNAL_UNRAR: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Daemon knob: prefer the external unrar subprocess over the native
/// (vendored rars) extractor. See [`prefer_external_unrar`].
pub fn set_prefer_external_unrar(on: bool) {
    PREFER_EXTERNAL_UNRAR.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// Resolve the effective "prefer external unrar" answer: the
/// `NZBFAST_NO_NATIVE_UNRAR` env override (presence, not value - it
/// predates the `=1` convention of the later switches and is documented
/// bare) forces it on, else the daemon setting decides.
///
/// ONE predicate on purpose, consulted from BOTH places that would
/// otherwise unpack a RAR natively: the disk-path engine choice in the
/// nzbfast binary (`try_unrar`), and the top-level RAR chase latch below
/// - with the chase left on, a posted compressed set streams through the
/// native decoder mid-download and the user's unrar never sees it, which
/// is exactly what the switch promises to prevent. It deliberately does
/// NOT reach the store path (a stored set is placed byte-for-byte and
/// CRC-checked, no decompressor involved; anything that pass cannot
/// finish demotes to disk, where this switch applies) or the obfuscated
/// disk handoff (hash-named volumes follow naming no unrar subprocess
/// can, so the native path is the only one that unpacks them).
pub fn prefer_external_unrar() -> bool {
    std::env::var_os("NZBFAST_NO_NATIVE_UNRAR").is_some()
        || PREFER_EXTERNAL_UNRAR.load(std::sync::atomic::Ordering::Relaxed)
}

/// Escape hatch for drop-behind trimming (TODO 37 step 2): with it set,
/// a 7z chase retains every byte it has taken and an archive over the
/// retention cap demotes, which is exactly the behaviour before trimming
/// existed. Latched at construction.
pub(super) fn sevenz_trim_env_off() -> bool {
    sevenz_trim_env_off_value(std::env::var("NZBFAST_NO_7Z_TRIM").ok().as_deref())
}

/// Pure parse of the trim escape-hatch value (same rationale as
/// [`nested_env_off_value`]).
pub(super) fn sevenz_trim_env_off_value(v: Option<&str>) -> bool {
    v == Some("1")
}

/// Escape hatch for the one-pass 7z DIRECT MAP (TODO 37 step 4): with it
/// set, a Copy-coded container keeps decoding through the worker and its
/// frontier buffer instead of routing its members straight to their
/// outputs - the behaviour audit round 12 measured. Latched at
/// construction. See `extract::sevenz_map` for what the map does and
/// which shapes decline it on their own.
pub(super) fn sevenz_direct_env_off() -> bool {
    sevenz_direct_env_off_value(std::env::var("NZBFAST_NO_7Z_DIRECT").ok().as_deref())
}

/// Pure parse of the direct-map escape-hatch value (same rationale as
/// [`nested_env_off_value`]).
pub(super) fn sevenz_direct_env_off_value(v: Option<&str>) -> bool {
    v == Some("1")
}

/// Escape hatch for the one-pass ZIP DIRECT MAP: with it set, a stored
/// zip container keeps streaming through the worker and its frontier
/// buffer instead of routing its entries straight to their outputs - the
/// behaviour audit round 16 measured on the disk path and left unmeasured
/// in-stream. Latched at construction. The zip twin of
/// [`sevenz_direct_env_off`], deliberately its OWN switch so a round can
/// A/B both arms out of ONE binary without also turning the 7z map off.
/// See `extract::zip_map` for what the map does and which shapes decline
/// it on their own.
pub(super) fn zip_direct_env_off() -> bool {
    zip_direct_env_off_value(std::env::var("NZBFAST_NO_ZIP_DIRECT").ok().as_deref())
}

/// Pure parse of the zip direct-map escape-hatch value (same rationale as
/// [`nested_env_off_value`]).
pub(super) fn zip_direct_env_off_value(v: Option<&str>) -> bool {
    v == Some("1")
}

/// Escape hatch for the RAR chase's drop-behind trim: with it set, a
/// chased RAR set retains every byte it has taken and a set over the
/// retention cap demotes to the unrar ladder, which is exactly the
/// behaviour before the incremental split decode existed. The exact
/// analogue of `NZBFAST_NO_7Z_TRIM`. Latched at construction.
pub(super) fn rar_trim_env_off() -> bool {
    rar_trim_env_off_value(std::env::var("NZBFAST_NO_RAR_TRIM").ok().as_deref())
}

/// TODO 211 (b) escape hatch: `NZBFAST_NO_RAR_SPLIT=1` turns off the
/// one-pass mapping of a declared `.rar.NNN` byte split, so the parts
/// materialize and the TODO 211 (a) rescue joins them on disk exactly as
/// before the mapper learned the shape. Latched at construction.
pub(super) fn rar_split_env_off() -> bool {
    rar_split_env_off_value(std::env::var("NZBFAST_NO_RAR_SPLIT").ok().as_deref())
}

/// Pure parse of the RAR split escape-hatch value (same rationale as
/// [`nested_env_off_value`]).
pub(super) fn rar_split_env_off_value(v: Option<&str>) -> bool {
    v == Some("1")
}

/// Pure parse of the RAR trim escape-hatch value.
pub(super) fn rar_trim_env_off_value(v: Option<&str>) -> bool {
    v == Some("1")
}

/// Escape hatch for the RAR trim's drop-not-spill: with it set, every
/// trim spills its consumed prefix into the volume file (the pre-22 Aug
/// 2026 behaviour, a write of consumed input a clean job never reads
/// back), so a demote materializes from disk and RAM alone and no
/// re-fetch is ever needed. Latched at construction.
pub(super) fn rar_drop_env_off() -> bool {
    rar_drop_env_off_value(std::env::var("NZBFAST_NO_RAR_DROP").ok().as_deref())
}

/// Pure parse of the RAR drop escape-hatch value.
pub(super) fn rar_drop_env_off_value(v: Option<&str>) -> bool {
    v == Some("1")
}

/// Default working set a nested chase keeps behind the RAR engine's
/// read frontier when the progress trim below is switched ON: 256 MB.
///
/// A rung of the stage 2 ladder rather than a chosen number - the
/// measurement is that there IS no good rung, because the trade is
/// linear with no knee anywhere on it
/// (`research/NESTED-CHASE-HOLDS-2026-09-20.md` section 6). This is
/// the middle of the ladder, so a lane that switches the arm on
/// without naming a margin gets the rung the table describes.
pub(super) const CHASE_PROGRESS_MARGIN_DEFAULT: u64 = 256_000_000;

/// The chase's PROGRESS trim (TODO 13 stage 2), which is **OFF unless
/// asked for**: `NZBFAST_CHASE_PROGRESS_TRIM=1`.
///
/// It is the one gate in this file that is opt-IN rather than an
/// escape hatch, and the inversion is the finding rather than an
/// oversight. What it does is release a nested chase's consumed prefix
/// as the engine's read frontier passes it, instead of waiting for
/// something to breach the holds cap - which is real relief and was
/// worth building, because stage 1 measured a nested chase holding its
/// whole 589 MB input for the life of the job with the trim running
/// zero passes.
///
/// It is off because the exchange rate is bad and was measured, on the
/// rig, at a 20 MB/s paced line over the 18-volume fixture:
///
/// | margin | holds peak | released | peak RSS | disk |
/// |---|---|---|---|---|
/// | off  | 589 MB | 0      | 0.92 GB | 0.97x |
/// | 512M | 589 MB | 235 MB | 0.90 GB | 1.22x |
/// | 256M | 292 MB | 436 MB | 0.67 GB | 1.41x |
/// | 64M  | 236 MB | 537 MB | 0.67 GB | 1.50x |
///
/// Three things in that table decide it. At depth > 0 a release is a
/// SPILL, and the disk column moves **one byte per byte released** -
/// exactly, across every rung. The RAM it buys back is much less than
/// that, because the peak lands before most of the trimming does. And
/// the bottom rung (1.50 GB written, 0.67 GB resident) is WORSE on
/// both axes than simply demoting the level to disk, which stage 1
/// measured at 1.47x and 0.40 GB - so trimming hard is not a cheaper
/// one-pass, it is a more expensive demotion. Between the ends the
/// line is straight; there is no knee to ship at.
///
/// The residual it relieves is also bounded by the holds cap, which is
/// derived from the box's own memory - so under the cap the RAM is by
/// construction affordable, and this spends disk to relieve a pressure
/// the cap says is not there. Over the cap is a different regime with
/// its own machinery (the pressure trim, and the park).
///
/// So it ships as a switch and a measurement rather than a policy.
/// Latched at construction.
pub(super) fn chase_progress_trim_env_on() -> bool {
    chase_progress_trim_env_on_value(std::env::var("NZBFAST_CHASE_PROGRESS_TRIM").ok().as_deref())
}

/// Pure parse of the progress-trim value (same rationale as
/// [`nested_env_off_value`]).
pub(super) fn chase_progress_trim_env_on_value(v: Option<&str>) -> bool {
    v == Some("1")
}

/// The margin rung for a ladder leg: `NZBFAST_CHASE_TRIM_MARGIN`, in
/// bytes with decimal `K`/`M`/`G` suffixes, parsed exactly as
/// `--mem-limit` and `NZBFAST_HOLDS_CAP` are. Unset (or unparseable)
/// leaves [`CHASE_PROGRESS_MARGIN_DEFAULT`] alone, and it does nothing
/// at all unless the arm above is switched on. Latched at
/// construction.
///
/// `0` is accepted and means "release everything the engine has read
/// past, as soon as it has read past it" - the far end of the ladder,
/// not an off switch.
//
// env-default-gate: this read site answers Option and applies no
// default of its own, on purpose - `0` is a real rung of the ladder
// and would be indistinguishable from "unset" if the fallback lived
// here. The real default is the named constant
// `CHASE_PROGRESS_MARGIN_DEFAULT` (256,000,000, the value the doc row
// quotes), applied once at `Extractor::build` in `extract/mod.rs`
// beside the arm's own gate, and inherited from there by a child
// extractor at construction.
pub(super) fn chase_progress_margin_env() -> Option<u64> {
    chase_progress_margin_env_value(
        std::env::var("NZBFAST_CHASE_TRIM_MARGIN")
            .ok()
            .as_deref()
            .map(str::trim),
    )
}

/// Pure parse of the margin value. Decimal suffixes, matching
/// `nzbkit_base::mem`'s `parse_decimal_size` - `M` is 1,000,000 and NOT
/// a mebibyte, so a ladder rung reads the same in the env, in the leg
/// log and in the table.
pub(super) fn chase_progress_margin_env_value(v: Option<&str>) -> Option<u64> {
    let v = v?;
    let (digits, mult) = match v.as_bytes().last()? {
        b'k' | b'K' => (&v[..v.len() - 1], 1_000u64),
        b'm' | b'M' => (&v[..v.len() - 1], 1_000_000),
        b'g' | b'G' => (&v[..v.len() - 1], 1_000_000_000),
        _ => (v, 1),
    };
    digits.trim().parse::<u64>().ok()?.checked_mul(mult)
}

/// Escape hatch for the drop's LOSS-DOUBT veto
/// ([`crate::extract::LossDoubt`]): with it set, only a TERMINAL verdict
/// stands the drop down and a held one does not - the pre-30 Aug 2026
/// behaviour, where the trim could win the race against the verdict and
/// drop a prefix the mapped repair then needed
/// (`research/CHASE-TRIM-DROPS-BEFORE-VERDICT-2026-08-30.md`).
///
/// It exists so one binary has both arms, which is what pricing the
/// spill this restores costs on the loopback rig needs - the drop/spill
/// balance is a MEASURED trade (21-22 Aug 2026) and a fix to it that
/// cannot be A/B'd is a claim rather than a result. It is not a
/// correctness knob: the doubt is a veto, so setting this can only ever
/// make the trim less careful. Latched at construction.
pub(super) fn loss_doubt_env_off() -> bool {
    loss_doubt_env_off_value(std::env::var("NZBFAST_NO_LOSS_DOUBT").ok().as_deref())
}

/// Pure parse of the loss-doubt escape-hatch value.
pub(super) fn loss_doubt_env_off_value(v: Option<&str>) -> bool {
    v == Some("1")
}

/// Kill switch for the TAR chase at every depth (TODO 163 item 6):
/// with it set, a `.tar` - posted or inside another archive -
/// materializes as an ordinary file and the disk pass sees it exactly
/// as it did before the arm existed.
///
/// ONE gate where zip has two (`NZBFAST_NO_NESTED_ZIP` plus
/// `NZBFAST_NO_TOP_ZIP`), because zip's nested lift and its top-level
/// chase shipped as separate phases and each wanted its own soak
/// switch. Tar lands whole, and a declining top-level tar simply lands
/// on disk, so a second gate would say nothing the first does not.
/// Latched at construction.
pub(super) fn tar_env_off() -> bool {
    tar_env_off_value(std::env::var("NZBFAST_NO_TAR").ok().as_deref())
}

/// Pure parse of the tar escape-hatch value (same rationale as
/// [`nested_env_off_value`]).
pub(super) fn tar_env_off_value(v: Option<&str>) -> bool {
    v == Some("1")
}

/// Escape hatch for the TOP-LEVEL zip chase (one-pass zip, phase 2):
/// with it set, a posted `.zip` materializes and waits for the disk
/// post-pass exactly as it did in phase 1. The exact analogue of
/// `NZBFAST_NO_TOP_7Z`. Latched at construction.
pub(super) fn top_zip_env_off() -> bool {
    top_zip_env_off_value(std::env::var("NZBFAST_NO_TOP_ZIP").ok().as_deref())
}

/// Pure parse of the top-level zip escape-hatch value (same rationale as
/// [`nested_env_off_value`]).
pub(super) fn top_zip_env_off_value(v: Option<&str>) -> bool {
    v == Some("1")
}

/// Escape hatch for the final-output CRC gate, mirroring the nested
/// gates: with it set, the level-0 store payload ships unverified
/// exactly as before the gate existed. Latched at construction.
pub(super) fn output_crc_env_off() -> bool {
    output_crc_env_off_value(std::env::var("NZBFAST_NO_OUTPUT_CRC").ok().as_deref())
}

/// Pure parse of the output-CRC escape-hatch value (same rationale as
/// [`nested_env_off_value`]).
pub(super) fn output_crc_env_off_value(v: Option<&str>) -> bool {
    v == Some("1")
}

impl Extractor {
    /// Ceiling on how much space an inner-file writer may RESERVE, shared
    /// by every nesting level (see `Limits::prealloc_cap`). Pass the
    /// NZB's posted byte count: a store archive cannot legitimately unpack
    /// to more than what was posted, and preallocation past the ceiling is
    /// only an optimisation the writer does without.
    ///
    /// Safe to set at any time - the Arc is shared with children, and it
    /// is read per writer creation.
    pub fn set_prealloc_ceiling(&self, bytes: u64) {
        self.inner
            .lock_ok()
            .limits
            .prealloc_cap
            .store(bytes, Ordering::Relaxed);
    }

    /// Cap the DISTINCT extracted bytes this chain may write - the
    /// in-stream half of the decompression-bomb guard (the disk and
    /// post-pass sinks carry their own `BombGuardWriter` with the same
    /// budget). Shared across nesting levels and across every inner file,
    /// so a bomb split over many outputs cannot restart the allowance.
    pub fn set_extract_budget(&self, bytes: u64) {
        self.inner.lock_ok().limits.budget.set_limit(bytes);
    }

    /// Extracted bytes charged against [`Self::set_extract_budget`] so far
    /// (whole chain). Test/diagnostic hook.
    pub fn extract_budget_used(&self) -> u64 {
        self.inner.lock_ok().limits.budget.used()
    }

    /// Nested-routing gate (see `NZBFAST_NO_NESTED_ONEPASS`, latched at
    /// construction). Set before any span arrives - routing decisions are
    /// deterministic per inner file and must not flip mid-download.
    pub fn set_nested_one_pass(&self, on: bool) {
        self.inner.lock_ok().nested_on = on;
    }

    /// Override this chain's nested depth cap (see [`nested_depth_cap`]).
    /// Set before any child is created - the value is read when a span
    /// first descends a level. Clamped to >= 1. Used by the daemon to
    /// apply a live `nested_max_depth` change and by tests for a
    /// deterministic cap without touching the process-global setting.
    pub fn set_nested_max_depth(&self, depth: usize) {
        self.inner.lock_ok().nested_max_depth = depth.max(1);
    }

    /// Chasing-decompressor gate (see `NZBFAST_NO_NESTED_CHASE`, latched
    /// at construction). Same set-before-spans discipline as the nested
    /// routing gate.
    pub fn set_nested_chase(&self, on: bool) {
        self.inner.lock_ok().chase_on = on;
    }

    /// 7z-chase gate (see `NZBFAST_NO_NESTED_7Z`, latched at
    /// construction). Same set-before-spans discipline as the other
    /// gates.
    pub fn set_nested_sevenz(&self, on: bool) {
        self.inner.lock_ok().sevenz_on = on;
    }

    /// Nested-zip gate (see `NZBFAST_NO_NESTED_ZIP`, latched at
    /// construction). Same set-before-spans discipline as the other
    /// gates.
    pub fn set_nested_zip(&self, on: bool) {
        self.inner.lock_ok().nested_zip_on = on;
    }

    /// Top-level 7z gate (see `NZBFAST_NO_TOP_7Z`, latched at
    /// construction). Same set-before-spans discipline as the other
    /// gates: a posted `.7z` is classified once, on its offset-0
    /// article.
    pub fn set_top_level_sevenz(&self, on: bool) {
        self.inner.lock_ok().top_sevenz_on = on;
    }

    /// Top-level RAR chase gate (see `NZBFAST_NO_TOP_RAR_CHASE`, latched
    /// at construction). Same set-before-spans discipline as the other
    /// gates: the blocker that attaches a chase fires on the archive's
    /// first parsed entry.
    pub fn set_top_level_chase(&self, on: bool) {
        self.inner.lock_ok().top_chase_on = on;
    }

    /// Tar-chase gate (see `NZBFAST_NO_TAR`, latched at construction).
    /// Same set-before-spans discipline as the other gates: a `.tar` is
    /// classified once, on its offset-0 article.
    pub fn set_tar(&self, on: bool) {
        self.inner.lock_ok().tar_on = on;
    }

    /// Top-level zip gate (see `NZBFAST_NO_TOP_ZIP`, latched at
    /// construction). Same set-before-spans discipline as the other
    /// gates: a posted `.zip` is classified once, on its offset-0
    /// article.
    pub fn set_top_level_zip(&self, on: bool) {
        self.inner.lock_ok().top_zip_on = on;
    }

    /// Declare a byte-split zip set from the NZB's own file list:
    /// `base` is `zip::split_part_name`'s base, `parts` the count, and
    /// the caller must have checked the indices run exactly `1..=n`.
    /// A zip split cannot be sized from its own bytes (no part carries
    /// a container-sizing header, unlike 7z), so this is what tells the
    /// chase when every part's decoded size is in. Same set-before-
    /// spans discipline as the gates: declare before the first write.
    ///
    /// Also the CLOSE of a parent-opened nested set (§94 D): when a
    /// pending set already sits under `base`, the count resolves it
    /// here and its tail promote is raised - see `zip_split.rs`.
    pub fn declare_zip_split(&self, base: &str, parts: u32) {
        if parts == 0 {
            return;
        }
        self.declare_zip_split_closed(&base.to_ascii_lowercase(), parts);
    }

    /// Drop-behind trim gate (see `NZBFAST_NO_7Z_TRIM`, latched at
    /// construction). Unlike the other gates this one is safe to flip
    /// mid-download - it only decides whether a budget breach trims
    /// before it demotes - but tests set it up front like the rest.
    pub fn set_sevenz_trim(&self, on: bool) {
        self.inner.lock_ok().sevenz_trim_on = on;
    }

    /// 7z direct-map gate (see `NZBFAST_NO_7Z_DIRECT`, latched at
    /// construction). Set it BEFORE the first span: the map is decided
    /// once, when the container's end header parses.
    pub fn set_sevenz_direct(&self, on: bool) {
        self.inner.lock_ok().sevenz_direct_on = on;
    }

    /// ZIP direct-map gate (see `NZBFAST_NO_ZIP_DIRECT`, latched at
    /// construction). Set it BEFORE the first span: the map is decided
    /// once, when the container's central directory parses.
    pub fn set_zip_direct(&self, on: bool) {
        self.inner.lock_ok().zip_direct_on = on;
    }

    /// RAR chase drop-behind trim gate (see `NZBFAST_NO_RAR_TRIM`,
    /// latched at construction). Same discipline as
    /// [`Self::set_sevenz_trim`]: safe to flip mid-download, but tests
    /// set it up front.
    pub fn set_rar_trim(&self, on: bool) {
        self.inner.lock_ok().rar_trim_on = on;
    }

    /// RAR trim drop-not-spill gate (see `NZBFAST_NO_RAR_DROP`, latched
    /// at construction). Safe to flip mid-download like
    /// [`Self::set_rar_trim`]: it only decides what a trim does with the
    /// bytes it releases.
    pub fn set_rar_drop(&self, on: bool) {
        self.inner.lock_ok().rar_drop_on = on;
    }

    /// Chase PROGRESS-trim arm (see `NZBFAST_CHASE_PROGRESS_TRIM`,
    /// latched at construction), which ships OFF - so this is the
    /// switch that turns it ON rather than an escape hatch. Off: a
    /// nested chase holds its whole input until something breaches the
    /// holds cap. Same set-before-spans discipline as the gates above,
    /// and here it is load-bearing twice over: the arm is read on the
    /// routing path AND its margin is latched into the chase worker's
    /// wake spacing when the worker starts, so flipping either
    /// mid-job leaves a chase already in flight on the old rung and
    /// makes a leg's numbers unreadable.
    pub fn set_chase_progress_trim(&self, on: bool) {
        self.inner.lock_ok().chase_progress_trim_on = on;
    }

    /// The working set a nested chase keeps behind the engine's read
    /// frontier, in bytes (see `NZBFAST_CHASE_TRIM_MARGIN`, latched at
    /// construction). The ladder rung, for a test or a bench leg that
    /// wants one without an environment variable. `0` releases
    /// everything the engine has read past; it does nothing at all
    /// unless [`Self::set_chase_progress_trim`] switched the arm on.
    pub fn set_chase_progress_margin(&self, bytes: u64) {
        self.inner.lock_ok().chase_progress_margin = bytes;
    }

    /// Final-output CRC gate (see `NZBFAST_NO_OUTPUT_CRC`, latched at
    /// construction; default on). Same set-before-spans discipline as
    /// the other gates - composition happens as spans route, so a
    /// mid-download flip would leave gaps that read as "unverifiable"
    /// and skip the check.
    pub fn set_verify_output_crc(&self, on: bool) {
        self.inner.lock_ok().verify_output_crc = on;
    }

    /// Install the article-promotion hook (nested 7z tail prefetch): the
    /// daemon wires this to its seek/promote ladder, so a child extractor
    /// that classifies an inner .7z can front-load the articles carrying
    /// its end header. Composition runs child -> parent through
    /// `Self::promote_file`, translating each level's file ranges
    /// through the level above (all-store levels only; a compressed level
    /// in between yields no mapping and the promote is skipped - the
    /// chase reaches those bytes sequentially anyway). Install before any
    /// span arrives, like the gates - it also anchors the chain's root
    /// for the upward walk.
    pub fn set_promote_hook(self: &Arc<Self>, hook: PromoteHook) {
        self.anchor();
        self.inner.lock_ok().promote = Some(hook);
    }

    /// Anchor the chain's ROOT: record its own `Arc` weakly, which is
    /// what a chase worker upgrades through on every callback (and what
    /// lets a cancelled job actually drop). A child gets this from
    /// `ensure_child`; the root cannot get it at construction, because
    /// the public constructors hand back an owned value and only the
    /// caller knows whether it becomes an `Arc`.
    ///
    /// A root that is never anchored simply does not chase at depth 0 -
    /// a posted `.7z` materializes for the disk post-pass, which is the
    /// pre-TODO-37 behaviour - so forgetting this degrades rather than
    /// breaks. Call it once, before any span arrives.
    pub fn anchor(self: &Arc<Self>) {
        self.inner.lock_ok().self_weak = Arc::downgrade(self);
    }

    /// Re-extraction mode: slot bytes are fed from real volume files in
    /// `out_dir`, so no fallback may ever materialize a slot writer (it
    /// would truncate the very file being read). Fallback slots discard.
    pub fn set_protect_sources(&self) {
        self.inner.lock_ok().protect_sources = true;
    }

    /// Re-extraction mode's other half: the names of the source volumes
    /// being read are taken before anything unpacks, in the claim set
    /// every nesting level shares, so no member writer at any depth can
    /// open one of them (sweep 18 Nov 2026 B119). A member named like a
    /// volume - `Rel.rar` inside `Rel.rar` - is disambiguated instead of
    /// truncating the file the feed loop still has open.
    ///
    /// Taken straight into `names_taken`, NOT through
    /// [`Extractor::preclaim_name`]: a preclaim is a grant to a slot,
    /// and the child route of that slot's group adopts it, which is the
    /// very truncation this exists to stop.
    pub fn reserve_source_names<S: AsRef<str>>(&self, names: impl IntoIterator<Item = S>) {
        let inner = self.inner.lock_ok();
        let fold = inner.fold_names;
        let mut taken = inner.names_taken.lock_ok();
        for name in names {
            taken.insert(name_collision_key(fold, name.as_ref()));
        }
    }

    /// Archive password for encrypted RAR5 store sets. Set before any
    /// span is written - mappers capture it at slot classification.
    pub fn set_password(&self, pw: &str) {
        self.inner.lock_ok().password = Some(std::sync::Arc::from(pw));
    }

    /// Install the candidate-password probe (Increment A). With it set,
    /// a slot hitting a password-shaped blocker holds its spans (same
    /// budget as every other hold) instead of demoting, while the hook
    /// hunts the job's own sidecars/stems for a check-verified password:
    /// a hit re-keys the mapper in place and the set streams one-pass; a
    /// miss demotes at budget pressure or at finish, exactly as before.
    pub fn set_password_probe(&self, hook: PwProbeHook) {
        self.inner.lock_ok().pw_probe = Some(hook);
    }

    /// §94 B: install the verified-block watermark handle. Root level
    /// ONLY, deliberately not inherited by children - nested levels'
    /// bytes are outside the PAR2 set, so a child chase gating on a
    /// level-0 slot index would wait on the wrong slot's verification.
    /// A child chase gates instead through `ChildGate` (row 27), which
    /// translates its routed offsets onto the parent volumes' cells.
    /// Wire before the download starts (buffers created earlier would
    /// miss it).
    pub fn set_verify_gate(&self, gate: Arc<crate::live::VerifyGate>) {
        self.inner.lock_ok().verify_gate = Some(gate);
    }

    /// Install the "no PAR2 set can ever claim a slot of this job"
    /// predicate (see [`NoParityHook`]). Root only, like the gate it
    /// stands beside; a child's trim is already unvouched-and-free.
    ///
    /// Without one, a job whose set carries NO parity keeps the whole
    /// vouch: the gate handle is attached unconditionally on the
    /// download path, so `engaged_mark` answers `None` for the life of
    /// the run and every byte the drop-behind decides to release is
    /// SPILLED into the volume files instead. Measured 3 Sep 2026 on a
    /// 1.87 GB set: 48,149 of 48,151 passes decided DROP and 0 dropped,
    /// 1.6-1.8 GB of extra device writes and up to 1.36 GB of extra peak
    /// footprint against the identical set with parity beside it
    /// (`research/RAR-PERF-AUDIT-2026-09-02.md`, rounds 18 and 34; round
    /// 34 is the fix, and measures it back at 1.55-1.69 GB of writes and
    /// up to 1.35 GB of peak with the parity shape unmoved).
    pub fn set_no_parity_hook(&self, hook: crate::extract::NoParityHook) {
        if self.depth != 0 {
            return;
        }
        self.inner.lock_ok().no_parity = Some(hook);
    }

    /// This slot's verified-block watermark, as [`VerifyGate::engaged_mark`]
    /// answers it: `None` when the verifier never ENGAGED the slot (no
    /// set, unclaimed, gate off), and `u64::MAX` once every block of it
    /// has been vouched in stream.
    ///
    /// The engaged form and not `watermark`, because the two answer
    /// opposite things about an unclaimed slot - `watermark` reads it as
    /// fully vouched, which is the safe reading for a DECODE that must
    /// not park forever and the dangerous one for a caller asking "may I
    /// publish this file". Its only such caller today is the daemon's
    /// early per-file publish (§296), which treats anything but
    /// `Some(u64::MAX)` as "not yet".
    ///
    /// [`VerifyGate::engaged_mark`]: crate::live::VerifyGate::engaged_mark
    pub fn verify_mark(&self, slot: usize) -> Option<u64> {
        let gate = self.inner.lock_ok().verify_gate.clone();
        gate?.engaged_mark(slot)
    }

    /// Whether chase decodes PARK on the verify gate (§94 B proper) or
    /// only consult its watermark (the dropping trim). See
    /// `Inner::verify_gate_waits`. Travels down the chain: a child that
    /// already exists is updated too.
    pub fn set_verify_gate_waits(&self, waits: bool) {
        let child = {
            let mut inner = self.inner.lock_ok();
            inner.verify_gate_waits = waits;
            inner.child.clone()
        };
        if let Some(c) = child {
            c.set_verify_gate_waits(waits);
        }
    }

    /// A mapped repair has PROVED the whole PAR2 set (it re-read every
    /// file of the set through the view it wrote through): every
    /// engaged gate cell goes to "fully vouched". Without this a chase
    /// parked at a block the repair rebuilt waits until finish releases
    /// it, and the whole decode runs in the tail instead of behind the
    /// repair (row 27). No gate installed: nothing to do.
    pub fn release_verify_gate(&self) {
        let gate = self.inner.lock_ok().verify_gate.clone();
        if let Some(g) = gate {
            g.release_all();
        }
    }

    /// Install the materialized-volume notification (see
    /// [`MaterializedHook`]). Root level ONLY, deliberately not
    /// inherited by children - the journal records placements in the
    /// ROOT's slot space, and a nested slot index fired through this
    /// hook would rewrite some unrelated root slot's records.
    pub fn set_materialized_hook(&self, hook: MaterializedHook) {
        self.inner.lock_ok().materialized = Some(hook);
    }
}
