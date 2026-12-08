//! In-process PAR2 Reed-Solomon repair over GF(2^16) - M2's "open
//! research" item, now real. `par2.rs` stays parsing/verification-only;
//! this module reconstructs missing or corrupt input blocks from
//! recovery slices and patches the damaged files IN PLACE (no whole-file
//! rewrite, no external par2cmdline).
//!
//! ## The math (PAR2 spec, recovery-slice section)
//!
//! Input slice `i` (files in Main-packet order, slices in file order) is
//! assigned the constant g_i = 2^{k_i}, where k_i is the i-th natural
//! number coprime to 65535 (not divisible by 3, 5, 17 or 257; 32768
//! exist, which is the spec's input-slice cap). A recovery slice with
//! exponent `e` holds, over GF(2^16) with slices read as little-endian
//! u16 words (odd tail byte = low half of a zero-padded final word):
//!
//! ```text
//!     R_e = Σ_i g_i^e · D_i
//! ```
//!
//! With missing-slice set M and present set P this rearranges to
//!
//! ```text
//!     Σ_{j∈M} g_j^e · D_j  =  R_e ⊕ Σ_{i∈P} g_i^e · D_i  =:  S_e
//! ```
//!
//! - |M| unknowns solved from |M| recovery slices by inverting the
//! matrix `A[r]c` = g_{j_c}^{e_r} (every entry a power of two:
//! 2^{k_{j_c}·e_r mod 65535}). [`Reconstructor`] streams the present
//! slices through the syndrome accumulation so the whole data set is
//! never in memory: peak RAM is |M| syndromes + |M| recovery slices +
//! one small batch of input blocks.
//!
//! Correctness is self-proving: after patching, every touched file must
//! match its FileDesc whole-file MD5, or [`repair_dir`] fails and the
//! caller falls back to par2cmdline.
//!
//! Obfuscated and shifted sets are covered by the extra-file adoption
//! scan (par2cmdline's "sliding scan", natively): when a file fails
//! identification outright - missing, renamed, or byte-shifted - the
//! IFSC block checksums (rolling CRC32 prefilter, MD5 confirm) are slid
//! over every candidate file in the directory to locate block content
//! living under other names or offsets, and those blocks are adopted as
//! data sources. The scan reads whole files, so it is gated: it only
//! runs when some file failed identification or the damage exceeds the
//! recovery slices on disk - never on the everyday a-few-blocks-bad
//! repair, whose verified files already pin every block in place. Two
//! extensions go past par2cmdline: recovery volumes hidden under junk
//! names are found by packet-magic sniffing (par2cmdline only loads
//! packets from files with ".par2" in the name), and when damage still
//! exceeds recovery after the extras scan, identified-but-damaged
//! targets are scanned too (mid-file insertions leave a half-verified
//! file whose remaining content is byte-shifted inside itself).

#![warn(missing_docs)]

use crate::disk::case_fold_key as fold_key;
use crate::gf16;
use crate::md5fast::{Digest, Md5};
use crate::par2::{self, BlockCheck, Par2File};
use crate::sync::MutexExt;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;
use tracing::{debug, info, warn};

/// PAR2 hard limit: number of naturals below 65535 coprime to it.
/// Public so pre-repair planners (the mapped path's parity-as-a-source
/// slot allocation) can refuse a set that could never repair anyway
/// BEFORE committing any state to it.
pub const MAX_INPUT_SLICES: usize = 32768;
/// The dense arm's matrix scale, and NO LONGER A REFUSAL: `~4*m^2` bytes
/// of matrix and inverse, ~256 MB at this m. A hard cap until 8 Sep 2026;
/// the arm is bounded by MEMORY now (`reconstruct::check_repair_dim_dense`),
/// as Forney's was. Kept because `forney` and `catalog` anchor cost
/// arguments on its scale. Nothing refuses on it: timed from ABOVE it at
/// last on a 20-core arm64 desktop, the arm takes 67.8 s at m = 10,000
/// where this doc predicted hours, and par2cmdline-turbo 1.5.0 - the
/// fallback it named - takes 84.9 s on the same set.
pub const MAX_REPAIR_DIM: usize = 8192;

/// Present-slice bytes buffered between threaded syndrome flushes.
const BATCH_BYTES: usize = 64 << 20;

/// Reader threads feeding present slices to the fold worker: the
/// machine's workers capped at eight, or at FOUR on Windows.
/// `NZBFAST_FEED_READERS` (1..=64) overrides either.
///
/// The Windows cap is measured (i5-10600KF, 6c/12t, 5 Sep 2026, the
/// next-dial handoff section 5): `ReadFile` out of the page cache is a
/// kernel memcpy at ~2.9 GB/s per thread there, so the 3-block leg's
/// 1 GiB feed is 374 / 372 / 352 ms on one reader, 228 / 251 / 233 on
/// two, **209 / 208 / 196 on four**, 223 / 242 / 243 on eight and
/// 241 / 237 / 232 on twelve - past four the readers and the six fold
/// workers fight over six physical cores. The 101-block leg is flat
/// across 2 / 4 / 8 (0.99-1.12 s, noise). macOS copies the same GiB in
/// ~30 ms across eight readers and is not the box the cap is for.
fn feed_readers() -> usize {
    static N: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *N.get_or_init(|| {
        std::env::var("NZBFAST_FEED_READERS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| (1..=64).contains(&n))
            .unwrap_or_else(|| {
                let cap = if cfg!(windows) { 4 } else { 8 };
                crate::mem::cpu_workers().min(cap)
            })
    })
}

/// Why a repair could not be completed.
///
/// Read the arms as three groups, because a caller that folds them into
/// one "repair failed" message misinforms its user: the set is BROKEN
/// ([`Self::Malformed`], [`Self::NoMainPacket`], [`Self::SingularMatrix`],
/// [`Self::VerifyFailed`]); the set is fine but something is MISSING or
/// too big right now ([`Self::RecoveryShort`], [`Self::SolveBudget`] -
/// both retryable, the second on a bigger machine); or nothing is wrong
/// at all and the caller itself stood the repair down
/// ([`Self::Cancelled`], [`Self::Deferred`]). Each arm in the last two
/// groups states what it leaves on disk.
#[derive(Debug, thiserror::Error)]
pub enum RepairError {
    /// A read or write against the recovery set or a member failed.
    /// Nothing here distinguishes a missing file from a bad disk; both
    /// arrive as the underlying `io::Error`.
    #[error("{0}")]
    Io(#[from] std::io::Error),
    /// None of the supplied `.par2` files carried a valid Main packet,
    /// so there is no recovery set to speak of: the Main packet is what
    /// names the members and fixes the global slice numbering every RS
    /// constant is derived from.
    #[error("no valid PAR2 Main packet found in the .par2 files")]
    NoMainPacket,
    /// The set parsed but does not describe a repairable job: packets
    /// that disagree with each other, a geometry that cannot hold. Not
    /// retryable, and deliberately NOT the arm for an everyday
    /// shortfall - see [`Self::RecoveryShort`], whose text used to be
    /// reported as this and sent readers after a corrupt download.
    #[error("recovery set malformed: {0}")]
    Malformed(String),
    /// Not enough recovery slices could be VALIDATED to cover the
    /// missing blocks. Deliberately distinct from [`Self::Malformed`]:
    /// this is the everyday shortfall, and reporting it as a malformed
    /// set sends the reader after a corrupt PAR2 set when the set is
    /// usually fine and the RECOVERY DATA is simply not all there.
    ///
    /// Live on a real daemon 24 Aug 2026 00:36Z (TODO §282 item 15): a
    /// 1024 MB recovery fetch returned 68.9 MB with 1206 article
    /// failures, and the decline read "recovery set malformed: 0
    /// recovery slice(s) for 163 missing block(s)" over a set whose
    /// only problem was that the provider would not serve it. `have`
    /// counts slices that are BOTH present and MD5-valid, so a
    /// partially fetched volume's intact slices are already in it - a
    /// torn one contributes nothing because a recovery slice is
    /// atomic, not because it was skipped.
    #[error("recovery data short: {have} usable recovery slice(s) for {need} missing block(s)")]
    RecoveryShort {
        /// Recovery slices that are BOTH present and MD5-valid. A
        /// partially fetched volume's intact slices are already
        /// counted; a torn slice contributes nothing because a
        /// recovery slice is atomic.
        have: usize,
        /// Blocks the verify pass found missing. `have >= need` is what
        /// a repair requires, so this arm means the difference.
        need: usize,
    },
    /// The recovery set is fine; the SOLVE just does not fit this
    /// machine's memory budget. Deliberately distinct from
    /// [`Self::Malformed`] for the same reason [`Self::RecoveryShort`]
    /// is: `check_repair_dim_within`'s window-over-budget refusal used
    /// to report this as a malformed set, which sent the reader after a
    /// corrupt PAR2 download when the download is fine and the box
    /// simply is not big enough for the solve RIGHT NOW. It is
    /// retryable where `Malformed` is not - a bigger machine, or a
    /// raised `NZBFAST_REPAIR_SOLVE_BUDGET`, repairs the SAME set.
    /// Measured 8 Sep 2026: an identical set refused here at a 16 GiB
    /// budget repairs in 18.16 s on a 256 GiB box, all 21 files
    /// sha-verified - only the budget differed.
    #[error(
        "recovery set needs {needed_mb} MB for the solve ({m} missing blocks at {block_size} B \
         each) - over the {budget_mb} MB solve-window budget {set_by}. The set itself is fine: \
         retry on a machine with more memory, or raise the budget"
    )]
    SolveBudget {
        /// Missing blocks, which is the solve's dimension: the window
        /// is `m` by `block_size`.
        m: usize,
        /// The set's block size in bytes, from the Main packet - never a
        /// slab's width (M36: `reconstruct::check_dense_slab_fits`).
        block_size: usize,
        /// What the solve window would have cost, in MB.
        needed_mb: u64,
        /// The solve-window budget in MB, as `solve_window_budget`
        /// resolved it.
        budget_mb: u64,
        /// WHO set that budget, in the message's words
        /// (`reconstruct::solve_budget_set_by`). It named the variable
        /// whatever had set it, which sent a `-m256` user to an
        /// environment variable they had never touched (M36).
        set_by: &'static str,
    },
    /// The chosen recovery slices do not span the missing blocks: their
    /// RS constants are linearly dependent, so the matrix cannot be
    /// inverted. Distinct from [`Self::RecoveryShort`], where there
    /// were not enough slices to try in the first place. Since A27
    /// (9 Nov 2026) a singular selection is retried once with an
    /// independent one when spare recovery slices exist
    /// (`catalog::independent_rows`), so this now means NO selection of
    /// the available slices spans the damage.
    #[error("recovery matrix is singular for this slice combination")]
    SingularMatrix,
    /// A member was reconstructed and its MD5 still does not match the
    /// hash the set records for it. Names the file. This means the
    /// repair ran to completion and produced wrong bytes, so the set
    /// or the inputs are not what they claim - never retry it
    /// unchanged.
    #[error("repaired file failed MD5 verification: {0}")]
    VerifyFailed(String),
    /// A caller raised its [`control::PauseGate`]'s cancel while the
    /// repair was running. Deliberately distinct from every other arm
    /// here: nothing is WRONG - not the set, not the machine, not the
    /// recovery data - and a caller that reports this as a failed repair
    /// tells its user their set is broken when they simply pressed
    /// Cancel.
    ///
    /// WHAT IS LEFT ON DISK, which is the half a caller has to know.
    /// Cancelled before the patch (the verify pass, the fold, the
    /// solve): nothing at all was written, exactly as an
    /// [`AfterSurvey::Stop`] leaves it. Cancelled DURING the patch:
    /// every temp-staged member is removed and none is renamed in, and
    /// an in-place patched member has some subset of its MISSING blocks
    /// filled - the patch only ever writes blocks the verify pass found
    /// missing, so it is monotone and the member is no worse than it
    /// was. Nothing is purged and no backup is consumed, because both
    /// happen after a repair that finished. A re-run re-verifies from
    /// disk and repairs from the same recovery data.
    #[error("repair cancelled")]
    Cancelled,
    /// The caller's standing LONG-REPAIR VETO refused this repair at the
    /// survey point - see [`control::DeferGate`]. TODO 332.
    ///
    /// Its own arm beside [`Self::Cancelled`] and for the same reason:
    /// nothing is wrong with the set, the machine or the recovery data,
    /// so a caller that reports this as a failed repair tells its user
    /// their download is broken when the daemon has merely stood back
    /// from a half-hour fold to give them a chance to see the notice.
    ///
    /// WHAT IS LEFT ON DISK: nothing was written at all. The veto is
    /// answered before the fold, before the solve and before the patch,
    /// at the same instant an [`AfterSurvey::Stop`] would have been - so
    /// this is the strongest of the three on-disk contracts here, and it
    /// is what makes deferring safe by construction rather than by care.
    /// A later run repairs the same set from the same recovery data.
    #[error("repair deferred: {est_secs}s of repair for {missing_blocks} missing block(s)")]
    Deferred {
        /// Blocks the verify pass found missing, which is what the
        /// estimate below was derived from and the figure a notice
        /// should quote.
        missing_blocks: u64,
        /// An ORDER OF MAGNITUDE, and `0` where the shape is one nobody
        /// has measured - see `RepairForecast::est_secs`. Never print it
        /// as a countdown.
        est_secs: u64,
    },
}

/// The log₂ of the RS constant for each of the first `n` input slices:
/// the n smallest naturals coprime to 65535. (Sequence of constants:
/// 2, 4, 16, 128, 256, 2048, …)
pub fn input_base_logs(n: usize) -> Result<Vec<u32>, RepairError> {
    if n > MAX_INPUT_SLICES {
        return Err(RepairError::Malformed(format!(
            "{n} input slices exceeds the PAR2 limit of {MAX_INPUT_SLICES}"
        )));
    }
    let mut logs = Vec::with_capacity(n);
    let mut k = 0u32;
    while logs.len() < n {
        k += 1;
        if !k.is_multiple_of(3)
            && !k.is_multiple_of(5)
            && !k.is_multiple_of(17)
            && !k.is_multiple_of(257)
        {
            logs.push(k);
        }
    }
    Ok(logs)
}

// The two recovery-slice finders live in par2repair/slices.rs (TODO
// 106 size-gate split); the public paths are unchanged.
// The GF(2^16) arithmetic - fold present slices into syndromes, invert
// the repair matrix - is a child module (TODO 106 size-gate split), and
// `pub(crate)` because `par2gen` folds its RECOVERY slices with the very
// same routine. The benchmark doors keep their `par2repair::` re-exports.
pub(crate) mod linalg;
use linalg::{FeedBatch, fold_parallel_controlled, invert_controlled};
pub use linalg::{bench_backsub, bench_fold, bench_invert, set_unattended_unstructured_ceiling};

// The Forney-style back-substitution and its gate: the LAST phase of a
// repair, and its own subject, the way `linalg` is the fold's and
// `fastpar` is the syndrome dispatch's.
pub(crate) mod forney;

use forney::ForneyPlan;
/// Arm or disarm the joint solve for this process, overriding
/// `NZBFAST_FORNEY_JOINT` in BOTH directions.
///
/// The default is ON on aarch64 and OFF on every x86 class since 11 Sep
/// 2026 - see `forney::joint_default_on`, which carries the measurement
/// and the reason the split is provenance rather than preference. So
/// this is no longer only a way to turn the arm on: passing `false` is
/// how a caller takes the shipped solve on a part where the arm is the
/// default, which is what a measurement round needs.
///
/// This is the door `parfast --fast` comes through. It is a process
/// setting rather than a per-repair argument because the solver is
/// chosen inside plan construction, several layers below any repair
/// entry point, and threading a flag down that stack would put an
/// experimental switch in every signature between here and there.
pub use forney::{
    JointDecline, JointReach, joint_armed, joint_reach, reset_joint_reach, set_joint_arm,
};

/// Which back-substitution a repair runs. Both produce the same words
/// (the differential harness in `inline_tests` holds them to it); the
/// dense product is the one that cannot be gated away, because gapped
/// exponents have no factorization for the transform route to use.
enum BackSub {
    /// A⁻¹, row-major: missing[c] = Σ_r inverse[c][r] · S_r.
    Dense(Vec<Vec<u16>>),
    Forney(ForneyPlan),
}

mod slices;
pub use slices::{recovery_slice_census, recovery_slice_locators, slice_fits_block};

/// Streaming Reed-Solomon reconstruction. Build with the missing input
/// slice indices and exactly as many recovery slices, [`feed`] every
/// present input slice exactly once (any order, short tail data fine),
/// then [`finish`] returns the reconstructed slices in `missing` order.
///
/// [`feed`]: Reconstructor::feed
/// [`finish`]: Reconstructor::finish
pub struct Reconstructor {
    /// What the SOLVE reports to and is cancelled through - taken at
    /// [`Reconstructor::new_controlled`] and inert for every other
    /// constructor. See `par2repair::control`.
    control: control::RepairControl,
    block_size: usize,
    /// k_i per global input index (shared with [`Feeder`] handles).
    base_logs: std::sync::Arc<Vec<u32>>,
    missing: Vec<usize>,
    /// Recovery exponents, in syndrome-row order (needed again at
    /// finish() by the NTT path and its fold fallback).
    exponents: Vec<u32>,
    /// How the back-substitution runs: the explicit inverse, or the
    /// transform solve (see [`forney`]). Chosen at construction, before
    /// any syndrome exists, because the explicit inverse is exactly what
    /// the transform route does not build.
    /// SHARED with every other sweep of a slabbed solve: the plan is
    /// computed once above the driver's slab loop (`BackSubPlan`,
    /// TODO 353). One is live at a time either way, so this does not
    /// move the memory peak - it removes `slabs - 1` rebuilds of it.
    solve: std::sync::Arc<reconstruct::PlanInner>,
    /// Batches travel to a worker thread that owns the syndrome rows, so
    /// the caller's disk reads overlap the GF math (bounded channel:
    /// one batch queued while one folds).
    tx: Option<std::sync::mpsc::SyncSender<FeedBatch>>,
    /// Worker returns (syndromes, retained batches, windows closed,
    /// any window transformed, slices transformed) - retained is empty
    /// on the streaming path, and holds the LAST window of the resident
    /// source corpus when the experimental NTT dispatch selected
    /// retention (the whole corpus when it fitted the budget).
    worker: Option<std::thread::JoinHandle<(Vec<Vec<u16>>, Vec<FeedBatch>, usize, bool, usize)>>,
    /// Pending present slices, packed into the next batch's arena.
    batch: FeedBatch,
    batch_capacity: usize,
    /// The pending batch's short-slice pad charge when NTT retention is
    /// selected (M13 residual: `reconstruct::Reconstructor::feed`).
    batch_padded: usize,
    /// How the feed pipeline is sized for this construction - see
    /// `reconstruct::FeedShape`. The drivers split its batch across
    /// their readers with [`Reconstructor::per_reader_batch`].
    feed: reconstruct::FeedShape,
    /// Recycled batch arenas, shared with every [`Feeder`] and the fold
    /// worker (see [`linalg::ArenaPool`]).
    pool: std::sync::Arc<linalg::ArenaPool>,
    /// See [`Reconstructor::backsub_arm`].
    backsub_arm: &'static str,
    /// The dispatcher selected NTT retention at construction (the
    /// mid-flight budget/plan fallbacks can still land on the fold).
    ntt_selected: bool,
    /// The stripe cap the dispatcher admitted the transform at
    /// (`fastpar::NttAdmission::stripe_cap`; `usize::MAX` when nothing
    /// was narrowed or the fold was selected).
    ntt_stripe_cap: usize,
    /// Memory-floor gauge charge for the syndrome rows (recovery blocks
    /// x block_size, live from construction to back-substitution).
    /// Released explicitly where finish drops the rows; the RAII drop
    /// covers an abandoned Reconstructor.
    syn_charge: crate::memgauge::Charge,
    /// Tells the syndrome worker an abandoned construction is going away
    /// - see the `Drop` impl.
    abort: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// TEST ONLY fault injection, from the `NttForce*` test paths.
    ntt_fault: NttFault,
}

/// An abandoned construction - an early `?` before `finish`, an I/O
/// error, a cancel - stops its syndrome worker and WAITS for it (F13, 19
/// Nov 2026 parfast sweep). With no `Drop`, the worker was detached: it
/// kept folding whatever was queued across every core, firing `Fold`
/// progress after the repair had returned, while `syn_charge` released
/// the memory gauge for rows the worker still held. Fields drop after
/// this body, so the charge is released only once the worker is gone.
impl Drop for Reconstructor {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            self.abort.store(true, std::sync::atomic::Ordering::Release);
            drop(self.tx.take());
            let _ = worker.join();
        }
    }
}

/// TEST ONLY fault injected after the NTT transform (see
/// [`SyndromePath::NttForceCorrupt`] / [`SyndromePath::NttForcePanic`]).
#[derive(Clone, Copy, PartialEq)]
enum NttFault {
    None,
    Corrupt,
    Panic,
}

/// What [`Reconstructor::finish_reported`] observed about the syndrome
/// pass. Not part of the supported API surface.
#[doc(hidden)]
pub struct SyndromeReport {
    /// The NTT transform computed the syndromes (false on the fold path
    /// and on every mid-flight fallback).
    pub(crate) ntt_used: bool,
    /// Present slices fed to the transform, summed over every window
    /// (0 when it did not run). Summed rather than "the last window's",
    /// which is what it was until the streaming admission of 5 Sep 2026
    /// made a multi-window repair the ordinary case: this number is the
    /// geometry a divergence report is reproduced from, and a tail-only
    /// count understates it by the window count.
    pub(crate) n_present: usize,
    /// Retention windows the corpus was taken in - 1 when the whole
    /// corpus was retained and computed at once, more when the budget
    /// admitted it a window at a time, 0 on the fold path, where
    /// nothing is retained at all. A window that the plan could not
    /// represent and that folded still counts: this is how the corpus
    /// was DIVIDED, not how many transforms ran (`ntt_used` answers
    /// that).
    pub(crate) windows: usize,
}

/// One thread's share of a multi-accumulate: `dsts[j] ^= Σ_i
/// coeff(j, i) · srcs[i]` over GF(2^16), column-tiled for cache reuse.
///
/// The naive loop (rows outer, sources inner) streams every source
/// past every row: with a 32 MiB batch and ~100 syndrome rows that is
/// ~100x the batch in RAM reads, which is exactly where the repair leg
/// falls behind on parts with laptop-class caches (an L3 smaller than
/// the batch re-reads it from memory each sweep; Apple-class bandwidth
/// hides the same traffic). Tiling columns keeps this thread's slice
/// of every destination row L2-resident across one pass over the
/// sources, so each source tile is read once per thread and the
/// destination tiles never leave cache.
///
/// Sources may be shorter than the rows (zero-padded tails) and the
/// split tables are built once per (row, source-group) - `group` caps
/// their memory, degrading toward the untiled loop only when a single
/// group's tables would not fit the budget.
/// How the syndrome pass runs. EXPERIMENTAL dispatch for the NTT path
/// (merged NTT plan Stage 2); not part of the supported API surface.
#[doc(hidden)]
#[derive(Clone, Copy, Debug)]
pub enum SyndromePath {
    /// Setting- and environment-gated. `NZBFAST_NTT` set in the
    /// environment takes precedence over the daemon's "fast par mode"
    /// setting (the bench/test/ops escape hatch): `1` enables the NTT
    /// behind the conservative dispatch gates from the Stage 0/1
    /// measurements, `force` skips the shape gates (memory budget still
    /// applies), `0`/`off` disables it outright. With the variable
    /// unset, [`set_fast_par_enabled`] decides, behind the same shape
    /// gates, unless a divergence has tripped the breaker
    /// ([`fast_par_tripped`]). Default.
    Auto,
    /// The streaming fold, unconditionally (today's behavior).
    Fold,
    /// Resident-source NTT with this WINDOW budget in bytes: the worker
    /// retains fed batches up to it, transforms and releases them, and
    /// starts over, so a corpus larger than the budget is taken a
    /// window at a time rather than folded. A window whose plan is
    /// unbuildable (a duplicate feed, an out-of-range log) folds
    /// instead. Test/bench hook - it skips every shape gate.
    NttForce(usize),
    /// TEST ONLY: [`SyndromePath::NttForce`], then flip one syndrome
    /// word after the transform - simulates an NTT correctness bug so
    /// the verify-failure fold retry can be exercised end to end.
    NttForceCorrupt(usize),
    /// TEST ONLY: [`SyndromePath::NttForce`], then panic after the
    /// transform - proves the fold retry survives an NTT panic.
    NttForcePanic(usize),
}

// Fast PAR mode - the process-global "fast par mode" flag, the NTT
// dispatch gates and budget, the trip-breaker and the verify-failure
// fold retry - is a child module of its own (TODO 106). The
// [`SyndromePath`] vocabulary it resolves stays here beside the
// reconstruction types that consume it.
mod fastpar;
pub use fastpar::{
    FAST_PAR_DEFAULT, NttDivergence, fast_par_tripped, set_fast_par_enabled, take_ntt_divergences,
};
use fastpar::{NttProbe, resolve_syndrome_path, run_with_ntt_fallback};
// The creator reads the same shape gates the repair dispatcher prices, so
// the two engines admit the NTT on one rule; the stripe WIDTH is per pass
// (`ntt_create_stripe_geometry`), measured apart since 15 Sep 2026.
pub(crate) use fastpar::{
    ntt_budget_within_published, ntt_create_stripe_geometry, ntt_min_missing, ntt_worker_arenas,
};
// Pinned by `inline_tests` (a descendant, so `use super::*` names them)
// and by nothing else in this module - importing them unconditionally
// would be an unused import at `-D warnings` in every non-test build.
#[cfg(test)]
use fastpar::{
    FAST_PAR_TRIPPED, NTT_MIN_MISSING, NTT_MIN_MISSING_GFNI256_LARGE_BLOCK, NTT_MIN_MISSING_NEON,
    NTT_MIN_MISSING_NIBBLE, NTT_MIN_PRESENT, NTT_MIN_WINDOW_PRESENT, NTT_MIN_WORK_PER_ROW,
    NTT_STRIPE_W_FLOOR, NTT_WINDOW_COMBINE_NEON, NTT_WINDOW_COMBINE_X86, NttAdmission,
    exponent_span, ntt_admit_within, ntt_budget_env, ntt_default_budget, ntt_gates_pass,
    ntt_min_missing_for, ntt_min_work, ntt_stripe_geometry, ntt_window_combine, ntt_window_row_ask,
    ntt_window_row_gate, ntt_worker_arenas_capped,
};

// `impl Reconstructor` lives in par2repair/reconstruct.rs (TODO 106
// size-gate split).
mod catalog;
mod nested;
mod rebuilt;
mod reconstruct;
mod retain;
// The retention ADMISSION census (TODO 331 item 1) and the caller-
// labelled entry points that feed it. Off by default; see census.rs.
mod census;
mod entry;
pub use census::{CallerSite, CallerStage, RetentionCaller, close_retention_census};
/// The census's TEST SEAMS, reachable the way `renameclaim` is: a
/// `pub` path under the `test-support` feature. Three of them, and each
/// exists because a process-global cannot be varied from a test any
/// other way - the census sink, the retention budget's `OnceLock`, and
/// the NTT verify-failure retry.
#[cfg(any(test, feature = "test-support"))]
pub mod census_testing {
    pub use super::census::testing::{Recorder, record, record_to_file};
    pub use super::fastpar::force_one_retry;
    pub use super::retain::{ForcedPolicy, force_policy};
}
pub use entry::{
    repair_dir, repair_dir_as, repair_dir_set_with_donors, repair_dir_set_with_donors_as,
    repair_dir_set_with_donors_controlled_as, repair_dir_set_with_donors_scoped,
    repair_dir_set_with_donors_scoped_as, repair_dir_set_with_donors_scoped_controlled_as,
    repair_dir_with_donors, repair_present_or_renamed_sets, repair_present_sets,
    repair_present_sets_as, repair_present_sets_controlled_as,
};

pub use catalog::PacketCatalog;
use catalog::{Crit, RecLoc, SetReplay, SlicePool, load_selected_recovery_span};
pub use nested::{PacketScope, nested_subdirs, source_candidate_files};
use rebuilt::RebuiltStore;

/// One producer's handle into a [`Reconstructor`]'s fold worker (M2c.2
/// parallel feed reads). Same batching as the built-in feed path, but
/// clonable across reader threads; flushes its tail batch on drop.
pub struct Feeder {
    tx: std::sync::mpsc::SyncSender<FeedBatch>,
    base_logs: std::sync::Arc<Vec<u32>>,
    batch: FeedBatch,
    pool: std::sync::Arc<linalg::ArenaPool>,
    max_batch: usize,
    /// The block size when the worker retains for the NTT, which charges
    /// a SHORT slice a whole zero-padded block, else 0 - and the current
    /// batch's pad charge under that rule (M13, `reconstruct::Feeder`).
    pad_block: usize,
    padded: usize,
}

impl Feeder {
    /// Same contract as [`Reconstructor::feed`].
    pub fn feed(&mut self, input_index: usize, data: &[u8]) {
        let pad = self.make_room(data.len());
        self.batch.push(self.base_logs[input_index], data);
        self.sealed(pad);
    }

    /// Read one slice directly into this feeder's packed arena. The arena is
    /// initialized before `fill` runs so arbitrary safe I/O implementations
    /// can use an ordinary `&mut [u8]`; a failed read rolls the reservation
    /// back and feeds no partial slice.
    fn feed_with<E>(
        &mut self,
        input_index: usize,
        len: usize,
        fill: impl FnOnce(&mut [u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        let pad = self.make_room(len);
        self.batch
            .push_with(self.base_logs[input_index], len, fill)?;
        self.sealed(pad);
        Ok(())
    }

    fn flush(&mut self) {
        if self.batch.slices.is_empty() {
            return;
        }
        self.padded = 0;
        let batch = std::mem::replace(&mut self.batch, self.pool.take(self.max_batch));
        // The worker outlives every sender; send can't fail.
        let _ = self.tx.send(batch);
    }
}

impl Drop for Feeder {
    fn drop(&mut self) {
        self.flush();
    }
}

// ---------------------------------------------------------------------------
// Mapped-target repair driver (M2c.1) - repair INTO the extracted file
// ---------------------------------------------------------------------------

/// Byte access to the recovery-set files by their Main-packet index,
/// however they are actually stored - the daemon implements this over
/// the extractor's volume view (header stash + block→payload mapping
/// into the extracted output), so damaged store-mode sets repair with
/// no materialized volume files at all.
pub trait VolumeIo: Sync {
    /// Fill `buf` from `file` (a Main-packet index) starting at `off`.
    /// Must fill it completely or fail: a short read is a wrong block,
    /// and the repair has no way to tell the two apart.
    fn read(&self, file: usize, off: u64, buf: &mut [u8]) -> std::io::Result<()>;
    /// Write `data` into `file` at `off`. Called only for blocks the
    /// verify pass found missing, so an implementation may treat every
    /// write as filling a hole rather than overwriting good bytes.
    /// `&self` and `Sync`: writes to DIFFERENT blocks arrive
    /// concurrently.
    fn write(&self, file: usize, off: u64, data: &[u8]) -> std::io::Result<()>;
}

/// Reed-Solomon repair over [`VolumeIo`]: `files` must be EVERY file of
/// the recovery set in Main-packet order (the global slice numbering
/// assigns the RS constants - a reordered or partial list computes
/// garbage), each with a caller-supplied per-block present vector (the
/// daemon's in-stream + read-back verification ledger). `recovery`
/// holds candidate recovery slices (exponent, exactly block_size
/// bytes); duplicates by exponent are fine, the smallest exponents win.
///
/// Present slices are streamed through the syndromes via `io.read`,
/// missing ones are reconstructed and written back via `io.write`
/// (tails trimmed to the file length), and then - the self-proving
/// contract - the set is re-read via `io.read` and must check out, or
/// the whole call fails with [`RepairError::VerifyFailed`] and the
/// caller falls back to the materialize + `repair_dir` path. Returns the
/// number of blocks rebuilt. No adoption here: misnamed/shifted sets
/// take the directory path.
///
/// EVERY file is re-read, not only the ones that received a rebuilt
/// block. The blocks this function trusts were verified as they ARRIVED,
/// off the wire, never off disk, so a covered file whose bytes went bad
/// after they were written - a failed pwrite, a bad sector, anything
/// between - passed straight through a "successful" repair and out into
/// a Completed job. The directory path never had this hole, because
/// par2 verifies the whole set from disk before and after.
///
/// Which digest each file gets, and why that keeps the added cost near
/// a plain read, is `self_prove_set` - including the prefix arm
/// [`repair_mapped_catalog_resumed`] feeds.
pub fn repair_mapped(
    files: &[(Par2File, Vec<bool>)],
    block_size: usize,
    recovery: &[(u32, Vec<u8>)],
    io: &dyn VolumeIo,
    full_verify: bool,
) -> Result<usize, RepairError> {
    repair_mapped_with_path(
        files,
        block_size,
        recovery,
        io,
        full_verify,
        SyndromePath::Auto,
    )
}

/// [`repair_mapped`] fed from a [`PacketCatalog`] instead of a
/// harvested-in-memory recovery corpus (B3 stage 2 on the B2 catalog):
/// the smallest exponents actually needed are selected from the
/// catalog's validated locators, pread one block each, and re-proven
/// against their packet MD5s as they load. Peak recovery memory is
/// missing x block_size instead of every slice on disk, and the NTT
/// fallback retry reloads from disk rather than pinning the corpus.
/// Selection, dedupe, error arithmetic and fallback semantics are
/// [`repair_mapped`]'s own - the loaded set IS the set it would have
/// chosen out of the full harvest.
pub fn repair_mapped_catalog(
    files: &[(Par2File, Vec<bool>)],
    block_size: usize,
    cat: &mut PacketCatalog,
    set_id: &[u8; 16],
    io: &dyn VolumeIo,
    full_verify: bool,
) -> Result<usize, RepairError> {
    repair_mapped_catalog_resumed(files, block_size, cat, set_id, io, full_verify, &[])
}

/// [`repair_mapped_catalog`] handed the per-file whole-file MD5 states
/// the live verifier accumulated OFF DISK during the download, one per
/// entry of `files` (a shorter slice, or a `None`, simply means "no
/// prefix for this file" and costs nothing).
///
/// This is the daemon's tail lever: the self-prove's whole-file MD5 is
/// the `postproc_secs` term for a big member with a few bad articles -
/// 0.74 GB/s on one core, ~31 s on a 23 GB member - and MD5 is a serial
/// chain, so the only place that work can be moved to is a window
/// EARLIER in the job. `Md5Resume` names how far the verifier got;
/// everything under it was hashed from the same disk this call rereads,
/// and the self-prove closes it against the IFSC CRC32s anyway. See
/// `research/DESIGN-2026-09-02-mapped-selfprove-prefix.md` for why the
/// two alternatives (hash the wire bytes on every download; overlap the
/// prefix with the syndrome feed) were priced and rejected.
pub fn repair_mapped_catalog_resumed(
    files: &[(Par2File, Vec<bool>)],
    block_size: usize,
    cat: &mut PacketCatalog,
    set_id: &[u8; 16],
    io: &dyn VolumeIo,
    full_verify: bool,
    prefixes: &[Option<Md5Resume>],
) -> Result<usize, RepairError> {
    repair_mapped_catalog_resumed_controlled(
        files,
        block_size,
        cat,
        set_id,
        io,
        full_verify,
        prefixes,
        &control::RepairControl::default(),
    )
}

/// [`repair_mapped_catalog_resumed`] under a
/// [`RepairControl`] - progress out of the
/// repair, a cancel its loops poll - for the MAPPED in-stream driver's
/// daemon caller (`nzbfast-unpack`'s `repair::try_mapped_repair`),
/// which was the last daemon repair path handing this engine a default
/// control.
///
/// # What the mapped driver reports, and why `Verify` runs LAST here
///
/// All four of the disk driver's phases arrive, in the same units, so
/// one sink can weigh them the same way - but not in the disk driver's
/// order:
///
/// - `Fold` is the syndrome feed, in bytes read off disk.
/// - `Solve` comes from [`Reconstructor::new_controlled`] and its
///   back-substitution, exactly as on the disk driver.
/// - `Write` is the patch, in bytes written back.
/// - `Verify` is the SELF-PROVE, AFTER the patch rather than before it.
///   This driver has no pre-fold verify pass - its present-block ledger
///   was earned off the WIRE during the download - so its only proof is
///   this reread, and it is the last thing the call does.
///
/// [`control::RepairRoute::Mapped`], announced once before the first
/// phase, is what lets a band table place this `Verify` at the tail
/// instead of the head: published at the disk driver's `[0.0, 0.45)` it
/// would arrive behind a `Write` that already reached 1,000, and a
/// monotone bar (`fetch_max`) would simply discard it - the argument is
/// at the `self_prove_set` call below. The disk driver's own post-write
/// whole-file MD5 is silent in exactly the same way and for the same
/// reason, and stays that way: see that call for why generalising this
/// fix to the disk route is a separate trade.
///
/// [`control::ProgressSink::slab`] is announced once per sweep, before
/// that sweep's phases, for the same reason the disk driver announces
/// it: a caller weighing four phases into one bar cannot infer the
/// sweep COUNT from the re-entries.
///
/// Everything else is [`repair_mapped_catalog_resumed`] BY
/// CONSTRUCTION - both are one call to `repair_mapped_inner` differing
/// in the control argument alone - and a default control is the
/// uncontrolled call exactly, branch for branch.
#[expect(clippy::too_many_arguments)]
pub fn repair_mapped_catalog_resumed_controlled(
    files: &[(Par2File, Vec<bool>)],
    block_size: usize,
    cat: &mut PacketCatalog,
    set_id: &[u8; 16],
    io: &dyn VolumeIo,
    full_verify: bool,
    prefixes: &[Option<Md5Resume>],
    control: &control::RepairControl,
) -> Result<usize, RepairError> {
    let policy = SelfProvePolicy {
        full_verify,
        prefixes,
    };
    run_with_ntt_fallback(SyndromePath::Auto, |path, probe| {
        // BEFORE THE CATALOG LOAD, not after: `load_mapped_recovery`
        // preads and re-proves one block per missing slice, which on a
        // big set is itself seconds of work, and the NTT fallback runs
        // this closure a second time. A cancel that landed during the
        // first attempt must not buy the corpus again.
        control.check()?;
        let recovery = catalog::load_mapped_recovery(cat, set_id, files, block_size)?;
        repair_mapped_inner(
            files, block_size, &recovery, io, policy, path, probe, control,
        )
    })
}

/// [`repair_mapped`] with an explicit initial syndrome path (test hook
/// for the NTT fallback machinery). Not part of the supported API
/// surface. The verify-failure fold retry applies here too: a rerun on
/// the fold path re-reads only PRESENT slices (the failed attempt only
/// wrote MISSING ones, so its output never contaminates the retry's
/// syndromes) and rewrites every missing block, so partially-written
/// output from the failed attempt is fully overwritten.
/// [`repair_mapped`] with caller-supplied per-file prefix digests - the
/// in-memory-corpus twin of [`repair_mapped_catalog_resumed`], for the
/// bench and the unit rigs. Not part of the supported API surface.
#[doc(hidden)]
pub fn repair_mapped_prefixed(
    files: &[(Par2File, Vec<bool>)],
    block_size: usize,
    recovery: &[(u32, Vec<u8>)],
    io: &dyn VolumeIo,
    full_verify: bool,
    prefixes: &[Option<Md5Resume>],
) -> Result<usize, RepairError> {
    let policy = SelfProvePolicy {
        full_verify,
        prefixes,
    };
    run_with_ntt_fallback(SyndromePath::Auto, |path, probe| {
        repair_mapped_inner(
            files,
            block_size,
            recovery,
            io,
            policy,
            path,
            probe,
            &control::RepairControl::default(),
        )
    })
}

#[doc(hidden)]
pub fn repair_mapped_with_path(
    files: &[(Par2File, Vec<bool>)],
    block_size: usize,
    recovery: &[(u32, Vec<u8>)],
    io: &dyn VolumeIo,
    full_verify: bool,
    path: SyndromePath,
) -> Result<usize, RepairError> {
    let policy = SelfProvePolicy {
        full_verify,
        prefixes: &[],
    };
    run_with_ntt_fallback(path, |path, probe| {
        repair_mapped_inner(
            files,
            block_size,
            recovery,
            io,
            policy,
            path,
            probe,
            &control::RepairControl::default(),
        )
    })
}

#[expect(clippy::too_many_arguments)]
fn repair_mapped_inner(
    files: &[(Par2File, Vec<bool>)],
    block_size: usize,
    recovery: &[(u32, Vec<u8>)],
    io: &dyn VolumeIo,
    policy: SelfProvePolicy<'_>,
    path: SyndromePath,
    probe: &mut NttProbe,
    // The caller's channel, or an inert control for every entry of this
    // driver that reports nothing - see
    // [`repair_mapped_catalog_resumed_controlled`].
    control: &control::RepairControl,
) -> Result<usize, RepairError> {
    if block_size == 0 || !block_size.is_multiple_of(2) {
        return Err(RepairError::Malformed(format!(
            "block size {block_size} not a positive multiple of 2"
        )));
    }
    let bs = block_size as u64;
    // Lay files onto the global slice index space; collect the missing.
    let mut first_slice = Vec::with_capacity(files.len());
    // owner[g] = file index of global slice g (zero-length files make
    // first_slice non-unique, so a binary search can't be trusted).
    let mut owner: Vec<usize> = Vec::new();
    let mut missing: Vec<usize> = Vec::new();
    let mut next = 0usize;
    for (fi, (f, present)) in files.iter().enumerate() {
        // In u64 and REFUSED BEFORE THE CAST, exactly as the disk
        // driver's `n_slices_u64` is and for the same reason it says:
        // `f.length` is attacker-controlled, so `as usize` truncates on
        // the shipped 32-bit armv7 target and lands a SHORT slice map
        // that both sides then agree on. Read-only sweep finding 7
        // (21 Sep 2026): the aggregate `n_inputs > MAX_INPUT_SLICES`
        // check below is too late twice over - it runs past the cast,
        // and past `owner.extend(repeat_n(fi, n))`, which is where a
        // 64-bit caller that reached here with a matching `present`
        // vector already built would allocate.
        let n_u64 = f.length.div_ceil(bs);
        if n_u64 > MAX_INPUT_SLICES as u64 {
            return Err(RepairError::Malformed(format!(
                "{}: {n_u64} slices exceeds the PAR2 limit of {MAX_INPUT_SLICES}",
                f.name
            )));
        }
        let n = n_u64 as usize;
        if present.len() != n {
            return Err(RepairError::Malformed(format!(
                "{}: present vector has {} entries, length implies {n}",
                f.name,
                present.len()
            )));
        }
        first_slice.push(next);
        owner.extend(std::iter::repeat_n(fi, n));
        for (i, &p) in present.iter().enumerate() {
            if !p {
                missing.push(next + i);
            }
        }
        next += n;
    }
    let n_inputs = next;
    if n_inputs > MAX_INPUT_SLICES {
        return Err(RepairError::Malformed(format!(
            "{n_inputs} input slices exceeds the PAR2 limit of {MAX_INPUT_SLICES}"
        )));
    }
    if missing.is_empty() {
        return Ok(0);
    }

    // Lowest consecutive RUN wins, deduped, one per missing slice - NOT
    // the `m` smallest, which this driver took until 8 Sep 2026 while
    // the disk driver had selected this way since 6 Sep. One gap costs
    // 3.9-9.3x over the whole reconstructor; the argument is in
    // `catalog::select_consecutive_run` and the round in
    // research/SPARSE-EXPONENT-BACKSUB-2026-09-08.md.
    let mut by_exp: HashMap<u32, &[u8]> = HashMap::new();
    for (e, data) in recovery {
        if data.len() == block_size {
            by_exp
                .entry(crate::par2::recovery_row(*e))
                .or_insert(data.as_slice());
        }
    }
    if by_exp.len() < missing.len() {
        return Err(RepairError::RecoveryShort {
            have: by_exp.len(),
            need: missing.len(),
        });
    }
    // A selection a previous pass of THIS call proved singular is
    // replaced by the independent one it found - see the reselect below.
    let reselected = catalog::pin_rows(&mut by_exp, probe.pinned_rows.take(), missing.len());
    let exps = catalog::selected_exponents(&by_exp, missing.len());
    // Borrowed payloads, not clones: the caller's corpus outlives the
    // whole attempt (it is pinned across the NTT-fallback retry), and
    // `Reconstructor::new_with_path` widens these into its own u16
    // syndrome rows before its fold worker spawns, so nothing borrowed
    // crosses a thread. The old per-selection clone was ~m x block_size
    // (512 MiB at 128 missing x 4 MiB) of dead weight.
    let chosen: Vec<(u32, &[u8])> = exps.iter().map(|e| (*e, by_exp[e])).collect();

    // Syndrome pass: stream every present slice once via io.read.
    // M2c.2: the reads were the measured hot spot (4.0 s of a 4.96 s
    // repair, single-threaded 1 MB reads) - fan them out. The flattened
    // present-slice list is split into CONTIGUOUS chunks (sequential
    // read patterns per thread), each reader owns a Feeder into the one
    // fold worker; XOR accumulation makes arrival order irrelevant.
    let timing = std::env::var_os("NZBFAST_REPAIR_TIMING").is_some();
    let t0 = std::time::Instant::now();
    // The same bracket the disk driver takes, on the path a DOWNLOAD
    // waits on rather than the CLI one (`forney::PlanPrepCounters`).
    let _prep = forney::PrepSpan::start("mapped repair");
    // MEMORY SETS THE PASS COUNT, AND A VERDICT IN ONE CASE ONLY. A
    // window too big for the budget is cut along the block's byte axis
    // and swept once per slab instead of being refused -
    // `reconstruct::plan_slabs` carries the argument and the incident.
    // `slabs == 1` is the ordinary case and reproduces the pre-slab code
    // exactly: one construction, one pass over the payload, one write per
    // missing block. The one case: a DENSE-arm selection whose `m x m`
    // matrix alone is over the budget, which no slab shrinks and which
    // `reconstruct::check_dense_slab_fits` refuses (M36).
    // Priced AFTER selection: an unstructured selection is the dense arm
    // whatever the gate says (`reconstruct::solve_buffers`, TODO 348 C).
    let structured = reconstruct::selection_structured(n_inputs, &missing, &exps);
    reconstruct::check_dense_slab_fits(missing.len(), block_size, structured, control)?;
    let plan = reconstruct::plan_slabs_for(missing.len(), block_size, structured);
    if plan.slabs > 1 {
        info!(
            target: "repair-timing",
            "solve window over budget: {} block(s) at {block_size} B in {} slab(s) of {} B \
             - the payload is swept once per slab",
            missing.len(),
            plan.slabs,
            plan.width
        );
    }
    // WHICH ROUTE THIS IS, before anything reports. Once: this driver
    // never falls back to the disk route mid-call, so there is no later
    // boundary to re-announce it at the way `slab` re-announces per
    // sweep. See `control::RepairRoute` for why the band table needs it.
    control.route(control::RepairRoute::Mapped);
    // ONE BACK-SUBSTITUTION PLAN FOR THE WHOLE REPAIR (TODO 353), the
    // disk driver's hoist on this route. `exps` is the selection this
    // driver pins for the whole attempt - it survives the NTT-fallback
    // retry - and [`backsub_for_sweep`] carries the rest of the
    // argument, including why it is filled inside the loop.
    let mut backsub = None;
    for si in 0..plan.slabs {
        // WHICH SWEEP THIS IS, before anything in it reports. The disk
        // driver says the same thing in the same place and for the same
        // reason: a caller weighing the phases into ONE bar cannot infer
        // the sweep COUNT from the re-entries, so it has to be told
        // before sweep 1 spends the room. See
        // `control::ProgressSink::slab`.
        control.slab(si, plan.slabs);
        // A SLAB BOUNDARY IS A UNIT BOUNDARY: the previous slab's thread
        // scopes have joined and the next one's have not been opened, so
        // this is where a slabbed mapped repair honours a pause, and the
        // one place in this driver where a park is legal. See
        // `control::PauseGate`.
        control.gate()?;
        let span = plan.range(si, block_size);
        let (c0, w) = (span.start, span.len());
        // Borrowed again per slab, never copied: each recovery payload is
        // the caller's, and a slab is a sub-slice of it.
        let chosen_slab: Vec<(u32, &[u8])> =
            chosen.iter().map(|&(e, d)| (e, &d[c0..c0 + w])).collect();
        // Every present slice's contribution to THIS slab: the same work
        // list, shifted into the slab and clipped to it. A block whose
        // file ends before the slab starts contributes nothing and is
        // dropped here rather than read as a zero-length request.
        //
        // BUILT BEFORE THE RECONSTRUCTOR SINCE 16 Sep 2026, and only so
        // the fold's total can be announced ahead of a construction that
        // is itself a reported phase (the Gauss-Jordan inverse reports
        // Solve). Nothing in it reads `rec`; the disk driver sizes its
        // fold in the same place for the same reason.
        let work: Vec<(usize, usize, u64, usize)> = files
            .iter()
            .enumerate()
            .flat_map(|(fi, (f, present))| {
                let base = first_slice[fi];
                present
                    .iter()
                    .enumerate()
                    .filter(|&(_, &p)| p)
                    .filter_map(move |(i, _)| {
                        let off = i as u64 * bs;
                        let whole = (f.length - off).min(bs) as usize;
                        let take = whole.saturating_sub(c0).min(w);
                        (take > 0).then_some((base + i, fi, off + c0 as u64, take))
                    })
            })
            .collect();
        // THE FOLD'S OWN PHASE, in bytes read off disk. Unlike the disk
        // driver there is no retained corpus to add: this driver feeds
        // nothing it did not read here, so the work list IS the total.
        control.begin(
            control::RepairPhase::Fold,
            work.iter().map(|&(_, _, _, take)| take as u64).sum(),
        );
        let planned = backsub_for_sweep(&mut backsub, n_inputs, &missing, &exps, w, control);
        // A27: a singular selection is not the end when the set holds
        // spare recovery rows - `catalog::independent_rows`. Before the
        // first fold byte, so the re-run repeats nothing but the lay-out
        // above; and once, because a pinned selection that is singular
        // anyway is not reselected again.
        let planned = catalog::note_singular(
            planned,
            si == 0 && !reselected,
            &mut probe.pinned_rows,
            || catalog::independent_rows(n_inputs, &missing, &by_exp, control),
        );
        if matches!(planned, Err(RepairError::SingularMatrix)) && probe.pinned_rows.is_some() {
            return repair_mapped_inner(
                files, block_size, recovery, io, policy, path, probe, control,
            );
        }
        let backsub = planned?;
        let rec = Reconstructor::new_controlled_planned(
            w,
            n_inputs,
            &missing,
            &chosen_slab,
            path,
            control,
            backsub,
        )?;
        probe.note_selected(rec.ntt_selected());
        if si == 0 {
            probe.m = missing.len();
            probe.block_size = block_size;
            probe.max_exp = chosen.last().map_or(0, |&(e, _)| e);
            probe.context = files
                .first()
                .map(|(f, _)| f.name.clone())
                .unwrap_or_default();
        }
        // A par-only / whole-set-missing rebuild has NO present slices to
        // stream: every input's contribution to the syndromes is zero, so
        // the recovery slices already ARE the syndromes and the solve runs
        // on them directly (parity as a source). Skip the reader fan-out -
        // `work.chunks(0)` would panic on the empty list.
        if !work.is_empty() {
            let readers = feed_readers().min(work.len()).max(1);
            // Split the shared batch budget across handles so total in-flight
            // memory matches the old single-feeder design.
            let per_reader_batch = rec.per_reader_batch(readers);
            let chunk = work.len().div_ceil(readers);
            let mut read_results: Vec<Result<(), RepairError>> =
                (0..readers).map(|_| Ok(())).collect();
            std::thread::scope(|s| {
                for (wchunk, res) in work.chunks(chunk).zip(read_results.iter_mut()) {
                    let mut feeder = rec.feeder(per_reader_batch);
                    s.spawn(move || {
                        *res = (|| {
                            for &(g, fi, off, take) in wchunk {
                                // Per BLOCK, which is where a cancelled
                                // mapped repair actually stops: this is
                                // the driver's longest stretch on an
                                // ordinary set and every reader is
                                // inside it. `gate_if_held` is one
                                // relaxed load unless somebody is
                                // holding the repair.
                                control.gate_if_held()?;
                                feeder.feed_with(g, take, |buf| io.read(fi, off, buf))?;
                            }
                            Ok(())
                        })();
                        // feeder drops here → tail batch flushes.
                    });
                }
            });
            for r in read_results {
                r?;
            }
        }
        // NO `finish(Fold)` HERE. Queueing the last read is not the end
        // of the fold - the syndrome worker is still folding what it
        // was handed, and `Reconstructor::finish_owned_reported` below
        // lands the phase once it has joined it. Same for the per-block
        // step the reader loop above used to make.
        if timing {
            info!(
                target: "repair-timing",
                "slab {}/{}: feed reads queued in {:.2?}", si + 1, plan.slabs, t0.elapsed()
            );
        }
        // BEFORE THE SOLVE, the other multi-minute stretch and the one a
        // cancelled repair must not sit through - the same check the
        // disk driver takes at this boundary. On a par-only rebuild the
        // feed above is empty and this is where the cancel first lands.
        control.check()?;
        let (rebuilt, syn_report) = rec.finish_owned_reported();
        probe.note_used(syn_report.ntt_used);
        if si == 0 {
            probe.n_present = syn_report.n_present;
        }
        if timing {
            info!(
                target: "repair-timing",
                "slab {}/{}: fold+solve done at {:.2?}", si + 1, plan.slabs, t0.elapsed()
            );
        }

        // THE LAST PAUSE POINT, and the one this driver went without
        // until 17 Sep 2026. Everything inside `finish_owned_reported`
        // abandons its work on a cancel and returns NORMALLY - it hands
        // back a tuple, not a `Result` - so a half-done solve reaches
        // here looking exactly like a finished one: the fold worker
        // DRAINS its channel instead of folding, `ntt_syndromes_into`'s
        // stripe workers `break`, and `linalg::fold_parallel_opts`'s
        // unit drain returns with the output grid still at zero. Each
        // of those three sites is legal only because a driver refuses
        // before the patch, and each says so; the disk driver's own
        // check is at the head of its patch for the same reason and its
        // comment says it may never be moved below one.
        //
        // Without this, a cancel landing anywhere after the pre-solve
        // `check` above wrote ZERO BLOCKS through `VolumeIo` into a
        // live extractor slot and then reported
        // `RepairError::VerifyFailed(<member>)` from the self-prove -
        // so a user who pressed Cancel was told their set could not be
        // repaired, and `repair_dir_set_inner`'s retry ladder reads
        // that verdict as a reason to try again. Measured on the dense
        // arm at m = 3: 64 bytes per damaged block, all of them zero,
        // at the damaged blocks' own offsets
        // (`control_tests::a_cancel_raised_inside_the_solve_ends_the_
        // mapped_repair_before_it_writes`).
        //
        // `gate` rather than `check`, the same call the disk driver
        // makes here: a driver boundary before the patch opens its
        // first destination is on [`control::PauseGate`]'s own list of
        // the places a repair may park, and this driver already parks
        // at the slab top above and per block in the feed - so an
        // extractor slot is held across a pause here whatever this line
        // does, and honouring Pause costs nothing that is not already
        // being paid. Per slab, which is where the disk driver takes it
        // too.
        control.gate()?;
        // Write rebuilt blocks back, tails trimmed - across threads, the same
        // fan-out the disk driver's patch uses: `VolumeIo` is `Sync`, each
        // block is one positional write to its own offset, and serially this
        // was the last data pass in the call still running on one core.
        let threads = crate::mem::cpu_workers().min(missing.len()).max(1);
        let chunk = missing.len().div_ceil(threads);
        let mut results: Vec<std::io::Result<()>> = (0..threads).map(|_| Ok(())).collect();
        let rebuilt = &rebuilt;
        let owner = &owner;
        let first_slice = &first_slice;
        // THE PATCH, in bytes written back, sized over exactly the
        // clipped spans the loop below writes. This driver patches
        // MISSING blocks only - it never rewrites a member whole the
        // way the disk driver's temp-staged arm does - so the two
        // measure the same unit over different work, which is what a
        // caller weighing one bar needs them to.
        control.begin(
            control::RepairPhase::Write,
            missing
                .iter()
                .map(|&g| {
                    let fi = owner[g];
                    let off = (g - first_slice[fi]) as u64 * bs;
                    let whole = (files[fi].0.length - off).min(bs) as usize;
                    whole.saturating_sub(c0).min(w) as u64
                })
                .sum(),
        );
        std::thread::scope(|s| {
            for (wi, (mchunk, res)) in missing.chunks(chunk).zip(results.iter_mut()).enumerate() {
                s.spawn(move || {
                    *res = (|| {
                        for (k, &g) in mchunk.iter().enumerate() {
                            let mi = wi * chunk + k;
                            let fi = owner[g];
                            let (f, _) = &files[fi];
                            let off = (g - first_slice[fi]) as u64 * bs;
                            let whole = (f.length - off).min(bs) as usize;
                            let take = whole.saturating_sub(c0).min(w);
                            if take > 0 {
                                io.write(fi, off + c0 as u64, &rebuilt[mi][..take])?;
                                control.step(control::RepairPhase::Write, take as u64);
                            }
                        }
                        Ok(())
                    })();
                });
            }
        });
        for r in results {
            r?;
        }
        control.finish(control::RepairPhase::Write);
        // NO CANCEL POLL INSIDE THE PATCH LOOP, deliberately, and this
        // is the one place in this driver where that is a decision
        // rather than an omission. A mapped write goes through
        // `VolumeIo` into a LIVE extractor slot - a chase buffer or an
        // in-place volume span - and a half-applied slab has no
        // caller-visible rollback the way the disk driver's temp-staged
        // rename does. The patch is also the shortest of the four
        // phases by a wide margin (`forney`'s measurements: seconds
        // against minutes), so stopping inside it buys nothing a check
        // at the next slab boundary does not. The checks that matter -
        // before the fold, before the solve, between slabs, and the
        // `gate` immediately above this loop - are all ahead of it.
        // That last one is what makes this paragraph true rather than
        // merely stated: until 17 Sep 2026 the list ended at "between
        // slabs" and a single-slab repair had NO check at all between
        // its solve and its writes, so the omission the first sentence
        // calls a decision was one only for the phases after it.
    }
    if timing {
        info!(target: "repair-timing", "patch done at {:.2?}", t0.elapsed());
    }

    // Self-prove: re-read the WHOLE SET via io.read.
    let rebuilt_files: HashSet<usize> = missing.iter().map(|&g| owner[g]).collect();
    // Where each file's FIRST rebuilt block starts. A supplied prefix
    // digest is only usable BELOW this: everything the patch wrote is
    // at or after it, so the bytes under it are the same bytes the
    // prefix was hashed over. `u64::MAX` for a file nothing rebuilt
    // (which takes the untouched-file path anyway).
    let mut first_hole = vec![u64::MAX; files.len()];
    for &g in &missing {
        let fi = owner[g];
        let off = (g - first_slice[fi]) as u64 * bs;
        first_hole[fi] = first_hole[fi].min(off);
    }
    // THE SELF-PROVE REPORTS, as `RepairPhase::Verify` - the same code
    // the disk driver's pre-fold hash uses, because it is the same kind
    // of claim ("these bytes check out"), made at the opposite end of
    // the call. Until 16 Sep 2026 this was silent by decision rather
    // than omission: the first cut of this work published it as Verify
    // straight into `nzbfast_core::repairprog::band`'s disk-shaped
    // `[0.0, 0.45)`, which arrives at ~400 per-mille behind a Write that
    // has already reached 1,000 - and the queue row's bar is monotone by
    // `fetch_max`, so the reading was simply discarded and the row sat
    // at `write, 100%` for the whole of a full-set reread. That is the
    // "Repairing, 100%, timeleft 0:00:00" stall this entire mechanism
    // exists to remove, reintroduced on the route a downloading job
    // actually takes (research/REPAIR-SLABBED-BAR-2026-09-16.md is the
    // measured record of the same shape at a slab boundary).
    //
    // `control.route(RepairRoute::Mapped)`, announced above, is what
    // fixes that: the band table places THIS route's `Verify` after
    // `Write` instead of before `Fold` (`nzbfast_core::repairprog::band`),
    // so the self-prove's rising fraction lands where it is actually
    // read - the tail of the bar, not underneath a phase that already
    // finished. The disk driver's own post-write whole-file MD5 is
    // silent in exactly the same way and for the same reason, and stays
    // that way here: wiring it would move the DISK route's own bands and
    // risk exactly the regression `a_daemon_repair_moves_a_bar_through_
    // four_phases` pins against, for a driver that already has an honest
    // pre-fold Verify. Left for a change that prices that trade on its
    // own.
    self_prove_set(
        files,
        block_size,
        io,
        &rebuilt_files,
        &first_hole,
        policy,
        control,
    )?;
    if timing {
        info!(target: "repair-timing", "patch+verify done at {:.2?}", t0.elapsed());
    }
    Ok(missing.len())
}

/// What the self-prove is allowed to lean on, bundled so
/// [`repair_mapped_inner`] keeps its argument count.
#[derive(Clone, Copy)]
struct SelfProvePolicy<'a> {
    /// The operator asked for FULL verification rather than fast: every
    /// file goes on MD5, and no prefix digest is taken (the point of
    /// the flag is to hash bytes, not to check them cheaply).
    full_verify: bool,
    /// Per-file whole-file MD5 state carried in from OUTSIDE the repair
    /// - the live verifier hashed the file's proven prefix off DISK
    /// while the download ran (see
    /// `research/DESIGN-2026-09-02-mapped-selfprove-prefix.md`). Empty,
    /// or `None` per file, is the ordinary case and costs nothing.
    prefixes: &'a [Option<Md5Resume>],
}

/// Re-read the whole set through `io` and prove it, after the patch.
///
/// THE CONTRACT THIS FUNCTION IS: every file of the recovery set is
/// read back FROM DISK here, not just the ones that received a rebuilt
/// block, because the present-block ledger the driver trusted was
/// earned off the WIRE and cannot see a byte that went bad after it was
/// written (`mapped_driver_rereads_files_it_did_not_rebuild`). The
/// digest differs by what the file has been through:
///
/// - a rebuilt file is proven by its FileDesc MD5 - those bytes are new
///   and MD5 is what proves them;
/// - an untouched file is proven per block against the IFSC CRC32s,
///   ~37x cheaper (measured 27.8 vs 0.74 GB/s on the M3) and the same
///   answer for the corruption this is looking for;
/// - a rebuilt file whose caller supplied a PREFIX digest is proven by
///   both: per-block CRC32 from disk below the prefix boundary, and the
///   FileDesc MD5 resumed at that boundary and finished from disk. Every
///   byte is still read back after the patch and the verdict is still
///   the whole-file MD5 - which makes this arm strictly stronger than
///   the disk driver's [`md5_matches_resumed`], where the prefix is not
///   reread at all.
///
/// `full_verify`, or a set with no per-block checksums to close
/// against, puts everything on MD5 and takes no prefix.
fn self_prove_set(
    files: &[(Par2File, Vec<bool>)],
    block_size: usize,
    io: &dyn VolumeIo,
    rebuilt_files: &HashSet<usize>,
    first_hole: &[u64],
    policy: SelfProvePolicy<'_>,
    control: &control::RepairControl,
) -> Result<(), RepairError> {
    let bs = block_size as u64;
    // Sorted, because the results below are collected in this order and
    // `for r in results { r?; }` reports the FIRST error: HashSet order
    // meant a repair leaving two files failing their MD5 named a
    // different one on each run from identical inputs. repair_dir_set
    // sorts for the same reason. Also makes the chunk split
    // size-independent of hash order.
    let touched: Vec<usize> = (0..files.len()).collect();
    let machine = crate::mem::cpu_workers();
    let threads = machine.min(touched.len()).max(1);
    let chunk = touched.len().div_ceil(threads);
    let mut results: Vec<Option<Result<(), RepairError>>> =
        (0..touched.len()).map(|_| None).collect();
    // ONE STEP PER FILE, not per block: this pass has no natural batch
    // unit the way the fold does (`control::ProgressSink`'s cost
    // argument is about a hot loop, and a whole-file MD5 chain is
    // already the coarsest thing here), and `total` is every touched
    // file's declared length - the same reading the disk driver's own
    // Verify total uses. A file whose actual work was cheaper (an IFSC
    // close, or a prefix-shortened MD5) still counts its full length
    // when it lands, exactly as the disk driver's retained-block Verify
    // does: the total is what the pass COULD have read, not what it did.
    control.begin(
        control::RepairPhase::Verify,
        touched.iter().map(|&fi| files[fi].0.length).sum(),
    );
    let timing = std::env::var_os("NZBFAST_REPAIR_TIMING").is_some();
    let crc_bytes = std::sync::atomic::AtomicU64::new(0);
    let md5_bytes = std::sync::atomic::AtomicU64::new(0);
    let crc_ns = std::sync::atomic::AtomicU64::new(0);
    let md5_ns = std::sync::atomic::AtomicU64::new(0);
    let acc = (&crc_bytes, &md5_bytes, &crc_ns, &md5_ns);
    // Unconditional (the two above are behind NZBFAST_REPAIR_TIMING):
    // the bytes the MD5 chain walked, and which files carried how much
    // in from a prefix. Both feed the one report line at the bottom.
    let md5_bytes_total = std::sync::atomic::AtomicU64::new(0);
    let carried: std::sync::Mutex<Vec<(String, u64)>> = std::sync::Mutex::new(Vec::new());
    let tally = (&md5_bytes_total, &carried);
    std::thread::scope(|s| {
        for (tchunk, rchunk) in touched.chunks(chunk).zip(results.chunks_mut(chunk)) {
            s.spawn(move || {
                let mut buf = vec![0u8; 1 << 20];
                for (&fi, r) in tchunk.iter().zip(rchunk) {
                    let (f, _) = &files[fi];
                    // A short IFSC, fitted rather than dropped
                    // (`par2::fit_ifsc`), leaves blocks with no CRC to
                    // close against, and the per-block path would refuse
                    // a file the whole-file MD5 proves.
                    let ifsc = f.blocks.len() as u64 == f.length.div_ceil(bs)
                        && f.blocks.iter().all(|b| b.is_proven());
                    let md5_this = policy.full_verify || rebuilt_files.contains(&fi) || !ifsc;
                    let prefix = if md5_this && ifsc && !policy.full_verify {
                        policy
                            .prefixes
                            .get(fi)
                            .and_then(|p| p.as_ref())
                            .filter(|p| usable_prefix(p, f, block_size, first_hole[fi]))
                    } else {
                        None
                    };
                    let t0 = std::time::Instant::now();
                    let one = if let Some(p) = prefix {
                        // The two halves are timed INSIDE, not around
                        // the call: the whole point of this arm is the
                        // ratio between them, and a single elapsed()
                        // over both reports the sum and calls it the
                        // cheap half (it did, in the first cut).
                        match prove_with_prefix(io, fi, f, block_size, p, &mut buf) {
                            Ok((crc_ns, md5_ns)) => {
                                tally.0.fetch_add(f.length - p.offset, Relaxed);
                                tally.1.lock_ok().push((f.name.clone(), p.offset));
                                if timing {
                                    acc.0.fetch_add(p.offset, Relaxed);
                                    acc.2.fetch_add(crc_ns, Relaxed);
                                    acc.1.fetch_add(f.length - p.offset, Relaxed);
                                    acc.3.fetch_add(md5_ns, Relaxed);
                                }
                                Ok(())
                            }
                            Err(e) => Err(e),
                        }
                    } else if md5_this {
                        let out = prove_md5(io, fi, f, &mut buf);
                        tally.0.fetch_add(f.length, Relaxed);
                        if timing && out.is_ok() {
                            acc.1.fetch_add(f.length, Relaxed);
                            acc.3.fetch_add(t0.elapsed().as_nanos() as u64, Relaxed);
                        }
                        out
                    } else {
                        let out = prove_crc(io, fi, f, block_size, 0, f.length, &mut buf);
                        if timing && out.is_ok() {
                            acc.0.fetch_add(f.length, Relaxed);
                            acc.2.fetch_add(t0.elapsed().as_nanos() as u64, Relaxed);
                        }
                        out
                    };
                    if one.is_ok() {
                        control.step(control::RepairPhase::Verify, f.length);
                    }
                    *r = Some(one);
                }
            });
        }
    });
    for r in results {
        r.expect("verify worker filled every slot")?;
    }
    control.finish(control::RepairPhase::Verify);
    let mut carried = carried.into_inner().unwrap_or_else(|e| e.into_inner());
    carried.sort();
    if timing {
        let mib = |b: u64| b as f64 / (1u64 << 20) as f64;
        let ms = |n: u64| n as f64 / 1e6;
        info!(
            target: "repair-timing",
            "self-prove: crc32 {:.1} MiB in {:.1} ms, md5 {:.1} MiB in {:.1} ms (thread time)",
            mib(crc_bytes.load(Relaxed)),
            ms(crc_ns.load(Relaxed)),
            mib(md5_bytes.load(Relaxed)),
            ms(md5_ns.load(Relaxed)),
        );
    }
    // ONE line, unconditionally, naming how many bytes the tail's MD5
    // chain actually had to walk. This is the deterministic statement of
    // what the prefix bought - a wall-clock number on a shared runner is
    // not - and it is what the e2e row bounds. `carried` is 0 on every
    // repair with no prefix, which is exactly what it read before.
    if !carried.is_empty() {
        let mib = |b: u64| b as f64 / (1u64 << 20) as f64;
        info!(
            target: "repair",
            "self-prove: {:.1} MiB hashed, {:.1} MiB carried in from the \
             download's prefix digest ({})",
            mib(md5_bytes_total.load(Relaxed)),
            mib(carried.iter().map(|(_, b)| b).sum::<u64>()),
            carried
                .iter()
                .map(|(n, b)| format!("{n} at {b}"))
                .collect::<Vec<_>>()
                .join(", "),
        );
    }
    Ok(())
}

/// Whether a caller-supplied prefix digest may stand in for rereading
/// `[0, offset)` with MD5.
///
/// Every arm is a soundness condition, not a heuristic:
/// - **block-aligned and non-empty**, so the CRC32 recheck below it
///   closes on whole IFSC blocks and there is something to save;
/// - **at or below the first rebuilt block**, so the patch wrote
///   nothing under it (the same argument [`Md5Resume`] makes);
/// - **within the file**, because a state past EOF describes a
///   different file than the one on disk.
///
/// A prefix that fails any of these is dropped and the file takes the
/// full reread - never a weaker check.
fn usable_prefix(p: &Md5Resume, f: &Par2File, block_size: usize, first_hole: u64) -> bool {
    p.offset > 0
        && p.offset.is_multiple_of(block_size as u64)
        && p.offset <= first_hole
        && p.offset <= f.length
}

/// Whole-file FileDesc MD5, read back from disk.
fn prove_md5(
    io: &dyn VolumeIo,
    fi: usize,
    f: &Par2File,
    buf: &mut [u8],
) -> Result<(), RepairError> {
    let mut hasher = Md5::new();
    read_span(io, fi, 0, f.length, buf, |c| hasher.update(c))?;
    if <[u8; 16]>::from(hasher.finalize()) != f.md5 {
        return Err(RepairError::VerifyFailed(f.name.clone()));
    }
    Ok(())
}

/// [`prove_md5`] resumed at the prefix boundary, with the bytes below
/// the boundary reread from disk and closed against their IFSC CRC32s.
/// Returns the nanoseconds each half cost, for the bench's phase split.
fn prove_with_prefix(
    io: &dyn VolumeIo,
    fi: usize,
    f: &Par2File,
    block_size: usize,
    p: &Md5Resume,
    buf: &mut [u8],
) -> Result<(u64, u64), RepairError> {
    let t0 = std::time::Instant::now();
    prove_crc(io, fi, f, block_size, 0, p.offset, buf)?;
    let crc_ns = t0.elapsed().as_nanos() as u64;
    let t1 = std::time::Instant::now();
    let mut hasher = p.state.clone();
    read_span(io, fi, p.offset, f.length, buf, |c| hasher.update(c))?;
    if <[u8; 16]>::from(hasher.finalize()) != f.md5 {
        return Err(RepairError::VerifyFailed(f.name.clone()));
    }
    Ok((crc_ns, t1.elapsed().as_nanos() as u64))
}

/// Per-block IFSC CRC32 over `[from, to)`, read back from disk. `from`
/// and `to` are block-aligned or `to` is the file length (the tail
/// block is zero-padded to the block size per spec, which `crc32_zeros`
/// does without allocating).
fn prove_crc(
    io: &dyn VolumeIo,
    fi: usize,
    f: &Par2File,
    block_size: usize,
    from: u64,
    to: u64,
    buf: &mut [u8],
) -> Result<(), RepairError> {
    if to <= from {
        return Ok(());
    }
    let mut crc = crc32fast::Hasher::new();
    let mut filled = 0usize; // bytes of the current block
    let mut bidx = (from / block_size as u64) as usize;
    let mut bad = false;
    // Blocks straddle reads freely; the CRC accumulates across them and
    // closes at each boundary.
    read_span(io, fi, from, to, buf, |chunk| {
        let mut q = 0usize;
        while q < chunk.len() {
            let seg = (block_size - filled).min(chunk.len() - q);
            crc.update(&chunk[q..q + seg]);
            filled += seg;
            q += seg;
            if filled == block_size {
                let done = std::mem::replace(&mut crc, crc32fast::Hasher::new());
                bad |= !f
                    .blocks
                    .get(bidx)
                    .is_some_and(|b| b.crc_matches(done.finalize()));
                filled = 0;
                bidx += 1;
            }
        }
    })?;
    if filled > 0 {
        let padded = crate::yenc_simd::crc32_zeros(crc.finalize(), (block_size - filled) as u64);
        bad |= !f.blocks.get(bidx).is_some_and(|b| b.crc_matches(padded));
    }
    if bad {
        return Err(RepairError::VerifyFailed(f.name.clone()));
    }
    Ok(())
}

/// Read `[from, to)` of file `fi` through `io` in buffer-sized chunks.
fn read_span(
    io: &dyn VolumeIo,
    fi: usize,
    from: u64,
    to: u64,
    buf: &mut [u8],
    mut sink: impl FnMut(&[u8]),
) -> Result<(), RepairError> {
    let mut off = from;
    while off < to {
        let take = (to - off).min(buf.len() as u64) as usize;
        io.read(fi, off, &mut buf[..take])?;
        sink(&buf[..take]);
        off += take as u64;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Extra-file block adoption - par2cmdline's "sliding scan", natively
// ---------------------------------------------------------------------------

/// Where an adopted block's bytes live: candidate index + byte offset.
/// Bytes past the candidate's end are zeros (a tail block matched at
/// end-of-file - its checksum covers the zero padding).
#[derive(Debug, Clone, Copy)]
struct AdoptSrc {
    cand: usize,
    offset: u64,
}

/// 32×32 GF(2) matrix over u32 columns: column `j` is the image of bit
/// `1 << j`.
type Mat32 = [u32; 32];

fn mat_apply(m: &Mat32, mut x: u32) -> u32 {
    let mut r = 0u32;
    let mut i = 0usize;
    while x != 0 {
        if x & 1 != 0 {
            r ^= m[i];
        }
        x >>= 1;
        i += 1;
    }
    r
}

fn mat_mul(a: &Mat32, b: &Mat32) -> Mat32 {
    std::array::from_fn(|j| mat_apply(a, b[j]))
}

/// CRC32 (IEEE-reflected, the IFSC flavor) over a fixed-length window
/// that slides one byte in O(1). The CRC register update is GF(2)-linear
/// in (register, byte), so the difference between "window shifted by
/// one" and "window plus one byte" is a linear function of the expiring
/// byte pushed through `window` zero-byte updates - precomputed here as
/// `expire`, built in O(log window) by matrix exponentiation (windows
/// are PAR2 block sizes, up to 256 MB).
struct RollingCrc {
    table: [u32; 256],
    /// expire[c]: contribution to remove when byte value `c` leaves.
    expire: [u32; 256],
}

impl RollingCrc {
    fn new(window: usize) -> RollingCrc {
        let mut table = [0u32; 256];
        for (i, e) in table.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    (c >> 1) ^ 0xEDB8_8320
                } else {
                    c >> 1
                };
            }
            *e = c;
        }
        // One-zero-byte register operator, raised to the window length.
        let one: Mat32 = std::array::from_fn(|j| {
            let r = 1u32 << j;
            (r >> 8) ^ table[(r & 0xFF) as usize]
        });
        let mut zn: Mat32 = std::array::from_fn(|j| 1u32 << j);
        let mut base = one;
        let mut e = window;
        while e != 0 {
            if e & 1 != 0 {
                zn = mat_mul(&base, &zn);
            }
            e >>= 1;
            if e != 0 {
                base = mat_mul(&base, &base);
            }
        }
        const INIT: u32 = 0xFFFF_FFFF;
        let expire = std::array::from_fn(|c| {
            let after_first = (INIT >> 8) ^ table[((INIT ^ c as u32) & 0xFF) as usize];
            mat_apply(&zn, after_first ^ INIT)
        });
        RollingCrc { table, expire }
    }

    /// Register update for one appended byte.
    #[inline]
    fn push(&self, reg: u32, byte: u8) -> u32 {
        (reg >> 8) ^ self.table[((reg ^ byte as u32) & 0xFF) as usize]
    }

    /// Slide a full window one byte: append `new`, expire `old` (the
    /// byte that entered `window` updates ago).
    #[inline]
    fn roll(&self, reg: u32, old: u8, new: u8) -> u32 {
        self.push(reg, new) ^ self.expire[old as usize]
    }
}

/// Identity key for a destination path. On a case-insensitive volume
/// `README.txt` and `readme.txt` name ONE object, so comparing raw paths
/// counts two aliases of the same file as two distinct destinations -
/// which is how a "distinct" target ends up sharing (and destroying)
/// another's bytes. `fold` comes from probing the output volume
/// (`disk::case_insensitive_dir`), not from the build target: the answer
/// belongs to the destination filesystem, not to the binary. `fold_key`
/// is `disk::case_fold_key`, NOT `to_lowercase`, which is weaker than the
/// volume: read that header, which prices both directions here (M4-44).
fn path_identity_key(fold: bool, p: &Path) -> PathBuf {
    if fold {
        PathBuf::from(fold_key(&p.to_string_lossy()))
    } else {
        p.to_path_buf()
    }
}

/// [`path_identity_key`] for a declared file NAME, sanitized the way the
/// repair lands it. Same folding rule and the same reason.
fn name_identity_key(fold: bool, name: &str) -> String {
    let s = crate::disk::sanitize_out_name(name);
    if fold { fold_key(&s) } else { s }
}

/// What the OTHER recovery sets sharing this directory declare.
///
/// A repair runs one set at a time - packets carrying any other set id
/// are dropped before a target is ever built - so on its own a set
/// cannot see that a neighbour claims the same destination, nor that a
/// file it is about to write off as spare bytes is a neighbour's
/// payload. Both cost data, so the multi-set entry points read every
/// packet file once up front and hand the answer down. `repair_dir`,
/// which is single-set by definition, passes the default and behaves
/// exactly as it always has.
#[derive(Default, Clone)]
struct DirContext {
    /// Destination names that two DIFFERENT sets in this directory
    /// claim for different content. Targets with these names are
    /// disambiguated in EVERY set, so no two sets can land on one path.
    /// Two sets describing the SAME file (identical descriptor) are not
    /// contested - sharing that destination is correct, and neither is
    /// a collision INSIDE one set, which the claim loop sees for itself
    /// (see `PacketCatalog::declared_and_contested`).
    contested: HashSet<String>,
    /// Every name any set in the directory declares. Payload, whoever
    /// owns it, and so never a spent adoption donor to sweep.
    declared: HashSet<String>,
    /// May a SHORTFALL publish patch a member that already EXISTS? Only
    /// a caller can answer it, only the surveying entry point may grant
    /// it, and [`status::publishable`] carries the argument.
    patch_existing: bool,
    /// §293: directories OUTSIDE the repair dir whose files are offered
    /// to the adoption scan - a failed predecessor's output, handed to
    /// the successor so blocks the wire will not serve again can still
    /// be found on disk. Rides the context rather than every signature
    /// between the entry points and the adopt call. Files under these
    /// directories are candidates only: they are never patched, never
    /// recreated, and never reported as spent donors (the sweep is
    /// scoped to the repair dir - a donor is somebody else's payload).
    donors: Vec<PathBuf>,
    /// Which outer call site opened this repair, for the retention
    /// admission census. Rides the context for the same reason `donors`
    /// does - it would otherwise be a parameter on every signature
    /// between the entry points and `RetainedCorpus`. `Unknown` by
    /// default, which is an explicit bucket and never folded into a
    /// named one.
    caller: RetentionCaller,
    /// The surveying entry point's door (10 Sep 2026): `contested` and
    /// `declared` are EMPTY here and derived by the inner pass once its
    /// scan completes, under a provisional verify; a contested name then
    /// reruns the pass with the settled context - see
    /// `survey::repair_dir_set_surveyed_as`. Every other door settles
    /// both before the call and leaves this false.
    settle_names_after_scan: bool,
    /// How a declared name becomes a target path, and which spelling it
    /// is (`par2repair/names.rs`). Sanitized by default; only the CLI's
    /// doors set Declared (M01, M06, 18 Nov 2026).
    names: crate::disk::NamePolicy,
    /// `Some` exactly when a `parfast` door opened this repair: the ONE
    /// marker every CLI-only rule keys on - see `survey::CliDoor`.
    cli: Option<survey::CliDoor>,
}

// Extra-file adoption - the candidate walk (repair dir plus §293 donor
// directories), the whole-file fast path and the rolling-CRC sliding
// scan - lives in par2repair/adopt.rs, a child module (size gate,
// TODO 106), and fans out across candidates (R2 / N11).
mod adopt;
pub use adopt::{is_recovery_by_name_and_content, scan_members_for_blocks};
mod donate;
pub use donate::{Donation, donate_whole_files, donor_candidates, placed_names};

// ---------------------------------------------------------------------------
// Directory-level driver
// ---------------------------------------------------------------------------

// The two values a directory repair hands back - see
// par2repair/status.rs, a child module under the size gate (TODO 106),
// the same shape `adopt` and `donate` already use.
mod status;
pub use status::{FileRepair, RepairReport, RepairStatus, adopted_from_clause, published_clause};

// Which files in a directory are packet files - the ceiling, the
// by-name rule and the content sniff. Its own file under the size gate
// (TODO 106); the sniff PREDICATE it shares with the catalog's relist
// lives in `par2::head_is_packet_file`, not here.
#[path = "par2repair/collect.rs"]
mod collect;
pub use collect::{MAX_PACKET_FILE_BYTES, sniffed_packet_files};
// Reached by name from `par2repair/unit_tests.rs`, which drives the
// ceiling and the sniff through the bounded form rather than writing a
// gigabyte; nothing in production takes it.
#[cfg(test)]
use collect::collect_packet_files_bounded;

/// The identified targets the last-resort escalation in
/// [`repair_dir_set_inner`] scans for blocks it is still missing, with
/// their on-disk lengths.
///
/// A target short of some of its OWN blocks always qualified. So, since
/// parfast sweep finding 07 (18 Nov 2026), does one LONGER than its
/// FileDesc: `alpha` written as `alpha || beta` with `beta` gone holds
/// every block of its own and the whole of its neighbour in the tail,
/// which the old rule never read - par2cmdline and Turbo both restore
/// the pair. Any target that ends up a source is rebuilt via
/// temp+rename, never patched in place, so this one is covered too.
fn escalation_candidates(targets: &[Target]) -> std::io::Result<Vec<(PathBuf, u64)>> {
    let mut out = Vec::new();
    for t in targets {
        let identified = t.exists && (t.intact || t.present.iter().any(|&p| p));
        if !identified {
            continue;
        }
        let len = std::fs::metadata(&t.path)?.len();
        let short_of_own = t.present.iter().any(|&p| !p);
        if len > 0 && (short_of_own || len > t.file.length) {
            out.push((t.path.clone(), len));
        }
    }
    Ok(out)
}

/// One recovery-set file mapped onto the global slice index space.
struct Target {
    file: Par2File,
    path: PathBuf,
    first_slice: usize,
    n_slices: usize,
    /// Per-slice verification result (present ⇔ both IFSC hashes match).
    present: Vec<bool>,
    /// Whole-file MD5 over the first `length` bytes matched AND the disk
    /// length is exactly `length`.
    intact: bool,
    exists: bool,
    /// Verify-pass MD5 state for the in-place self-prove to resume
    /// from (see [`Md5Resume`]); None keeps the full reread.
    resume: Option<Md5Resume>,
    /// The verify pass cut the whole-file MD5 short at the first block
    /// it could not prove present (see [`verify_pass1`]), so `intact`
    /// and `present` here rest on the IFSC alone. The shortfall
    /// arbitration in `repair_dir_set_inner` finishes the hash when
    /// that distinction can change the verdict.
    md5_unfinished: bool,
}

mod names;
mod survey;
pub use survey::{
    AfterSurvey, ExtraFileMatch, MemberSurvey, PacketFileScan, PacketSeen, RecoverySeen,
    RepairForecast, ScanReport, SolveKind, SurveyObserver, repair_dir_set_declared_as,
    repair_dir_set_declared_named_as, repair_dir_set_surveyed, repair_dir_set_surveyed_as,
    repair_dir_set_surveyed_named_as,
};

// What a repair says WHILE it runs, and how a caller stops it - the
// half of the observer contract that begins where `survey`'s ends.
// Its own module for the same reason `survey` is: one subject, and the
// argument about where a pause may park is long enough to need room.
pub mod control;
pub use control::{
    DeferGate, DeferredRepair, PauseGate, ProgressSink, RepairControl, RepairPhase, RepairRoute,
    SolveArm,
};
/// Every recovery-set id the PAR2 packets in `dir` carry, in
/// first-seen (sorted packet-file) order. Finding F12's door: a set
/// can LAND on disk through another set's naming (par2-of-par2 - the
/// outer set names the obfuscated inner par2 files) without ever
/// activating in-stream, and the caller needs the ids to ask
/// [`repair_dir_set_with_donors`] about the ones it has not applied.
pub fn disk_set_ids(dir: &Path) -> Result<Vec<[u8; 16]>, RepairError> {
    disk_set_ids_scoped(dir, PacketScope::Flat)
}

/// [`disk_set_ids`] with the discovery scope named. W4-06's door: the
/// outer set of a par2-of-par2 chain may legitimately publish the inner
/// packet files under a safe subdirectory, so the walk that looks for
/// the set nobody activated has to be able to see one.
pub fn disk_set_ids_scoped(dir: &Path, scope: PacketScope) -> Result<Vec<[u8; 16]>, RepairError> {
    Ok(disk_sets_scoped(dir, scope)?
        .into_iter()
        .map(|(id, _)| id)
        .collect())
}

/// [`disk_set_ids_scoped`], each id paired with the packet files that
/// carry it, in the same first-seen order.
///
/// The paths are what a NESTED caller needs and a flat one never did:
/// discovering a set below the job root widens WHERE a set may be, so
/// the caller has to be able to ask whether anything actually published
/// it there. An extracted archive can carry a recovery set of its own,
/// and repairing that against the job ROOT - where its files are not -
/// is at best noise and at worst files recreated from slices in a
/// directory that never wanted them, which is the resurrection
/// [`repair_present_sets`] keeps its own name gate to avoid.
pub fn disk_sets_scoped(
    dir: &Path,
    scope: PacketScope,
) -> Result<Vec<([u8; 16], Vec<PathBuf>)>, RepairError> {
    let cat = PacketCatalog::build_scoped(dir, scope)?;
    let mut out: Vec<([u8; 16], Vec<PathBuf>)> = Vec::new();
    let mut at: HashMap<[u8; 16], usize> = HashMap::new();
    for (file, occ) in cat.walk() {
        let i = match at.get(&occ.set_id) {
            Some(i) => *i,
            None => {
                out.push((occ.set_id, Vec::new()));
                at.insert(occ.set_id, out.len() - 1);
                out.len() - 1
            }
        };
        let p = cat.path_of(file);
        // A packet FILE can carry two sets interleaved, so dedupe by
        // membership rather than against the previous push.
        if !out[i].1.iter().any(|q| q == p) {
            out[i].1.push(p.to_path_buf());
        }
    }
    Ok(out)
}

/// Every file name the PAR2 packets in `dir` describe, across EVERY
/// recovery set present (obfuscated volumes included - the same
/// magic-sniff `repair_dir` uses finds them).
///
/// A repair verdict is a verdict about one recovery set and nothing
/// else, so a caller that wants to turn "the set is fine" into "the
/// download is fine" has to know which files the set was ever speaking
/// for. That is this list. Names come back exactly as the FileDesc
/// packets spell them; compare on-disk names through
/// [`crate::disk::sanitize_filename`], as the repair itself does.
pub fn covered_names(dir: &Path) -> Result<Vec<String>, RepairError> {
    Ok(covered_names_catalog(&PacketCatalog::build(dir)?))
}

/// [`covered_names`] replayed over an already-built catalog: same
/// dedupe-by-name over FileDesc packets in sorted-file order, no reread.
fn covered_names_catalog(cat: &PacketCatalog) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for (_, occ) in cat.walk() {
        if let Some(Crit::FileDesc(_, d)) = cat.crit(&occ.md5)
            && seen.insert(d.name.clone())
        {
            out.push(d.name.clone());
        }
    }
    out
}

/// One recovery set's verdict, with the file names that set declares.
///
/// The names travel WITH the verdict because a caller turning "the sets
/// are fine" into "the download is fine" may only count coverage from a
/// set that actually reported one. A set with no data file on disk is
/// skipped, and folding its declared names into a directory-wide
/// coverage union is how a wholly missing file - the everyday
/// one-file-takedown shape - reached Completed with its journal
/// deleted. [`covered_names`] is still the right answer for "whose
/// payload is this file", which is a question about the packets, not
/// about any repair.
#[derive(Debug)]
pub struct SetOutcome {
    /// The recovery set id these packets share - the same 16 bytes
    /// `Par2Set::recovery_set_id` carries, so a caller can name the set
    /// the way every `[par2]`/`[verify]` console line already does
    /// (first 8 of `par2::hex16`). It travels WITH the verdict because
    /// an arithmetic shortfall is a statement about ONE set, and a
    /// caller reporting it over a post that carries several has nothing
    /// else to say which one it measured (31 Aug 2026).
    pub set_id: [u8; 16],
    /// The file names this set's repair VERIFIED: the FileDescs whose id
    /// the set's Main packet lists as RECOVERY files. Not every FileDesc
    /// the set carries - a verify-only member, an orphan descriptor and
    /// one only a contradicting Main lists are never repair targets, so
    /// no verdict here speaks for them (18 Nov 2026 Mythos sweep B029).
    pub names: Vec<String>,
    /// What repairing it produced. `Ok` means every one of `names` is
    /// verified on disk; anything else means the set speaks for none of
    /// them.
    pub status: Result<RepairStatus, RepairError>,
}

/// [`repair_sets_inner`] over a shared catalog: the discovery walk (set
/// order, declared names, contested-name claims) replays occurrences,
/// and each qualifying set's repair consults the same catalog instead
/// of rescanning the corpus.
fn repair_sets_catalog(
    cat: &mut PacketCatalog,
    renamed_fallback: bool,
    caller: RetentionCaller,
    // The control-carrying observer of
    // [`entry::repair_present_sets_controlled_as`], or `None` for every
    // entry of this family that reports nothing. Re-borrowed per set, so
    // its `control()` is asked once per set - which is the set boundary
    // that door's doc rests on.
    mut observe: Option<&mut (dyn SurveyObserver + '_)>,
) -> Result<Vec<SetOutcome>, RepairError> {
    let dir = cat.dir().to_path_buf();
    let dir = dir.as_path();
    if cat.is_empty() {
        return Ok(Vec::new());
    }
    let fold = crate::disk::case_insensitive_dir(dir);
    let mut order: Vec<[u8; 16]> = Vec::new();
    // Every FileDesc the set carries, as (file id, name) - the `present`
    // gate below asks about all of them, exactly as it always has.
    let mut descs: HashMap<[u8; 16], Vec<([u8; 16], String, bool)>> = HashMap::new();
    // The recovery list of each set's Main packets, split by whether the
    // body BINDS the set id (`MD5(body) == set id`, M24): the repair
    // takes a binding Main over a non-binding one (`SetReplay`), so only
    // when no Main binds does a non-binding one's list count.
    let mut recovery: HashMap<[u8; 16], (HashSet<[u8; 16]>, HashSet<[u8; 16]>)> = HashMap::new();
    for (_, occ) in cat.walk() {
        descs.entry(occ.set_id).or_insert_with(|| {
            order.push(occ.set_id);
            Vec::new()
        });
        match cat.crit(&occ.md5) {
            Some(Crit::FileDesc(fid, d)) => {
                // Whether it BINDS its id (`filedesc_id(d) == fid`): a
                // binder out-ranks every unbound descriptor for that id
                // (`claim_desc_or_contradict`), so an out-ranked one is
                // never the repair's target either.
                let binds = par2::filedesc_id(d) == *fid;
                descs
                    .get_mut(&occ.set_id)
                    .unwrap()
                    .push((*fid, d.name.clone(), binds));
            }
            Some(Crit::Main(_, ids, binds)) => {
                let (bound, unbound) = recovery.entry(occ.set_id).or_default();
                if *binds { bound } else { unbound }.extend(ids.iter().copied());
            }
            _ => {}
        }
    }
    // What a verdict SPEAKS FOR: the FileDescs whose id is in the Main's
    // RECOVERY list, because those are the only targets
    // `repair_dir_set_inner` builds (`file_ids`) and so the only files a
    // NoDamage or Repaired actually verified. A descriptor in the Main's
    // non-recovery half (QuickPar's verify-only members), an orphan
    // descriptor no Main lists (MultiPar writes those, M4-64), one a
    // contradicting Main lists and an unbound one a BINDING descriptor
    // for the same id out-ranks are never hashed by this repair - and
    // `SetOutcome::names` is read downstream as "verified on disk"
    // (`nzbfast-engine`'s set-less settle counts every name as covered,
    // so a damaged verify-only member settled Completed; 18 Nov 2026
    // Mythos sweep B029). A set with no Main lists nothing, which is the
    // `NoMainPacket` its repair answers anyway.
    let names: HashMap<[u8; 16], Vec<String>> = descs
        .iter()
        .map(|(id, all)| {
            let listed = recovery.get(id).map(
                |(bound, unbound)| {
                    if bound.is_empty() { unbound } else { bound }
                },
            );
            let bound: HashSet<&[u8; 16]> = all
                .iter()
                .filter(|(_, _, b)| *b)
                .map(|(f, _, _)| f)
                .collect();
            let verified = all
                .iter()
                .filter(|(fid, _, binds)| {
                    listed.is_some_and(|l| l.contains(fid)) && (*binds || !bound.contains(fid))
                })
                .map(|(_, n, _)| n.clone())
                .collect();
            (*id, verified)
        })
        .collect();
    // Which descriptors claim each destination name, directory-wide -
    // `PacketCatalog::declared_and_contested`, shared with the
    // single-set-out-of-a-shared-directory entry point so the two
    // cannot disagree about what this directory declares.
    // `None`: every set this walk found is a ROOT set, and this pass
    // would attempt any of them whose files are on disk, so there is no
    // phantom competitor to narrow away (F6's applicability whitelist is
    // the Nested entry point's, and its argument is at
    // `PacketCatalog::declared_and_contested`).
    let (declared, contested) = cat.declared_and_contested(fold, None);
    let ctx = DirContext {
        contested,
        declared,
        donors: Vec::new(),
        patch_existing: false,
        caller,
        settle_names_after_scan: false,
        names: crate::disk::NamePolicy::Sanitized,
        cli: None,
    };
    let mut out = Vec::new();
    for id in &order {
        let present = descs[id].iter().any(|(_, n, _)| {
            crate::disk::join_out_name(dir, &crate::disk::sanitize_out_name(n)).is_file()
        });
        if present {
            let status = repair_dir_set(cat, Some(*id), &ctx, false, observe.as_deref_mut());
            let cancelled = matches!(status, Err(RepairError::Cancelled));
            out.push(SetOutcome {
                set_id: *id,
                names: names[id].clone(),
                status,
            });
            // THE SET EDGE, and the same one `get::latesets` breaks on.
            // The gate is sticky, so every set after this one would come
            // straight back `Cancelled` too - a run of verdicts that
            // reads like N unreadable sets over a directory where the
            // user simply pressed Cancel. Unreachable for the entries
            // that pass no observer: an inert control can never answer
            // this error.
            if cancelled {
                break;
            }
        }
    }
    // No set matched by NAME - which on a wholly renamed obfuscated post
    // is the expected state, not proof of absence: every data file is on
    // disk under a hash, and only the adoption scan's content match can
    // tie one to a FileDesc. Skipping here failed exactly those posts.
    //
    // So when the caller asked for the renamed fallback and the name test
    // found NOTHING, attempt the sets anyway and let the verdicts speak -
    // but only if the directory holds at least one non-packet file that
    // could serve as an adoption source; packets alone can only rebuild
    // what `files_created` recreates from slices, and a caller wanting
    // that shape drives `repair_dir` directly.
    //
    // Deliberately all-or-nothing: when even ONE set matched by name, an
    // unmatched set stays skipped exactly as before. The fallback can
    // therefore only run where the name gate returned an empty Vec - a
    // job that was already failing - so a foreign junk set going
    // Unrepairable here fails nothing that used to succeed.
    if renamed_fallback && out.is_empty() {
        let packet_set: HashSet<&Path> = cat.packet_paths().collect();
        if adopt::any_adoption_source(dir, &packet_set)? {
            for id in &order {
                // A SET THAT NAMES NOTHING IS NO SET, and this loop is
                // the one place that has to say so out loud. The name
                // gate above tests `descs[id].iter().any(is_file)`, so
                // an id with no FileDesc packet at all never reaches it;
                // here every id in the walk is attempted, and one whose
                // Main packet lists file ids no FileDesc describes comes
                // straight back `Malformed("No details available for
                // recoverable file number N. ... FileDesc missing for
                // file id ...")` - an ERROR, which fails `every_set_ok` for
                // the whole directory and takes the real set's verdict
                // down with it.
                //
                // That is not hypothetical: it is P10, the `.par2`-named
                // decoy (catalog row `n2-p2-p10-par2-named-decoy`). A
                // post names one file `.par2` whose bytes carry a
                // genuine Main packet, a genuine Creator packet and no
                // FileDesc, the real set rides under tokens, and this
                // fallback is the pass that would otherwise adopt the
                // token payload back under its FileDesc name. Attempting
                // the decoy's set turned that rescue into a failed job.
                //
                // Narrow on purpose: this skips only a set with ZERO
                // declared names. A set with SOME descriptors missing -
                // a genuinely damaged index - still reaches
                // `repair_dir_set` and still reports its error, which is
                // a statement about a set this post really has.
                // `descs`, not `names`: "declared" is every FileDesc the
                // set carries, whether or not its Main lists it.
                if descs[id].is_empty() {
                    continue;
                }
                let status = repair_dir_set(cat, Some(*id), &ctx, false, observe.as_deref_mut());
                let cancelled = matches!(status, Err(RepairError::Cancelled));
                out.push(SetOutcome {
                    set_id: *id,
                    names: names[id].clone(),
                    status,
                });
                // The set edge again - see the walk above.
                if cancelled {
                    break;
                }
            }
        }
    }
    Ok(out)
}

/// The repair engine behind [`repair_dir`] / [`repair_present_sets`]:
/// `want` pins the recovery set to operate on (packets from other sets
/// are ignored, exactly as foreign-set packets always were); `None`
/// keeps the historical first-seen binding.
///
/// `fresh`: the catalog was listed inside THIS repair call and nothing
/// has consulted it before, so its lazy prefix scan happens here and
/// selected recovery slices need no re-proof - the exact trust the
/// historical scan-then-pread had. A reused catalog (`false`) is a
/// snapshot: the inner pass rechecks file identity/size/mtime first and
/// re-proves each selected recovery packet against its MD5 at pread.
///
/// `observe`, when given, is shown the verify pass before the fold and
/// may call the repair off - see [`repair_dir_set_surveyed`]. Every
/// attempt sees it through ONE [`survey::AttemptRelay`]: its control
/// and adoption exclusions hold on the retry too, and its one-shot
/// handshakes fire once per repair, so an observer that prints still
/// prints once. Until A25 (9 Nov 2026) it was taken on the first attempt
/// and the retry ran with none - no cancel, no pause, no progress, and
/// the caller's fresh backups back in the donor list.
fn repair_dir_set(
    cat: &mut PacketCatalog,
    want: Option<[u8; 16]>,
    ctx: &DirContext,
    fresh: bool,
    observe: Option<&mut (dyn SurveyObserver + '_)>,
) -> Result<RepairStatus, RepairError> {
    let mut relay = observe.map(survey::AttemptRelay::new);
    // A directory-scoped call names no set: it means the first one that
    // can be repaired, never a stray packet's (`first_set_with_main`).
    // Resolved once, here, so every attempt below repairs the same set.
    // Only the directory-scoped entries pass `None`, and they pass a
    // fresh catalog, so nothing on disk has moved under it yet.
    let want = match want {
        Some(id) => Some(id),
        None => cat.first_set_with_main()?,
    };
    // The NTT verify-failure retry is safe to run as a full re-attempt
    // here: the rerun re-verifies every target from disk, so any block
    // the failed attempt patched in place with wrong bytes fails its
    // checksum again, lands back in `missing`, and is rebuilt by the
    // fold; temp-file rebuilds were already cleaned up before the
    // VerifyFailed returned. The retry drops `fresh`: the first attempt
    // wrote to the directory, so the rerun rechecks and re-proves.
    let mut fresh = fresh;
    // The retention admission census's invocation boundary. The NTT
    // retry below is a second ATTEMPT of THIS invocation: it pays for a
    // second corpus under one final verdict, which is failure 4 of
    // `research/PAR2-RETENTION-CALLER-CENSUS-2026-09-08.md` and the
    // reason the two ids are separate.
    let inv = census::Invocation::start(ctx.caller);
    let out = run_with_ntt_fallback(SyndromePath::Auto, |path, probe| {
        loop {
            let f = std::mem::replace(&mut fresh, false);
            let att = inv.attempt();
            let observe = relay.as_mut().map(|r| r as &mut dyn SurveyObserver);
            let r = repair_dir_set_inner(cat, want, ctx, f, path, probe, observe, &att);
            // A27: a singular selection that found an independent one
            // (`probe.pinned_rows`) runs once more with it. Nothing was
            // written - the solve plan is built before the first fold
            // byte - so the re-run re-verifies the same directory.
            let reselect =
                matches!(r, Err(RepairError::SingularMatrix)) && probe.pinned_rows.is_some();
            // `probe.used` on a `VerifyFailed` is exactly what makes the
            // fallback rerun, so the attempt can say whether it is the
            // verdict without the census guessing from a later record.
            let continuing =
                reselect || (probe.used && matches!(r, Err(RepairError::VerifyFailed(_))));
            att.finish(&r, continuing);
            if !reselect {
                return r;
            }
        }
    });
    inv.finish(&out);
    out
}

/// The back-substitution plan for THIS sweep: computed on the first one
/// and handed back unchanged to every sweep after it (TODO 353).
///
/// WHY THERE IS ANYTHING TO HOIST. A solve window over the memory budget
/// is swept once per slab, and both drivers build a fresh
/// [`Reconstructor`] inside that loop - which, until 20 Sep 2026, meant
/// rebuilding the plan each time. The plan is `A[r][c] =
/// g_{missing[c]}^{e_r}`, a function of the recovery EXPONENTS and the
/// input base logs alone, and a slab is a byte range over the same
/// exponents and the same missing set; both drivers pin one recovery
/// selection for the whole repair, the disk one refusing outright if it
/// changes between slabs. So every sweep past the first solved a system
/// it had already solved. On the structured arms that is a cheap Forney
/// factorization; on the UNSTRUCTURED arm it is Gauss-Jordan on an
/// explicit `m x m`, `O(m^3)`, measured at 39.6 s of a 61.6 s repair at
/// m = 10,000 on ONE slab
/// (`research/REPAIR-ROW-ACCEPTANCE-2026-09-18.md`) - and that is the
/// arm that slabs most readily, because `reconstruct::solve_buffers`
/// prices it as the dense one whatever the gate says (TODO 348 C).
///
/// WHY THE SLOT IS FILLED HERE AND NOT ABOVE THE LOOP. Constructing a
/// `Reconstructor` is itself a reported phase - the inverse announces
/// `RepairPhase::Solve` and is cancellable per matrix column - and both
/// drivers announce their sweep and size their fold BEFORE they
/// construct, on purpose. Computing the plan above the loop would move
/// that Solve ahead of `slab(0, of)`, into no sweep's frame at all.
/// Filled on the first sweep instead, the announcement order is exactly
/// what it was, and sweeps 1..N simply stop announcing an inverse -
/// which is the "no inverse" case a per-sweep band already handles.
///
/// `w` is the SWEEP's width, not the block size: the dense arm's memory
/// bound is priced against it, and `Reconstructor::build` re-asks that
/// same bound on every sweep at that sweep's own width, so a hoisted
/// plan cannot carry a slab past a check the un-hoisted code made.
/// This sweep's [`Reconstructor`], over recovery payloads the caller
/// OWNS - the disk driver's door, and the one place the two output
/// pricings are chosen between.
///
/// Extracted 20 Sep 2026 with [`backsub_for_sweep`], which it calls: the
/// hoist added a per-sweep argument to both constructors and
/// `repair_dir_set_inner` had no room for it (`tools/size-gate.py`, 0
/// free of 1,478 before this). A seam rather than a shave - "build this
/// sweep's reconstructor" is one decision, and the two arms differ only
/// in which door frees the payloads.
fn sweep_reconstructor(
    slot: &mut Option<reconstruct::BackSubPlan>,
    w: usize,
    n_inputs: usize,
    missing: &[usize],
    exps: &[u32],
    feed_from: Vec<(u32, Vec<u8>)>,
    path: SyndromePath,
    control: &control::RepairControl,
) -> Result<Reconstructor, RepairError> {
    let backsub = backsub_for_sweep(slot, n_inputs, missing, exps, w, control)?;
    if reconstruct::in_place_output() {
        // A window priced at one buffer cannot afford the borrowed
        // door's two (`new_controlled_owned`).
        Reconstructor::new_controlled_owned(
            w,
            n_inputs,
            missing,
            feed_from,
            path,
            control,
            Some(backsub),
        )
    } else {
        let rec = Reconstructor::new_controlled_planned(
            w, n_inputs, missing, &feed_from, path, control, backsub,
        )?;
        drop(feed_from);
        Ok(rec)
    }
}

fn backsub_for_sweep<'a>(
    slot: &'a mut Option<reconstruct::BackSubPlan>,
    n_inputs: usize,
    missing: &[usize],
    exps: &[u32],
    w: usize,
    control: &control::RepairControl,
) -> Result<&'a reconstruct::BackSubPlan, RepairError> {
    if slot.is_none() {
        *slot = Some(reconstruct::BackSubPlan::for_repair(
            n_inputs, missing, exps, w, control,
        )?);
    }
    Ok(slot
        .as_ref()
        .expect("filled on this sweep or an earlier one"))
}

// One repair attempt, stage by stage. Its own file for the size gate.
mod driver;
use driver::repair_dir_set_inner;

// The patch's destinations and its last stage, landing the rebuild temps
// and whole-file donors. Its own file for the size gate (M05, M22).
mod land;
use land::{land_rebuilds, open_in_place};

// The verify half of the repair - the block-hash pass, the pass-1
// verdict and its resume snapshot, and the final whole-file proof.
// Its own file since 10 Sep 2026: this file stood at 3,999 of the size
// gate's 4,000-line ceiling and the next edit would have redded it.
mod verify;
// A glob rather than a list, and `pub use` rather than `use`, so the
// module surface is exactly what it was before the lift: this is a
// contiguous 1,082-line block out of this file, every name in it kept
// the unqualified spelling its call sites already used (here, in the
// sibling modules, and in `unit_tests.rs`), and re-exporting at each
// item's own visibility keeps the `pub` ones public and the
// `pub(super)` ones reachable from this module and its children.
pub use verify::*;

// Wave-4 rows M4-99/M4-80: the colliding-destination claim, and the
// report that says which declared name it could not honour. Its own
// file for the size gate.
mod dupclaim;

// Wave-4 row M4-53: the recovery-volume SHAPE test the sniffed-leftover
// sweeps gate their deletes on. Its own file for the size gate.
mod volshape;
pub use volshape::is_recovery_volume_shape;

// The repair math and the mapped driver - moved out bodily (TODO 106),
// same child-module shape as `unit_tests` below.
#[cfg(test)]
mod inline_tests;

// Directory-path unit tests (coverage §122.5) - a child module, the
// pool/unit_tests.rs pattern, so par2repair.rs stays inside its
// size-gate entry while `super::*` keeps the private internals
// reachable.
#[cfg(test)]
mod unit_tests;
