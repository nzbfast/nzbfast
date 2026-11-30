//! The survey a block map is drawn from.
//!
//! `parfast::verify::Survey` is the CLI's answer - per member, a
//! `Found` / `Damaged{have,total}` / `Missing` and three totals - and
//! it is the authority on the VERDICT, because `owed()` and
//! `repairable()` are the rules par2cmdline was measured against. What
//! it has no room for is the two things a picture needs: WHERE the
//! damage is, and whether a member that is not at its own name is
//! nonetheless sitting in the directory under a different one.
//!
//! # The two mechanisms are kept apart, on purpose
//!
//! A file can be recovered without any parity in two completely
//! different ways, and `parfast`'s own comment warns that conflating
//! them left defect G4 open:
//!
//! * a WHOLE-FILE rename - some other file's bytes are exactly this
//!   member, so `-O` renames it and no block is rebuilt. That is
//!   [`FileStatus::Misnamed`], it carries `found_as`, and it is decided
//!   by the same `verify_file_md5_path` call `repair::rename_only`
//!   uses.
//! * BLOCK ADOPTION - individual blocks of this member turn up
//!   elsewhere (or at a shifted offset inside the member itself), and
//!   the fold takes them instead of rebuilding them. Those blocks are
//!   already `present` in the bitmap `parfast::verify::survey_bits`
//!   returns, because the engine's rolling scan put them there, and
//!   they are NEVER drawn as `misnamed`.
//!
//! One picture, two mechanisms, no arithmetic that adds them together.

use std::path::Path;

use serde::{Deserialize, Serialize};

/// One member's state, in the vocabulary the block map and the file
/// table share.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileStatus {
    /// Whole-file MD5 matched at the declared length.
    Complete,
    /// Present, and some blocks did not.
    Damaged,
    /// Not on disk at all, and nothing in the directory is it.
    Missing,
    /// Not at its own name, but another file in the directory IS it,
    /// byte for byte. `found_as` names that file.
    Misnamed,
    /// A file in the directory that this set does not describe. Never
    /// produced by [`SurveyModel::from_parfast`]; the host adds these
    /// when it wants the extras listed beside the members.
    Extra,
    /// Being read right now.
    Hashing,
    /// Not looked at yet.
    Pending,
}

/// One row of the file table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileRow {
    /// The FileDesc name, exactly as the packet spells it.
    pub name: String,
    /// The length the set declares, in bytes.
    pub size: u64,
    pub status: FileStatus,
    pub blocks_ok: usize,
    pub blocks_total: usize,
    /// Absolute path of the file that turned out to BE this member,
    /// for [`FileStatus::Misnamed`] and nothing else.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub found_as: Option<String>,
    /// How far this member's own hashing has got, 0.0 to 1.0.
    pub progress: f64,
    /// The member's position in the set, 0-based: the row's identity.
    /// Two members of one set may carry the same FileDesc name (distinct
    /// file ids), so `name` is not a key and a host must not use it as
    /// one (Gemini 4 sweep PF-14). Defaults to 0 for a row saved before
    /// the field existed.
    #[serde(default)]
    pub slot: usize,
}

/// The whole-set verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// The pass is still running.
    Verifying,
    /// Every member is whole.
    Complete,
    /// Damaged, and the recovery data on hand covers what is owed.
    Repairable,
    /// Damaged, and it does not.
    Unrepairable,
    /// A repair ran and the set is whole now.
    Repaired,
    /// A repair ran and it is not.
    Failed,
}

impl Verdict {
    /// The verdict a verify's exit code IS: 0 complete, 1 repairable,
    /// anything else unrepairable. The model's own arithmetic reads the
    /// recovery members alone, and the exit code also answers for a
    /// non-recovery member (`parfast::verify::refuse_nonrecovery`) and for
    /// a whole member on disk under another name, which the CLI credits
    /// without parity - so where the two differ, the code is the truth and
    /// a snapshot must never carry a verdict that argues with it
    /// (19 Nov 2026 parfast sweep F29, F30).
    pub fn of_exit(code: u8) -> Verdict {
        match code {
            0 => Verdict::Complete,
            1 => Verdict::Repairable,
            _ => Verdict::Unrepairable,
        }
    }
}

/// A block state code, as `block_runs` encodes it. The numbers are
/// section 4.5's and are wire format: never renumber them.
pub mod block_state {
    pub const PENDING: u8 = 0;
    pub const PRESENT: u8 = 1;
    pub const DAMAGED: u8 = 2;
    pub const MISSING: u8 = 3;
    /// Supplied by a whole file found under another name.
    pub const MISNAMED: u8 = 4;
    pub const HASHING: u8 = 5;
}

/// What a block map draws, and nothing else.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SurveyModel {
    pub set_name: String,
    pub folder: String,
    pub block_size: u64,
    pub source_blocks: usize,
    pub recovery_available: usize,
    /// Blocks nothing on disk can supply - `Survey::owed()`.
    pub recovery_needed: usize,
    pub verdict: Verdict,
    pub files: Vec<FileRow>,
    /// Run-length encoded over the source blocks in SET order:
    /// `[state, length]` pairs, states per [`block_state`]. Adjacent
    /// runs of one state are merged, including across a file boundary -
    /// the map is one strip, not one strip per file.
    pub block_runs: Vec<[u64; 2]>,
}

impl SurveyModel {
    /// An empty model for a set that has not been read yet, so a host
    /// has something to draw the moment a job starts running.
    pub fn pending(set_name: String, folder: String) -> SurveyModel {
        SurveyModel {
            set_name,
            folder,
            block_size: 0,
            source_blocks: 0,
            recovery_available: 0,
            recovery_needed: 0,
            verdict: Verdict::Verifying,
            files: Vec::new(),
            block_runs: Vec::new(),
        }
    }

    /// Build the model from one `parfast` verify pass.
    ///
    /// `bits` is `parfast::verify::survey_bits`'s second answer: one
    /// row per member in SET order, each row one bool per block, empty
    /// for a member that is not on disk. `candidates` is
    /// `parfast::verify::extra_candidates` - the directory's unclaimed
    /// files, which is where a misnamed member is found.
    ///
    /// The verdict is `Survey::repairable()`, never a second reading of
    /// it: that predicate is what the conformance table pins, and a
    /// picture that disagreed with the exit code would be worse than no
    /// picture.
    pub fn from_parfast(
        loaded: &parfast::verify::Loaded,
        survey: &parfast::verify::Survey,
        bits: &[Vec<bool>],
        candidates: &[std::path::PathBuf],
    ) -> SurveyModel {
        use parfast::verify::Target;

        let bs = loaded.set.block_size;
        let folder = loaded.dir.to_string_lossy().into_owned();
        let set_name = loaded
            .par_files
            .first()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();

        // A candidate is consumed by the FIRST member it matches, the
        // same rule `repair::rename_only` applies when it does the
        // renaming - otherwise one spare copy would be reported as the
        // rescue of three different missing members.
        let mut unclaimed: Vec<&std::path::Path> = candidates.iter().map(|p| p.as_path()).collect();

        let mut files = Vec::with_capacity(survey.targets.len());
        let mut runs: Vec<[u64; 2]> = Vec::new();
        for (idx, (name, target)) in survey.targets.iter().enumerate() {
            // BY SLOT: `targets` is in the set's own order, one per
            // member, and two members may share a name - a lookup by
            // name gave the second one the first one's length (PF-14).
            // The name check keeps a reordered list from pairing wrong.
            let file = loaded
                .set
                .files
                .get(idx)
                .filter(|f| &f.name == name)
                .or_else(|| loaded.set.files.iter().find(|f| &f.name == name));
            let size = file.map(|f| f.length).unwrap_or(0);
            // `try_from`: a wire-supplied length on a 32-bit host
            // (PF-12). Saturating is "more than this host can count".
            let blocks_total = if bs == 0 {
                0
            } else {
                usize::try_from(size.div_ceil(bs)).unwrap_or(usize::MAX)
            };
            let row_bits = bits.get(idx).map(Vec::as_slice).unwrap_or(&[]);
            let (status, found_as, blocks_ok) = match target {
                Target::Found => (FileStatus::Complete, None, blocks_total),
                Target::Damaged { have, .. } => (FileStatus::Damaged, None, *have),
                // `blocks_ok` is blocks AT THIS MEMBER'S OWN NAME, so a
                // misnamed member has none - its bytes are under the
                // name in `found_as`. Reporting `blocks_total` here
                // would contradict `recovery_needed`, which counts
                // those same blocks as owed, inside one object.
                Target::Missing => match file.and_then(|f| claim_misnamed(&mut unclaimed, f)) {
                    Some(path) => (FileStatus::Misnamed, Some(path), 0),
                    None => (FileStatus::Missing, None, 0),
                },
            };
            push_blocks(&mut runs, status, row_bits, blocks_total);
            files.push(FileRow {
                name: name.clone(),
                size,
                status,
                blocks_ok,
                blocks_total,
                found_as,
                progress: 1.0,
                slot: idx,
            });
        }

        // THE VERDICT IS THE CLI'S THREE PREDICATES, CALLED AND NOT
        // RESTATED - the same `damaged()` and `repairable()`, in the
        // same order, that `parfast::verify::print_verdict` turns into
        // an exit code. So `complete` is exactly exit 0, `repairable`
        // exactly exit 1 and `unrepairable` exactly exit 2, and a
        // snapshot cannot carry a verdict that argues with the
        // `exit_code` beside it.
        //
        // IT DID ARGUE, and this is the whole reason the rule is now
        // spelled this way. Until 12 Sep 2026 this read `owed == 0` for
        // complete and subtracted a misnamed member's blocks from what
        // was owed first, on the argument that the bytes are on hand
        // and the engine's adoption pass takes them without parity. The
        // argument is true and the conclusion was wrong: a member that
        // is not at its own name still needs an ACTION - a repair, or
        // `-O`'s rename - and the reference says so, "1 file(s) are
        // missing" and exit 1. The mac lane found it on the corpus's
        // `misnamed` scenario, where the window showed "Complete - no
        // repair needed" in green, with Repair disabled, over a set the
        // CLI repairs. A confident green over a broken set is the worst
        // answer this model can give.
        let owed = survey.owed();
        // A MEMBER THE MAIN PACKET DECLARES WITH NO FILEDESC is never
        // complete and never repairable, whatever the described members
        // came to. Nothing names it, so nothing checked it, and the
        // repair refuses the set outright ("No details available for
        // recoverable file number N"); `parfast v` exits 6 on it since the
        // 9 Nov 2026 sweep's A1. The survey only ever sees the described
        // members, so it read such a set - a one-member set with nothing
        // described at all included - as Complete, in green, beside exit 6.
        let verdict = if !loaded.set.undescribed.is_empty() {
            Verdict::Unrepairable
        } else if !survey.damaged() {
            Verdict::Complete
        } else if survey.repairable() {
            Verdict::Repairable
        } else {
            Verdict::Unrepairable
        };

        SurveyModel {
            set_name,
            folder,
            block_size: bs,
            source_blocks: survey.total_blocks,
            recovery_available: survey.recovery_blocks,
            recovery_needed: owed,
            verdict,
            files,
            block_runs: runs,
        }
        .wire_bounded()
    }

    /// Every number in the model held to what both hosts decode, and the
    /// strip dropped when it is too long to draw (Gemini 4 sweep PF-12).
    ///
    /// A FileDesc length is wire data and, with no IFSC packet, nothing
    /// bounds it: `u64::MAX` at a 4-byte block is ~4.6e18 blocks. The
    /// Windows contract reads every count as a 32-bit `int` and a size
    /// as a 64-bit `long`, so one such number failed the WHOLE snapshot's
    /// decode, and a strip that did decode was materialized one entry per
    /// block (`BlockMapModel` -> `MockSurvey.Decode`), and summed in a
    /// checked Swift `Int`. PAR2 itself caps a set at 32,768 source
    /// blocks, so [`STRIP_CAP`] is far past any real set; past it the
    /// map draws nothing, which every host already handles, rather than
    /// a picture of a set no reader can hold.
    pub fn wire_bounded(mut self) -> SurveyModel {
        self.bound_for_wire();
        self
    }

    /// [`SurveyModel::wire_bounded`] in place.
    pub fn bound_for_wire(&mut self) {
        let count = |n: usize| n.min(i32::MAX as usize);
        self.source_blocks = count(self.source_blocks);
        self.recovery_available = count(self.recovery_available);
        self.recovery_needed = count(self.recovery_needed);
        self.block_size = self.block_size.min(i64::MAX as u64);
        for f in &mut self.files {
            f.size = f.size.min(i64::MAX as u64);
            f.blocks_ok = count(f.blocks_ok);
            f.blocks_total = count(f.blocks_total);
        }
        let drawn = self
            .block_runs
            .iter()
            .fold(0u64, |acc, r| acc.saturating_add(r[1]));
        if drawn > STRIP_CAP {
            self.block_runs.clear();
        }
    }
}

/// The longest block strip a model carries; see
/// [`SurveyModel::wire_bounded`]. 32x PAR2's own 32,768-block limit.
pub const STRIP_CAP: u64 = 1 << 20;

/// The first unclaimed file in the directory whose bytes ARE this
/// member, removed from the pool. The predicate is
/// `nzbkit::par2::verify_file_md5_path`, which is the one
/// `repair::rename_only` renames on - so what the map promises and what
/// `-O` would do cannot disagree.
///
/// # The 16 KiB hash goes first
///
/// Every candidate of the right LENGTH used to be MD5'd whole against
/// every missing member, so a RAR volume set (dozens of members of one
/// size) with its volumes gone, beside a folder of other same-sized
/// files, read each candidate in full once per missing member - after
/// the verify's last cancel point, so a Cancel could not stop it. The
/// FileDesc carries the
/// MD5 of each member's first 16 KiB too, so a candidate whose prefix
/// does not match is set aside on one small read, and the whole-file
/// check runs only where the prefix already agrees. The answer is the
/// same: a file whose prefix differs cannot have the same whole MD5.
fn claim_misnamed(pool: &mut Vec<&Path>, file: &nzbkit::par2::Par2File) -> Option<String> {
    let pos = pool.iter().position(|c| {
        prefix_matches(c, file) && nzbkit::par2::verify_file_md5_path(c, file).unwrap_or(false)
    })?;
    let path = pool.remove(pos);
    Some(path.to_string_lossy().into_owned())
}

/// Could `path` be `file`, judged on its length and its first 16 KiB
/// alone? See [`claim_misnamed`]. An unreadable candidate is not a
/// match, as `verify_file_md5_path` answers for one.
fn prefix_matches(path: &Path, file: &nzbkit::par2::Par2File) -> bool {
    use md5::Digest as _;
    use std::io::Read as _;
    let Ok(f) = std::fs::File::open(path) else {
        return false;
    };
    if f.metadata().ok().map(|m| m.len()) != Some(file.length) {
        return false;
    }
    let want = file.length.min(16 * 1024) as usize;
    let mut head = vec![0u8; want];
    if f.take(want as u64).read_exact(&mut head).is_err() {
        return false;
    }
    let mut h = nzbkit::md5fast::Md5::default();
    h.update(&head);
    h.finalize().as_slice() == file.md5_16k
}

/// Append one member's blocks to the run-length strip, merging with
/// whatever ran into it.
///
/// In time proportional to the RUNS, never to `total`: `total` comes
/// from a wire-supplied length and can be ~4.6e18, and a per-block loop
/// over it wedged a session worker for good with no cancel point
/// (Gemini 4 sweep PF-12). Only a damaged member's bitmap is walked,
/// and that is a vector already in memory.
pub(crate) fn push_blocks(
    runs: &mut Vec<[u64; 2]>,
    status: FileStatus,
    bits: &[bool],
    total: usize,
) {
    let uniform = match status {
        FileStatus::Complete => block_state::PRESENT,
        FileStatus::Misnamed => block_state::MISNAMED,
        FileStatus::Missing => block_state::MISSING,
        FileStatus::Hashing => block_state::HASHING,
        FileStatus::Pending | FileStatus::Extra => block_state::PENDING,
        // The bitmap is the whole point on a damaged member: it is
        // where the rolling scan's finds are, so a block the engine
        // located at a shifted offset draws PRESENT and not
        // DAMAGED. Past the bitmap's end, a block is damaged.
        FileStatus::Damaged => {
            let seen = bits.len().min(total);
            for &ok in &bits[..seen] {
                let state = if ok {
                    block_state::PRESENT
                } else {
                    block_state::DAMAGED
                };
                push_runs(runs, state, 1);
            }
            push_runs(runs, block_state::DAMAGED, (total - seen) as u64);
            return;
        }
    };
    push_runs(runs, uniform, total as u64);
}

/// A damaged member known by COUNT alone: `ok` present blocks drawn
/// first, then the rest damaged. [`push_blocks`] without a bitmap to
/// build, for the same reason it no longer loops.
pub(crate) fn push_counted(runs: &mut Vec<[u64; 2]>, status: FileStatus, ok: usize, total: usize) {
    if status != FileStatus::Damaged {
        push_blocks(runs, status, &[], total);
        return;
    }
    let ok = ok.min(total);
    push_runs(runs, block_state::PRESENT, ok as u64);
    push_runs(runs, block_state::DAMAGED, (total - ok) as u64);
}

/// `n` blocks of one state onto the strip.
fn push_runs(runs: &mut Vec<[u64; 2]>, state: u8, n: u64) {
    if n == 0 {
        return;
    }
    match runs.last_mut() {
        Some(last) if last[0] == u64::from(state) => last[1] = last[1].saturating_add(n),
        _ => runs.push([u64::from(state), n]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strip(pairs: &[(u8, u64)]) -> Vec<[u64; 2]> {
        pairs.iter().map(|&(s, n)| [u64::from(s), n]).collect()
    }

    /// Runs merge ACROSS a file boundary: the map is one strip, and two
    /// adjacent complete files are one run and not two.
    #[test]
    fn adjacent_runs_merge_across_a_file_boundary() {
        let mut runs = Vec::new();
        push_blocks(&mut runs, FileStatus::Complete, &[], 3);
        push_blocks(&mut runs, FileStatus::Complete, &[], 2);
        assert_eq!(runs, strip(&[(block_state::PRESENT, 5)]));
    }

    /// A damaged member draws from the BITMAP, so a block the rolling
    /// scan found at a shifted offset is present, not damaged.
    #[test]
    fn a_damaged_members_strip_comes_from_the_bitmap() {
        let mut runs = Vec::new();
        push_blocks(
            &mut runs,
            FileStatus::Damaged,
            &[true, true, false, true],
            4,
        );
        assert_eq!(
            runs,
            strip(&[
                (block_state::PRESENT, 2),
                (block_state::DAMAGED, 1),
                (block_state::PRESENT, 1),
            ])
        );
    }

    /// A bitmap SHORTER than the member's block count (no IFSC packets
    /// for the tail, or a row this pass never filled) reads as damaged
    /// rather than panicking or as present.
    #[test]
    fn a_short_bitmap_reads_as_damaged_and_never_panics() {
        let mut runs = Vec::new();
        push_blocks(&mut runs, FileStatus::Damaged, &[true], 3);
        assert_eq!(
            runs,
            strip(&[(block_state::PRESENT, 1), (block_state::DAMAGED, 2)])
        );
    }

    /// The four whole-member statuses each draw one state for the whole
    /// member, and a misnamed one is NEVER drawn as present - a reader
    /// has to be able to see that those blocks arrived by a rename.
    #[test]
    fn a_misnamed_member_draws_its_own_state() {
        let mut runs = Vec::new();
        push_blocks(&mut runs, FileStatus::Misnamed, &[], 2);
        push_blocks(&mut runs, FileStatus::Missing, &[], 1);
        assert_eq!(
            runs,
            strip(&[(block_state::MISNAMED, 2), (block_state::MISSING, 1)])
        );
    }

    /// Gemini 4 sweep PF-12: a member's block count is wire data, and the
    /// strip is built in time proportional to its RUNS. The old per-block
    /// loop over this count did not finish in any time a test can wait.
    #[test]
    fn a_huge_declared_member_is_one_run_not_a_loop() {
        let total = usize::MAX / 4;
        let mut runs = Vec::new();
        push_blocks(&mut runs, FileStatus::Missing, &[], total);
        push_blocks(&mut runs, FileStatus::Damaged, &[true], total);
        push_counted(&mut runs, FileStatus::Damaged, 2, total);
        assert_eq!(
            runs,
            vec![
                [u64::from(block_state::MISSING), total as u64],
                [u64::from(block_state::PRESENT), 1],
                [u64::from(block_state::DAMAGED), total as u64 - 1],
                [u64::from(block_state::PRESENT), 2],
                [u64::from(block_state::DAMAGED), total as u64 - 2],
            ]
        );
        // ...and a model carrying it is bounded for the hosts: counts to
        // a 32-bit int, sizes to a signed 64-bit, the strip dropped.
        let mut m = SurveyModel::pending("x.par2".into(), "/abs".into());
        m.source_blocks = total;
        m.block_runs = runs;
        m.files.push(FileRow {
            name: "x.bin".into(),
            size: u64::MAX,
            status: FileStatus::Missing,
            blocks_ok: 0,
            blocks_total: total,
            found_as: None,
            progress: 1.0,
            slot: 0,
        });
        let m = m.wire_bounded();
        assert_eq!(m.source_blocks, i32::MAX as usize);
        assert_eq!(m.files[0].size, i64::MAX as u64);
        assert_eq!(m.files[0].blocks_total, i32::MAX as usize);
        assert!(m.block_runs.is_empty());
        // A real set's strip is left alone.
        let mut small = SurveyModel::pending("y.par2".into(), "/abs".into());
        push_blocks(&mut small.block_runs, FileStatus::Complete, &[], 32_768);
        assert_eq!(small.clone().wire_bounded(), small);
    }

    #[test]
    fn an_empty_member_contributes_no_run() {
        let mut runs = Vec::new();
        push_blocks(&mut runs, FileStatus::Complete, &[], 0);
        assert!(runs.is_empty());
    }

    #[test]
    fn a_pending_model_is_drawable_before_anything_is_read() {
        let m = SurveyModel::pending("x.par2".into(), "/abs".into());
        assert_eq!(m.verdict, Verdict::Verifying);
        assert!(m.block_runs.is_empty());
        let json = serde_json::to_string(&m).expect("serialises");
        assert!(json.contains(r#""verdict":"verifying""#), "{json}");
    }

    /// The wire codes are format, not an implementation detail: a
    /// renumber would silently recolour every block map in both apps.
    #[test]
    fn the_block_state_codes_are_the_contracts_numbers() {
        assert_eq!(block_state::PENDING, 0);
        assert_eq!(block_state::PRESENT, 1);
        assert_eq!(block_state::DAMAGED, 2);
        assert_eq!(block_state::MISSING, 3);
        assert_eq!(block_state::MISNAMED, 4);
        assert_eq!(block_state::HASHING, 5);
    }
}
