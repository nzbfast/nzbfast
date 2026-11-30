import Foundation
import SwiftUI
import ParfastCore

/// Verify & Repair (plan 5.2). Holds what the user chose; the survey itself
/// is always the CORE's, read out of the latest snapshot, never cached and
/// edited here - a UI that keeps its own copy of a verdict is a UI that shows
/// a stale one.
@MainActor
final class VerifyModel: ObservableObject {

    enum Filter: String, CaseIterable, Identifiable {
        case all, problems
        var id: String { rawValue }
        var title: String { self == .all ? S.verifyFilterAll : S.verifyFilterProblems }
    }

    @Published var par2Path: String?
    @Published var jobId: Int64?
    @Published var lastRepairJobId: Int64?
    @Published var snapshot: JobSnapshot?
    @Published var extraDirs: [String] = []
    @Published var options = VerifyOptions()
    @Published var purge = false
    @Published var keepDamaged = false
    @Published var filter: Filter = .all
    @Published var excluded: Set<String> = []
    /// Set when the set was OPENED under Settings' "verify, then repair": the
    /// verify that open started is followed by a repair if, and only if, it
    /// finishes repairable. Cleared the moment that verify finishes either
    /// way, so it fires at most once per open.
    @Published var autoRepairPending = false
    @Published var selection: Set<String> = []
    @Published var sort: [KeyPathComparator<SurveyFile>] = [
        KeyPathComparator(\SurveyFile.name)
    ]
    /// Block index the pointer is over, for the hover readout.
    @Published var hoverCell: BlockMapHover?

    /// Each member's own slice of the block map, keyed by row id (chart (c) of
    /// the 12 Sep 2026 prettiness review section 4). Empty when the survey's block
    /// totals do not reconcile with the strip, which is `FileStripModel`'s refusal
    /// arm and leaves every row with the `29 / 32` figure it had before this
    /// existed.
    ///
    /// CUT HERE, FROM `survey.files`, AND NEVER FROM `rows()`. The offsets are a
    /// running sum over the members in survey order, so the Problems only filter
    /// and the table's sort must not come near them: cutting over the rows the
    /// table draws would slide every surviving strip onto another file's blocks
    /// and draw a confident picture of the wrong file. A dictionary rather than an
    /// array is what makes that mistake unavailable at the call site - the table
    /// looks a row up BY ITS ID (the slot; a name can repeat, PF-14), so no index
    /// survives the filter to be got wrong.
    @Published private(set) var strips: [String: FileStripModel] = [:]

    /// The survey the strips were cut from, so a settled table at ten snapshots a
    /// second does not re-expand a ten-thousand-block strip on every one of them.
    private var stripSource: Survey?

    func applyDefaults(_ settings: CoreSettings) {
        purge = settings.general.purge_after_repair
        keepDamaged = settings.general.keep_damaged_copies
        options.fast_solver = settings.performance.fast_solver
        options.threads = settings.performance.threads
    }

    /// Follow a CHANGED default, and only a changed one. `applyDefaults` ran
    /// once at launch and never again, so a user who turned the purge or
    /// keep-damaged default off in Settings still got a repair that purged or
    /// did not keep copies for the rest of the run (sweep, section B). A
    /// default that did not move leaves the pane's own toggle alone, so a
    /// choice made in this pane's Options menu survives an unrelated setting.
    func applyChangedDefaults(from old: CoreSettings, to new: CoreSettings) {
        if old.general.purge_after_repair != new.general.purge_after_repair {
            purge = new.general.purge_after_repair
        }
        if old.general.keep_damaged_copies != new.general.keep_damaged_copies {
            keepDamaged = new.general.keep_damaged_copies
        }
        if old.performance.fast_solver != new.performance.fast_solver {
            options.fast_solver = new.performance.fast_solver
        }
        if old.performance.threads != new.performance.threads {
            options.threads = new.performance.threads
        }
    }

    func setTarget(_ path: String) {
        // "Scan another folder" picks belong to the set they were added for.
        // Kept across a switch, set A's folders were scanned for set B and
        // every set after it (19 Nov 2026 sweep, F38). Reopening the SAME set
        // keeps them.
        if path != par2Path { extraDirs = [] }
        par2Path = path
        excluded = []
        autoRepairPending = false
        selection = []
        snapshot = nil
        jobId = nil
        lastRepairJobId = nil
        // The strips belong to the set being dropped, and the next snapshot of
        // the NEW set may not arrive for a moment. Left standing they would be
        // another set's damage under this set's file names, which is exactly the
        // lie `FileStripModel`'s reconciliation guard exists to prevent - and one
        // the guard cannot catch, because both surveys reconcile with themselves.
        strips = [:]
        stripSource = nil
    }

    func apply(queue: QueueSnapshot) {
        guard let id = jobId else { return }
        snapshot = queue.jobs.first { $0.id == id }
        rebuildStrips()
    }

    /// Recuts the row strips, and only when the survey actually moved.
    private func rebuildStrips() {
        let survey = snapshot?.survey
        guard survey != stripSource else { return }
        stripSource = survey
        guard let survey else {
            strips = [:]
            return
        }
        strips = FileStripModel.build(setStates: survey.expandedStates(),
                                      files: survey.files)
    }

    var survey: Survey? { snapshot?.survey }

    /// The job ENDED without a verdict: failed, cancelled or interrupted with
    /// no survey, or with only the pending one the core publishes while it
    /// reads the set (verdict `verifying`). Keyed on the job's STATE: a failed
    /// load can leave that pending survey on the snapshot, and reading the
    /// survey alone drew a map of a set that was never verified.
    var endedWithoutVerdict: Bool {
        guard let s = snapshot, s.state.isFinished else { return false }
        guard let survey = s.survey else { return true }
        return survey.verdict == .verifying && s.state != .done
    }

    var isBusy: Bool {
        guard let s = snapshot else { return false }
        return s.state == .running || s.state == .queued || s.state == .paused
    }

    /// The repair that just finished, for the summary card. Nil while a verify
    /// is the current job, so the card cannot outlive its subject.
    func finishedRepair(in queue: QueueSnapshot) -> JobSnapshot? {
        guard let id = lastRepairJobId,
              let job = queue.jobs.first(where: { $0.id == id }),
              job.state == .done else { return nil }
        return job
    }

    var canRepair: Bool {
        guard let survey, !isBusy else { return false }
        return survey.verdict == .repairable
    }

    /// Rows after the filter and the sort, which is what the table draws.
    func rows() -> [SurveyFile] {
        guard let survey else { return [] }
        var files = survey.files
        if filter == .problems {
            files = files.filter {
                switch $0.status {
                case .complete, .pending, .hashing: return false
                case .damaged, .missing, .misnamed, .extra: return true
                }
            }
        }
        return files.sorted(using: sort)
    }

    func statusText(_ file: SurveyFile) -> String {
        switch file.status {
        case .complete: return S.verifyFileComplete
        case .damaged:
            let bad = max(0, file.blocks_total - file.blocks_ok)
            return bad > 0 ? S.verifyFileDamagedN(bad: Fmt.count(bad)) : S.verifyFileDamaged
        case .missing: return S.verifyFileMissing
        case .misnamed: return S.verifyFileMisnamed
        case .extra: return S.verifyFileExtra
        case .hashing: return S.verifyFileHashing
        case .pending: return S.verifyFilePending
        }
    }

    // MARK: - The table's selection, resolved

    /// The rows a table selection names. The selection holds row IDS - a
    /// slot-backed row's id is `#<slot>`, because two members may share a name
    /// (PF-14) - and the context menu treated those ids as file names: Reveal
    /// built `<folder>/#0` and Rename looked for a member literally called `#0`
    /// (18 Nov 2026 sweep, 19). Slotless mock rows fall back to their name,
    /// which is what hid it. Every consumer resolves through here instead.
    static func files(selected ids: Set<String>, in survey: Survey?) -> [SurveyFile] {
        guard let survey else { return [] }
        return survey.files.filter { ids.contains($0.id) }
    }

    /// Where Reveal should point for one row: the file actually on disk, which
    /// for a misnamed member is the name it was found under.
    static func revealPath(for file: SurveyFile, in survey: Survey) -> String {
        let onDisk = file.found_as ?? file.name
        if onDisk.hasPrefix("/") { return onDisk }
        return (survey.folder as NSString).appendingPathComponent(onDisk)
    }

    /// The path Reveal opens for this selection, or nil when it names no row.
    func revealPath(selected ids: Set<String>) -> String? {
        guard let survey,
              let file = Self.files(selected: ids, in: survey)
                .min(by: { ($0.slot ?? Int.max, $0.name) < ($1.slot ?? Int.max, $1.name) })
        else { return nil }
        return Self.revealPath(for: file, in: survey)
    }

    /// Whether Rename applies: some selected ROW is misnamed.
    func canRename(selected ids: Set<String>) -> Bool {
        Self.files(selected: ids, in: survey).contains { $0.status == .misnamed }
    }

    func toggleExcluded(_ names: some Collection<String>) {
        for name in names {
            if excluded.contains(name) { excluded.remove(name) } else { excluded.insert(name) }
        }
    }
}

/// What the block map reports under the pointer (5.2: "blocks 2,048-2,303:
/// 4 damaged").
struct BlockMapHover: Equatable {
    var first: Int
    var last: Int
    var counts: [BlockState: Int]

    var isSingle: Bool { first == last }
}
