import Foundation
import SwiftUI
import ParfastCore

/// Checksums (plan 5.4): two sub-modes over the same table.
@MainActor
final class ChecksumsModel: ObservableObject {

    enum SubMode: String, CaseIterable, Identifiable {
        case create, verify
        var id: String { rawValue }
        var title: String { self == .create ? S.checksumsCreate : S.checksumsVerify }
    }

    @Published var subMode: SubMode = .create
    @Published var sources: [CreateModel.Row] = []
    @Published var selection: Set<String> = []
    @Published var format: ChecksumFormat = .sfv
    @Published var output: String = ""
    @Published var relative = true
    @Published var outputEdited = false

    @Published var file: String = ""
    /// The LAST checksum job either side started, for the log drawer.
    @Published var jobId: Int64?
    @Published var snapshot: JobSnapshot?
    /// The last checksum VERIFY, which is all the verify side may show.
    ///
    /// Both sides used to share `jobId`, so creating a manifest after
    /// verifying one put the CREATE's totals, rows and busy state under the
    /// verified file's name on the verify side (sweep, section B). A create
    /// has a result of its own and no business in that pill.
    @Published var verifyJobId: Int64?
    @Published var verifySnapshot: JobSnapshot?

    func applyDefaults(_ settings: CoreSettings) {
        _ = settings
    }

    func apply(queue: QueueSnapshot) {
        if let id = jobId { snapshot = queue.jobs.first { $0.id == id } }
        if let id = verifyJobId { verifySnapshot = queue.jobs.first { $0.id == id } }
    }

    func addSources(_ paths: [String]) {
        let fm = FileManager.default
        for path in paths where !sources.contains(where: { $0.path == path }) {
            var isDir: ObjCBool = false
            _ = fm.fileExists(atPath: path, isDirectory: &isDir)
            let attrs = try? fm.attributesOfItem(atPath: path)
            sources.append(CreateModel.Row(
                path: path,
                name: (path as NSString).lastPathComponent,
                size: (attrs?[.size] as? NSNumber)?.int64Value
                    ?? MockScenario.mockSize(forPath: path) ?? 0,
                modified: attrs?[.modificationDate] as? Date,
                isDirectory: isDir.boolValue,
                recursive: true))
        }
        autofillOutput()
    }

    func removeSelected() {
        sources.removeAll { selection.contains($0.path) }
        selection = []
    }

    func autofillOutput() {
        guard !outputEdited, let first = sources.first else { return }
        let folder = (first.path as NSString).deletingLastPathComponent
        let stem = (first.name as NSString).deletingPathExtension
        output = "\(folder)/\(stem).\(format.fileExtension)"
    }

    func createSpec() -> ChecksumCreateSpec {
        ChecksumCreateSpec(
            sources: sources.map { SourceItem(path: $0.path, recursive: $0.isDirectory ? $0.recursive : nil) },
            format: format,
            output: output,
            relative: relative)
    }

    // The three below are the VERIFY side's, and read `verifySnapshot` only.
    var entries: [ChecksumEntry] { verifySnapshot?.result?.checksum?.entries ?? [] }

    var result: ChecksumResult? { verifySnapshot?.result?.checksum }

    /// One table row: an entry and its POSITION, which is the row's identity.
    ///
    /// `ChecksumEntry.id` is the file name, and a manifest may list a name
    /// twice; the core keeps both lines, so the table was handed two rows
    /// with one id, which SwiftUI does not promise to draw (19 Nov 2026
    /// sweep, N-APP-23). Keyed here, by index, rather than by changing the
    /// shared `ChecksumEntry` the core's contract defines.
    struct EntryRow: Identifiable {
        let id: Int
        let entry: ChecksumEntry
    }

    var entryRows: [EntryRow] {
        entries.enumerated().map { EntryRow(id: $0.offset, entry: $0.element) }
    }

    /// "and N more" under a table the core capped (`entries_omitted`), or nil. The
    /// counts in the pill cover the whole manifest and the table only what it was
    /// sent, so without this a capped table read as the whole of it. English: the
    /// shared table has no key for it yet.
    var omittedText: String? {
        guard let n = result?.entries_omitted, n > 0 else { return nil }
        return "\(Fmt.count(entries.count)) listed, and \(Fmt.count(n)) more"
    }

    var isBusy: Bool {
        guard let s = verifySnapshot else { return false }
        return !s.state.isFinished
    }

    /// How a verify that ended WITH NO RESULT ended, for the pill; nil while
    /// there is a result or the job runs.
    ///
    /// A checksum file the core refuses (empty, not UTF-8, mixed shapes)
    /// answers Failed with an error and no result, and the pill was drawn only
    /// from a result, so the pane showed the file's name over an empty table:
    /// a manifest with no entries, to the eye (18 Nov 2026 Mythos sweep, M55).
    /// The wording is the Windows pane's for the same case.
    var endedText: String? {
        guard result == nil, let s = verifySnapshot, s.state.isFinished else { return nil }
        switch s.state {
        case .failed:
            guard let reason = s.error?.message, !reason.isEmpty else { return S.queueStateFailed }
            return S.notifyFailed(job: (file as NSString).lastPathComponent, reason: reason)
        case .interrupted: return S.queueStateInterrupted
        case .cancelled: return S.verifyPillCancelled
        default: return nil
        }
    }

    var endedFailed: Bool { result == nil && verifySnapshot?.state == .failed }
}
