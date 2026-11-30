import XCTest
@testable import ParfastApp
@testable import ParfastCore

/// The mac finding of the 18 Nov 2026 parfast sweep
/// (finding 19).
@MainActor
final class Sweep18NovTests: XCTestCase {

    /// A real survey's rows are SLOT-backed, so the table's selection holds
    /// `#<slot>` and not a name. Two members share a display name here, which
    /// is the reason the id is the slot at all (PF-14).
    private func survey() -> Survey {
        let files = [
            SurveyFile(name: "a.bin", size: 10, status: .complete, blocks_ok: 1,
                       blocks_total: 1, slot: 0),
            SurveyFile(name: "dup.bin", size: 10, status: .complete, blocks_ok: 1,
                       blocks_total: 1, slot: 1),
            SurveyFile(name: "dup.bin", size: 10, status: .misnamed, blocks_ok: 0,
                       blocks_total: 1, found_as: "/sets/one/renamed.bin", slot: 2),
            SurveyFile(name: "sub/c.bin", size: 10, status: .damaged, blocks_ok: 0,
                       blocks_total: 1, slot: 3),
        ]
        return Survey(set_name: "set.par2", folder: "/sets/one", block_size: 10,
                      source_blocks: 4, recovery_available: 0, recovery_needed: 1,
                      verdict: .repairable, files: files, block_runs: [])
    }

    /// The selection id resolves to ITS row, never to a file called `#2`, and
    /// never to the other row that shares its display name.
    func testASelectionIdResolvesToItsOwnRow() {
        let s = survey()
        XCTAssertEqual(s.files.map(\.id), ["#0", "#1", "#2", "#3"])

        let misnamed = VerifyModel.files(selected: ["#2"], in: s)
        XCTAssertEqual(misnamed.map(\.slot), [2])
        XCTAssertEqual(misnamed.first?.status, .misnamed)

        let healthy = VerifyModel.files(selected: ["#1"], in: s)
        XCTAssertEqual(healthy.map(\.slot), [1], "the duplicate name picked the wrong row")

        // A NAME is not an id for a slot-backed row.
        XCTAssertTrue(VerifyModel.files(selected: ["dup.bin"], in: s).isEmpty)
    }

    /// Reveal points at the file on disk: the row's own name in the set folder,
    /// or - for a misnamed member - the file it was found as. It used to build
    /// `<folder>/#0`.
    func testRevealBuildsTheRowsPathAndNotTheSelectionId() {
        let s = survey()
        XCTAssertEqual(VerifyModel.revealPath(for: s.files[0], in: s), "/sets/one/a.bin")
        XCTAssertEqual(VerifyModel.revealPath(for: s.files[3], in: s), "/sets/one/sub/c.bin")
        XCTAssertEqual(VerifyModel.revealPath(for: s.files[2], in: s), "/sets/one/renamed.bin")
        for id in ["#0", "#1", "#2", "#3"] {
            let file = VerifyModel.files(selected: [id], in: s)[0]
            XCTAssertFalse(VerifyModel.revealPath(for: file, in: s).contains("#"), id)
        }
    }

    /// Rename is enabled for a selection holding a misnamed ROW, decided by the
    /// row and not by a name lookup - which found no member called `#2` and left
    /// Rename disabled on exactly the row it exists for. The healthy duplicate
    /// of that row's name must not enable it either.
    func testRenameIsEnabledByTheMisnamedRowAlone() {
        let s = survey()
        let misnamed = VerifyModel.files(selected: ["#2"], in: s)
        XCTAssertTrue(misnamed.contains { $0.status == .misnamed })
        let healthyDuplicate = VerifyModel.files(selected: ["#1"], in: s)
        XCTAssertFalse(healthyDuplicate.contains { $0.status == .misnamed })
        let both = VerifyModel.files(selected: ["#0", "#2"], in: s)
        XCTAssertTrue(both.contains { $0.status == .misnamed })
    }
}
