// 19 Nov 2026 Neon sweep N-API-02: the macOS twin of the Windows tray's
// B139. Run with `cd macapp && swift test`.
import XCTest
@testable import NzbFast

final class SpawnProofTests: XCTestCase {
    /// A spawned child no longer vouches for the listener: only proof
    /// lets a URL carry the API key.
    func testKeyRidesOnProofAlone() {
        XCTAssertTrue(Daemon.keyBearing(proven: true))
        XCTAssertFalse(Daemon.keyBearing(proven: false))
    }

    /// A dead child is a failed spawn whatever answers the port.
    func testDeadChildIsAFailedSpawn() {
        for v: Daemon.ProbeVerdict? in [nil, .proven, .adopted, .stranger, .silent] {
            XCTAssertEqual(Daemon.spawnPoll(exited: true, verdict: v), .died)
        }
    }

    /// Only a proven answer is "up"; an unproven nzbfast-shaped one is
    /// remembered, never accepted on the spot.
    func testOnlyAProvenAnswerAttaches() {
        XCTAssertEqual(Daemon.spawnPoll(exited: false, verdict: .proven), .attach)
        XCTAssertEqual(Daemon.spawnPoll(exited: false, verdict: .adopted), .unproven)
        XCTAssertEqual(Daemon.spawnPoll(exited: false, verdict: .stranger), .waiting)
        XCTAssertEqual(Daemon.spawnPoll(exited: false, verdict: .silent), .waiting)
    }
}
