import XCTest
@testable import ParfastApp
@testable import ParfastCore

/// The mac findings of the 18 Nov 2026 Mythos parfast sweep, lane H
/// (research/sweep-2026-11-18-mythos-parfast/verify-H-desktop-native.md):
/// M17 (the shell half), M55, M57, M58, M61 and M62.
@MainActor
final class MythosSweep18NovTests: XCTestCase {

    private func waitFor(_ what: String, timeout: TimeInterval = 8,
                         _ condition: () -> Bool) {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if condition() { return }
            RunLoop.current.run(until: Date().addingTimeInterval(0.01))
        }
        XCTFail("timed out waiting for \(what)")
    }

    private func job(_ id: Int, _ state: String, extra: String = "") -> String {
        """
        {"id":\(id),"kind":"verify","state":"\(state)","phase_text":"","progress":1,
         "elapsed_ms":50,"low_priority":false,"added_at":"2026-11-18T10:00:00Z",
         "log_tail":[]\(extra)}
        """
    }

    private func queue(_ jobs: [String]) -> String {
        """
        {"paused":false,"concurrency":2,"post_action":"shutdown","post_action_due":false,
         "jobs":[\(jobs.joined(separator: ","))]}
        """
    }

    // MARK: - M17: one job past Int64, or unreadable, no longer freezes the queue

    func testAU64PastInt64SaturatesAndEveryJobArrives() throws {
        let json = queue([job(7, "done", extra: #","rate_bytes_per_s":18446744073709551615"#),
                          job(8, "running", extra: #","rate_bytes_per_s":1048576"#)])
        let q = try CoreJSON.decode(QueueSnapshot.self, from: json)
        XCTAssertEqual(q.jobs.map(\.id), [7, 8])
        guard q.jobs.count == 2 else { return }
        XCTAssertEqual(q.jobs[0].rate_bytes_per_s, Int64.max)
        XCTAssertEqual(q.jobs[1].rate_bytes_per_s, 1_048_576)
        XCTAssertEqual(q.post_action, .shutdown)
        XCTAssertTrue(q.unreadableJobs.isEmpty)
    }

    func testAJobThisBuildCannotReadIsLeftOutAndNamedAndTheRestArrive() throws {
        // `added_at` is required; a job without it cannot be built.
        let broken = """
            {"id":1,"kind":"verify","state":"done","phase_text":"","progress":1,
             "elapsed_ms":5,"low_priority":false,"log_tail":[]}
            """
        let q = try CoreJSON.decode(QueueSnapshot.self, from: queue([broken, job(2, "running")]))
        XCTAssertEqual(q.jobs.map(\.id), [2])
        XCTAssertEqual(q.unreadableJobs.count, 1)
        guard q.unreadableJobs.count == 1 else { return }
        XCTAssertTrue(q.unreadableJobs[0].contains("job 1"), q.unreadableJobs[0])
        XCTAssertTrue(q.unreadableJobs[0].contains("added_at"), q.unreadableJobs[0])
    }

    func testTheJobFieldsStillDecodeAsBeforeAndRoundTrip() throws {
        let one = try CoreJSON.decode(JobSnapshot.self, from: job(3, "paused", extra: #","eta_ms":null"#))
        XCTAssertEqual(one.id, 3)
        XCTAssertEqual(one.state, .paused)
        XCTAssertEqual(one.elapsed_ms, 50)
        XCTAssertNil(one.eta_ms)
        XCTAssertNil(one.rate_bytes_per_s)
        let again = try CoreJSON.decode(JobSnapshot.self, from: try CoreJSON.encodeToString(one))
        XCTAssertEqual(again, one)

        // A required counter is still required.
        let noElapsed = #"{"id":4,"kind":"verify","state":"done","phase_text":"","progress":1,"low_priority":false,"added_at":"x","log_tail":[]}"#
        XCTAssertThrowsError(try CoreJSON.decode(JobSnapshot.self, from: noElapsed))
    }

    /// An unanswerable poll still keeps the last picture, and now says so once.
    func testAPollThatCannotBeReadIsSaidOnce() {
        let spy = SpyCore()
        let app = AppModel(core: spy)
        app.alert = nil
        spy.failSnapshots = true
        app.refresh()
        XCTAssertNotNil(app.alert, "the failed poll was silent")
        app.alert = nil
        app.refresh()
        app.refresh()
        XCTAssertNil(app.alert, "said once, not per poll")
        XCTAssertEqual(app.unreadableSeen.count, 1)
    }

    // MARK: - M55: a failed checksum verify says why

    func testAFailedChecksumVerifySaysWhy() {
        let model = ChecksumsModel()
        model.file = "/sets/empty.sfv"
        model.verifyJobId = 9
        model.verifySnapshot = JobSnapshot(
            id: 9, kind: .checksumVerify, state: .failed,
            error: CoreError(code: "empty", message: "the checksum file lists no entries"))

        let text = model.endedText ?? "(nil)"
        XCTAssertTrue(text.contains("the checksum file lists no entries"), text)
        XCTAssertTrue(text.contains("empty.sfv"), text)
        XCTAssertTrue(model.endedFailed)

        // A running job, or one with a result, has no such line.
        model.verifySnapshot = JobSnapshot(id: 9, kind: .checksumVerify, state: .running)
        XCTAssertNil(model.endedText)
    }

    // MARK: - M57: quitting under a running job asks

    func testQuittingAsksOnlyWhileAJobRunsOrIsPaused() {
        let app = AppModel(core: MockCore(speed: 1))
        XCTAssertFalse(app.quitNeedsConfirmation, "an idle queue asks nothing")
        app.openPar2(MockScenario.tenThousandBlocks.par2Path, allowAutoRepair: false)
        waitFor("the verify to start") { app.refresh(); return app.queue.running == 1 }
        XCTAssertTrue(app.quitNeedsConfirmation)
    }

    /// A job HELD while queued reads `paused` and is a WAITING job: quitting loses no
    /// work, so it asks nothing. A job paused after it started does ask.
    func testAHeldJobThatNeverStartedDoesNotAsk() {
        let held = JobSnapshot(id: 4, kind: .create, state: .paused, elapsed_ms: 0)
        XCTAssertFalse(AppModel.stopsWork(held, seenRunning: []))
        XCTAssertTrue(AppModel.stopsWork(held, seenRunning: [4]), "seen running, so it started")

        let started = JobSnapshot(id: 5, kind: .create, state: .paused, elapsed_ms: 1_200)
        XCTAssertTrue(AppModel.stopsWork(started, seenRunning: []))
        XCTAssertTrue(AppModel.stopsWork(JobSnapshot(id: 6, kind: .verify, state: .running), seenRunning: []))
        XCTAssertFalse(AppModel.stopsWork(JobSnapshot(id: 7, kind: .verify, state: .queued), seenRunning: []))
    }

    // MARK: - M58: Reset to defaults is the core's defaults and keeps the queue's fields

    func testResetIsTheCoresDefaultsAndKeepsTheQueuesOwnFields() throws {
        let core = MockCore(speed: 60)
        let app = AppModel(core: core)
        try core.setQueuePostAction(.shutdown)
        try core.setQueueConcurrency(3)
        var edited = app.settings
        edited.create.recovery_percent = 20
        app.apply(changesFrom: app.settings, to: edited)

        app.resetSettingsToDefaults()

        let now = try core.settingsGet()
        XCTAssertEqual(now.create.recovery_percent, 5, "the core's default, not the 10 placeholder")
        XCTAssertEqual(now.create.block_size, 0)
        XCTAssertEqual(now.create.recovery_count, 0)
        XCTAssertEqual(now.create.recovery_size, 0)
        XCTAssertFalse(now.performance.fast_solver)
        XCTAssertEqual(now.post_queue_action, .shutdown, "Reset disarmed Shut down when finished")
        XCTAssertEqual(now.concurrency, 3, "Reset put the queue's concurrency back to 1")
        XCTAssertEqual(app.settings, now)
    }

    #if PARFAST_FFI
    /// The mock's copy of the defaults IS the real core's: pinned against a
    /// fresh real session, so the two cannot drift apart unseen.
    func testTheMocksDefaultsAreTheRealCoresDefaults() throws {
        let real = try XCTUnwrap(FfiCore())
        XCTAssertEqual(try real.settingsDefaults(), MockCore.coreDefaults)
    }
    #endif

    // MARK: - M61: Scan another folder while busy changes nothing

    func testScanAnotherFolderWhileBusyAddsNothingAndRetargetsNothing() {
        let app = AppModel(core: MockCore(speed: 1))
        app.openPar2(MockScenario.tenThousandBlocks.par2Path, allowAutoRepair: false)
        waitFor("the verify to be busy") { app.refresh(); return app.verify.isBusy }
        let id = app.verify.jobId

        XCTAssertFalse(app.scanAnotherFolder(["/more"]))
        XCTAssertTrue(app.verify.extraDirs.isEmpty)
        XCTAssertEqual(app.verify.jobId, id)
        XCTAssertFalse(app.scanAnotherFolder([]), "nothing picked is no scan")
    }

    // MARK: - second wave: the core contract items lane L5 landed

    /// A plan the core refuses shows its message on the pane and holds Create; it was
    /// read with `try?` and left the pane empty and silent.
    func testARefusedPlanSaysWhy() {
        let core = MockCore(speed: 60)
        let app = AppModel(core: core)
        let root = MockScenario.mockRoot + "/create"
        app.create.addSources(["\(root)/a.bin", "\(root)/b.bin", "\(root)/c.bin"])
        app.create.blockMode = .count
        app.create.blockCount = 2
        app.create.recompute(with: core)
        XCTAssertEqual(app.create.planRefusal?.code, "block_count_below_files")
        XCTAssertNil(app.create.preview)

        app.create.blockCount = 3
        app.create.recompute(with: core)
        XCTAssertNil(app.create.planRefusal)
        XCTAssertNotNil(app.create.preview)
    }

    /// "and N more" under a table the core capped (`entries_omitted`).
    func testACappedChecksumTableSaysHowManyMore() throws {
        let result = try CoreJSON.decode(ChecksumResult.self, from: """
            {"ok":3,"mismatch":0,"missing":12000,
             "entries":[{"name":"a","expected":"x","actual":"","status":"missing"}],"entries_omitted":12002}
            """)
        XCTAssertEqual(result.entries_omitted, 12002)
        let model = ChecksumsModel()
        model.verifySnapshot = JobSnapshot(id: 1, kind: .checksumVerify, state: .done,
                                           result: JobResult(checksum: result))
        XCTAssertEqual(model.omittedText, "1 listed, and 12,002 more")
        model.verifySnapshot = JobSnapshot(id: 1, kind: .checksumVerify, state: .done,
                                           result: JobResult(checksum: ChecksumResult(ok: 1, mismatch: 0, missing: 0)))
        XCTAssertNil(model.omittedText)
    }

    /// A repair over an intact set answers `complete`, and the pill says Complete, not
    /// Repaired: it was chosen by the job KIND.
    func testARepairOfAnIntactSetIsNotCalledRepaired() {
        let model = VerifyModel()
        let survey = Survey(set_name: "set.par2", folder: "/x", block_size: 4, source_blocks: 1,
                            recovery_available: 1, recovery_needed: 0, verdict: .complete,
                            files: [], block_runs: [])
        model.snapshot = JobSnapshot(id: 2, kind: .repairSet, state: .done, survey: survey)
        XCTAssertEqual(model.pillText, S.verifyPillComplete)

        var repaired = survey
        repaired.verdict = .repaired
        model.snapshot = JobSnapshot(id: 2, kind: .repairSet, state: .done, survey: repaired)
        XCTAssertEqual(model.pillText, S.verifyPillRepaired)
    }

    // MARK: - M62: the comment now says what the decoder does

    /// A key the core does not send is NOT given the property's initial value:
    /// the synthesized decoder throws, which is what the comment now says.
    func testAMissingCapabilityKeyFailsTheDecode() {
        let full = """
            {"version":"1","engine":"e","cpu":"c","kernel":"k","std_naming":true,
             "unicode_policy":true,"data_skipping":true,"fast_solver":true,"pause":true,
             "low_priority":true,"comment":true,"volume_limit_explicit":true,
             "pause_in_fold":true,"cancel_in_fold":true,"progress_in_fold":true}
            """
        XCTAssertNoThrow(try CoreJSON.decode(Capabilities.self, from: full))
        let missing = full.replacingOccurrences(of: #""comment":true,"#, with: "")
        XCTAssertThrowsError(try CoreJSON.decode(Capabilities.self, from: missing))
    }
}
