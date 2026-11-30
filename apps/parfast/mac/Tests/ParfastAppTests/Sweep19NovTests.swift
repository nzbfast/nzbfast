import AppKit
import XCTest
@testable import ParfastApp
@testable import ParfastCore

/// The mac findings of the two 19 Nov 2026 read-only sweeps: the whole-tree
/// sweep's N-APP-17 to N-APP-23, and the parfast sweep's F35, F61 and the mac
/// halves of F38 and F39. F61 is N-APP-19 plus N-APP-21's toolbar half; F39
/// is N-APP-23's first half.
@MainActor
final class Sweep19NovTests: XCTestCase {

    private func waitFor(_ what: String, timeout: TimeInterval = 8,
                         _ condition: () -> Bool) {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if condition() { return }
            RunLoop.current.run(until: Date().addingTimeInterval(0.01))
        }
        XCTFail("timed out waiting for \(what)")
    }

    // MARK: - N-APP-18: the post-queue action fires once per due event

    /// The AppleScript wait pumps the main run loop, so the poll comes back in
    /// while Sleep or Shut Down is being sent. It must not send it again.
    func testAPostActionThatReentersThePollIsTakenOnce() {
        let spy = SpyCore()
        let app = AppModel(core: spy)
        var calls = 0
        var clearedFirst = false
        app.performPowerAction = { action in
            calls += 1
            XCTAssertEqual(action, .shutdown)
            clearedFirst = spy.clearPostActionCalls == 1
            // What the 0.1 s timer does inside the real wait.
            if calls < 5 { app.refresh() }
        }
        spy.duePostAction = .shutdown
        app.refresh()
        XCTAssertEqual(calls, 1, "the action was sent \(calls) times")
        XCTAssertTrue(clearedFirst, "the core was cleared AFTER the action")
        XCTAssertFalse(app.queue.post_action_due)
    }

    /// A clear that throws used to recurse through the `defer`'s refresh until
    /// the stack ran out. Now it is said once, the still-due snapshots after
    /// it do nothing, and a LATER due event is still taken.
    func testAFailedClearIsReportedOnceAndNeitherRecursesNorRefires() {
        let spy = SpyCore()
        let app = AppModel(core: spy)
        app.alert = nil
        var calls = 0
        app.performPowerAction = { _ in calls += 1 }
        spy.failClearPostAction = true
        spy.duePostAction = .sleep
        app.refresh()
        app.refresh()
        app.refresh()
        XCTAssertEqual(calls, 1)
        XCTAssertEqual(spy.clearPostActionCalls, 1)
        XCTAssertNotNil(app.alert, "the refused clear was not said")

        // The core stops being due, then falls due again: a new event.
        spy.failClearPostAction = false
        spy.duePostAction = nil
        app.refresh()
        spy.duePostAction = .sleep
        app.refresh()
        XCTAssertEqual(calls, 2)
    }

    // MARK: - N-APP-19 / F61: a refused plan is not submitted from the toolbar

    func testStartCreateRefusesAPlanThePaneRefused() throws {
        let core = MockCore(speed: 60)
        let app = AppModel(core: core)
        app.alert = nil
        app.create.addSources(["/Volumes/Mock/parfast/a.bin", "/Volumes/Mock/parfast/b.bin", "/Volumes/Mock/parfast/c.bin"])
        app.create.planRefusal = CoreError(code: "block_count_below_files",
                                           message: "fewer blocks than files")
        let before = try core.queueSnapshot().jobs.count
        app.startCreate()
        XCTAssertNil(app.create.jobId)
        XCTAssertEqual(try core.queueSnapshot().jobs.count, before, "a refused plan was queued")
        XCTAssertEqual(app.alert?.message, "fewer blocks than files")

        app.create.planRefusal = nil
        app.startCreate()
        XCTAssertNotNil(app.create.jobId, "the control: an accepted plan submits")
    }

    // MARK: - N-APP-21 / F61: Checksums drops and duplicate verifies

    func testPlainFilesDroppedOnChecksumsAreItsSources() {
        let app = AppModel(core: MockCore(speed: 60))
        app.mode = .checksums
        app.checksums.subMode = .create
        app.open(paths: ["/Volumes/Mock/parfast/a.bin"])
        XCTAssertEqual(app.mode, .checksums)
        XCTAssertEqual(app.checksums.sources.map(\.path), ["/Volumes/Mock/parfast/a.bin"])
        XCTAssertTrue(app.create.sources.isEmpty)

        // The empty Verify side shows the same drop zone.
        let other = AppModel(core: MockCore(speed: 60))
        other.mode = .checksums
        other.checksums.subMode = .verify
        other.open(paths: ["/Volumes/Mock/parfast/b.bin"])
        XCTAssertEqual(other.mode, .checksums)
        XCTAssertEqual(other.checksums.subMode, .create)
        XCTAssertEqual(other.checksums.sources.map(\.path), ["/Volumes/Mock/parfast/b.bin"])

        // A Verify side with a file open keeps the old route, as Verify does.
        let open = AppModel(core: MockCore(speed: 60))
        open.mode = .checksums
        open.checksums.subMode = .verify
        open.checksums.file = "/Volumes/Mock/parfast/set.sfv"
        open.open(paths: ["/Volumes/Mock/parfast/c.bin"])
        XCTAssertEqual(open.mode, .create)
        XCTAssertEqual(open.create.sources.map(\.path), ["/Volumes/Mock/parfast/c.bin"])
    }

    func testASecondChecksumVerifyIsRefusedWhileTheFirstRuns() throws {
        let core = MockCore(speed: 60)
        try core.setQueuePaused(true)
        let app = AppModel(core: core)
        app.openChecksumFile("/abs/set.sfv")
        let first = app.checksums.verifyJobId
        XCTAssertNotNil(first)
        XCTAssertTrue(app.checksums.isBusy)
        app.startChecksumVerify()
        XCTAssertEqual(app.checksums.verifyJobId, first)
        XCTAssertEqual(try core.queueSnapshot().jobs.filter { $0.kind == .checksumVerify }.count, 1)
    }

    // MARK: - N-APP-20: the merged-map note follows the block count

    func testTheMergedNoteFollowsTheBlockCountAtAFixedWidth() {
        // A pending survey: nothing to say.
        XCTAssertNil(BlockMapView.mergedNote(blocks: 0, width: 600))
        // The same width, once ten thousand blocks arrive.
        XCTAssertNotNil(BlockMapView.mergedNote(blocks: 10_000, width: 600))
        // A width not known yet still says nothing rather than the total.
        let unknown = BlockMapView.mergedNote(blocks: 10_000, width: 0)
        XCTAssertFalse(unknown?.contains(Fmt.count(10_000)) ?? false, unknown ?? "")
    }

    // MARK: - N-APP-22: durations at both ends of Int64

    func testDurationAtTheEndsOfInt64() {
        let top = Fmt.duration(ms: Int64.max)
        XCTAssertFalse(top.hasPrefix("-"), top)
        XCTAssertTrue(top.hasPrefix("2562047788015 h"), top)
        let bottom = Fmt.duration(ms: Int64.min)
        XCTAssertFalse(bottom.contains("-"), bottom)
        // Unchanged on ordinary figures.
        XCTAssertEqual(Fmt.duration(ms: 185_000), "3 min 05 s")
        XCTAssertEqual(Fmt.duration(ms: 4_320_000), "1 h 12 min")
        XCTAssertEqual(Fmt.duration(ms: 3_599_600), "1 h 00 min")
    }

    // MARK: - F35: the trend over saturated rates

    func testTrendOverAnEvenCountOfSaturatedRatesDoesNotTrap() {
        let rates = RateHistory()
        for s in 0..<16 { rates.push(elapsedMs: Int64(s) * 1_000, rateBytesPerS: Int64.max) }
        XCTAssertEqual(rates.count, 16)
        XCTAssertEqual(rates.trend ?? .nan, 0, accuracy: 1e-9)
    }

    // MARK: - F38: extra scan folders belong to their set

    func testOpeningAnotherSetDropsTheExtraFoldersAndTheSameSetKeepsThem() {
        let app = AppModel(core: MockCore(speed: 60))
        app.openPar2(MockScenario.clean.par2Path)
        app.verify.extraDirs = ["/tmp/setA-extra"]
        app.openPar2(MockScenario.clean.par2Path)
        XCTAssertEqual(app.verify.extraDirs, ["/tmp/setA-extra"], "reopening the same set")
        app.openPar2(MockScenario.tenThousandBlocks.par2Path)
        XCTAssertEqual(app.verify.extraDirs, [])
    }

    // MARK: - N-APP-23 / F39: a volume count of one

    func testAVolumeCountOfOneIsNotReadyAndTheMockRefusesIt() {
        let model = PostingModel()
        model.addSources(["/Volumes/Mock/parfast/a.bin"])
        model.outputDir = "/Volumes/Mock/parfast/out"
        model.name = "set"
        model.split = .count
        model.volumeCount = 2
        XCTAssertTrue(model.canSubmit)
        model.volumeCount = 1
        XCTAssertFalse(model.canSubmit)
        XCTAssertEqual(PostingModel.volumeCountRange.lowerBound, 2)

        var spec = model.spec()
        spec.rar.volumes = .count(1)
        XCTAssertThrowsError(try MockCore(speed: 60).submit(.postingSet(spec))) { error in
            XCTAssertEqual((error as? CoreError)?.code, "bad_spec")
        }
    }

    // MARK: - N-APP-23: duplicate manifest names

    func testDuplicateManifestNamesGetDistinctRowIds() {
        let model = ChecksumsModel()
        let entries = [
            ChecksumEntry(name: "archive.bin", expected: "aa", status: .ok),
            ChecksumEntry(name: "archive.bin", expected: "bb", status: .mismatch),
        ]
        var result = JobResult()
        result.checksum = ChecksumResult(ok: 1, mismatch: 1, missing: 0, entries: entries)
        model.verifySnapshot = JobSnapshot(id: 1, kind: .checksumVerify, state: .done, result: result)
        let ids = model.entryRows.map(\.id)
        XCTAssertEqual(ids.count, 2)
        XCTAssertEqual(Set(ids).count, 2)
        XCTAssertEqual(model.entryRows.map(\.entry.expected), ["aa", "bb"])
    }

    // MARK: - N-APP-17: the Finder services

    func testServicesAreRegisteredAndCreateRoutesToCreate() throws {
        let saved = AppDelegate.shared
        defer { AppDelegate.shared = saved }
        let app = AppModel(core: MockCore(speed: 60))
        AppDelegate.shared = app
        let delegate = AppDelegate()

        let nsApp = NSApplication.shared
        let savedProvider = nsApp.servicesProvider
        defer { nsApp.servicesProvider = savedProvider }
        delegate.applicationDidFinishLaunching(Notification(name: NSApplication.didFinishLaunchingNotification))
        XCTAssertTrue(nsApp.servicesProvider as AnyObject === delegate)

        // Called the way AppKit calls them: by selector, with nil user data
        // and a pointer to a nil error.
        typealias Service = @convention(c) (
            AnyObject, Selector, NSPasteboard, NSString?,
            AutoreleasingUnsafeMutablePointer<NSString?>) -> Void
        func call(_ name: String, _ path: String) {
            let pboard = NSPasteboard(name: NSPasteboard.Name("parfast-test-\(UUID().uuidString)"))
            defer { pboard.releaseGlobally() }
            pboard.clearContents()
            pboard.writeObjects([URL(fileURLWithPath: path) as NSURL])
            let selector = NSSelectorFromString(name)
            XCTAssertTrue(delegate.responds(to: selector), name)
            let fn = unsafeBitCast(delegate.method(for: selector), to: Service.self)
            var error: NSString?
            withUnsafeMutablePointer(to: &error) { raw in
                fn(delegate, selector, pboard, nil, AutoreleasingUnsafeMutablePointer(raw))
            }
        }

        call("createWithParfast:userData:error:", "/Volumes/Mock/parfast/old.par2")
        waitFor("the create service to route") { !app.create.sources.isEmpty }
        XCTAssertEqual(app.mode, .create, "a .par2 picked for Create went to \(app.mode)")
        XCTAssertEqual(app.create.sources.map(\.path), ["/Volumes/Mock/parfast/old.par2"])

        call("verifyWithParfast:userData:error:", MockScenario.clean.par2Path)
        waitFor("the verify service to route") { app.verify.par2Path == MockScenario.clean.par2Path }
        XCTAssertEqual(app.mode, .verify)
    }

    // MARK: - N-APP-04 (Swift half): the mock planner and the preview decode

    private func bigSources() -> [MockPlanner.Source] {
        (0..<2000).map { MockPlanner.Source(name: "p\($0).bin", size: 209_715_200, path: "/abs/p\($0).bin") }
    }

    /// A percentage the pane's free field accepts, at a large block size: the
    /// recovery BYTES passed Int64.max and trapped; now the count the create
    /// would refuse lays out the index alone and says why, as the engine does.
    func testAHugeRecoveryPercentPlansWithoutTrapping() {
        for percent in [5e11, 1e19, Double.infinity, -.infinity, .nan] {
            for volumes: VolumeScheme in [.pow2, .pow2LimitBlocks(1), .uniformFiles(31), .none] {
                let plan = MockPlanner.plan(
                    spec: CreateSpec(block: .size(209_715_200), recovery: .percent(percent),
                                     output: "/abs/x.par2", volumes: volumes),
                    sources: bigSources())
                let what = "\(percent) over \(volumes)"
                XCTAssertGreaterThanOrEqual(plan.recovery_bytes, 0, what)
                XCTAssertGreaterThanOrEqual(plan.total_bytes, 0, what)
                if percent.isFinite && percent > 0 {
                    XCTAssertEqual(plan.files.count, 1, "only the index is listed: \(what)")
                    XCTAssertTrue(plan.warnings.contains { $0.contains("will refuse this set") }, what)
                } else {
                    XCTAssertTrue(plan.command.contains("-c0"), "\(what): \(plan.command)")
                }
            }
        }
    }

    /// A block size near Int64.max (a positive multiple of 4, so not refused).
    func testAHugeBlockSizePlansWithoutTrapping() {
        let plan = MockPlanner.plan(
            spec: CreateSpec(block: .size(Int64.max - 3), recovery: .count(3), output: "/abs/x.par2"),
            sources: bigSources())
        XCTAssertEqual(plan.block_size, Int64.max - 3)
        XCTAssertEqual(plan.total_bytes, Int64.max, "the total saturates")
    }

    /// A u64 past Int64.max on the wire saturates rather than failing the
    /// whole preview, in the plan and in each file of it.
    func testAPlanPreviewPastInt64Saturates() throws {
        let big = "18446744073709551615"
        let json = """
            {"block_size":\(big),"block_count":\(big),"padding_bytes":0,"padding_pct":0,
             "efficiency_pct":100,"recovery_blocks":\(big),"recovery_percent":1e12,
             "recovery_bytes":\(big),"total_bytes":\(big),
             "files":[{"name":"x.par2","size":\(big),"blocks":\(big),"efficiency_pct":0}],
             "command":"parfast c","warnings":[],"source_bytes":\(big),"source_files":3}
            """
        let plan = try CoreJSON.decode(PlanPreview.self, from: json)
        XCTAssertEqual(plan.recovery_bytes, .max)
        XCTAssertEqual(plan.total_bytes, .max)
        XCTAssertEqual(plan.recovery_blocks, .max)
        XCTAssertEqual(plan.source_bytes, .max)
        XCTAssertEqual(plan.source_files, 3)
        XCTAssertEqual(plan.files.first?.size, .max)
        XCTAssertEqual(plan.files.first?.blocks, .max)
        // And an ordinary preview still round-trips.
        let again = try CoreJSON.decode(PlanPreview.self, from: try CoreJSON.encodeToString(plan))
        XCTAssertEqual(again, plan)
        let bare = try CoreJSON.decode(PlanPreview.self, from: json.replacingOccurrences(
            of: #","source_bytes":\#(big),"source_files":3"#, with: ""))
        XCTAssertNil(bare.source_bytes)
        XCTAssertNil(bare.source_files)
    }

}
