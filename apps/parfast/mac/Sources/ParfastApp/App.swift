import AppKit
import SwiftUI
import ParfastCore

/// The scenes. Everything the app does with the OS - opening documents, the
/// URL scheme, the Finder Quick Actions, the menu bar - routes into
/// `AppModel.open(paths:)`, the one router in plan 5.1.
struct ParfastSwiftUIApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var app: AppModel

    init() {
        let model = AppModel(core: ParfastSwiftUIApp.makeCore())
        if let error = ParfastSwiftUIApp.storeOpenError {
            model.reportStoreOpenFailure(error)
        }
        _app = StateObject(wrappedValue: model)
        AppDelegate.shared = model
    }

    /// Why the queue store could not be opened, if it could not, for the
    /// model to show once at launch. Set by `makeCore`.
    nonisolated(unsafe) static var storeOpenError: Error?

    /// The size the main window opens at when nothing has been restored -
    /// which since 12 Sep 2026 means the FIRST RUN and nothing else, because
    /// `MainWindowFrame` restores the saved frame over the top of it
    /// (shared/design/window-frame.md).
    ///
    /// The wanted size is the SHARED token (`size.window_default_*`), which
    /// is what the Windows app uses too. The clamp is what makes it a
    /// default rather than a demand: a 13in laptop is the case that has to
    /// still work, and on 12 Sep 2026 it did not - 1280x860 against a
    /// 1440x900 logical display leaves nothing for the menu bar and opened a
    /// window taller than the screen.
    ///
    /// `visibleFrame`, not `frame`: it already excludes the menu bar and the
    /// Dock, wherever the user keeps the Dock. The margin is for the title
    /// bar, which `visibleFrame` does NOT exclude.
    ///
    /// The floor is the MINIMUM size, deliberately, and it can exceed the
    /// visible frame on a very small display: a window smaller than its own
    /// minimum is a layout this app has no design for, so there it is right
    /// to overflow rather than render something nothing was drawn against.
    ///
    /// `NSScreen.main` is the screen with the key window, falling back to
    /// the first - at launch, before any window exists, that is the screen
    /// the menu bar is on, which is where the window will open.
    static var defaultWindowSize: CGSize {
        let want = CGSize(width: T.sizeWindowDefaultWidth,
                          height: T.sizeWindowDefaultHeight)
        guard let vis = (NSScreen.main ?? NSScreen.screens.first)?.visibleFrame else {
            return want
        }
        let margin: CGFloat = 48
        return CGSize(
            width: min(want.width, max(T.sizeWindowMinWidth, vis.width - margin)),
            height: min(want.height, max(T.sizeWindowMinHeight, vis.height - margin)))
    }

    /// The real engine when it is linked, the mock when it is not (plan 3.3).
    /// Nothing above `CoreClient` knows which one it got; the window says so
    /// in the chrome, and `AppModel.isDemoBuild` is the one place that asks.
    static func makeCore() -> CoreClient {
        #if PARFAST_FFI
        if let core = FfiCore() {
            // The queue outlives the app (plan 5.5). The core does not know
            // where a mac keeps application support, so the host names it.
            if let support = try? FileManager.default.url(
                for: .applicationSupportDirectory, in: .userDomainMask,
                appropriateFor: nil, create: true) {
                let dir = support.appendingPathComponent("parfast", isDirectory: true)
                try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                // NOT `try?`: a refusal means the user's old queue is not on
                // screen (written by a newer parfast, or unreadable and moved
                // aside - API.md), and the core's message says which.
                do {
                    try core.openQueueStore(at: dir.appendingPathComponent("queue.json").path)
                } catch {
                    storeOpenError = error
                }
            }
            return core
        }
        #endif
        return MockCore()
    }

    var body: some Scene {
        // `Window` and not `WindowGroup`: this is a single-window utility, and
        // a WindowGroup opens a NEW window for every `open parfast://...` and
        // every document open. That is not a cosmetic difference - the first
        // screenshot run left forty stacked windows behind, each showing the
        // state of the URL that made it, and `LSMultipleInstancesProhibited`
        // does not help because they are all one process.
        Window(S.appName, id: "main") {
            RootView()
                .environmentObject(app)
                // Frame persistence: the window remembers its size and place
                // between runs. This is the bridge to the NSWindow behind the
                // scene - see WindowFrame.swift and
                // shared/design/window-frame.md.
                .background(WindowFrameAccessor())
                .onAppear { app.prepareNotifications() }
        }
        .windowToolbarStyle(.unified)
        // The default comes from the SHARED table (size.window_default_*), so
        // the Windows app opens at the same size rather than from a second
        // copy of the number, and it is CLAMPED to the screen the window
        // opens on - see `defaultWindowSize` below.
        .defaultSize(Self.defaultWindowSize)
        .commands { menuCommands }

        Settings {
            SettingsView()
                .environmentObject(app)
        }
    }

    @CommandsBuilder
    private var menuCommands: some Commands {
        CommandGroup(replacing: .newItem) {
            Button(S.emptyVerifyOpen) {
                if let path = FilePicker.choose(directory: false, extensions: ["par2"],
                                                save: false, suggestion: "") {
                    app.openPar2(path)
                }
            }
            .keyboardShortcut("o")
            Button(S.emptyCreateAddFiles) {
                app.mode = .create
                app.create.addSources(FilePicker.chooseMany(directories: false))
            }
            .keyboardShortcut("n")
        }
        CommandMenu(S.modeQueue) {
            ForEach(app.availableModes) { mode in
                Button(mode.title) { app.mode = mode }
            }
            Divider()
            Toggle(S.logTitle, isOn: Binding(
                get: { app.logOpen }, set: { app.logOpen = $0 }))
                .keyboardShortcut("l", modifiers: [.command, .shift])
        }
        // The demo menu is how a mock build is driven, and it is the harness
        // the screenshots are taken through. It disappears the moment the app
        // is built against a real core, because a real core has no scenarios.
        if app.isDemoBuild {
            CommandMenu("Demo") {
                ForEach(MockScenario.all) { scenario in
                    Button(scenario.title) { app.openPar2(scenario.par2Path) }
                }
                Divider()
                Button("Long create") {
                    app.mode = .create
                    let spec = MockScenario.longCreateSpec()
                    app.create.addSources(spec.sources.map(\.path))
                    app.create.output = spec.output
                    app.create.outputEdited = true
                }
                Button("Three queued jobs") { queueThree() }
                Divider()
                Picker("Speed", selection: Binding(
                    get: { app.demoSpeed },
                    set: { app.demoSpeed = $0; (app.core as? MockCore)?.speed = $0 })) {
                    ForEach([0.5, 1.0, 4.0, 20.0], id: \.self) { Text("\($0, specifier: "%.1f")x").tag($0) }
                }
            }
        }
    }

    private func queueThree() {
        app.mode = .queue
        for scenario in [MockScenario.clean, .damagedRepairable, .unicodeNames] {
            _ = app.submit(.verify(VerifySpec(par2: scenario.par2Path)), showSheet: false)
        }
    }

}

/// `application(_:open:)` and the Finder Quick Actions arrive here. A dock
/// drop is the same call, which is why there is nothing else to write for it.
final class AppDelegate: NSObject, NSApplicationDelegate {
    /// Set by the App's init, before any document can be delivered.
    @MainActor static var shared: AppModel?

    /// AppKit delivers BOTH file opens and custom-scheme URLs here, and a
    /// delegate that implements this takes them instead of SwiftUI's
    /// `onOpenURL`. So this is the one entry point, and it routes both.
    func application(_ application: NSApplication, open urls: [URL]) {
        Task { @MainActor in
            guard let app = AppDelegate.shared else { return }
            let files = urls.filter(\.isFileURL)
            if !files.isEmpty { app.open(paths: files.map(\.path)) }
            for url in urls where url.scheme == "parfast" {
                if DemoRoute.handle(url, app: app) { continue }
                // Host-checked, and never a repair: any web page can fire one
                // of these (sweep finding A34; `AppModel.open(paths:fromURL:)`).
                let paths = AppModel.pathsFromOpenURL(url)
                if !paths.isEmpty { app.open(paths: paths, fromURL: true) }
            }
        }
    }

    /// Closing the window ends the app only when that stops no work. With a job
    /// running or paused the app stays in the Dock and the job runs on, as a
    /// Mac app does; Quit is then the question below.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        MainActor.assumeIsolated { !(AppDelegate.shared?.quitNeedsConfirmation ?? false) }
    }

    /// Asks before a quit that would stop a running or paused job, as the
    /// Windows app asks before a close (its MainWindow.ConfirmClose, sweep
    /// 2026-11-09 A42), in the same words.
    ///
    /// It returned true from the hook above and had nothing here, so closing
    /// the window or Cmd-Q under a repair or a create ended the process
    /// unasked and the job came back Interrupted, to start over (18 Nov 2026
    /// Mythos sweep, M57). ONLY a yes quits.
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        MainActor.assumeIsolated {
            guard AppDelegate.shared?.quitNeedsConfirmation == true else { return .terminateNow }
            let alert = NSAlert()
            alert.messageText = S.progressCancelConfirm
            alert.informativeText = S.progressCancelConfirmBody
            alert.alertStyle = .warning
            alert.addButton(withTitle: S.progressCancelConfirmKeep)
            alert.addButton(withTitle: S.progressCancelConfirmStop)
            return alert.runModal() == .alertSecondButtonReturn ? .terminateNow : .terminateCancel
        }
    }

    /// AppKit sends `NSServices` requests to `NSApp.servicesProvider` and to
    /// nothing else - not to the delegate - and nothing set it, so both Finder
    /// Quick Actions in Info.plist were dropped unanswered (19 Nov 2026 sweep,
    /// N-APP-17).
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.servicesProvider = self
    }

    /// The two `NSServices` entries in Info.plist call these. Their selectors
    /// (`verifyWithParfast:userData:error:`, `createWithParfast:userData:error:`)
    /// are named in the plist's `NSMessage` and must stay in step with these
    /// signatures. Both optionals are Apple's documented Swift shape: the
    /// plist sets no `NSUserData`, so AppKit passes nil, and the error
    /// pointer's pointee is nil on entry.
    @objc func verifyWithParfast(_ pboard: NSPasteboard, userData: String?,
                                 error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        let paths = Self.filePaths(on: pboard)
        Task { @MainActor in
            AppDelegate.shared?.open(paths: paths)
            NSApp.activate(ignoringOtherApps: true)
        }
    }

    /// "Create PAR2" means Create whatever was picked. It went through
    /// `open(paths:)`, which sends a `.par2` or a checksum file to Verify or
    /// Checksums instead (N-APP-17), as the Windows app's create verb does not.
    @objc func createWithParfast(_ pboard: NSPasteboard, userData: String?,
                                 error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        let paths = Self.filePaths(on: pboard)
        Task { @MainActor in
            AppDelegate.shared?.openForCreate(paths: paths)
            NSApp.activate(ignoringOtherApps: true)
        }
    }

    /// Read NOW, on the selector's own turn: AppKit invalidates a service's
    /// pasteboard once the selector returns, so this must not move into the
    /// Task that does the routing.
    static func filePaths(on pboard: NSPasteboard) -> [String] {
        let urls = pboard.readObjects(forClasses: [NSURL.self]) as? [URL] ?? []
        return urls.filter(\.isFileURL).map(\.path)
    }
}
