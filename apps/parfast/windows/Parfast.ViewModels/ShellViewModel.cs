using Parfast.Core;
using Parfast.Core.Contracts;

namespace Parfast.ViewModels;

/// <summary>The four modes of plan section 5.1, plus settings.</summary>
public enum Mode
{
    Verify,
    Create,
    Checksums,
    Queue,
    Settings,

    /// <summary>Create a posting set. Reachable only while the core reports posting_set.</summary>
    Posting,
}

/// <summary>What the shell asks its host to do. The host is the only Windows-aware part.</summary>
public interface IShellHost
{
    void Notify(string title, string body);

    void Reveal(string path);

    void SetClipboard(string text);

    /// <summary>
    /// Carries out a due post-queue action: sleep or shut down.
    /// </summary>
    /// <remarks>
    /// THE HOST DOES THIS, NOT THE CORE, and the core says so
    /// (crates/parfast-ffi/API.md): sleeping or shutting down a machine is a
    /// platform call, and it is a decision a human has to be able to stop.
    /// </remarks>
    /// <returns>False when the host could not or would not do it.</returns>
    bool PerformPostQueueAction(PostQueueAction action);

    /// <summary>Where this platform keeps an app's data. The core has no opinion.</summary>
    string? QueueStorePath { get; }
}

/// <summary>Host that does nothing, for the tests.</summary>
public sealed class NullShellHost : IShellHost
{
    public List<(string Title, string Body)> Notifications { get; } = [];

    public string? LastRevealed { get; private set; }

    public string? Clipboard { get; private set; }

    public List<PostQueueAction> Performed { get; } = [];

    /// <summary>Set false by a test that wants to see a refused action handled.</summary>
    public bool AllowPostQueueAction { get; set; } = true;

    public string? QueueStorePath { get; set; }

    public void Notify(string title, string body) => Notifications.Add((title, body));

    public void Reveal(string path) => LastRevealed = path;

    public void SetClipboard(string text) => Clipboard = text;

    public bool PerformPostQueueAction(PostQueueAction action)
    {
        if (!AllowPostQueueAction)
        {
            return false;
        }

        Performed.Add(action);
        return true;
    }
}

/// <summary>
/// The window's view model: the mode picker, the drop routing, the one
/// <see cref="JobMonitor"/> every screen is fed from, and the progress sheet.
/// </summary>
/// <remarks>
/// ONE MONITOR, ONE POLL, FOUR SCREENS. Each screen could have polled the core
/// itself, and then four timers would race one another and a snapshot read by
/// Verify could be a tick older than the one read by Queue, which shows up as
/// the two disagreeing on the same job. Instead the shell holds the single
/// monitor and hands every fresh snapshot to all of them in a fixed order, so
/// the whole window is always one consistent picture of one instant.
/// </remarks>
public sealed class ShellViewModel : Observable, IDisposable
{
    private readonly ICoreClient _core;
    private readonly IShellHost _host;
    private readonly JobMonitor _monitor;
    private Mode _mode = Mode.Verify;
    private int _mapCells = 1000;
    private bool _windowActive = true;

    /// <param name="stat">
    /// How a dropped path is sized. The Windows app passes the real filesystem;
    /// the tests pass a table. It is a parameter rather than a static call
    /// because otherwise the drop path could only be exercised against real
    /// files on a real Windows box, which is the whole of Create's input side.
    /// </param>
    public ShellViewModel(
        ICoreClient core,
        IUiDispatcher ui,
        IShellHost? host = null,
        IShellIntegration? integration = null,
        Func<string, (long Size, DateTimeOffset Modified, bool IsFolder)?>? stat = null)
    {
        _core = core;
        _host = host ?? new NullShellHost();
        Verify = new VerifyViewModel(core);
        Create = new CreateViewModel(core, stat);
        Checksums = new ChecksumsViewModel(core, stat);
        Posting = new PostingSetViewModel(core, stat);
        Queue = new QueueViewModel(core);
        Settings = new SettingsViewModel(core, integration);
        Progress = new ProgressViewModel(core);
        Progress.Finished += OnJobFinished;

        _monitor = new JobMonitor(core, ui);
        _monitor.Updated += OnSnapshot;

        CopyCommandCommand = new Command(CopyCommand);
        RevealCommand = new Command(() => _host.Reveal(RevealTarget() ?? string.Empty),
            () => RevealTarget() is not null);

        // Persist the queue where this platform keeps app data. The core has no
        // opinion about that path and says so, so the host names it.
        if (_host.QueueStorePath is { } store)
        {
            var loaded = core.OpenQueueStore(store);
            if (loaded > 0)
            {
                // A job that was running when the app quit comes back Interrupted
                // and re-runnable (plan 5.5), so landing on the Queue is the only
                // screen that explains what the user is looking at.
                Mode = Mode.Queue;
            }
            else if (loaded < 0)
            {
                // A store the core could not read is REPORTED, never passed over:
                // ignoring the negative answer left the user looking at an empty
                // queue with no word that their saved jobs and settings were not
                // loaded. The host shows this once its window can show anything.
                //
                // THE CORE'S OWN SENTENCE, when it gives one, and nothing put in
                // front of it. A refusal now means one of two different things
                // (API.md, pf_queue_open_store): a store written by a NEWER build,
                // left alone and not saved to; or an unreadable one MOVED ASIDE to
                // a name the message gives, with a fresh queue saved from then on.
                // A prefix of ours ("could not be read") is wrong for the first,
                // and anything implying nothing is saved is wrong for the second.
                // The generic line is only for a refusal that carries no reason.
                var reason = core.LastError()?.Message;
                QueueStoreError = string.IsNullOrEmpty(reason)
                    ? Strings.Fill(Strings.ErrorReadFailed, "path", store)
                    : reason;

                // And at the top of the log drawer, beside the decode failures,
                // so it outlives the dialog the host shows once.
                _decodeErrors.Add(QueueStoreError);
            }
        }

        // AFTER the store, not before it: opening the store is what loads the
        // saved settings, so the Settings screen's snapshot and the defaults
        // applied to Create and Verify were both the core's factory defaults,
        // and the first toggle then wrote those defaults over the saved ones
        // (sweep 2026-11-09 A31).
        Settings.Reload();
        ApplySettings();

        // ...and AFTER that, every CHANGED default follows into the Verify form.
        // The form is built once and reused for every set opened, so a purge or
        // keep-damaged default turned off in Settings was still submitted on the
        // next set's repair (18 Nov 2026 sweep, 02). Only the fields that moved
        // are copied, so a per-job choice made in the Options popover survives an
        // unrelated settings edit - the macOS VerifyModel.applyChangedDefaults rule.
        Settings.Changed += (before, after) => Verify.ApplyChangedDefaults(before, after);

        _monitor.Refresh();
    }

    /// <summary>
    /// Why the saved queue could not be loaded, or null. Set once at startup; the
    /// host shows it to the user.
    /// </summary>
    public string? QueueStoreError { get; }

    /// <summary>
    /// True when closing the window now would stop work: a job is running or
    /// paused. Read fresh from the core rather than from the last snapshot, so a
    /// job submitted a moment ago still counts.
    /// </summary>
    /// <remarks>
    /// Waiting jobs do not count: they are persisted and come back as they were.
    /// A running or paused one comes back Interrupted and has to start over.
    /// <para>
    /// A job HELD while queued is a waiting job too, though it reads Paused since the
    /// 18 Nov 2026 Mythos sweep: it never started, so closing loses no work. The
    /// snapshot has no field that says "held, never started", so a paused job counts
    /// as started when its clock has moved or this window has seen it running (see
    /// <see cref="StopsWork"/>); the mac app's quit question uses the same rule.
    /// </para>
    /// </remarks>
    public bool CloseNeedsConfirmation => _core.QueueSnapshot().Jobs.Any(j => StopsWork(j, _seenRunning));

    /// <summary>Jobs this window has seen Running, so a paused one is known to have started.</summary>
    private readonly HashSet<long> _seenRunning = [];

    /// <summary>Whether closing under this job stops work in progress.</summary>
    public static bool StopsWork(JobSnapshot job, IReadOnlySet<long> seenRunning) => job.State switch
    {
        JobState.Running => true,
        JobState.Paused => job.ElapsedMs > 0 || seenRunning.Contains(job.Id),
        _ => false,
    };

    public VerifyViewModel Verify { get; }

    public CreateViewModel Create { get; }

    public ChecksumsViewModel Checksums { get; }

    public PostingSetViewModel Posting { get; }

    public QueueViewModel Queue { get; }

    public SettingsViewModel Settings { get; }

    public ProgressViewModel Progress { get; }

    public Command CopyCommandCommand { get; }

    public Command RevealCommand { get; }

    public Capabilities Capabilities => _core.Capabilities;

    /// <summary>True when the core is the mock, which the window says out loud.</summary>
    public bool IsMock => _core is Parfast.Core.Mock.MockCore;

    public string MockBanner => Strings.MockBanner;

    public Mode Mode
    {
        get => _mode;
        set
        {
            // The posting-set screen does not exist for an engine without the RAR
            // half, so it cannot be selected either, not even from code.
            if (value == Mode.Posting && !Posting.IsAvailable)
            {
                return;
            }

            if (Set(ref _mode, value))
            {
                RaiseAll(nameof(IsVerify), nameof(IsCreate), nameof(IsChecksums), nameof(IsQueue),
                    nameof(IsSettings), nameof(IsPosting), nameof(LogVisible), nameof(Log));
                RevealCommand.Refresh();
            }
        }
    }

    public bool IsVerify => _mode == Mode.Verify;

    public bool IsCreate => _mode == Mode.Create;

    public bool IsChecksums => _mode == Mode.Checksums;

    public bool IsQueue => _mode == Mode.Queue;

    public bool IsSettings => _mode == Mode.Settings;

    public bool IsPosting => _mode == Mode.Posting;

    /// <summary>Whether the window shows the posting-set entry at all.</summary>
    public bool ShowPosting => Posting.IsAvailable;

    /// <summary>The log drawer, which is shared by every mode (plan section 5.2).</summary>
    public bool LogOpen
    {
        get;
        private set;
    }

    public bool LogVisible => LogOpen && _mode is Mode.Verify or Mode.Create or Mode.Checksums or Mode.Posting;

    public IReadOnlyList<string> Log
    {
        get
        {
            // Each pane's OWN job, as the mac drawer reads it (RootView.logLines).
            // It was Verify's or else the progress sheet's, and the sheet holds
            // whichever job last HAD one: a checksum verify and anything sent with
            // Add to queue never open it, so Create, Checksums and Posting showed
            // an earlier, unrelated job's transcript (18 Nov 2026 Mythos sweep,
            // M59). Queue and Settings have no drawer; the sheet's job stands in.
            var log = _mode switch
            {
                Mode.Verify => Verify.Log,
                Mode.Create => JobLog(Create.JobId),
                Mode.Checksums => JobLog(Checksums.JobId),
                Mode.Posting => JobLog(Posting.JobId),
                _ => Progress.Log,
            };

            // Decode failures go at the TOP, not the bottom. A log tail scrolls and
            // the thing that explains why the rest of it stopped moving must not be
            // the line that scrolled away.
            return _decodeErrors.Count == 0 ? log : _decodeErrors.Concat(log).ToList();
        }
    }

    /// <summary>The latest queue snapshot, for the drawer's per-pane job lookup.</summary>
    private QueueSnapshot _lastQueue = QueueSnapshot.Empty;

    private IReadOnlyList<string> JobLog(long id) =>
        id < 0 ? [] : _lastQueue.Jobs.FirstOrDefault(j => j.Id == id)?.LogTail ?? [];

    private readonly List<string> _decodeErrors = [];
    private readonly HashSet<string> _decodeErrorsSeen = new(StringComparer.Ordinal);

    /// <summary>
    /// The equivalent parfast command line.
    /// </summary>
    /// <remarks>
    /// THE CORE'S LINE WINS whenever there is a job to ask about: it carries a
    /// `command` field now (crates/parfast-ffi/API.md), and the CLI's dialect is
    /// the one thing a script user already knows. An app whose "equivalent
    /// command" is its own guess is unreproducible from a terminal, which is the
    /// whole point of showing it. The planner's line is the fallback for a form
    /// nobody has run yet.
    /// </remarks>
    public string CommandText
    {
        get
        {
            var running = _mode switch
            {
                Mode.Create => JobCommand(Create.JobId),
                Mode.Checksums => JobCommand(Checksums.JobId),
                Mode.Posting => JobCommand(Posting.JobId),
                _ => JobCommand(Verify.JobId),
            };

            if (!string.IsNullOrEmpty(running))
            {
                return running;
            }

            // A posting set has no line until the core has one: its command is the
            // PAR2 half's, which names volumes that only exist once the RAR half ran.
            return _mode switch
            {
                Mode.Create => Create.CommandText,
                Mode.Posting => string.Empty,
                _ => Verify.CommandText,
            };
        }
    }

    private string JobCommand(long id) =>
        id < 0 ? string.Empty : _monitor.Latest.Jobs.FirstOrDefault(j => j.Id == id)?.Command ?? string.Empty;

    public bool ShowCommand => Settings.ShowCommand;

    /// <summary>Whether the window has focus. A completed job notifies only when it does not.</summary>
    public bool WindowActive
    {
        get => _windowActive;
        set => Set(ref _windowActive, value);
    }

    public void ToggleLog()
    {
        LogOpen = !LogOpen;
        RaiseAll(nameof(LogOpen), nameof(LogVisible));
    }

    /// <summary>Tells Verify how many cells the block map has room for.</summary>
    public void SetMapWidth(int cells)
    {
        if (cells == _mapCells || cells <= 0)
        {
            return;
        }

        _mapCells = cells;
        Verify.Resize(cells);
    }

    /// <summary>
    /// The global drop routing of plan section 5.1. A drop while a job runs adds
    /// to the queue instead of replacing, which here means the progress sheet is
    /// not opened for it: the job is submitted and the Queue tab shows it.
    /// </summary>
    public void Drop(IReadOnlyList<string> paths)
    {
        if (paths.Count == 0)
        {
            return;
        }

        var busy = Queue.RunningCount > 0;
        switch (DropRouter.Route(paths))
        {
            case DropTarget.Verify when DropRouter.Par2Of(paths) is { } par2:
                Mode = Mode.Verify;
                Verify.Open(par2, Settings.VerifyThenRepair);
                // A refused submit answers -1, and a sheet opened on it sat blank
                // for ever (N-APP-24).
                if (!busy && Verify.JobId >= 0)
                {
                    Progress.Open(Verify.JobId);
                }

                break;

            case DropTarget.ChecksumVerify when DropRouter.ChecksumFileOf(paths) is { } file:
                Mode = Mode.Checksums;
                Checksums.Open(file);
                break;

            // Plain files dropped on the Posting pane are ITS sources; from anywhere
            // else they start a Create, as they always have. They all went to
            // Create, which also switched the window away from Posting (F40; the
            // macOS rule, AppModel.drop).
            case var _ when Mode == Mode.Posting && Posting.IsAvailable:
                Posting.Add(paths);
                break;

            // Likewise on Checksums, unless its Verify side has a file open: then
            // the drop is a new PAR2 set, as before. Add switches the pane to its
            // Create side (N-APP-21's Windows sibling; macOS AppModel.drop).
            case var _ when Mode == Mode.Checksums && (!Checksums.Verifying || Checksums.ChecksumFile is null):
                Checksums.Add(paths);
                break;

            default:
                Mode = Mode.Create;
                Create.Add(paths);
                break;
        }
    }

    /// <summary>A file handed in on the command line, by the association or the shell verb.</summary>
    public void OpenFromCommandLine(string path) => Drop([path]);

    /// <summary>Starts a posting set and shows the sheet. Add to queue starts it without one.</summary>
    public void StartPosting(bool showProgress)
    {
        var id = Posting.Start();
        if (showProgress && id >= 0)
        {
            Progress.Open(id);
        }
        else if (id >= 0)
        {
            Mode = Mode.Queue;
        }
    }

    /// <summary>Starts a create and shows the sheet. Add to queue starts it without one.</summary>
    public void StartCreate(bool showProgress)
    {
        var id = Create.Start();
        if (showProgress && id >= 0)
        {
            Progress.Open(id);
        }
        else if (id >= 0)
        {
            // Not on a refused submit (-1): the job is not in the queue, and
            // jumping there hid the form that has to be fixed (F60, N-APP-24).
            Mode = Mode.Queue;
        }
    }

    public void Dispose()
    {
        _monitor.Updated -= OnSnapshot;
        Progress.Finished -= OnJobFinished;
        _monitor.Dispose();
    }

    private void OnSnapshot(QueueSnapshot snapshot)
    {
        // Asked BEFORE the screens are updated: if this snapshot was the one that
        // could not be read, the screens are about to redraw stale data and the
        // reason should already be in the log when they do.
        if (_core.TakeDecodeError() is { } decodeError)
        {
            RecordDecodeError(decodeError);
        }

        NotifyBackgroundFinishes(snapshot);
        _lastQueue = snapshot;
        foreach (var job in snapshot.Jobs.Where(j => j.State == JobState.Running))
        {
            _seenRunning.Add(job.Id);
        }

        // Fixed order, so every screen in the window renders the same instant.
        Queue.Apply(snapshot);
        CarryOutDuePostAction(snapshot);
        Verify.Apply(snapshot, _mapCells);
        Checksums.Apply(snapshot);
        Posting.Apply(snapshot);
        Progress.Apply(snapshot);
        RaiseAll(nameof(Log), nameof(CommandText));
    }

    /// <summary>
    /// Performs the post-queue action once the core reports it due, and clears it.
    /// </summary>
    /// <remarks>
    /// CLEARED WHETHER OR NOT THE HOST MANAGED IT. If it is not cleared, the core
    /// reports it due on the next snapshot and this runs again ten times a second,
    /// which for "shut down" means a shutdown attempt per tick. A host that refuses
    /// gets one attempt and a log line, which is the behaviour a user who cancelled
    /// a shutdown expects.
    /// </remarks>
    private void CarryOutDuePostAction(QueueSnapshot snapshot)
    {
        if (!snapshot.PostActionDue || snapshot.PostAction == PostQueueAction.None)
        {
            return;
        }

        if (snapshot.PostAction == PostQueueAction.Notify)
        {
            _host.Notify(Strings.QueueWhenFinished, Strings.QueueStateDone);
        }
        else
        {
            _host.PerformPostQueueAction(snapshot.PostAction);
        }

        _core.ClearPostAction();
    }

    /// <summary>
    /// Keeps a short list of decode failures for the log drawer.
    /// </summary>
    /// <remarks>
    /// DE-DUPLICATED AND CAPPED. A core answering a shape this build cannot read
    /// answers it on EVERY poll, so an uncapped list is ten identical lines a
    /// second and the log becomes unreadable at exactly the moment somebody needs
    /// to read it. The first few distinct messages are what diagnose it; the
    /// hundredth copy of the first is not.
    /// </remarks>
    private void RecordDecodeError(string message)
    {
        // Compared on the RAW message and stored FORMATTED. The first spelling
        // compared the raw message against the formatted list, so it never matched
        // and the de-duplication did nothing at all - the cap was quietly doing the
        // whole job, which is how a broken guard hides behind a working one. The
        // seen set is what makes the comparison and the storage the same thing.
        if (!_decodeErrorsSeen.Add(message))
        {
            return;
        }

        if (_decodeErrors.Count >= 5)
        {
            return;
        }

        _decodeErrors.Add($"parfast: could not read the core's answer ({message})");
        Raise(nameof(Log));
    }

    /// <summary>Job ids seen unfinished, so a finish is noticed once, on its transition.</summary>
    private readonly HashSet<long> _unfinished = [];

    /// <summary>
    /// The completion toast for a job NOBODY HAS OPEN. Only the job the progress
    /// sheet shows raised <see cref="ProgressViewModel.Finished"/>, so a job added
    /// to the queue without its sheet finished silently (Gemini 4 sweep PF-19). A
    /// finish is a transition, so only a job this window saw unfinished counts:
    /// a queue restored with finished jobs in it toasts nothing.
    /// </summary>
    private void NotifyBackgroundFinishes(QueueSnapshot snapshot)
    {
        foreach (var job in snapshot.Jobs)
        {
            if (!job.IsFinished)
            {
                _unfinished.Add(job.Id);
                continue;
            }

            // The sheet's job is OnJobFinished's to announce, under the sheet's own
            // Notify box, whether the sheet is still open or was dismissed: Close
            // keeps the job id, so Progress.Finished still fires for it, and this
            // used to toast it a second time and ignore Notify = off (N-APP-12).
            if (_unfinished.Remove(job.Id) && Progress.JobId != job.Id)
            {
                NotifyFinished(job);
            }
        }
    }

    private void NotifyFinished(JobSnapshot job)
    {
        if (Settings.Notifications && !WindowActive)
        {
            // The shared table spells the failure as one sentence carrying both
            // the job and the reason, so the reason goes in the title and the body
            // carries the phase rather than repeating it.
            var reason = job.Error?.Message ?? job.PhaseText;
            var title = job.State == JobState.Done
                ? Strings.Fill(Strings.NotifyDoneTitle, "job", job.DisplayTitle)
                : Strings.Fill(Strings.NotifyFailed, "job", job.DisplayTitle, "reason", reason);
            _host.Notify(title, job.State == JobState.Done ? reason : string.Empty);
        }
    }

    private void OnJobFinished(JobSnapshot job)
    {
        // The sheet's own "Notify when finished" box is the per-job override; it
        // was drawn and never read (PF-19).
        if (Progress.Notify)
        {
            NotifyFinished(job);
        }

        // A job that finished WITH WARNINGS keeps its sheet open: closing it is
        // how a line saying "this was left out" would go unread.
        if (Settings.AutoCloseProgress && job.State == JobState.Done && job.Result?.Warnings is not { Count: > 0 })
        {
            Progress.Close();
        }
    }

    private void CopyCommand()
    {
        if (string.IsNullOrEmpty(CommandText))
        {
            return;
        }

        _host.SetClipboard(CommandText);

        // A button whose whole effect is invisible gets pressed twice, and then
        // the user wonders whether it worked at all. The view clears this once it
        // has shown it.
        CopyConfirmation = Strings.CommonCommandCopied;
    }

    /// <summary>Set after a successful copy; the view shows it briefly and clears it.</summary>
    public string? CopyConfirmation
    {
        get => _copyConfirmation;
        set => Set(ref _copyConfirmation, value);
    }

    private string? _copyConfirmation;

    private string? RevealTarget() => _mode switch
    {
        Mode.Verify => string.IsNullOrEmpty(Verify.Folder) ? null : Verify.Folder,
        Mode.Create => string.IsNullOrEmpty(Create.Output) ? null : Create.Output,
        Mode.Checksums => Checksums.ChecksumFile,
        Mode.Posting => string.IsNullOrEmpty(Posting.OutputDir) ? null : Posting.OutputDir,
        _ => null,
    };

    /// <summary>
    /// Applies the create defaults from Settings to the Create screen. Called at
    /// startup only: a settings change mid session must not rewrite a form the
    /// user is in the middle of filling in.
    /// </summary>
    private void ApplySettings()
    {
        var s = Settings.Current;
        var create = s.Create;
        Create.BlockMode = create.BlockAllocation == "size" ? BlockMode.Size : BlockMode.Count;
        if (create.BlockSize > 0)
        {
            // The core sends 0 for "not chosen", and a zero block size would be
            // clamped to four bytes and produce a set of a million blocks.
            Create.BlockSize = create.BlockSize;
        }

        Create.BlockCount = create.BlockCount;
        Create.RecoveryMode = create.RecoveryAllocation switch
        {
            "count" => RecoveryMode.Count,
            "size" => RecoveryMode.Size,
            _ => RecoveryMode.Percent,
        };
        Create.RecoveryPercent = create.RecoveryPercent;
        if (create.RecoveryCount > 0)
        {
            Create.RecoveryCount = create.RecoveryCount;
        }

        if (create.RecoverySize > 0)
        {
            Create.RecoverySize = create.RecoverySize;
        }

        Create.Scheme = create.Scheme;
        Create.StdNaming = create.StdNaming;
        Create.Unicode = create.Unicode;
        Create.Overwrite = create.Overwrite;

        // The posting set's PAR2 half takes the same Create defaults, as the core
        // does for a field left out (API.md, posting_set). Block count and recovery
        // only: its RAR half has posting defaults of its own and none from Settings.
        Posting.BlockCount = create.BlockCount;
        Posting.RecoveryMode = Create.RecoveryMode;
        Posting.RecoveryPercent = create.RecoveryPercent;
        if (create.RecoveryCount > 0)
        {
            Posting.RecoveryCount = create.RecoveryCount;
        }

        if (create.RecoverySize > 0)
        {
            Posting.RecoverySize = create.RecoverySize;
        }
        Verify.Options.Purge = s.General.PurgeAfterRepair;
        Verify.Options.KeepDamaged = s.General.KeepDamagedCopies;
        Verify.Options.FastSolver = s.Performance.FastSolver;
        Verify.Options.Threads = s.Performance.Threads;
        // "Verify, then repair" is NOT copied into the pane: Open reads it from
        // Settings at each open, so it arms that open only (M16).
    }
}
