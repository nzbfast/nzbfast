using Parfast.Core;
using Parfast.Core.Contracts;

namespace Parfast.ViewModels;

/// <summary>One row of the checksum verify table.</summary>
public sealed class ChecksumRow(ChecksumEntry entry) : Observable
{
    public string Name => entry.Name;

    public string Expected => entry.Expected;

    public string StatusText => entry.Status switch
    {
        "ok" => Strings.ChecksumsStatusOk,
        "mismatch" => Strings.ChecksumsStatusMismatch,
        _ => Strings.ChecksumsStatusMissing,
    };

    public bool IsOk => entry.Status == "ok";

    public bool IsMismatch => entry.Status == "mismatch";

    public bool IsMissing => entry.Status is not "ok" and not "mismatch";
}

/// <summary>
/// Checksums (plan section 5.4): two sub-modes on a segmented control, create
/// and verify, over SFV, MD5, SHA-1 and SHA-256.
/// </summary>
/// <remarks>
/// It reuses <see cref="CreateViewModel.Sources"/>'s shape rather than the class
/// itself. The Create screen's sources carry block sizing and a base path, none
/// of which a checksum file has, and inheriting it would have put PAR2
/// vocabulary on a screen that has no blocks in it.
/// </remarks>
public sealed class ChecksumsViewModel : Observable
{
    private readonly ICoreClient _core;
    private readonly Func<string, (long Size, DateTimeOffset Modified, bool IsFolder)?> _stat;
    private bool _verifying;
    private ChecksumFormat _format = ChecksumFormat.Sfv;
    private string _output = string.Empty;
    private bool _relative = true;
    private string? _checksumFile;

    // ONE JOB PER SUB-MODE (18 Nov 2026 sweep, 12). Both used to share one id and
    // one snapshot, so a create submitted after a verify overwrote the verify's
    // summary with the create's totals (one good, zero mismatched) while the
    // verify's Mismatch rows and file name stayed on screen: a green summary over
    // a failed manifest. The verify's file name, rows and summary now all come
    // from the verify job, and the create's from its own.
    private JobSnapshot? _verifyJob;
    private long _verifyJobId = -1;

    // The finished verify job whose entries Rows already holds. A finished job
    // stays in every queue snapshot, and resetting 10,000 rows on each 10-20 Hz
    // wake from some OTHER job froze the UI thread and threw away the scroll
    // position (N-APP-09). -1 = none, and every new verify resets it.
    private long _rowsJobId = -1;
    private string? _verifiedFile;
    private JobSnapshot? _createJob;
    private long _createJobId = -1;

    public ChecksumsViewModel(
        ICoreClient core,
        Func<string, (long Size, DateTimeOffset Modified, bool IsFolder)?>? stat = null)
    {
        _core = core;
        _stat = stat ?? (path =>
        {
            var file = new FileInfo(path);
            return file.Exists ? (file.Length, file.LastWriteTimeUtc, false)
                : Directory.Exists(path) ? (0L, Directory.GetLastWriteTimeUtc(path), true)
                : null;
        });
        CreateCommand = new Command(StartCreate, () => Sources.Count > 0 && !string.IsNullOrEmpty(_output));
        VerifyAgainCommand = new Command(StartVerify, () => _checksumFile is not null && !IsBusy);
    }

    public Rows<SourceRow> Sources { get; } = [];

    public Rows<ChecksumRow> Rows { get; } = [];

    public Command CreateCommand { get; }

    public Command VerifyAgainCommand { get; }

    /// <summary>False is the Create sub-mode, true is Verify.</summary>
    public bool Verifying
    {
        get => _verifying;
        set
        {
            if (Set(ref _verifying, value))
            {
                RaiseAll(nameof(Creating), nameof(HasContent), nameof(JobId), nameof(Result), nameof(IsBusy),
                    nameof(Progress), nameof(SummaryText), nameof(SummaryTone), nameof(PassFraction),
                    nameof(ShowNoDetailNote));
            }
        }
    }

    public bool Creating => !_verifying;

    public ChecksumFormat Format
    {
        get => _format;
        set
        {
            if (Set(ref _format, value))
            {
                RetargetOutput();
            }
        }
    }

    public string Output
    {
        get => _output;
        set
        {
            if (Set(ref _output, value))
            {
                CreateCommand.Refresh();
            }
        }
    }

    public bool Relative
    {
        get => _relative;
        set => Set(ref _relative, value);
    }

    /// <summary>The checksum file the Verify sub-mode's job checked.</summary>
    public string? ChecksumFile => _verifiedFile ?? _checksumFile;

    /// <summary>The job of the sub-mode on screen.</summary>
    public long JobId => _verifying ? _verifyJobId : _createJobId;

    /// <summary>The Verify sub-mode's job, which owns the rows and the summary.</summary>
    public long VerifyJobId => _verifyJobId;

    /// <summary>The Create sub-mode's job.</summary>
    public long CreateJobId => _createJobId;

    public bool HasContent => _verifying ? Rows.Count > 0 || Result is not null : Sources.Count > 0;

    /// <summary>
    /// True when a verify has finished with counts but the core gave no per-file
    /// rows, so the table would be empty and look like "no files were checked".
    /// </summary>
    /// <remarks>
    /// THE ENGINE DOES NOT CARRY THE LIST, as of 12 Sep 2026. Plan section 5.4
    /// asks for a Name | Expected | Status table; plan 4.5's snapshot carries only
    /// the three counts, and the landed ChecksumResult in parfast-session is those
    /// three and nothing else. It is recorded as an open contract gap in plan 4.5.
    /// <para>
    /// An empty table is the WRONG way to render that: it reads as a result - that
    /// nothing was checked - rather than as a missing capability. So the screen
    /// says which it is. The moment the core grows `result.checksum_entries` the
    /// rows appear and this note disappears, with no edit here.
    /// </para>
    /// </remarks>
    public bool ShowNoDetailNote => _verifying && Result is not null && Rows.Count == 0;

    public string NoDetailNote => Strings.ChecksumsNoDetail;

    /// <summary>
    /// The result of the sub-mode on screen: the verify's in Verify, where it sits
    /// beside that same job's rows and file name, and the create's in Create.
    /// </summary>
    public ChecksumResult? Result => CurrentJob?.Result?.Checksum;

    private JobSnapshot? CurrentJob => _verifying ? _verifyJob : _createJob;

    // Unfinished, not IsActive: a Queued job is busy too, or Verify again stays
    // enabled and stacks duplicate verifies behind a paused queue (N-APP-15).
    public bool IsBusy => CurrentJob is { IsFinished: false };

    public double Progress => CurrentJob?.Progress ?? 0;

    /// <remarks>
    /// A job that ENDED WITH NO RESULT says how it ended. A checksum file the core
    /// refuses (empty, not UTF-8, mixed shapes) answers Failed with an error and
    /// no result, and this read only the result, so the pane showed the file's
    /// name over an empty table, which reads as a manifest with no entries (18
    /// Nov 2026 Mythos sweep, M55). The wording is the verify pane's for the same
    /// case.
    /// </remarks>
    public string SummaryText => Result is { } r
        ? Strings.Fill(Strings.ChecksumsResult, "ok", Fmt.Count(r.Ok), "mismatch", Fmt.Count(r.Mismatch), "missing", Fmt.Count(r.Missing))
          + OmittedSuffix(r)
        : CurrentJob is { IsFinished: true } job ? EndedText(job)
        : string.Empty;

    /// <summary>
    /// "and N more" when the core capped the rows (<c>entries_omitted</c>): the table
    /// shows only what it was sent, and the counts beside it cover the whole manifest,
    /// so without this a capped table read as the whole of it. English: the shared
    /// table has no key for it yet.
    /// </summary>
    public static string OmittedSuffix(ChecksumResult result) => result.EntriesOmitted > 0
        ? $"; {Fmt.Count(result.Entries.Count)} listed, and {Fmt.Count(result.EntriesOmitted)} more"
        : string.Empty;

    public PillTone SummaryTone => Result is null
        ? CurrentJob is { State: JobState.Failed } ? PillTone.Bad : PillTone.Neutral
        : Result.Mismatch + Result.Missing == 0 ? PillTone.Good
        : Result.Mismatch > 0 ? PillTone.Bad : PillTone.Warn;

    private string EndedText(JobSnapshot job) => job.State switch
    {
        JobState.Failed => string.IsNullOrEmpty(job.Error?.Message)
            ? Strings.QueueStateFailed
            : Strings.Fill(Strings.NotifyFailed,
                "job", PathUtil.FileName(_verifying ? ChecksumFile : _output), "reason", job.Error.Message),
        JobState.Interrupted => Strings.QueueStateInterrupted,
        JobState.Cancelled => Strings.VerifyPillCancelled,
        _ => string.Empty,
    };

    /// <summary>The pass fraction the simple bar draws instead of a block map.</summary>
    public double PassFraction => Result is { Total: > 0 } r ? (double)r.Ok / r.Total : 0;

    public void Add(IEnumerable<string> paths)
    {
        Verifying = false;
        foreach (var path in paths)
        {
            if (Sources.Any(s => string.Equals(s.Path, path, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            if (_stat(path) is { } stat)
            {
                Sources.Add(new SourceRow(path, stat.Size, stat.Modified, stat.IsFolder, true));
            }
        }

        RetargetOutput();
        RaiseAll(nameof(HasContent));
        CreateCommand.Refresh();
    }

    /// <summary>Opens a checksum file, which is what a .sfv drop does.</summary>
    public void Open(string path)
    {
        _checksumFile = path;
        Verifying = true;
        Format = FormatOf(path);
        Rows.Clear();
        StartVerify();
        Raise(nameof(ChecksumFile));
    }

    public void Apply(QueueSnapshot queue)
    {
        var verify = _verifyJobId >= 0 ? queue.Jobs.FirstOrDefault(j => j.Id == _verifyJobId) : null;
        var create = _createJobId >= 0 ? queue.Jobs.FirstOrDefault(j => j.Id == _createJobId) : null;
        if (verify is null && create is null)
        {
            return;
        }

        if (create is not null)
        {
            _createJob = create;
        }

        if (verify is not null)
        {
            _verifyJob = verify;

            // The rows are the VERIFY job's and only its: a create's result carries
            // totals and no rows, and must never touch them.
            if (verify.Result?.Checksum?.Entries.Count > 0 && _rowsJobId != verify.Id)
            {
                Rows.Reset(verify.Result.Checksum.Entries.Select(e => new ChecksumRow(e)));
                if (verify.IsFinished)
                {
                    _rowsJobId = verify.Id;
                }
            }
        }

        RaiseAll(nameof(Result), nameof(IsBusy), nameof(Progress), nameof(SummaryText), nameof(SummaryTone),
            nameof(PassFraction), nameof(HasContent), nameof(ShowNoDetailNote), nameof(NoDetailNote));
        VerifyAgainCommand.Refresh();
    }

    public static ChecksumFormat FormatOf(string path) => PathUtil.Extension(path).ToLowerInvariant() switch
    {
        ".md5" => ChecksumFormat.Md5,
        ".sha1" => ChecksumFormat.Sha1,
        ".sha256" => ChecksumFormat.Sha256,
        _ => ChecksumFormat.Sfv,
    };

    public static string ExtensionOf(ChecksumFormat format) => format switch
    {
        ChecksumFormat.Md5 => ".md5",
        ChecksumFormat.Sha1 => ".sha1",
        ChecksumFormat.Sha256 => ".sha256",
        _ => ".sfv",
    };

    private void StartCreate()
    {
        _createJob = null;
        _createJobId = _core.Submit(JobSpec.ForChecksumCreate(new ChecksumCreateSpec
        {
            Sources = Sources.Select(s => new SourceSpec { Path = s.Path, Recursive = s.IsFolder ? true : null })
                .ToList(),
            Format = _format,
            Output = _output,
            Relative = _relative,
        }));
        RaiseAll(nameof(JobId), nameof(Result), nameof(IsBusy), nameof(Progress), nameof(SummaryText),
            nameof(SummaryTone), nameof(PassFraction), nameof(HasContent));
    }

    private void StartVerify()
    {
        if (_checksumFile is null)
        {
            return;
        }

        // A new verify starts from nothing: the previous verify's rows, summary
        // and file name belong to a different result.
        _verifyJob = null;
        _verifiedFile = _checksumFile;
        _rowsJobId = -1;
        Rows.Clear();
        // Forget the old id BEFORE submitting: the submit wakes the poll, which
        // can run before Submit returns, and with the old id still here it
        // refilled the previous verify's rows under the new one.
        _verifyJobId = -1;
        _verifyJobId = _core.Submit(JobSpec.ForChecksumVerify(new ChecksumVerifySpec { File = _checksumFile }));
        RaiseAll(nameof(JobId), nameof(ChecksumFile), nameof(Result), nameof(IsBusy), nameof(Progress),
            nameof(SummaryText), nameof(SummaryTone), nameof(PassFraction), nameof(HasContent),
            nameof(ShowNoDetailNote));
    }

    /// <summary>
    /// Keeps the output name in step with the format and the sources, without
    /// overwriting a path the user typed: the check is whether the current value
    /// is one this method itself produced.
    /// </summary>
    private void RetargetOutput()
    {
        if (Sources.Count == 0)
        {
            return;
        }

        var parent = CreateViewModel.CommonParent(Sources.Select(s => s.Path).ToList());
        if (parent is null)
        {
            return;
        }

        var stem = CreateViewModel.CommonStem(Sources.Select(s => s.Name).ToList());
        if (string.IsNullOrEmpty(stem))
        {
            stem = PathUtil.FileName(parent);
        }

        if (string.IsNullOrEmpty(stem))
        {
            // A drive root has no name to fall back on; "D:\.sfv" was the answer (N-APP-24).
            stem = "checksums";
        }

        var suggested = PathUtil.Combine(parent, stem + ExtensionOf(_format));
        var wasSuggested = string.IsNullOrEmpty(_output)
            || DropRouter.IsChecksumFile(_output)
               && string.Equals(
                   PathUtil.FileNameWithoutExtension(_output), stem, StringComparison.OrdinalIgnoreCase);

        if (wasSuggested)
        {
            Output = suggested;
        }
    }
}
