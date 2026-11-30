using Parfast.Core;
using Parfast.Core.Contracts;
using Parfast.Core.Mock;
using Parfast.ViewModels;
using Xunit;

namespace Parfast.Tests;

/// <summary>
/// The Windows findings of the 18 Nov 2026 Mythos parfast sweep, lane H
/// (research/sweep-2026-11-18-mythos-parfast/verify-H-desktop-native.md):
/// M14, M15, M16, M17 (the shell half), M55, M56, M59, M60, M61 and M62.
/// </summary>
public class MythosSweep18NovTests
{
    private static (long Size, DateTimeOffset Modified, bool IsFolder)? FakeStat(string path) =>
        PathUtil.Extension(path).Length == 0
            ? (0L, DateTimeOffset.UnixEpoch, true)
            : (256L * 1024 * 1024, DateTimeOffset.UnixEpoch, false);

    private static (ShellViewModel Shell, MockCore Core) New(MockCore? core = null)
    {
        core ??= new MockCore(clock: false);
        var shell = new ShellViewModel(core, new ImmediateDispatcher(), new NullShellHost(), null, FakeStat);
        return (shell, core);
    }

    private static void Drain(MockCore core)
    {
        for (var i = 0; i < 60; i++)
        {
            core.Advance(TimeSpan.FromSeconds(1));
            var queue = core.QueueSnapshot();
            if (queue.RunningCount == 0 && queue.WaitingCount == 0)
            {
                break;
            }
        }

        core.Advance(TimeSpan.Zero);
    }

    private static void RemoveAll(CreateViewModel create)
    {
        create.Selected.Clear();
        create.Selected.AddRange(create.Sources);
        create.RemoveCommand.Execute(null);
    }

    // ---- M14: the autofill follows every source, not the first one ----

    [Fact]
    public void AMultiFileDropIsNamedAfterTheCommonStemAndNotTheFirstFile()
    {
        var (shell, _) = New();
        shell.Drop([@"D:\work\x.part1.rar", @"D:\work\x.part2.rar", @"D:\work\x.part3.rar"]);

        Assert.Equal(3, shell.Create.Sources.Count);
        Assert.Equal(@"D:\work\x.par2", shell.Create.Output);
        Assert.Equal(@"D:\work", shell.Create.BasePath);
    }

    [Fact]
    public void FilesFromTwoFoldersGetTheirCommonParentAsTheBase()
    {
        var (shell, _) = New();
        shell.Drop([@"D:\work\a\one.mkv", @"D:\work\b\two.mkv"]);

        Assert.Equal(@"D:\work", shell.Create.BasePath);
        Assert.Equal(@"D:\work\work.par2", shell.Create.Output);
    }

    [Fact]
    public void ASecondSetFromAnotherFolderDoesNotKeepTheFirstSetsOutput()
    {
        var (shell, _) = New();
        shell.Drop([@"D:\A\movie.mkv"]);
        Assert.Equal(@"D:\A\movie.par2", shell.Create.Output);

        RemoveAll(shell.Create);
        shell.Create.Add([@"E:\B\show.mkv"]);

        Assert.Equal(@"E:\B\show.par2", shell.Create.Output);
        Assert.Equal(@"E:\B", shell.Create.BasePath);
    }

    /// <summary>The other half of the rule: a name the user set is never replaced.</summary>
    [Fact]
    public void ATypedOutputAndBaseSurviveLaterSources()
    {
        var (shell, _) = New();
        shell.Drop([@"D:\work\a.mkv"]);
        shell.Create.Output = @"D:\sets\mine.par2";
        shell.Create.BasePath = @"D:\";

        shell.Create.Add([@"D:\work\b.mkv", @"F:\elsewhere\c.mkv"]);

        Assert.Equal(@"D:\sets\mine.par2", shell.Create.Output);
        Assert.Equal(@"D:\", shell.Create.BasePath);
    }

    /// <summary>
    /// A blur over an untouched box writes back the value it shows. That must not
    /// count as the user's edit, or the first focus would end the autofill.
    /// </summary>
    [Fact]
    public void WritingBackTheShownValueIsNotAnEdit()
    {
        var (shell, _) = New();
        shell.Drop([@"D:\work\a.mkv"]);
        shell.Create.Output = shell.Create.Output;
        shell.Create.BasePath = shell.Create.BasePath;

        shell.Create.Add([@"D:\work\b.mkv"]);

        Assert.Equal(@"D:\work\work.par2", shell.Create.Output);
    }

    [Fact]
    public void ThePostingSetFollowsEverySourceToo()
    {
        var (shell, _) = New();
        var p = shell.Posting;
        p.Add([@"D:\post\x.part1.rar", @"D:\post\x.part2.rar"]);
        Assert.Equal("x", p.Name);
        Assert.Equal(@"D:\post", p.OutputDir);

        p.Selected.AddRange(p.Sources);
        p.RemoveCommand.Execute(null);
        p.Add([@"E:\other\film.mkv"]);
        Assert.Equal("film", p.Name);
        Assert.Equal(@"E:\other", p.OutputDir);

        p.Name = "Movie.2026";
        p.OutputDir = @"F:\out";
        p.Add([@"E:\other\extras.mkv"]);
        Assert.Equal("Movie.2026", p.Name);
        Assert.Equal(@"F:\out", p.OutputDir);
    }

    // ---- M15: one unreadable child folder no longer loses the row ----

    [Fact]
    public void AFolderWithAnUnreadableChildStillStatsAndCountsWhatItCanRead()
    {
        if (OperatingSystem.IsWindows())
        {
            // The deny is a chmod here; a Windows run would need an ACL, which this
            // test does not build. The macOS and Linux runs carry the check.
            Console.WriteLine("M15 stat test: skipped on Windows (needs a deny ACE).");
            return;
        }

        var root = Path.Combine(Path.GetTempPath(), "pf-m15-" + Guid.NewGuid().ToString("N"));
        var denied = Path.Combine(root, "denied");
        Directory.CreateDirectory(denied);
        File.WriteAllBytes(Path.Combine(root, "readable.bin"), new byte[1000]);
        File.WriteAllBytes(Path.Combine(denied, "hidden.bin"), new byte[50]);
        File.SetUnixFileMode(denied, UnixFileMode.None);
        try
        {
            // The precondition, and the negative control: the overload the three
            // copies used throws on this tree. Running as root it does not, and the
            // test cannot say anything, so it says that.
            try
            {
                _ = new DirectoryInfo(root).EnumerateFiles("*", SearchOption.AllDirectories).Sum(f => f.Length);
                Console.WriteLine("M15 stat test: the deny did not take (root?), nothing to check.");
                return;
            }
            catch (UnauthorizedAccessException)
            {
                // Expected: this is the defect.
            }

            var stat = SourceStat.Stat(root);
            Assert.NotNull(stat);
            Assert.True(stat.Value.IsFolder);
            Assert.Equal(1000, stat.Value.Size);

            // And through the pane: the row appears.
            var create = new CreateViewModel(new MockCore(clock: false));
            create.Add([root]);
            Assert.Single(create.Sources);
        }
        finally
        {
            File.SetUnixFileMode(denied, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void APathThatDoesNotExistStillHasNoRow()
    {
        Assert.Null(SourceStat.Stat(Path.Combine(Path.GetTempPath(), "pf-m15-absent-" + Guid.NewGuid().ToString("N"))));
    }

    // ---- M16: verify, then repair arms the open and nothing after it ----

    private static int Repairs(MockCore core) => core.Submitted.Count(s => s.Kind == JobKind.Repair);

    [Fact]
    public void VerifyAgainDoesNotRepairOnItsOwn()
    {
        var (shell, core) = New();
        shell.Settings.VerifyThenRepair = true;
        shell.Drop([@"D:\sets\damaged.par2"]);
        Drain(core);
        Drain(core);

        // The open's own verify did fire its repair: that half still works.
        Assert.Equal(1, Repairs(core));

        // The mock answers this set Repairable on every verify. A later verify of
        // it must stay a verify, whatever the setting.
        Assert.True(shell.Verify.VerifyAgainCommand.CanExecute(null));
        shell.Verify.VerifyAgainCommand.Execute(null);
        Drain(core);
        Drain(core);
        Assert.Equal(JobKind.Verify, core.Submitted[^1].Kind);
        Assert.Equal(1, Repairs(core));
    }

    [Fact]
    public void TurningTheSettingOffBeforeTheNextOpenIsHonoured()
    {
        var (shell, core) = New();
        shell.Settings.VerifyThenRepair = true;
        shell.Drop([@"D:\sets\damaged.par2"]);
        Drain(core);
        Drain(core);
        Assert.Equal(1, Repairs(core));

        shell.Settings.VerifyThenRepair = false;
        shell.Drop([@"D:\sets\damaged.par2"]);
        Drain(core);
        Drain(core);
        Assert.Equal(1, Repairs(core));
    }

    // ---- M17: one unreadable job no longer blanks the queue ----

    [Fact]
    public void AU64PastLongInOneJobSaturatesAndTheRestOfTheQueueReads()
    {
        var queue = ParfastJson.ReadQueue("""
            {"paused":false,"concurrency":2,"post_action":"shutdown","jobs":[
              {"id":7,"kind":"verify","state":"done","title":"hostile.par2",
               "elapsed_ms":50,"rate_bytes_per_s":18446744073709551615},
              {"id":8,"kind":"create","state":"running","title":"good.par2","rate_bytes_per_s":1048576}]}
            """, out var error);

        Assert.Null(error);
        Assert.NotNull(queue);
        Assert.Equal(2, queue.Jobs.Count);
        Assert.Equal(long.MaxValue, queue.Jobs[0].RateBytesPerS);
        Assert.Equal(1048576, queue.Jobs[1].RateBytesPerS);
        Assert.Equal(JobState.Running, queue.Jobs[1].State);
        Assert.Equal(PostQueueAction.Shutdown, queue.PostAction);
        Assert.Equal(2, queue.Concurrency);
    }

    [Fact]
    public void AFieldThisBuildCannotReadCostsThatFieldAndNotTheQueue()
    {
        // The second trigger the finder named: a non-ISO added_at in a restored store.
        var queue = ParfastJson.ReadQueue("""
            {"jobs":[
              {"id":1,"kind":"verify","state":"done","title":"a.par2","added_at":"yesterday"},
              {"id":2,"kind":"verify","state":"running","title":"b.par2","added_at":"2026-11-18T10:00:00Z"}]}
            """, out var error);

        Assert.NotNull(queue);
        Assert.Equal([1L, 2L], queue.Jobs.Select(j => j.Id));
        Assert.Null(queue.Jobs[0].AddedAt);
        Assert.Equal("a.par2", queue.Jobs[0].Title);
        Assert.Equal(JobState.Done, queue.Jobs[0].State);
        Assert.NotNull(queue.Jobs[1].AddedAt);

        // And it is SAID, for the log drawer.
        Assert.NotNull(error);
        Assert.Contains("job 1", error, StringComparison.Ordinal);
        Assert.Contains("added_at", error, StringComparison.Ordinal);

        // The old whole-document read fails this document outright: the defect.
        Assert.Null(ParfastJson.TryRead<QueueSnapshot>("""
            {"jobs":[{"id":1,"added_at":"yesterday"},{"id":2}]}
            """, out _));
    }

    [Fact]
    public void AJobWhoseIdCannotBeReadIsLeftOutRatherThanGuessed()
    {
        var queue = ParfastJson.ReadQueue("""
            {"jobs":[{"id":"seven","kind":"verify","state":"done"},{"id":3,"kind":"verify","state":"done"}]}
            """, out var error);

        Assert.NotNull(queue);
        Assert.Equal([3L], queue.Jobs.Select(j => j.Id));
        Assert.NotNull(error);
    }

    [Fact]
    public void ADocumentThatIsNotJsonIsStillNull()
    {
        Assert.Null(ParfastJson.ReadQueue("{\"jobs\":[", out var error));
        Assert.NotNull(error);
        Assert.Null(ParfastJson.ReadQueue(string.Empty, out _));
    }

    // ---- M55: a checksum verify that failed says so ----

    [Fact]
    public void AFailedChecksumVerifyShowsItsReason()
    {
        var core = new MockCore(clock: false);
        var checksums = new ChecksumsViewModel(core, FakeStat);
        checksums.Open(@"D:\x\empty.sfv");
        var id = checksums.JobId;
        Assert.True(id >= 0);

        checksums.Apply(new QueueSnapshot
        {
            Jobs =
            [
                new JobSnapshot
                {
                    Id = id,
                    Kind = JobKind.ChecksumVerify,
                    State = JobState.Failed,
                    Error = new JobError { Code = "empty", Message = "the checksum file lists no entries" },
                },
            ],
        });

        Assert.Contains("the checksum file lists no entries", checksums.SummaryText, StringComparison.Ordinal);
        Assert.Contains("empty.sfv", checksums.SummaryText, StringComparison.Ordinal);
        Assert.Equal(PillTone.Bad, checksums.SummaryTone);
    }

    [Fact]
    public void ADroppedSha512IsASourceAndNotAChecksumFile()
    {
        Assert.Equal(DropTarget.Create, DropRouter.Route([@"D:\x\set.sha512"]));
        Assert.Equal(DropTarget.ChecksumVerify, DropRouter.Route([@"D:\x\set.sha256"]));
    }

    // ---- M56: a focus and blur with no typing changes nothing ----

    [Fact]
    public void AnUntouchedSizeBoxDoesNotRoundItsValue()
    {
        var create = new CreateViewModel(new MockCore(clock: false));
        create.BlockSize = 5_000_000;
        create.BlockSizeText = Fmt.Bytes(5_000_000);
        Assert.Equal(5_000_000, create.BlockSize);

        create.RecoverySize = 1_000_000;
        create.RecoverySizeText = Fmt.Bytes(1_000_000);
        Assert.Equal(1_000_000, create.RecoverySize);

        var posting = new PostingSetViewModel(new MockCore(clock: false));
        posting.VolumeSize = 50_000_000;
        posting.VolumeSizeText = Fmt.Bytes(50_000_000);
        Assert.Equal(50_000_000, posting.VolumeSize);

        posting.RecoverySize = 1_000_000;
        posting.RecoverySizeText = Fmt.Bytes(1_000_000);
        Assert.Equal(1_000_000, posting.RecoverySize);

        // A real edit is still an edit.
        create.BlockSizeText = "4 MiB";
        Assert.Equal(4L * 1024 * 1024, create.BlockSize);
        Assert.Equal(5_000_000, Fmt.ParseSizeEdit(" 4.77 MiB ", 5_000_000));
        Assert.Equal(5_001_707, Fmt.ParseSizeEdit("4.77 MiB", 4_194_304));
    }

    // ---- M59: the drawer shows the page's own job ----

    [Fact]
    public void TheChecksumsDrawerShowsTheChecksumJobAndNotTheSheetsLastJob()
    {
        var (shell, core) = New();
        shell.Drop([@"D:\sets\damaged.par2"]);
        Assert.True(shell.Progress.IsOpen);
        var sheetJob = shell.Progress.JobId;
        Drain(core);

        shell.Drop([@"D:\sets\files.sfv"]);
        Assert.Equal(Mode.Checksums, shell.Mode);
        var checksumJob = shell.Checksums.JobId;
        Assert.NotEqual(sheetJob, checksumJob);
        Drain(core);

        var expected = core.QueueSnapshot().Jobs.Single(j => j.Id == checksumJob).LogTail;
        var sheet = core.QueueSnapshot().Jobs.Single(j => j.Id == sheetJob).LogTail;
        Assert.NotEqual(sheet, expected);
        Assert.Equal(expected, shell.Log);
    }

    // ---- M60: a job last seen Queued still raises Finished ----

    [Fact]
    public void AJobLastSeenQueuedRaisesFinishedOnceWhenItIsNextSeenDone()
    {
        var progress = new ProgressViewModel(new MockCore(clock: false));
        var fired = 0;
        progress.Finished += _ => fired++;
        progress.Open(5);

        QueueSnapshot At(JobState state) => new()
        {
            Jobs = [new JobSnapshot { Id = 5, Kind = JobKind.Verify, State = state }],
        };

        progress.Apply(At(JobState.Queued));
        Assert.Equal(0, fired);
        progress.Apply(At(JobState.Done));
        Assert.Equal(1, fired);

        // Once: a finished job keeps reporting itself on every poll.
        progress.Apply(At(JobState.Done));
        Assert.Equal(1, fired);
    }

    // ---- M61: Scan another folder while busy keeps nothing ----

    [Fact]
    public void ScanAnotherFolderWhileTheSetIsBusyAddsNoFolder()
    {
        var (shell, core) = New();
        shell.Drop([@"D:\sets\damaged.par2"]);
        core.Advance(TimeSpan.FromMilliseconds(200));
        Assert.True(shell.Verify.IsBusy, "the verify should be running for this test");

        Assert.False(shell.Verify.ScanAnotherFolder(@"E:\more"));
        Assert.Empty(shell.Verify.ExtraDirs);

        Drain(core);
        var before = core.Submitted.Count;
        Assert.True(shell.Verify.ScanAnotherFolder(@"E:\more"));
        Assert.Equal([@"E:\more"], shell.Verify.ExtraDirs);
        Assert.Equal(before + 1, core.Submitted.Count);
        Assert.Equal([@"E:\more"], core.Submitted[^1].Verify!.ExtraDirs);
    }

    // ---- second wave: the core contract items lane L5 landed ----

    /// <summary>
    /// A plan the core REFUSES (<c>bad_block_size</c>, <c>block_count_below_files</c>)
    /// shows its message and holds Create; it used to come back as an empty preview
    /// that said nothing, with Create still enabled.
    /// </summary>
    [Fact]
    public void ARefusedPlanSaysWhyAndHoldsCreate()
    {
        var (shell, _) = New();
        shell.Drop([@"D:\work\a.mkv", @"D:\work\b.mkv", @"D:\work\c.mkv"]);
        var create = shell.Create;
        Assert.False(create.PlanRefused);
        Assert.True(create.CreateCommand.CanExecute(null));

        create.BlockMode = BlockMode.Count;
        create.BlockCount = 2;
        Assert.True(create.PlanRefused);
        Assert.Contains("fewer than the 3 files", create.Warnings[0], StringComparison.Ordinal);
        Assert.False(create.CreateCommand.CanExecute(null));
        Assert.False(create.AddToQueueCommand.CanExecute(null));

        create.BlockCount = 3;
        Assert.False(create.PlanRefused);
        Assert.True(create.CreateCommand.CanExecute(null));
    }

    /// <summary>"and N more" when the core capped the rows (<c>entries_omitted</c>).</summary>
    [Fact]
    public void ACappedChecksumTableSaysHowManyMoreThereAre()
    {
        var result = ParfastJson.Read<ChecksumResult>("""
            {"ok":3,"mismatch":0,"missing":12000,
             "entries":[{"name":"a","expected":"x","status":"missing"}],"entries_omitted":12002}
            """)!;
        Assert.Equal(12002, result.EntriesOmitted);
        Assert.Equal("; 1 listed, and 12,002 more", ChecksumsViewModel.OmittedSuffix(result));
        Assert.Equal(string.Empty, ChecksumsViewModel.OmittedSuffix(result with { EntriesOmitted = 0 }));
    }

    /// <summary>
    /// A job HELD while queued reads <c>paused</c> and must be resumable from the sheet,
    /// also for a create under an engine without <c>pause_in_fold</c>; and a queued job
    /// can be paused, which the gate's own Queued arm said and could never reach.
    /// </summary>
    [Fact]
    public void AHeldQueuedJobCanBeResumedAndAQueuedOneCanBePaused()
    {
        var core = new MockCore { Capabilities = new MockCore(clock: false).Capabilities with { Pause = true, PauseInFold = false } };
        var progress = new ProgressViewModel(core);
        progress.Open(5);

        QueueSnapshot At(JobState state) => new()
        {
            Jobs = [new JobSnapshot { Id = 5, Kind = JobKind.Create, State = state, PhaseText = "Waiting for the job ahead to finish" }],
        };

        progress.Apply(At(JobState.Queued));
        Assert.True(progress.CanPause, "a queued create cannot be paused");

        progress.Apply(At(JobState.Paused));
        Assert.True(progress.IsPaused);
        Assert.True(progress.CanPause, "a held create cannot be resumed");
        Assert.Equal(Strings.ProgressResume, progress.PauseText);

        // Running, with no pause_in_fold, is still the honest "no".
        progress.Apply(At(JobState.Running));
        Assert.False(progress.CanPause);
    }

    /// <summary>
    /// A job HELD while queued reads Paused and is a WAITING job: closing loses no work,
    /// so it asks nothing. A job paused after it started does ask.
    /// </summary>
    [Fact]
    public void AHeldJobThatNeverStartedDoesNotNeedTheCloseQuestion()
    {
        var held = new JobSnapshot { Id = 4, Kind = JobKind.Create, State = JobState.Paused, ElapsedMs = 0 };
        Assert.False(ShellViewModel.StopsWork(held, new HashSet<long>()));
        Assert.True(ShellViewModel.StopsWork(held, new HashSet<long> { 4 }));
        Assert.True(ShellViewModel.StopsWork(held with { ElapsedMs = 1200 }, new HashSet<long>()));
        Assert.True(ShellViewModel.StopsWork(held with { State = JobState.Running }, new HashSet<long>()));
        Assert.False(ShellViewModel.StopsWork(held with { State = JobState.Queued }, new HashSet<long>()));
    }

    /// <summary>
    /// No recovery is <c>-c0</c> (an index-only set) and a 0 thread or memory knob is
    /// unset, as the engine's planner spells them: the create refuses <c>-r0</c>,
    /// <c>-rk0</c>, <c>-t0</c> and <c>-m0</c> since the sweep's M41.
    /// </summary>
    [Fact]
    public void NoRecoveryIsDashC0AndAZeroKnobIsUnset()
    {
        var sources = new List<PlannedSource> { new(@"C:\set\a.bin", 10L * 1024 * 1024) };
        CreateSpec Spec(RecoverySpec recovery) => new()
        {
            Sources = [new SourceSpec { Path = @"C:\set" }],
            Output = @"C:\set\set.par2",
            Block = BlockSpec.BySize(1024 * 1024),
            Recovery = recovery,
            Volumes = VolumeSpec.Pow2(),
            Perf = new PerfSpec { Threads = 0, MemoryMb = 0 },
        };

        foreach (var none in new[] { RecoverySpec.ByPercent(0), RecoverySpec.ByPercent(0.4), RecoverySpec.BySize(0) })
        {
            var plan = MockPlanner.Plan(Spec(none), sources);
            Assert.Equal(0, plan.RecoveryBlocks);
            Assert.Single(plan.Files);
            Assert.Contains(" -c0", plan.Command, StringComparison.Ordinal);
            Assert.DoesNotContain(" -r", plan.Command, StringComparison.Ordinal);
            Assert.DoesNotContain(" -t", plan.Command, StringComparison.Ordinal);
            Assert.DoesNotContain(" -m", plan.Command, StringComparison.Ordinal);
        }
    }

    /// <summary>
    /// A first recovery block past the CLI parser's 32768 is refused as <c>bad_plan</c> in
    /// the parser's words, and the Create pane cannot reach it: the field clamps there.
    /// </summary>
    [Fact]
    public void AFirstRecoveryBlockPastTheParsersCeilingIsRefusedAndUnreachable()
    {
        var sources = new List<PlannedSource> { new(@"C:\set\a.bin", 10L * 1024 * 1024) };
        var spec = new CreateSpec
        {
            Sources = [new SourceSpec { Path = @"C:\set" }],
            Output = @"C:\set\set.par2",
            Block = BlockSpec.BySize(1024 * 1024),
            Recovery = RecoverySpec.ByCount(1),
            Volumes = VolumeSpec.Pow2(),
            FirstRecoveryBlock = 40_000,
        };
        var refused = MockPlanner.Plan(spec, sources).Refused;
        Assert.Equal("bad_plan", refused?.Code);
        Assert.Equal("Invalid first block option: -f40000", refused!.Message);
        Assert.Null(MockPlanner.Plan(spec with { FirstRecoveryBlock = 32_768 }, sources).Refused);

        var create = new CreateViewModel(new MockCore(clock: false));
        create.FirstRecoveryBlock = 65_535;
        Assert.Equal(32_768, create.FirstRecoveryBlock);
    }

    // ---- M62: the comment now says what the code does ----

    [Fact]
    public void ExtensionKeepsTheCaseThePathSpells() =>
        Assert.Equal(".PAR2", PathUtil.Extension(@"D:\x\SET.PAR2"));
}
