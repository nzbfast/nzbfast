using System.Collections.Specialized;
using Parfast.Core;
using Parfast.Core.Contracts;
using Parfast.Core.Mock;
using Parfast.ViewModels;
using Xunit;

namespace Parfast.Tests;

/// <summary>
/// The Windows findings of the two 19 Nov 2026 sweeps: N-APP-07 to 16, 23 and
/// 24, and F05, F34, F36 to F40, F59 and F60. N-APP-07 / F05 and N-APP-13 live in WinUI
/// pages and have no headless test; everything they touch that is not a control
/// is covered here.
/// </summary>
public class Sweep19NovTests
{
    private static (long Size, DateTimeOffset Modified, bool IsFolder)? FakeStat(string path) =>
        PathUtil.Extension(path).Length == 0
            ? (0L, DateTimeOffset.UnixEpoch, true)
            : (256L * 1024 * 1024, DateTimeOffset.UnixEpoch, false);

    private static (ShellViewModel Shell, MockCore Core) New(IShellHost? host = null)
    {
        var core = new MockCore(clock: false);
        var shell = new ShellViewModel(core, new ImmediateDispatcher(), host ?? new NullShellHost(), null, FakeStat);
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

    /// <summary>
    /// A wake with nothing changed. The sheet opens AFTER the submit returns, and a
    /// paused mock queue never wakes again; in the field the job a queued job waits
    /// behind is what keeps the polls coming.
    /// </summary>
    private static void Nudge(MockCore core) => core.SetQueuePaused(core.QueueSnapshot().Paused);

    // ---- N-APP-08 / F34: a wire-saturated duration formats instead of throwing ----

    [Theory]
    [InlineData(long.MaxValue)]
    [InlineData(922_337_203_685_478L)]
    [InlineData(922_337_203_685_477L)]
    public void ASaturatedDurationFormatsAtTheCeiling(long ms)
    {
        Assert.Equal("256204778:48:05", Fmt.Duration(ms));
    }

    // ---- N-APP-09: a finished checksum verify's rows are not rebuilt every poll ----

    [Fact]
    public void AFinishedChecksumVerifyDoesNotResetItsRowsOnLaterPolls()
    {
        var (shell, core) = New();
        shell.Checksums.Open(@"D:\sets\damaged.sfv");
        Drain(core);
        Assert.NotEmpty(shell.Checksums.Rows);

        var events = 0;
        NotifyCollectionChangedEventHandler count = (_, _) => events++;
        shell.Checksums.Rows.CollectionChanged += count;

        // Another job running is what drives the polls in the field.
        shell.Drop([@"D:\work\a.bin"]);
        shell.StartCreate(showProgress: false);
        for (var i = 0; i < 5; i++)
        {
            core.Advance(TimeSpan.FromSeconds(1));
        }

        shell.Checksums.Rows.CollectionChanged -= count;
        Assert.Equal(0, events);
    }

    [Fact]
    public void VerifyAgainOnAChecksumFileRepopulatesTheRows()
    {
        var (shell, core) = New();
        shell.Checksums.Open(@"D:\sets\damaged.sfv");
        Drain(core);
        var first = shell.Checksums.Rows.Count;
        Assert.True(first > 0);

        shell.Checksums.VerifyAgainCommand.Execute(null);
        Assert.Empty(shell.Checksums.Rows);
        Drain(core);
        Assert.Equal(first, shell.Checksums.Rows.Count);
    }

    // ---- N-APP-10 / F59: the salvage loop tries the cleaned object ----

    [Fact]
    public void AJobWithTwoOfThreeFieldsUnreadableIsStillRead()
    {
        var queue = ParfastJson.ReadQueue(
            """{"jobs":[{"id":1,"progress":"bad","added_at":"yesterday"}]}""", out var error);

        Assert.NotNull(queue);
        Assert.Equal(1, Assert.Single(queue!.Jobs).Id);
        Assert.NotNull(error);
    }

    // ---- N-APP-12: a dismissed sheet's job toasts once, and only if asked ----

    [Theory]
    [InlineData(true, 1)]
    [InlineData(false, 0)]
    public void ADismissedSheetsJobFollowsItsNotifyBox(bool notify, int toasts)
    {
        var host = new NullShellHost();
        var (shell, core) = New(host);
        shell.WindowActive = false;
        shell.Drop([@"D:\work\a.bin"]);
        shell.StartCreate(showProgress: true);
        shell.Progress.Notify = notify;
        core.Advance(TimeSpan.FromSeconds(1));
        shell.Progress.Close();

        Drain(core);

        Assert.Equal(toasts, host.Notifications.Count);
    }

    // ---- N-APP-14: Comment, Overwrite and Unicode recompute the preview ----

    [Fact]
    public void TogglingOverwriteUpdatesTheCommand()
    {
        var (shell, _) = New();
        shell.Drop([@"D:\work\a.bin"]);
        shell.Create.Overwrite = false;
        var off = shell.Create.CommandText;
        shell.Create.Overwrite = true;
        var on = shell.Create.CommandText;

        Assert.NotEqual(off, on);
    }

    [Fact]
    public void EditingTheCommentUpdatesTheCommand()
    {
        var (shell, _) = New();
        shell.Drop([@"D:\work\a.bin"]);
        var before = shell.Create.CommandText;
        shell.Create.Comment = "made for the test";

        Assert.NotEqual(before, shell.Create.CommandText);
    }

    // ---- N-APP-15 / F36 / F37: a Queued job is busy and cancellable ----

    [Fact]
    public void AQueuedJobOnTheSheetCanBeCancelled()
    {
        var (shell, core) = New();
        core.SetQueuePaused(true);
        shell.Drop([@"D:\work\a.bin"]);
        shell.StartCreate(showProgress: true);
        Nudge(core);

        Assert.True(shell.Progress.IsOpen);
        Assert.False(shell.Progress.IsActive, "the job should still be queued for this test");
        Assert.True(shell.Progress.CanCancel);
        Assert.True(shell.Progress.CancelCommand.CanExecute(null));
    }

    [Fact]
    public void AQueuedVerifyIsBusySaysSoAndCannotBeStackedAgain()
    {
        var (shell, core) = New();
        core.SetQueuePaused(true);
        shell.Drop([@"D:\sets\damaged.par2"]);
        Nudge(core);

        Assert.True(shell.Verify.IsBusy);
        Assert.False(shell.Verify.IsWorking, "a queued job does not spin");
        Assert.True(shell.Verify.CancelCommand.CanExecute(null));
        Assert.False(shell.Verify.VerifyAgainCommand.CanExecute(null));
        Assert.Equal(Strings.VerifyPillQueued, shell.Verify.StatusText);
        Assert.Equal(PillTone.Neutral, shell.Verify.StatusTone);
    }

    [Fact]
    public void APausedVerifySaysPausedAndStopsSpinning()
    {
        var (shell, core) = New();
        shell.Drop([@"D:\sets\damaged.par2"]);
        core.Advance(TimeSpan.FromMilliseconds(200));
        Assert.True(shell.Verify.IsWorking, "the verify should be running for this test");

        Assert.True(core.Pause(shell.Verify.JobId));
        core.Advance(TimeSpan.Zero);

        Assert.True(shell.Verify.IsBusy);
        Assert.False(shell.Verify.IsWorking);
        Assert.Equal(Strings.VerifyPillPaused, shell.Verify.StatusText);
    }

    [Fact]
    public void ARunningRepairSaysRepairing()
    {
        var (shell, core) = New();
        shell.Drop([@"D:\sets\damaged.par2"]);
        Drain(core);
        Assert.True(shell.Verify.CanRepair, "the damaged scenario should be repairable");

        shell.Verify.RepairCommand.Execute(null);
        core.Advance(TimeSpan.FromMilliseconds(200));

        Assert.True(shell.Verify.IsWorking, "the repair should be running for this test");
        Assert.StartsWith(Strings.VerifyPillRepairing.Split('{')[0], shell.Verify.StatusText, StringComparison.Ordinal);
    }

    [Fact]
    public void AQueuedChecksumVerifyIsBusy()
    {
        var (shell, core) = New();
        core.SetQueuePaused(true);
        shell.Checksums.Open(@"D:\sets\damaged.sfv");
        Nudge(core);

        Assert.True(shell.Checksums.IsBusy);
        Assert.False(shell.Checksums.VerifyAgainCommand.CanExecute(null));
    }

    // ---- N-APP-16 / F38: another set does not inherit the extra folders ----

    [Fact]
    public void OpeningAnotherSetForgetsTheExtraFolders()
    {
        var (shell, core) = New();
        shell.Drop([@"D:\SetA\clean.par2"]);
        Drain(core);
        Assert.True(shell.Verify.ScanAnotherFolder(@"E:\extraA"));
        Drain(core);

        shell.Drop([@"D:\SetB\damaged.par2"]);

        Assert.Empty(shell.Verify.ExtraDirs);
        Assert.Empty(core.Submitted[^1].Verify!.ExtraDirs ?? []);
    }

    // ---- N-APP-23 / F39: the posting form holds the engine's bounds ----

    [Fact]
    public void ThePostingFormHoldsTheEnginesVolumeAndRecoveryBounds()
    {
        var (shell, _) = New();
        shell.Posting.VolumeCount = 1;
        Assert.Equal(2, shell.Posting.VolumeCount);

        shell.Posting.RecoveryCount = 50_000;
        Assert.Equal(32_768, shell.Posting.RecoveryCount);
    }

    // ---- F40: files dropped on Posting stay on Posting ----

    [Fact]
    public void FilesDroppedOnThePostingPaneAreItsSources()
    {
        var (shell, _) = New();
        shell.Mode = Mode.Posting;
        shell.Drop([@"D:\post\film.mkv"]);

        Assert.Equal(Mode.Posting, shell.Mode);
        Assert.Single(shell.Posting.Sources);
        Assert.Empty(shell.Create.Sources);
    }

    [Fact]
    public void FilesDroppedOnTheChecksumsCreateSideAreItsSources()
    {
        var (shell, _) = New();
        shell.Mode = Mode.Checksums;
        shell.Drop([@"D:\work\a.bin"]);

        Assert.Equal(Mode.Checksums, shell.Mode);
        Assert.False(shell.Checksums.Verifying);
        Assert.Single(shell.Checksums.Sources);
        Assert.Empty(shell.Create.Sources);
    }

    [Fact]
    public void FilesDroppedOnAnOpenChecksumVerifyStartAParSet()
    {
        var (shell, core) = New();
        shell.Checksums.Open(@"D:\sets\damaged.sfv");
        Drain(core);
        shell.Mode = Mode.Checksums;
        shell.Drop([@"D:\work\a.bin"]);

        Assert.Equal(Mode.Create, shell.Mode);
        Assert.Single(shell.Create.Sources);
    }

    [Fact]
    public void AParDroppedOnThePostingPaneStillOpensVerify()
    {
        var (shell, _) = New();
        shell.Mode = Mode.Posting;
        shell.Drop([@"D:\sets\clean.par2"]);

        Assert.Equal(Mode.Verify, shell.Mode);
    }

    // ---- F60 / N-APP-24: a refused submit goes nowhere ----

    [Fact]
    public void ARefusedCreateStaysOnTheForm()
    {
        var (shell, core) = New();
        shell.Drop([@"D:\work\a.bin"]);
        core.RefuseSubmits = true;

        shell.StartCreate(showProgress: false);
        Assert.Equal(Mode.Create, shell.Mode);

        shell.StartCreate(showProgress: true);
        Assert.Equal(Mode.Create, shell.Mode);
        Assert.False(shell.Progress.IsOpen);
    }

    [Fact]
    public void ARefusedVerifyOpensNoSheet()
    {
        var (shell, core) = New();
        core.RefuseSubmits = true;
        shell.Drop([@"D:\sets\clean.par2"]);

        Assert.False(shell.Progress.IsOpen);
    }

    // ---- N-APP-24: files in a drive root get a real name ----

    [Fact]
    public void FilesWithNoCommonStemInADriveRootAreNamedAnyway()
    {
        var (shell, _) = New();
        shell.Drop([@"D:\alpha.bin", @"D:\beta.bin"]);
        Assert.Equal("recovery.par2", PathUtil.FileName(shell.Create.Output));

        shell.Checksums.Add([@"D:\alpha.bin", @"D:\beta.bin"]);
        Assert.Equal("checksums.sfv", PathUtil.FileName(shell.Checksums.Output));

        shell.Mode = Mode.Posting;
        shell.Drop([@"D:\alpha.bin", @"D:\beta.bin"]);
        Assert.Equal("archive", shell.Posting.Name);
    }

    // ---- N-APP-11 / N-APP-24: the real library ----

    private static FfiCore? Real()
    {
        var core = FfiCore.TryCreate(null, out var error);
        if (core is null)
        {
            Console.WriteLine($"parfast_ffi is not beside the test assembly, so this did not run ({error}).");
        }

        return core;
    }

    [Fact]
    public void NoErrorIsNullAndNotAnEmptyError()
    {
        using var core = Real();
        if (core is null)
        {
            return;
        }

        Assert.Null(core.LastError());
    }

    [Fact]
    public void DisposingWhileAnotherThreadIsCallingNeitherCrashesNorThrowsAnythingElse()
    {
        for (var round = 0; round < 20; round++)
        {
            var core = Real();
            if (core is null)
            {
                return;
            }

            Exception? unexpected = null;
            using var started = new ManualResetEventSlim();
            var caller = new Thread(() =>
            {
                started.Set();
                try
                {
                    while (true)
                    {
                        core.QueueSnapshot();
                        core.GetSettings();
                    }
                }
                catch (ObjectDisposedException)
                {
                }
                catch (Exception e)
                {
                    unexpected = e;
                }
            });
            caller.Start();
            started.Wait();
            core.Dispose();
            Assert.True(caller.Join(TimeSpan.FromSeconds(10)), "the caller should see the disposal");
            Assert.Null(unexpected);
        }
    }
}
