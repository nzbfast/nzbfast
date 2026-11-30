using Parfast.Core;
using Parfast.Core.Contracts;
using Parfast.Core.Mock;
using Parfast.ViewModels;
using Xunit;

namespace Parfast.Tests;

/// <summary>
/// The Windows findings of the 18 Nov 2026 parfast sweep
/// (findings 02 and 12).
/// </summary>
public class Sweep18NovTests
{
    private static ParfastSettings Start(bool purge, bool keepDamaged) => new()
    {
        General = new GeneralSettings { PurgeAfterRepair = purge, KeepDamagedCopies = keepDamaged },
    };

    /// <summary>A shell whose saved settings are <paramref name="saved"/> at startup.</summary>
    private static (ShellViewModel Shell, MockCore Core) New(ParfastSettings saved)
    {
        var core = new MockCore(clock: false);
        Assert.True(core.SetSettings(saved));
        var shell = new ShellViewModel(core, new ImmediateDispatcher());
        return (shell, core);
    }

    /// <summary>Open a repairable set, let the verify finish, press Repair, and
    /// hand back the repair spec the screen actually SUBMITTED.</summary>
    private static RepairSpec RepairANewSet(ShellViewModel shell, MockCore core, string folder)
    {
        var set = MockScenarios.DamagedRepairable;
        shell.Verify.Open(PathUtil.Combine(folder, set.Key + ".par2"), autoRepair: false);
        for (var i = 0; i < 60 && !shell.Verify.RepairCommand.CanExecute(null); i++)
        {
            core.Advance(TimeSpan.FromSeconds(1));
        }

        Assert.True(shell.Verify.RepairCommand.CanExecute(null), "the set never became repairable");
        var before = core.Submitted.Count;
        shell.Verify.RepairCommand.Execute(null);
        var sent = core.Submitted.Skip(before).Single();
        Assert.Equal(JobKind.Repair, sent.Kind);
        return sent.Repair!;
    }

    /// <summary>
    /// Finding 02: start with purge ON and keep-damaged OFF, reverse both in
    /// Settings, open a fresh set and repair it without touching its own
    /// controls. The submitted pair was the OLD one - a purge the user had just
    /// turned off, and no copy of the damaged file they had just asked to keep.
    /// </summary>
    [Fact]
    public void AChangedRepairDefaultReachesTheNextSetsRepair()
    {
        var (shell, core) = New(Start(purge: true, keepDamaged: false));
        Assert.True(shell.Verify.Options.Purge, "the startup default is applied");
        Assert.False(shell.Verify.Options.KeepDamaged);

        shell.Settings.PurgeAfterRepair = false;
        shell.Settings.KeepDamaged = true;

        var sent = RepairANewSet(shell, core, @"D:\sets\second");
        Assert.False(sent.Purge, "the repair purged after Purge after repair was turned off");
        Assert.True(sent.KeepDamaged, "the repair dropped the damaged copy the user asked to keep");
    }

    /// <summary>
    /// The other half of the rule: a per-job choice made in the Options popover
    /// survives an UNRELATED settings change, because only a default that moved
    /// is copied in. Without this half, "follow the defaults" would be "reset the
    /// form on every settings edit".
    /// </summary>
    [Fact]
    public void APerJobChoiceSurvivesAnUnrelatedSettingsChange()
    {
        var (shell, core) = New(Start(purge: true, keepDamaged: false));

        // The per-job choice, against the defaults.
        shell.Verify.Options.Purge = false;
        shell.Verify.Options.KeepDamaged = true;

        // Unrelated settings edits, one General and one Performance.
        shell.Settings.Notifications = !shell.Settings.Notifications;
        shell.Settings.LowPriority = !shell.Settings.LowPriority;

        var sent = RepairANewSet(shell, core, @"D:\sets\third");
        Assert.False(sent.Purge, "an unrelated setting reset the per-job purge choice");
        Assert.True(sent.KeepDamaged, "an unrelated setting reset the per-job keep choice");

        // ...and a default that DOES move after that choice wins, as on macOS:
        // purge off and back on is two changes, the last of them to ON.
        shell.Settings.PurgeAfterRepair = false;
        shell.Settings.PurgeAfterRepair = true;
        var next = RepairANewSet(shell, core, @"D:\sets\fourth");
        Assert.True(next.Purge, "a changed default did not reach the form");
        Assert.True(next.KeepDamaged, "the keep choice moved with an unrelated default");
    }

    /// <summary>
    /// Finding 12: verify a manifest with a mismatched row, create a DIFFERENT
    /// manifest successfully, and return to Verify. The two operations shared one
    /// job id, so the create's totals replaced the verify's summary while the
    /// verify's file name and Mismatch rows stayed: a green "all good" over a
    /// failed manifest. The verify sub-mode's file name, rows and summary must all
    /// come from the verify's own result.
    /// </summary>
    [Fact]
    public void ACreateNeverRepaintsTheVerifySummary()
    {
        var core = new MockCore(clock: false);
        var shell = new ShellViewModel(core, new ImmediateDispatcher(), null, null,
            _ => (1024L, DateTimeOffset.UnixEpoch, false));
        var c = shell.Checksums;

        c.Open(@"D:\sets\damaged.sfv");
        core.Advance(TimeSpan.FromSeconds(12));
        var verifyId = c.VerifyJobId;
        Assert.NotNull(c.Result);
        Assert.True(c.Result!.Mismatch > 0, "the damaged scenario has a mismatched row");
        Assert.Equal(PillTone.Bad, c.SummaryTone);
        var rowsBefore = c.Rows.Select(r => (r.Name, r.StatusText)).ToList();
        Assert.Contains(c.Rows, r => r.IsMismatch);

        // A different manifest, created successfully.
        c.Verifying = false;
        c.Add([@"E:\other\payload.bin"]);
        c.Output = @"E:\other\payload.sfv";
        c.CreateCommand.Execute(null);
        Assert.NotEqual(verifyId, c.CreateJobId);
        Assert.Equal(c.CreateJobId, c.JobId);
        core.Advance(TimeSpan.FromSeconds(12));
        Assert.Equal(PillTone.Good, c.SummaryTone);

        // Back to Verify: the verify's own result, rows and file, together.
        c.Verifying = true;
        Assert.Equal(verifyId, c.JobId);
        Assert.Equal(@"D:\sets\damaged.sfv", c.ChecksumFile);
        Assert.True(c.Result!.Mismatch > 0, "the create's totals replaced the verify's summary");
        Assert.Equal(PillTone.Bad, c.SummaryTone);
        Assert.Equal(rowsBefore, c.Rows.Select(r => (r.Name, r.StatusText)).ToList());
    }
}
