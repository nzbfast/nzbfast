using Parfast.Core;
using Parfast.Core.Mock;
using Parfast.ViewModels;
using Xunit;

namespace Parfast.Tests;

/// <summary>
/// The Windows host's fixes from the 2026-11-10 Gemini 4 sweep (PF-numbers are
/// that sweep's), each written to fail on the code before the fix. The same
/// assertions were run against these sources from a net10.0 console harness on
/// the dev Mac, which has no xunit restore; this file is the copy CI runs.
/// </summary>
public class Gemini4SweepTests
{
    // ---- PF-14: two rows under one key never throw out of Sync ----

    [Fact]
    public void RowsSyncTakesTwoIncomingItemsUnderOneKey()
    {
        var rows = new Rows<(string Key, int V)>();
        rows.Sync(new[] { ("a", 1) }, r => r.Key, (e, f) => { });
        // Before the fix this called Move(0, 1) on a one-item collection.
        rows.Sync(new[] { ("a", 1), ("a", 2) }, r => r.Key, (e, f) => { });
        Assert.Equal(2, rows.Count);
        rows.Sync(new[] { ("a", 3) }, r => r.Key, (e, f) => { });
        Assert.Single(rows);
        rows.Sync(new[] { ("b", 1), ("a", 1), ("a", 2) }, r => r.Key, (e, f) => { });
        Assert.Equal(3, rows.Count);
        Assert.Equal("b", rows[0].Key);
    }

    [Fact]
    public void AFileRowIsKeyedBySlotWhenTheCoreSendsOne()
    {
        var a = new Parfast.Core.Contracts.SurveyFile { Name = "same.bin", Slot = 0 };
        var b = new Parfast.Core.Contracts.SurveyFile { Name = "same.bin", Slot = 1 };
        Assert.NotEqual(FileRow.KeyOf(a), FileRow.KeyOf(b));
        Assert.Equal("same.bin", FileRow.KeyOf(new Parfast.Core.Contracts.SurveyFile { Name = "same.bin" }));
    }

    // ---- PF-12: a strip is never materialized past the core's cap ----

    [Fact]
    public void AnOversizedStripDecodesToNothing()
    {
        var huge = MockSurvey.Decode(new List<int[]> { new[] { 3, int.MaxValue }, new[] { 3, int.MaxValue } });
        Assert.Empty(huge);
        Assert.Equal(5, MockSurvey.Decode(new List<int[]> { new[] { 1, 3 }, new[] { 2, 2 } }).Length);
    }

    // ---- PF-16: a drive root keeps its separator and names no file ----

    [Theory]
    [InlineData(@"D:\movie.mkv", @"D:\")]
    [InlineData("/movie.mkv", "/")]
    [InlineData(@"D:\a\movie.mkv", @"D:\a")]
    [InlineData("movie.mkv", "")]
    public void DirectoryNameKeepsARoot(string path, string want) =>
        Assert.Equal(want, PathUtil.DirectoryName(path));

    [Theory]
    [InlineData(@"D:\", "")]
    [InlineData("D:", "")]
    [InlineData(@"D:\a\b.bin", "b.bin")]
    public void FileNameOfADriveRootIsEmpty(string path, string want) =>
        Assert.Equal(want, PathUtil.FileName(path));

    [Fact]
    public void AFileAtADriveRootGetsItsSiblingsInTheSameFolder() =>
        Assert.Equal(@"D:\movie.par2",
            PathUtil.Combine(PathUtil.DirectoryName(@"D:\movie.mkv"), "movie.par2"));
}
