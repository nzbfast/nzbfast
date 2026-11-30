namespace Parfast.ViewModels;

/// <summary>
/// How a dropped or picked path is sized for a Sources row: the ONE copy of the
/// real-filesystem stat that Create, Posting and the window pass to the shell.
/// </summary>
/// <remarks>
/// It was three copies (MainWindow.Stat, CreateViewModel.DefaultStat,
/// PostingSetViewModel.DefaultStat) until the 18 Nov 2026 Mythos sweep (M15),
/// and all three sized a folder with
/// <c>EnumerateFiles("*", SearchOption.AllDirectories)</c>. That overload
/// enumerates with <c>IgnoreInaccessible = false</c>, so the FIRST child folder
/// it could not list threw <see cref="UnauthorizedAccessException"/> out of the
/// sum; the catch turned that into null, and every caller reads null as "this
/// path does not exist" and leaves the row out with no message. A drive root
/// (System Volume Information), a Documents folder or any tree with one denied
/// child could not be added at all, for the sake of a figure that only feeds
/// the footer total.
/// <para>
/// Now the folder's EXISTENCE decides the row and the size is best effort: an
/// unreadable child is skipped rather than fatal, and a walk that still fails
/// part way (a folder vanishing under it) keeps what it had summed rather than
/// losing the row. The core walks the folder itself when the job runs and reports
/// what it could not read, which is the place that message belongs.
/// <c>AttributesToSkip = 0</c> keeps hidden and system files in the total, as
/// the old overload did. Whether the enumerator descends into a junction was
/// NOT checked on a Windows box; if a junction loop is walked it ends in
/// PathTooLongException, an IOException, which the walk's catch turns into a
/// partial total rather than a lost row.
/// </para>
/// </remarks>
public static class SourceStat
{
    private static readonly EnumerationOptions Walk = new()
    {
        RecurseSubdirectories = true,
        IgnoreInaccessible = true,
        AttributesToSkip = 0,
    };

    public static (long Size, DateTimeOffset Modified, bool IsFolder)? Stat(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                var dir = new DirectoryInfo(path);
                return (FolderSize(dir), dir.LastWriteTimeUtc, true);
            }

            var file = new FileInfo(path);
            return file.Exists ? (file.Length, file.LastWriteTimeUtc, false) : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // A path that cannot be stat'ed at all is skipped rather than thrown
            // into a drop handler.
            return null;
        }
    }

    /// <summary>The bytes under a folder that can be read, as far as the walk got.</summary>
    public static long FolderSize(DirectoryInfo dir)
    {
        long total = 0;
        try
        {
            foreach (var f in dir.EnumerateFiles("*", Walk))
            {
                try
                {
                    total += f.Length;
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    // Gone between the listing and the stat: it adds nothing.
                }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // What was summed before the walk failed stands; the row still appears.
        }

        return total;
    }
}
