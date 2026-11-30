using Parfast.Core;
using Parfast.Core.Contracts;

namespace Parfast.ViewModels;

/// <summary>What the app can register itself for. Windows writes HKCU keys.</summary>
public interface IShellIntegration
{
    bool CanWrite { get; }

    bool IsAssociated(string extension);

    bool IsContextMenuRegistered { get; }

    void SetAssociation(string extension, bool on);

    void SetContextMenu(bool on);
}

/// <summary>Integration that does nothing, for the tests and for a non-Windows host.</summary>
public sealed class NoShellIntegration : IShellIntegration
{
    public bool CanWrite => false;

    public bool IsAssociated(string extension) => false;

    public bool IsContextMenuRegistered => false;

    public void SetAssociation(string extension, bool on)
    {
    }

    public void SetContextMenu(bool on)
    {
    }
}

/// <summary>
/// Settings (plan section 5.6). The DEFAULTS ARE THE CORE'S, so this class reads
/// them from pf_settings_get and writes the whole object back on any change.
/// </summary>
/// <remarks>
/// Writing the whole object rather than a key at a time is deliberate: the
/// contract has one setter, the object is small, and a per-key setter would have
/// to be kept in step with the record's members in three languages.
/// <para>
/// Integration is the one group that is NOT stored only in the core: registry
/// keys are the actual state, so the toggles read the registry and write both.
/// A settings file that says "associated" while the registry says otherwise is
/// the state that makes a user think the app is lying, so the registry wins on
/// read.
/// </para>
/// </remarks>
public sealed class SettingsViewModel : Observable
{
    private readonly ICoreClient _core;
    private readonly IShellIntegration _shell;
    private ParfastSettings _settings;
    private bool _loading;

    public SettingsViewModel(ICoreClient core, IShellIntegration? shell = null)
    {
        _core = core;
        _shell = shell ?? new NoShellIntegration();
        _settings = core.GetSettings();
        ResetCommand = new Command(Reset);
    }

    public Command ResetCommand { get; }

    public ParfastSettings Current => _settings;

    public bool CanIntegrate => _shell.CanWrite;

    // ---- General ----

    public bool VerifyThenRepair
    {
        get => _settings.General.OpenPar2 == GeneralSettings.VerifyThenRepair;
        set => Update(_settings with
        {
            General = _settings.General with
            {
                OpenPar2 = value ? GeneralSettings.VerifyThenRepair : GeneralSettings.Verify,
            },
        });
    }

    public bool PurgeAfterRepair
    {
        get => _settings.General.PurgeAfterRepair;
        set => Update(_settings with
        {
            General = _settings.General with { PurgeAfterRepair = value },
        });
    }

    public bool KeepDamaged
    {
        get => _settings.General.KeepDamagedCopies;
        set => Update(_settings with
        {
            General = _settings.General with { KeepDamagedCopies = value },
        });
    }

    public bool Notifications
    {
        get => _settings.General.Notifications;
        set => Update(_settings with
        {
            General = _settings.General with { Notifications = value },
        });
    }

    public bool AutoCloseProgress
    {
        get => _settings.General.AutoCloseProgress;
        set => Update(_settings with
        {
            General = _settings.General with { AutoCloseProgress = value },
        });
    }

    // ---- Create defaults ----

    public string BlockAllocation
    {
        get => _settings.Create.BlockAllocation;
        set => Update(_settings with
        {
            Create = _settings.Create with { BlockAllocation = value },
        });
    }

    public string RecoveryAllocation
    {
        get => _settings.Create.RecoveryAllocation;
        set => Update(_settings with
        {
            Create = _settings.Create with { RecoveryAllocation = value },
        });
    }

    public VolumeScheme DefaultScheme
    {
        get => _settings.Create.Scheme;
        set => Update(_settings with { Create = _settings.Create with { Scheme = value } });
    }

    public bool StdNaming
    {
        get => _settings.Create.StdNaming;
        set => Update(_settings with { Create = _settings.Create with { StdNaming = value } });
    }

    public UnicodePolicy Unicode
    {
        get => _settings.Create.Unicode;
        set => Update(_settings with { Create = _settings.Create with { Unicode = value } });
    }

    public bool Overwrite
    {
        get => _settings.Create.Overwrite;
        set => Update(_settings with { Create = _settings.Create with { Overwrite = value } });
    }

    public bool ShowStdNaming => _core.Capabilities.StdNaming;

    public bool ShowUnicodePolicy => _core.Capabilities.UnicodePolicy;

    // ---- Performance ----

    public int ThreadCount
    {
        get => _settings.Performance.Threads ?? 0;
        set => EchoIfNormalised(
            Update(_settings with
            {
                Performance = _settings.Performance with { Threads = value <= 0 ? null : value },
            }),
            ThreadCount == value);
    }

    /// <remarks>
    /// A write of the value it already has is a no-op, and that is load-bearing:
    /// turning "Auto" OFF picks a thread count, so a re-assertion of "off" would
    /// replace the count the user chose with the processor count. The Settings
    /// page's performance handler assigns every checkbox in its group on any
    /// click, which is how a click on Fast solver used to wipe a custom count.
    /// </remarks>
    public bool AutomaticThreads
    {
        get => _settings.Performance.Threads is null;
        set
        {
            if (value == AutomaticThreads)
            {
                return;
            }

            Update(_settings with
            {
                Performance = _settings.Performance with
                {
                    Threads = value ? null : Environment.ProcessorCount,
                },
            });
        }
    }

    public int MemoryMb
    {
        get => _settings.Performance.MemoryMb ?? 0;
        set => EchoIfNormalised(
            Update(_settings with
            {
                Performance = _settings.Performance with { MemoryMb = value <= 0 ? null : value },
            }),
            MemoryMb == value);
    }

    public bool FastSolver
    {
        get => _settings.Performance.FastSolver;
        set => Update(_settings with
        {
            Performance = _settings.Performance with { FastSolver = value },
        });
    }

    public bool LowPriority
    {
        get => _settings.Performance.LowPriority;
        set => Update(_settings with
        {
            Performance = _settings.Performance with { LowPriority = value },
        });
    }

    public bool DigestCache
    {
        get => _settings.Performance.DigestCache;
        set => Update(_settings with
        {
            Performance = _settings.Performance with { DigestCache = value },
        });
    }

    public bool PairLargeCreates
    {
        get => _settings.Performance.PairLargeCreates;
        set => Update(_settings with
        {
            Performance = _settings.Performance with { PairLargeCreates = value },
        });
    }

    public bool ShowFastSolver => _core.Capabilities.FastSolver;

    public bool ShowLowPriority => _core.Capabilities.LowPriority;

    /// <summary>
    /// "Clear remembered checksums". Null when the store is clear, else the core's
    /// reason. Not tied to the setting: records written while it was on stay on
    /// disk after it is turned off, and this is how they go.
    /// </summary>
    public string? ClearDigestCache() =>
        _core.ClearDigestCache() >= 0 ? null : _core.LastError()?.Message ?? string.Empty;

    // ---- Integration. The registry is the truth; see the remarks. ----

    public bool AssocPar2
    {
        get => _shell.CanWrite ? _shell.IsAssociated(".par2") : _settings.Integration.HandlePar2;
        set => SetAssoc(".par2", value, s => s with
        {
            Integration = s.Integration with { HandlePar2 = value },
        });
    }

    public bool AssocSfv
    {
        get => _shell.CanWrite ? _shell.IsAssociated(".sfv") : _settings.Integration.HandleSfv;
        set => SetAssoc(".sfv", value, s => s with
        {
            Integration = s.Integration with { HandleSfv = value },
        });
    }

    public bool AssocMd5
    {
        get => _shell.CanWrite ? _shell.IsAssociated(".md5") : _settings.Integration.HandleMd5;
        set => SetAssoc(".md5", value, s => s with
        {
            Integration = s.Integration with { HandleMd5 = value },
        });
    }

    public bool AssocSha256
    {
        get => _shell.CanWrite ? _shell.IsAssociated(".sha256") : _settings.Integration.HandleSha256;
        set => SetAssoc(".sha256", value, s => s with
        {
            Integration = s.Integration with { HandleSha256 = value },
        });
    }

    public bool ContextMenu
    {
        get => _shell.CanWrite ? _shell.IsContextMenuRegistered : _settings.Integration.ShellMenu;
        set
        {
            if (value == ContextMenu)
            {
                return;
            }

            _shell.SetContextMenu(value);
            Update(_settings with
            {
                Integration = _settings.Integration with { ShellMenu = value },
            });
        }
    }

    // ---- Advanced ----

    public bool ShowCommand
    {
        get => _settings.Advanced.ShowCommand;
        set => Update(_settings with
        {
            Advanced = _settings.Advanced with { ShowCommand = value },
        });
    }

    public int LogLevel
    {
        get => _settings.Advanced.LogLevel;
        set => Update(_settings with
        {
            Advanced = _settings.Advanced with { LogLevel = value },
        });
    }

    /// <summary>
    /// The core's <c>log_level</c> for each row of the log-level picker, in
    /// order: Quiet, Normal, Verbose, Debug. The value is <c>verbose - quiet</c>
    /// (-2 is silence, 0 the default), so it is NOT the row index: the picker
    /// used the index as the value, which showed the default 0 as Quiet and
    /// wrote Verbose for Normal (Gemini sweep M18.4).
    /// </summary>
    public static readonly int[] LogLevelValues = [-2, 0, 1, 2];

    /// <summary>The picker row for <see cref="LogLevel"/>: the nearest row at or below it.</summary>
    public int LogLevelIndex
    {
        get
        {
            var index = Array.FindLastIndex(LogLevelValues, v => v <= LogLevel);
            return index < 0 ? 0 : index;
        }
        set
        {
            var level = LogLevelValues[Math.Clamp(value, 0, LogLevelValues.Length - 1)];
            EchoIfNormalised(
                Update(_settings with { Advanced = _settings.Advanced with { LogLevel = level } }),
                LogLevelIndex == value);
        }
    }

    /// <summary>
    /// Rereads from the core. The shell calls it once the queue store is open,
    /// because THAT is what loads the saved settings: the snapshot this class
    /// takes in its constructor is the core's defaults.
    /// </summary>
    public void Reload()
    {
        var before = _settings;
        _loading = true;
        _settings = _core.GetSettings();
        _loading = false;
        Raise(string.Empty);
        if (before != _settings)
        {
            Changed?.Invoke(before, _settings);
        }
    }

    /// <summary>
    /// The settings moved: (before, after), raised for every write the core
    /// kept and for a reload that read something different. A screen that copied
    /// a default at startup follows the fields that CHANGED and leaves the rest -
    /// which is what keeps a per-job choice made on that screen through an
    /// unrelated settings edit.
    /// </summary>
    public event Action<ParfastSettings, ParfastSettings>? Changed;

    private void Reset()
    {
        // Resetting writes an untouched record and reads back what the core makes
        // of it. That record is NOT empty: `new ParfastSettings()` serialises
        // every initialiser in Contracts/Settings.cs (WhenWritingNull drops only
        // nulls), so this writes the C# copy of the defaults, and is right only
        // while that copy equals the core's `Default` (settings.rs). It did when
        // the 18 Nov 2026 Mythos sweep compared them group by group (M62); the
        // mac app's copy did not (M58). The queue's own fields are carried, as on every write:
        // resetting the Settings page must not disarm a "shut down when finished"
        // the user set on the Queue page.
        _core.SetSettings(WithQueueFieldsFromCore(new ParfastSettings()));
        Reload();
    }

    private void SetAssoc(string extension, bool on, Func<ParfastSettings, ParfastSettings> also)
    {
        // Compared against the REGISTRY (the getter's truth), for the same reason
        // as AutomaticThreads: the page assigns every association box on a click
        // on any one of them.
        if (_shell.CanWrite && on == _shell.IsAssociated(extension))
        {
            return;
        }

        _shell.SetAssociation(extension, on);
        Update(also(_settings));
    }

    /// <summary>
    /// <paramref name="next"/> with the fields this page does not own taken from
    /// what the core holds NOW.
    /// </summary>
    /// <remarks>
    /// THE CORE'S SETTER IS A PLAIN REPLACE (parfast_session::Session::set_settings),
    /// and concurrency and the post-queue action live in the same record but are
    /// set from the QUEUE page through their own calls. This class used to send
    /// the record it read at startup, so the first toggle on this page put both
    /// back to their startup values: a "shut down when finished" set on the Queue
    /// page was silently disarmed, or one the user had cleared came back (sweep
    /// 2026-11-09 A30). Read immediately before the write, so the window is one
    /// call wide rather than the whole session; closing it entirely is the core's
    /// to do with a per-field setter.
    /// </remarks>
    private ParfastSettings WithQueueFieldsFromCore(ParfastSettings next)
    {
        var live = _core.GetSettings();
        return next with
        {
            Concurrency = live.Concurrency,
            PostQueueAction = live.PostQueueAction,
            LogTailLines = live.LogTailLines,
        };
    }

    /// <summary>
    /// Raises the page-wide notification for a setter whose input was NORMALISED
    /// to the value already held (a thread count of -5 that means Auto when Auto
    /// is already set), so the box the user typed into is rewritten to what the
    /// setting actually is instead of keeping the typed text.
    /// </summary>
    /// <remarks>
    /// Only for the normalising setters, and only when <see cref="Update"/> raised
    /// nothing itself. A plain re-assertion of the held value must stay silent:
    /// the page's batch handlers depend on that (see <see cref="Update"/>).
    /// </remarks>
    private void EchoIfNormalised(bool raised, bool readsBack)
    {
        if (!raised && !readsBack && !_loading)
        {
            Raise(string.Empty);
        }
    }

    /// <returns>True when it wrote and raised; false when there was nothing to do.</returns>
    private bool Update(ParfastSettings next)
    {
        if (_loading)
        {
            return false;
        }

        // NOTHING TO WRITE, NOTHING TO RAISE. Every setter funnels here, and the
        // Settings page's batch handlers assign each control in a group in turn;
        // the empty-name Raise below makes the page rewrite every control from
        // this object. Without this early return the first assignment's Raise
        // reset the controls the later assignments then read, so only the FIRST
        // control of each handler could ever change (sweep 2026-11-09 A32). With
        // it, the unchanged controls are no-ops and the one the user touched is
        // applied wherever it sits in the handler.
        if (next == _settings)
        {
            return false;
        }

        next = WithQueueFieldsFromCore(next);

        // What the CORE holds, not what was asked for: a write it refused used
        // to stay in `_settings`, so every later edit re-sent the bad value and
        // failed with it (Gemini sweep H12).
        var before = _settings;
        _settings = _core.SetSettings(next) ? next : _core.GetSettings();

        // One empty-name notification rather than a name per property: a
        // settings page rebinds in a millisecond and the alternative is a
        // hand-maintained list of thirty names that goes stale the first time
        // somebody adds a setting.
        Raise(string.Empty);
        if (before != _settings)
        {
            Changed?.Invoke(before, _settings);
        }

        return true;
    }
}
