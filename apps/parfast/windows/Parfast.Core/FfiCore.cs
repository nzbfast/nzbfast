using System.Runtime.InteropServices;
using Parfast.Core.Contracts;

namespace Parfast.Core;

/// <summary>
/// <see cref="ICoreClient"/> over <c>parfast_ffi.dll</c>, the cdylib built from
/// <c>crates/parfast-ffi</c>.
/// </summary>
/// <remarks>
/// Written against the contract in plan section 4.5 BEFORE the header existed, so
/// the switch from the mock was one line at startup rather than a rewrite. The
/// header landed on 12 Sep 2026 at
/// <c>apps/parfast/crates/parfast-ffi/include/parfast_ffi.h</c> and every
/// signature below matched it unchanged; the two functions the core added beyond
/// the plan (<c>pf_queue_clear_post_action</c> and <c>pf_queue_open_store</c>)
/// are here too.
/// <para>
/// When the library is absent this type still compiles and
/// <see cref="TryCreate"/> answers null, so the app falls back to the mock with a
/// visible banner rather than failing to start.
/// </para>
/// <para>
/// THREE RULES THIS TYPE EXISTS TO HONOUR, each of which is a leak or a crash
/// if broken:
/// </para>
/// <list type="number">
/// <item>Every <c>char *</c> the library returns is owned by the caller and
/// freed with <c>pf_string_free</c>. <see cref="TakeString"/> is the only path
/// that reads one, and it frees in a finally.</item>
/// <item>The wake callback may fire FROM ANY THREAD and carries no data. The
/// delegate must be PINNED for the life of the session, or the GC collects it
/// and the first wake from Rust jumps into freed memory. The field
/// <c>_wakeDelegate</c> is that pin, and it is why the callback is not a
/// lambda passed inline.</item>
/// <item>The session is thread-safe on the Rust side, so no lock is taken
/// here. What is not thread-safe is disposal: pf_session_free requires that no
/// other thread is inside any pf_* call. So the session is a
/// <see cref="SessionHandle"/>, which the marshaller ref-counts across every
/// call, and the free runs only once the last call in flight has returned
/// (N-APP-11). A raw nint checked against a flag let Dispose free the session
/// under a call another thread was still making.</item>
/// </list>
/// </remarks>
public sealed class FfiCore : ICoreClient
{
    private const string Library = "parfast_ffi";

    private readonly SessionHandle _session;

    /// <summary>0 while live, 1 once <see cref="Dispose"/> has begun. An int for
    /// <see cref="Interlocked"/>: two threads disposing at once both passed a plain
    /// bool check and freed the session twice (Gemini 4 sweep PF-15).</summary>
    private int _disposed;

    private FfiCore(SessionHandle session)
    {
        _session = session;
        WakeFn wake = OnWake;
        session.Wake = wake;
        pf_session_set_wake(_session, wake, nint.Zero);
        Capabilities = ReadJson<Capabilities>(pf_capabilities(_session)) ?? Capabilities.Unknown;
    }

    /// <summary>
    /// The session pointer, owned. The marshaller adds a reference for the
    /// length of every pf_* call that takes it, so <see cref="ReleaseHandle"/>
    /// (and with it pf_session_free) runs only when no call is in flight.
    /// </summary>
    private sealed class SessionHandle : SafeHandle
    {
        public SessionHandle(nint session)
            : base(nint.Zero, ownsHandle: true) => SetHandle(session);

        /// <summary>
        /// The pin. It lives HERE and not on FfiCore: if FfiCore is finalized
        /// without Dispose, this handle's ReleaseHandle still clears the wake on
        /// the finalizer thread, and the delegate Rust points at must be alive
        /// until that clear has returned.
        /// </summary>
        public WakeFn? Wake { get; set; }

        public override bool IsInvalid => handle == nint.Zero;

        protected override bool ReleaseHandle()
        {
            // Removing the wake is a FENCE (PF-15): it returns once no other
            // thread is inside the callback, so the pin may go after it.
            pf_session_set_wake_raw(handle, null, nint.Zero);
            pf_session_free_raw(handle);
            GC.KeepAlive(Wake);
            return true;
        }
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void WakeFn(nint ctx);

    public event Action? Wake;

    public Capabilities Capabilities { get; }

    /// <summary>
    /// Opens a session, or returns null when the library is not present or
    /// refuses to start. The caller falls back to <see cref="Mock.MockCore"/>.
    /// </summary>
    public static FfiCore? TryCreate(ParfastSettings? settings, out string? error)
    {
        error = null;
        try
        {
            var json = settings is null ? null : ParfastJson.Write(settings);
            var session = pf_session_new(json);
            if (session == nint.Zero)
            {
                error = "pf_session_new returned null.";
                return null;
            }

            // Owned from here, so a constructor that throws (an older library
            // missing pf_capabilities, after pf_session_set_wake succeeded)
            // frees the session and clears the wake instead of leaking both
            // with Rust holding a pointer to a delegate nothing pins (N-APP-11).
            var handle = new SessionHandle(session);
            try
            {
                return new FfiCore(handle);
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        }
        catch (DllNotFoundException e)
        {
            error = $"{Library} was not found beside the app: {e.Message}";
            return null;
        }
        catch (EntryPointNotFoundException e)
        {
            // A cdylib that is present but older than this build. Naming the
            // missing symbol is the whole diagnosis, so it is not swallowed.
            error = $"{Library} is missing a function this build needs: {e.Message}";
            return null;
        }
        catch (BadImageFormatException e)
        {
            error = $"{Library} is built for a different architecture: {e.Message}";
            return null;
        }
    }

    /// <summary>pf_job_cancel's answer for a job that has already finished (or is gone).</summary>
    private const int PfErrNotFound = -3;

    /// <summary>
    /// The name each job submitted by THIS session was given, from its spec: the
    /// fallback when the core's <c>title</c> is empty. A job restored from the
    /// store is not in here, and the core titles those from their own spec.
    /// </summary>
    private readonly System.Collections.Concurrent.ConcurrentDictionary<long, string> _names = new();

    public long Submit(JobSpec spec)
    {
        var id = pf_job_submit(Live(), ParfastJson.Write(spec));
        if (id > 0 && spec.DisplayName() is { Length: > 0 } name)
        {
            _names[id] = name;
        }

        return id;
    }

    public JobSnapshot? Snapshot(long id) =>
        ReadJson<JobSnapshot>(pf_job_snapshot(Live(), id)) is { } job ? Named(job) : null;

    /// <remarks>
    /// Decoded per job (ParfastJson.ReadQueue, M17), so one job this build cannot
    /// read loses only its unreadable field. Empty only for a reply that is not
    /// JSON at all; the panes that track a job by id keep their last picture
    /// then, and the Queue page reads empty until the next good poll.
    /// </remarks>
    public QueueSnapshot QueueSnapshot()
    {
        var json = TakeString(pf_queue_snapshot(Live()));
        if (json is null)
        {
            return Contracts.QueueSnapshot.Empty;
        }

        var queue = ParfastJson.ReadQueue(json, out var error);
        if (error is not null)
        {
            LastJsonError = $"{nameof(Contracts.QueueSnapshot)}: {error}";
        }

        return queue is null
            ? Contracts.QueueSnapshot.Empty
            : queue with { Jobs = queue.Jobs.Select(Named).ToList() };
    }

    private JobSnapshot Named(JobSnapshot job) =>
        string.IsNullOrEmpty(job.Title) && string.IsNullOrEmpty(job.Name) && _names.TryGetValue(job.Id, out var name)
            ? job with { Name = name }
            : job;

    /// <remarks>
    /// A cancel the core refuses because the job has ALREADY FINISHED
    /// (PF_ERR_NOT_FOUND since 9 Nov 2026; it keeps its state and result) is
    /// the outcome the user wanted, not an error, so it answers true and asks
    /// the host to repoll, which shows the job as it finished.
    /// </remarks>
    public bool Cancel(long id)
    {
        var rc = pf_job_cancel(Live(), id);
        if (rc == PfErrNotFound)
        {
            Wake?.Invoke();
            return true;
        }

        return rc == 0;
    }

    public bool Pause(long id) => pf_job_pause(Live(), id) == 0;

    public bool Resume(long id) => pf_job_resume(Live(), id) == 0;

    public bool Remove(long id) => pf_job_remove(Live(), id) == 0;

    public bool SetLowPriority(long id, bool on) => pf_job_set_low_priority(Live(), id, on) == 0;

    public bool SetQueuePaused(bool paused) => pf_queue_set_paused(Live(), paused) == 0;

    public bool SetConcurrency(uint n) => pf_queue_set_concurrency(Live(), n) == 0;

    public bool SetPostAction(PostQueueAction action) =>
        pf_queue_set_post_action(Live(), SnakeCaseEnumConverter<PostQueueAction>.WireName(action)) == 0;

    public bool ClearPostAction() => pf_queue_clear_post_action(Live()) == 0;

    public bool RunNext(long id) => pf_job_run_next(Live(), id) == 0;

    public int OpenQueueStore(string path) => pf_queue_open_store(Live(), path);

    public int ClearDigestCache() => pf_digest_cache_clear(Live());

    /// <remarks>
    /// A NULL answer is a REFUSAL, with the reason in pf_last_error, and it rides back on
    /// <see cref="Contracts.PlanPreview.Refused"/> so the pane can say it.
    /// </remarks>
    public PlanPreview PlanPreview(CreateSpec spec)
    {
        var ptr = pf_plan_preview(Live(), ParfastJson.Write(spec));
        if (ptr == 0)
        {
            return Contracts.PlanPreview.Empty with
            {
                Refused = LastError() ?? new JobError { Code = "refused", Message = "the engine refused the plan" },
            };
        }

        return ReadJson<PlanPreview>(ptr) ?? Contracts.PlanPreview.Empty;
    }

    public ParfastSettings GetSettings() => ReadJson<ParfastSettings>(pf_settings_get(Live())) ?? new ParfastSettings();

    public bool SetSettings(ParfastSettings settings) =>
        pf_settings_set(Live(), ParfastJson.Write(settings)) == 0;

    /// <remarks>
    /// pf_last_error answers "{}" when no error is set, which decodes as a JobError
    /// with an empty code and message - non-null, so it beat every
    /// <c>LastError() ?? fallback</c> and the pane showed a blank refusal (N-APP-24).
    /// </remarks>
    public JobError? LastError() =>
        ReadJson<JobError>(pf_last_error(Live())) is { } error
        && (error.Code.Length > 0 || error.Message.Length > 0)
            ? error
            : null;

    public string? TakeDecodeError()
    {
        var error = LastJsonError;
        LastJsonError = null;
        return error;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        // Clear the callback BEFORE closing the handle. The library FENCES this
        // call since PF-15: it returns only once no other thread is still inside
        // the callback, so no wake can run into a closing session, and the
        // release below never runs on a wake thread. Then closing the handle
        // frees the session as soon as the last pf_* call in flight on another
        // thread returns - immediately when there is none.
        Wake = null;
        pf_session_set_wake(_session, null, nint.Zero);
        _session.Dispose();
    }

    private void OnWake(nint ctx)
    {
        // This runs on a Rust thread through a reverse P/Invoke, and an exception
        // that escapes it tears the process down. A subscriber that calls back
        // in while Dispose is closing the handle gets ObjectDisposedException;
        // the session is going away, so that wake has nothing left to say.
        try
        {
            Wake?.Invoke();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private SessionHandle Live() =>
        Volatile.Read(ref _disposed) != 0 ? throw new ObjectDisposedException(nameof(FfiCore)) : _session;

    /// <summary>
    /// Reads a library-owned string and frees it. Every <c>char *</c> return
    /// goes through here; a second path would be a second place to forget the
    /// free.
    /// </summary>
    private static string? TakeString(nint ptr)
    {
        if (ptr == nint.Zero)
        {
            return null;
        }

        try
        {
            return Marshal.PtrToStringUTF8(ptr);
        }
        finally
        {
            pf_string_free(ptr);
        }
    }

    private T? ReadJson<T>(nint ptr)
    {
        var json = TakeString(ptr);
        if (json is null)
        {
            return default;
        }

        var value = ParfastJson.TryRead<T>(json, out var error);
        if (error is not null)
        {
            // Not thrown: this runs inside a 10 Hz poll, so a shape this build
            // cannot read must not become an exception per tick. It is RECORDED
            // instead, and the shell surfaces it in the log drawer - a stale screen
            // that says nothing is the worst outcome here, because it looks exactly
            // like a job that stopped making progress.
            LastJsonError = $"{typeof(T).Name}: {error}";
        }

        return value;
    }

    /// <summary>The last JSON the poll could not read, for the log drawer. Per
    /// session: a static one carried one core's decode error into another's
    /// log (N-APP-11 sibling).</summary>
    public string? LastJsonError { get; private set; }

    // The header of plan section 4.5, one DllImport per function, in the same
    // order. StringMarshalling.Utf8 is what makes "every string is UTF-8" true
    // on the C# side; a default marshal would send UTF-16 for the in-parameters.

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
    private static extern nint pf_session_new([MarshalAs(UnmanagedType.LPUTF8Str)] string? settingsJson);

    // The session is freed ONLY by SessionHandle.ReleaseHandle, which holds the
    // raw pointer, so these two take a nint under their own names.
    [DllImport(Library, EntryPoint = "pf_session_free", CallingConvention = CallingConvention.Cdecl)]
    private static extern void pf_session_free_raw(nint session);

    [DllImport(Library, EntryPoint = "pf_session_set_wake", CallingConvention = CallingConvention.Cdecl)]
    private static extern void pf_session_set_wake_raw(nint session, WakeFn? wake, nint ctx);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern void pf_session_set_wake(SessionHandle session, WakeFn? wake, nint ctx);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
    private static extern long pf_job_submit(SessionHandle session, [MarshalAs(UnmanagedType.LPUTF8Str)] string specJson);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern nint pf_job_snapshot(SessionHandle session, long id);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern nint pf_queue_snapshot(SessionHandle session);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern int pf_job_cancel(SessionHandle session, long id);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern int pf_job_pause(SessionHandle session, long id);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern int pf_job_resume(SessionHandle session, long id);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern int pf_job_remove(SessionHandle session, long id);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern int pf_job_set_low_priority(SessionHandle session, long id, [MarshalAs(UnmanagedType.I1)] bool on);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern int pf_queue_set_paused(SessionHandle session, [MarshalAs(UnmanagedType.I1)] bool paused);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern int pf_queue_set_concurrency(SessionHandle session, uint n);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
    private static extern int pf_queue_set_post_action(
        SessionHandle session, [MarshalAs(UnmanagedType.LPUTF8Str)] string action);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern int pf_queue_clear_post_action(SessionHandle session);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern int pf_job_run_next(SessionHandle session, long id);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
    private static extern int pf_queue_open_store(
        SessionHandle session, [MarshalAs(UnmanagedType.LPUTF8Str)] string path);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern int pf_digest_cache_clear(SessionHandle session);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
    private static extern nint pf_plan_preview(
        SessionHandle session, [MarshalAs(UnmanagedType.LPUTF8Str)] string createSpecJson);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern nint pf_capabilities(SessionHandle session);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern nint pf_settings_get(SessionHandle session);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
    private static extern int pf_settings_set(
        SessionHandle session, [MarshalAs(UnmanagedType.LPUTF8Str)] string settingsJson);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern nint pf_last_error(SessionHandle session);

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern void pf_string_free(nint s);
}
