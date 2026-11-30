using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace Parfast.Core.Contracts;

/// <summary>
/// The one serializer configuration for the FFI boundary.
/// </summary>
/// <remarks>
/// Snake_case property naming is set here as well as spelled out in a
/// <c>JsonPropertyName</c> on every member. The attributes are the contract
/// (they survive a rename refactor of a C# property, which the policy alone
/// would silently change into a different wire name), and the policy catches
/// a member somebody adds without one.
/// <para>
/// <c>WhenWritingNull</c> matters to the contract rather than to byte count:
/// several fields are "one of" arms, and an explicit <c>"size": null</c>
/// beside a <c>"count": 2000</c> is a different document from one carrying
/// only the count.
/// </para>
/// </remarks>
public static class ParfastJson
{
    public static JsonSerializerOptions Options { get; } = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        NumberHandling = JsonNumberHandling.AllowReadingFromString,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,

        // One oversized u64 must not fail a whole snapshot; see the converters.
        Converters = { new SaturatingInt32Converter(), new SaturatingInt64Converter() },
    };

    public static JsonSerializerOptions Indented { get; } = new(Options) { WriteIndented = true };

    public static string Write<T>(T value) => JsonSerializer.Serialize(value, Options);

    public static T? Read<T>(string json) => JsonSerializer.Deserialize<T>(json, Options);

    /// <summary>
    /// Reads a snapshot the way a UI poll must: a malformed or truncated
    /// document returns null rather than throwing into the timer tick.
    /// </summary>
    public static T? TryRead<T>(string? json, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(json))
        {
            error = "empty response";
            return default;
        }

        try
        {
            return JsonSerializer.Deserialize<T>(json, Options);
        }
        catch (JsonException e)
        {
            error = e.Message;
            return default;
        }
    }

    /// <summary>
    /// Reads a queue snapshot ONE JOB AT A TIME, so a job this build cannot read
    /// costs that job's unreadable field and never the rest of the queue.
    /// </summary>
    /// <remarks>
    /// It was <see cref="TryRead{T}"/> over the whole document until the 18 Nov
    /// 2026 Mythos sweep (M17): one field of one job that failed to decode
    /// failed the queue, FfiCore answered <see cref="QueueSnapshot.Empty"/>, and
    /// the Queue page showed nothing at all - not the job at fault, so it could
    /// not be removed, and not the running ones, so closing the window no longer
    /// asked first. The core persists its queue, so it came back on every
    /// launch. Now each job is decoded on its own; a field that will not decode
    /// is LEFT OUT of that job (it reads as its default) and named in
    /// <paramref name="error"/>, which the shell puts in the log drawer. A job
    /// whose id cannot be read is left out whole, since a row with a guessed id
    /// would cancel or remove the wrong job. The queue's own fields get the same
    /// treatment. Only a document that is not JSON at all answers null.
    /// </remarks>
    public static QueueSnapshot? ReadQueue(string? json, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(json))
        {
            error = "empty response";
            return null;
        }

        JsonObject? root;
        try
        {
            root = JsonNode.Parse(json, documentOptions: new JsonDocumentOptions
            {
                CommentHandling = JsonCommentHandling.Skip,
                AllowTrailingCommas = true,
            }) as JsonObject;
        }
        catch (JsonException e)
        {
            error = e.Message;
            return null;
        }

        if (root is null)
        {
            error = "the queue snapshot is not a JSON object";
            return null;
        }

        var problems = new List<string>();
        var jobsNode = root["jobs"];
        root.Remove("jobs");
        var head = Lenient<QueueSnapshot>(root, "queue", problems) ?? new QueueSnapshot();

        var jobs = new List<JobSnapshot>();
        if (jobsNode is JsonArray array)
        {
            for (var i = 0; i < array.Count; i++)
            {
                if (array[i] is not JsonObject job)
                {
                    problems.Add($"job #{i}: not a JSON object, left out");
                    continue;
                }

                var label = job["id"] is JsonValue id && id.TryGetValue<long>(out var n) ? $"job {n}" : $"job #{i}";
                if (Lenient<JobSnapshot>(job, label, problems, mustKeep: "id") is { } read)
                {
                    jobs.Add(read);
                }
            }
        }
        else if (jobsNode is not null)
        {
            problems.Add("jobs: not a JSON array, left out");
        }

        error = problems.Count == 0 ? null : string.Join("; ", problems);
        return head with { Jobs = jobs };
    }

    /// <summary>
    /// Decodes <paramref name="node"/>, dropping each top-level field the decoder
    /// refuses and trying again, so what CAN be read is.
    /// </summary>
    private static T? Lenient<T>(JsonObject node, string label, List<string> problems, string? mustKeep = null)
        where T : class
    {
        // Bounded: a field is dropped per pass, and a snapshot has a few dozen.
        // The bound is read ONCE: each pass removes a field, so a live node.Count
        // met the rising pass halfway and gave up before trying the cleaned
        // object (N-APP-10, F59).
        var maxPasses = node.Count;
        for (var pass = 0; pass <= maxPasses; pass++)
        {
            try
            {
                return node.Deserialize<T>(Options);
            }
            catch (JsonException e)
            {
                var field = TopLevelField(e.Path);
                if (field is null || field == mustKeep || !node.Remove(field))
                {
                    problems.Add($"{label}: {e.Message}, left out");
                    return null;
                }

                problems.Add($"{label}: field {field} could not be read and was left out ({e.Message})");
            }
        }

        problems.Add($"{label}: could not be read, left out");
        return null;
    }

    /// <summary>The first property name of a JsonException path ("$.survey.files[0]" gives "survey").</summary>
    private static string? TopLevelField(string? path)
    {
        if (path is null || !path.StartsWith('$') || path.Length < 3)
        {
            return null;
        }

        if (path[1] == '.')
        {
            var end = path.IndexOfAny(['.', '['], 2);
            return end < 0 ? path[2..] : path[2..end];
        }

        if (path.StartsWith("$['", StringComparison.Ordinal))
        {
            var end = path.IndexOf("']", 3, StringComparison.Ordinal);
            return end < 0 ? null : path[3..end];
        }

        return null;
    }
}
