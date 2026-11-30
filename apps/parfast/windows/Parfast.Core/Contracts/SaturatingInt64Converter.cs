using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Parfast.Core.Contracts;

/// <summary>
/// Reads every <c>long</c> on the FFI boundary SATURATING, the
/// <see cref="SaturatingInt32Converter"/> rule one width up: a u64 past
/// <see cref="long.MaxValue"/> reads as <see cref="long.MaxValue"/> instead of
/// throwing.
/// </summary>
/// <remarks>
/// The core's integers are u64 (elapsed and eta milliseconds, the byte rate,
/// sizes), and only the int fields were saturated. So ONE value past 2^63 in
/// one job failed the whole queue snapshot: the 18 Nov 2026 Mythos sweep (M17)
/// showed a hostile .par2 declaring a 2^62-byte member drives the session's
/// <c>rate_bytes_per_s</c> to u64::MAX, the queue store persists it, and from
/// then on the Queue page was empty on every launch, the job unremovable and
/// a close no longer asked about the jobs running behind it. Bounding that
/// field is the core's half (lane L5); this is the shell's, so the next
/// unbounded u64 costs one clamped figure and not the queue. Registered once in
/// <see cref="ParfastJson.Options"/>, so it reaches <c>long</c> and <c>long?</c>
/// alike. Writing is unchanged.
/// </remarks>
public sealed class SaturatingInt64Converter : JsonConverter<long>
{
    public override long Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.String)
        {
            var text = reader.GetString();
            if (long.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var exact))
            {
                return exact;
            }

            return double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var parsed)
                ? Saturate(parsed)
                : throw new JsonException($"\"{text}\" is not a number.");
        }

        if (reader.TokenType != JsonTokenType.Number)
        {
            throw new JsonException($"Expected a number, found {reader.TokenType}.");
        }

        if (reader.TryGetInt64(out var value))
        {
            return value;
        }

        if (reader.TryGetUInt64(out _))
        {
            // Every ulong that is not a long is above long.MaxValue.
            return long.MaxValue;
        }

        // A fraction, or past even a ulong.
        return Saturate(reader.GetDouble());
    }

    public override void Write(Utf8JsonWriter writer, long value, JsonSerializerOptions options) =>
        writer.WriteNumberValue(value);

    private static long Saturate(double value) =>
        double.IsNaN(value) ? 0
        : value >= long.MaxValue ? long.MaxValue
        : value <= long.MinValue ? long.MinValue
        : (long)value;
}
