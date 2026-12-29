namespace AIRouterProxy;

/// <summary>
/// Builds the visible notice appended to a response when the request body was redacted.
/// The default text is a single line: the category summary (e.g. "OpenAI key × 6") already
/// carries the information, so the old ". Detected values: ..." suffix was redundant.
/// The destination in the notice is the active route's upstream host (default AI Router ->
/// "the AI Router"), derived via <see cref="DestinationFor"/>.
/// A configured warnTemplate keeps working exactly as before ({Count}/{Kinds}/{Previews}),
/// plus the optional {Destination} placeholder.
/// </summary>
public static class RedactionNotice
{
    /// <summary>Display destination for the notice from an upstream URL.
    /// Default AI Router host (api.airrouter.ch) -> "the AI Router"; other hosts -> host (e.g. api.anthropic.com);
    /// null/whitespace/invalid (non-http(s) scheme, empty host, unparseable) -> null (caller falls back to "the AI Router").</summary>
    public static string? DestinationFor(string? upstreamUrl)
    {
        if (string.IsNullOrWhiteSpace(upstreamUrl))
        {
            return null;
        }

        if (!Uri.TryCreate(upstreamUrl, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp)
            || string.IsNullOrWhiteSpace(uri.Host))
        {
            return null;
        }

        var host = uri.Host.TrimEnd('.');
        if (host.Length == 0)
        {
            return null;
        }

        return host.Equals("api.airrouter.ch", StringComparison.OrdinalIgnoreCase)
            ? "the AI Router"
            : host;
    }

    /// <param name="count">Number of redacted occurrences.</param>
    /// <param name="kinds">Category summary from <see cref="SecretRedactor.Summarize"/> (may be empty).</param>
    /// <param name="warnTemplate">Optional template; when set it wins over the default text. Placeholders: {Count}, {Kinds}, {Previews}, {Destination}.</param>
    /// <param name="previews">Only used by the template path ({Previews}) - kept for compatibility.</param>
    /// <param name="destination">Optional display destination (route upstream host, see <see cref="DestinationFor"/>). Null/whitespace falls back to "the AI Router".</param>
    public static string Build(
        int count,
        string kinds,
        string? warnTemplate,
        IReadOnlyList<SecretRedactor.RedactionPreview>? previews,
        string? destination = null)
    {
        var dest = string.IsNullOrWhiteSpace(destination) ? "the AI Router" : destination.Trim();

        if (!string.IsNullOrWhiteSpace(warnTemplate))
        {
            return warnTemplate
                .Replace("{Count}", count.ToString(), StringComparison.Ordinal)
                .Replace("{Kinds}", kinds, StringComparison.Ordinal)
                .Replace("{Previews}", SecretRedactor.FormatPreviews(previews), StringComparison.Ordinal)
                .Replace("{Destination}", dest, StringComparison.Ordinal);
        }

        var what = count == 1
            ? "1 sensitive value was redacted"
            : $"{count} sensitive values were redacted";

        var text = $"⚠️ **Proxy notice:** {what} before reaching {dest}";

        if (!string.IsNullOrWhiteSpace(kinds))
        {
            text += $" ({kinds})";
        }

        return text + ".";
    }
}
