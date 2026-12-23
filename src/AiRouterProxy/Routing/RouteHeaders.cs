using Microsoft.Extensions.Primitives;

namespace AIRouterProxy;

/// <summary>
/// Applies per-route static headers to an upstream request (routes.json "headers").
/// Headers the proxy injects itself (credentials, content framing, hop-by-hop) are
/// reserved and never overridden; empty names/values are skipped.
/// </summary>
public static class RouteHeaders
{
    private static readonly HashSet<string> ReservedSet = new(StringComparer.OrdinalIgnoreCase)
    {
        "authorization",
        "content-type",
        "content-length",
        "transfer-encoding",
        "accept",
        "host",
        "connection",
        "cookie",
        "proxy-authorization",
        "te",
        "trailer",
        "upgrade",
        "keep-alive",
    };

    /// <summary>
    /// Header names the proxy injects itself and that a per-route static header must never
    /// override. Single source of truth: <c>RouteValidator</c> rejects exactly this list on
    /// save. Case-insensitive.
    /// </summary>
    public static IReadOnlySet<string> Reserved => ReservedSet;

    public static void Apply(HttpRequestMessage request, IReadOnlyDictionary<string, string>? headers)
    {
        if (request is null || headers is null || headers.Count == 0)
        {
            return;
        }

        foreach (var (name, value) in headers)
        {
            if (string.IsNullOrWhiteSpace(name)
                || string.IsNullOrWhiteSpace(value)
                || ReservedSet.Contains(name))
            {
                continue;
            }

            request.Headers.TryAddWithoutValidation(name, value);
        }
    }

    /// <summary>
    /// Copies client request headers whose names are listed in <paramref name="forwardClientHeaders"/>
    /// onto <paramref name="upstreamRequest"/> (fail-closed). Reserved headers, empty/whitespace names and
    /// empty/whitespace values are never forwarded. Headers already present on the upstream request win
    /// (route static headers take precedence). Multiple client values are joined with ','. Case-insensitive.
    /// </summary>
    public static void ApplyClientForwarding(
        HttpRequestMessage upstreamRequest,
        IEnumerable<KeyValuePair<string, StringValues>>? clientHeaders,
        IReadOnlyList<string>? forwardClientHeaders)
    {
        if (upstreamRequest is null || clientHeaders is null || forwardClientHeaders is null || forwardClientHeaders.Count == 0)
        {
            return;
        }

        // The list is a whitelist: dedupe once (case-insensitive) so a duplicated entry
        // never forwards the same value twice or probes the client headers twice.
        var names = new HashSet<string>(forwardClientHeaders, StringComparer.OrdinalIgnoreCase);

        // Single pass over the client headers into a case-insensitive index so each listed
        // name resolves in O(1) instead of re-enumerating for every whitelist entry.
        // First occurrence wins if the enumerable ever yields casing-colliding keys.
        var index = new Dictionary<string, StringValues>(StringComparer.OrdinalIgnoreCase);
        foreach (var pair in clientHeaders)
        {
            if (!index.ContainsKey(pair.Key))
            {
                index.Add(pair.Key, pair.Value);
            }
        }

        foreach (var name in names)
        {
            // AlreadyPresent is always checked against the UPSTREAM request (request +
            // content headers), never the client index: a header the route set statically
            // (or one an earlier proxy step will inject) beats anything the client sent.
            if (string.IsNullOrWhiteSpace(name)
                || ReservedSet.Contains(name)
                || string.Equals(name, "x-request-id", StringComparison.OrdinalIgnoreCase)
                || AlreadyPresent(upstreamRequest, name)
                || !index.TryGetValue(name, out var values))
            {
                continue;
            }

            var kept = values
                .Where(v => !string.IsNullOrWhiteSpace(v))
                .ToList();
            if (kept.Count == 0)
            {
                continue;
            }

            upstreamRequest.Headers.TryAddWithoutValidation(name, string.Join(",", kept));
        }
    }

    /// <summary>
    /// True when the upstream request already carries the header (request or content
    /// headers, case-insensitive). Iteration instead of TryGetValues keeps invalid
    /// hand-edited names from throwing - a bad name is simply never overwritten.
    /// </summary>
    private static bool AlreadyPresent(HttpRequestMessage request, string name)
    {
        foreach (var header in request.Headers)
        {
            if (string.Equals(header.Key, name, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        if (request.Content is null)
        {
            return false;
        }

        foreach (var header in request.Content.Headers)
        {
            if (string.Equals(header.Key, name, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
