namespace AzScope.Core.Model;

public static class ResourceIds
{
    public static string SubscriptionOf(string id)
    {
        var parts = Split(id);
        for (int i = 0; i < parts.Length - 1; i++)
            if (parts[i].Equals("subscriptions", StringComparison.OrdinalIgnoreCase)) return parts[i + 1].ToLowerInvariant();
        return "";
    }

    public static string ResourceGroupOf(string id)
    {
        var parts = Split(id);
        for (int i = 0; i < parts.Length - 1; i++)
            if (parts[i].Equals("resourceGroups", StringComparison.OrdinalIgnoreCase)) return parts[i + 1];
        return "";
    }

    public static string NameOf(string id)
    {
        var parts = Split(id);
        return parts.Length == 0 ? id : parts[^1];
    }

    /// <summary>Resource type segment just before the name, e.g. "virtualNetworks".</summary>
    public static string TypeOf(string id)
    {
        var parts = Split(id);
        return parts.Length >= 2 ? parts[^2] : "";
    }

    /// <summary>Drops <paramref name="segments"/> trailing segments (2 = one type/name pair).</summary>
    public static string Parent(string id, int segments)
    {
        var parts = Split(id);
        if (parts.Length <= segments) return "";
        return "/" + string.Join('/', parts[..^segments]);
    }

    public static bool InSubscription(string id, string subscriptionId) =>
        SubscriptionOf(id).Equals(subscriptionId, StringComparison.OrdinalIgnoreCase);

    /// <summary>The segment after the named one ("networkManagers" gives the manager's name), or null.</summary>
    public static string? SegmentAfter(string id, string segment)
    {
        var parts = id.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var i = Array.FindIndex(parts, x => x.Equals(segment, StringComparison.OrdinalIgnoreCase));
        return i >= 0 && i + 1 < parts.Length ? parts[i + 1] : null;
    }

    public static string Normalize(string? id) => (id ?? "").TrimEnd('/').ToLowerInvariant();

    private static string[] Split(string id) => (id ?? "").Split('/', StringSplitOptions.RemoveEmptyEntries);
}
