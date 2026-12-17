using System.Text.Json;
using AzScope.Core.Model;

namespace AzScope.Core.Discovery;

/// <summary>
/// What a scan has read so far, so a scan stopped by an expired sign-in or a dropped connection can carry on
/// after the user signs in again instead of starting over (P1-3). It holds the partial snapshot and the steps
/// already done; it is as sensitive as a snapshot and is only ever written where the user asks.
/// </summary>
public sealed class ScanCheckpoint
{
    public int Version { get; set; } = 1;
    /// <summary>The scan options this checkpoint belongs to; a resume with other options is refused.</summary>
    public string OptionsKey { get; set; } = "";
    public DateTimeOffset StartedAt { get; set; } = DateTimeOffset.UtcNow;
    public Snapshot Partial { get; set; } = new();
    /// <summary>Steps finished, such as "graph:tenant", "policy:id", "eff:nicId".</summary>
    public HashSet<string> Done { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    public static string KeyFor(ScanOptions o) => string.Join("|",
        o.SingleSubscription?.Trim().ToLowerInvariant() ?? "",
        string.Join(",", o.SubscriptionIds.Select(s => s.Trim().ToLowerInvariant()).Order(StringComparer.Ordinal)),
        o.TenantId?.Trim().ToLowerInvariant() ?? "",
        o.IncludeEffectiveState ? "effective" : "",
        o.FollowReferences ? "follow" : "");

    /// <summary>Says in words how two option keys differ, for the refusal message.</summary>
    public static string DescribeMismatch(string checkpointKey, string currentKey)
    {
        string[] names = ["subscription", "subscriptions", "tenant", "effective state", "follow references"];
        var a = checkpointKey.Split('|');
        var b = currentKey.Split('|');
        var diffs = new List<string>();
        for (int i = 0; i < names.Length; i++)
        {
            string x = i < a.Length ? a[i] : "", y = i < b.Length ? b[i] : "";
            if (x != y) diffs.Add($"{names[i]}: checkpoint has {(x == "" ? "none" : x)}, this scan has {(y == "" ? "none" : y)}");
        }
        return diffs.Count == 0 ? "the options differ" : string.Join("; ", diffs);
    }

    internal bool IsDone(string step) { lock (Done) return Done.Contains(step); }
    internal void MarkDone(string step) { lock (Done) Done.Add(step); }

    /// <summary>One line for the status bar: how far the scan got.</summary>
    public string Describe()
    {
        var inv = Partial.Inventory;
        int read = inv.VirtualNetworks.Count + inv.NetworkInterfaces.Count + inv.NetworkSecurityGroups.Count + inv.RouteTables.Count
                   + inv.Firewalls.Count + inv.Gateways.Count + inv.PublicIps.Count;
        int eff;
        lock (Done) eff = Done.Count(d => d.StartsWith("eff:", StringComparison.OrdinalIgnoreCase));
        var parts = new List<string> { $"{inv.Subscriptions.Count(s => s.Coverage != Coverage.Unknown)} of {inv.Subscriptions.Count} subscriptions checked" };
        if (read > 0) parts.Add($"{read} resources read");
        if (eff > 0) parts.Add($"effective state for {eff} NICs");
        return string.Join(", ", parts);
    }

    /// <summary>Failures a fresh sign-in or a retry can get past. Everything else (a guard refusal, a bad id) is not resumable.</summary>
    public static bool IsResumable(Exception ex, CancellationToken ct) => ex switch
    {
        Azure.Identity.AuthenticationFailedException or Azure.Identity.CredentialUnavailableException => true,
        ArmException a => a.IsUnauthorized,
        HttpRequestException => true,
        TaskCanceledException when !ct.IsCancellationRequested => true, // HTTP timeout, not the user's cancel
        _ => false,
    };

    public string ToJson() => JsonSerializer.Serialize(this, Snapshot.Json);

    public static ScanCheckpoint FromJson(string json) =>
        JsonSerializer.Deserialize<ScanCheckpoint>(json, Snapshot.Json) ?? throw new InvalidDataException("Empty checkpoint file.");

    public async Task SaveAsync(string path, bool encrypt = false, CancellationToken ct = default) =>
        await SnapshotProtection.WriteAsync(path, ToJson(), encrypt, ct);

    public static async Task<ScanCheckpoint> LoadAsync(string path, CancellationToken ct = default) => FromJson(await SnapshotProtection.ReadAsync(path, ct));
}

/// <summary>A scan stopped part way for a reason a new sign-in can fix. Resume with <see cref="Checkpoint"/>.</summary>
public sealed class ScanInterruptedException(ScanCheckpoint checkpoint, Exception inner)
    : Exception($"The scan stopped part way: {inner.Message}", inner)
{
    public ScanCheckpoint Checkpoint { get; } = checkpoint;
}
