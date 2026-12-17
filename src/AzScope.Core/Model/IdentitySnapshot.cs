using System.Text.Json;
using System.Text.Json.Nodes;
using AzScope.Core.Access;

namespace AzScope.Core.Model;

/// <summary>
/// One identity scan: Azure RBAC, Entra roles, PIM and Conditional Access, and the least-privilege review. It is kept
/// apart from the network <see cref="Snapshot"/>: its own scan, its own file (*.identity.json),
/// opened, saved and compared on its own. A network snapshot never holds identity data.
/// </summary>
public sealed class IdentitySnapshot
{
    public const int SchemaVersion = 1;
    public const string KindName = "identity";
    /// <summary>The file name suffix identity snapshots are saved with.</summary>
    public const string FileSuffix = ".identity.json";

    /// <summary>Always "identity". Tells an identity file from a network snapshot when either is opened.</summary>
    public string Kind { get; set; } = KindName;
    /// <summary>Who scanned, when, how, and which subscriptions. The same shape as a network snapshot's.</summary>
    public SnapshotMeta Meta { get; set; } = new();
    /// <summary>What was read and concluded: RBAC assignments, roles, principals, Entra, findings and warnings.</summary>
    public AccessReport Access { get; set; } = new();

    /// <summary>Builds an identity snapshot from an access read over these subscriptions.</summary>
    public static IdentitySnapshot From(AccessReport report, IEnumerable<AccessTarget> targets, string? single = null, string authMethod = "")
    {
        var list = targets.ToList();
        var id = new IdentitySnapshot { Access = report };
        id.Meta.TakenAt = report.CollectedAt;
        id.Meta.ScannedBy = report.CollectedBy;
        id.Meta.AuthMethod = authMethod.Length > 0 ? authMethod : report.Source;
        id.Meta.Scope.SubscriptionIds = list.Select(t => t.Id.ToLowerInvariant()).ToList();
        id.Meta.TenantIds = list.Select(t => t.TenantId).Where(t => t.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        // A tenant-only scan has no subscriptions: the tenant is the one Entra was read from.
        if (id.Meta.TenantIds.Count == 0 && report.Entra?.TenantId is { Length: > 0 } tenant) id.Meta.TenantIds.Add(tenant);
        if (!string.IsNullOrWhiteSpace(single))
        {
            id.Meta.Scope.SingleSubscriptionId = single.ToLowerInvariant();
            id.Meta.Scope.SingleSubscriptionName = list.FirstOrDefault()?.Name;
        }
        return id;
    }

    /// <summary>
    /// The identity half of a snapshot saved before identity was split out (it held access data under "access").
    /// Null when it has none. The meta is copied, so the two halves don't share it.
    /// </summary>
    public static IdentitySnapshot? FromLegacy(Snapshot snap)
    {
        if (snap.LegacyAccess is not { } access) return null;
        var meta = JsonSerializer.Deserialize<SnapshotMeta>(JsonSerializer.Serialize(snap.Meta, Snapshot.Json), Snapshot.Json)!;
        return new IdentitySnapshot { Meta = meta, Access = access };
    }

    public string ToJson() => JsonSerializer.Serialize(this, Snapshot.Json);

    public static IdentitySnapshot FromJson(string json)
    {
        var node = JsonNode.Parse(json) as JsonObject ?? throw new InvalidDataException("Empty identity snapshot file.");
        if (node["kind"]?.GetValue<string>() is not KindName)
        {
            // A network snapshot from before the split may still carry identity data: open that half.
            var legacy = FromLegacy(Snapshot.FromJson(json));
            return legacy ?? throw new InvalidDataException("This is a network snapshot, not an identity one. Open it in the Network section.");
        }
        var id = node.Deserialize<IdentitySnapshot>(Snapshot.Json) ?? throw new InvalidDataException("Empty identity snapshot file.");
        if (id.Meta.Schema > SchemaVersion)
            throw new InvalidDataException($"This identity snapshot uses schema {id.Meta.Schema}, which this version of AzScope can't read. Update AzScope.");
        return id;
    }

    /// <summary>True when the JSON is an identity snapshot rather than a network one.</summary>
    public static bool IsIdentityJson(string json)
    {
        try { return (JsonNode.Parse(json) as JsonObject)?["kind"]?.GetValue<string>() == KindName; }
        catch (JsonException) { return false; }
    }

    /// <param name="encrypt">Opt-in: encrypt with Windows DPAPI for the current user, as network snapshots can be.</param>
    public async Task SaveAsync(string path, bool encrypt = false, CancellationToken ct = default) =>
        await SnapshotProtection.WriteAsync(path, ToJson(), encrypt, ct);

    /// <summary>Opens a plain or encrypted identity snapshot, or the identity half of an older combined snapshot.</summary>
    public static async Task<IdentitySnapshot> LoadAsync(string path, CancellationToken ct = default) =>
        FromJson(await SnapshotProtection.ReadAsync(path, ct));

    /// <summary>Opens either kind of file, for an Open dialog that accepts both.</summary>
    public static async Task<(Snapshot? Network, IdentitySnapshot? Identity)> LoadAnyAsync(string path, CancellationToken ct = default)
    {
        var json = await SnapshotProtection.ReadAsync(path, ct);
        if (IsIdentityJson(json)) return (null, FromJson(json));
        var snap = Snapshot.FromJson(json);
        var identity = snap.TakeIdentity();
        return (snap, identity);
    }
}
