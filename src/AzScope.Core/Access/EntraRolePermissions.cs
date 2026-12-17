using System.Text.Json;

namespace AzScope.Core.Access;

/// <summary>One permission (resource action) of an Entra role, with its Enterprise Access Model tier.</summary>
public sealed record RolePermissionLine(string Action, string Tier, string Service, int TierRank);

/// <summary>A role a person holds or would need, with every permission it grants, for the user drill-in.</summary>
public sealed record RolePermissions(string RoleId, string RoleName, string Relation, string HighestTier, IReadOnlyList<RolePermissionLine> Lines)
{
    public string Header => Lines.Count == 0
        ? $"{RoleName} ({Relation}): permissions not read"
        : $"{RoleName} ({Relation}): {Lines.Count} permission{(Lines.Count == 1 ? "" : "s")}, highest tier {HighestTier}";
}

/// <summary>
/// What each Entra role can do: its permissions come from the tenant's own role definitions (Microsoft Graph
/// roleManagement/directory/roleDefinitions, read by the Entra scan), and each permission's tier from the Enterprise Access
/// Model classification in Cloud-Architekt/AzurePrivilegedIAM (MIT License, shipped as eam-classification.json).
/// Control Plane can take over the tenant; Management Plane manages workloads; User Access manages users' access.
/// </summary>
public static class EntraRolePermissions
{
    public const string ControlPlane = "Control Plane";
    public const string ManagementPlane = "Management Plane";
    public const string UserAccess = "User Access";
    public const string Unclassified = "Unclassified";

    private static readonly Lazy<Dictionary<string, (string Tier, string Service)>> Map = new(Load);

    private static Dictionary<string, (string Tier, string Service)> Load()
    {
        var map = new Dictionary<string, (string, string)>(StringComparer.OrdinalIgnoreCase);
        using var stream = typeof(EntraRolePermissions).Assembly.GetManifestResourceStream("access/eam-classification.json");
        if (stream is null) return map;
        using var doc = JsonDocument.Parse(stream);
        foreach (var p in doc.RootElement.GetProperty("actions").EnumerateObject())
            map[p.Name] = (TierName(p.Value[0].GetString()), p.Value[1].GetString() ?? "");
        return map;
    }

    private static string TierName(string? raw) => raw switch
    {
        "ControlPlane" => ControlPlane,
        "ManagementPlane" => ManagementPlane,
        "UserAccess" => UserAccess,
        _ => Unclassified,
    };

    /// <summary>0 Control Plane (most privileged) to 3 Unclassified.</summary>
    public static int Rank(string tier) => tier switch { ControlPlane => 0, ManagementPlane => 1, UserAccess => 2, _ => 3 };

    /// <summary>The tier of one permission, and the service it belongs to; Unclassified when the classification doesn't list it.</summary>
    public static (string Tier, string Service) Classify(string action) =>
        Map.Value.TryGetValue(action.Trim(), out var c) ? c : (Unclassified, ServiceOf(action));

    private static string ServiceOf(string action)
    {
        // microsoft.directory/users/basic/update -> users
        var parts = action.Split('/');
        return parts.Length > 1 ? parts[1] : "";
    }

    /// <summary>A role's permissions, most privileged tier first.</summary>
    public static List<RolePermissionLine> Lines(EntraRoleDef? role) =>
        role is null ? [] : role.Actions
            .Select(a => { var (tier, service) = Classify(a); return new RolePermissionLine(a, tier, service, Rank(tier)); })
            .OrderBy(l => l.TierRank).ThenBy(l => l.Action, StringComparer.OrdinalIgnoreCase).ToList();

    /// <summary>The most privileged tier among a role's permissions.</summary>
    public static string HighestTier(IReadOnlyList<RolePermissionLine> lines) => lines.Count == 0 ? "" : lines.MinBy(l => l.TierRank)!.Tier;

    /// <summary>
    /// The roles a person holds and the roles their activity would need, each with its permissions. Roles that aren't Entra
    /// roles (no admin role, an Azure role on the resource) have no permissions to list and are left out.
    /// </summary>
    public static List<RolePermissions> ForPerson(EntraReport e, IEnumerable<string> held, IEnumerable<string> needed)
    {
        var defs = e.Roles.GroupBy(r => r.TemplateId.Length > 0 ? r.TemplateId : r.Id, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        EntraRoleDef? Def(string id) => defs.GetValueOrDefault(id) ?? e.Roles.FirstOrDefault(r => r.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
        var heldSet = held.Where(id => !EntraRoles.IsNotEntraRole(id)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var neededSet = needed.Where(id => !EntraRoles.IsNotEntraRole(id)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var result = new List<RolePermissions>();
        foreach (var id in heldSet.Concat(neededSet.Where(n => !heldSet.Contains(n))))
        {
            var def = Def(id);
            var lines = Lines(def);
            var relation = heldSet.Contains(id) && neededSet.Contains(id) ? "held, needed" : heldSet.Contains(id) ? "held" : "would need";
            var name = def?.DisplayName is { Length: > 0 } n ? n : EntraRoles.KnownName(id) ?? id;
            result.Add(new RolePermissions(id, name, relation, HighestTier(lines), lines));
        }
        return result;
    }
}
