using AzScope.Core.Access;
using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

/// <summary>
/// G15: an internet-exposed VM or app whose managed identity holds a role that can change or take over Azure
/// resources is a bigger risk than the exposure alone: whoever gets in gets the role. Joins a network snapshot's
/// exposure with an identity snapshot's role assignments in memory only; neither file is changed.
/// </summary>
public static class IdentityExposure
{
    /// <summary>Built-in roles that can change resources or grant access.</summary>
    private static readonly HashSet<string> PowerfulRoles = new(StringComparer.OrdinalIgnoreCase)
    {
        "Owner", "Contributor", "User Access Administrator", "Role Based Access Control Administrator",
    };

    /// <summary>True for Owner, Contributor and the access-granting roles, or a custom role with * or role assignment write.</summary>
    public static bool IsPowerful(AccessAssignment a, AccessReport access)
    {
        if (PowerfulRoles.Contains(a.RoleName)) return true;
        var def = access.Roles.FirstOrDefault(r => r.Id.Equals(a.RoleDefinitionId, StringComparison.OrdinalIgnoreCase)
            || a.RoleDefinitionId.EndsWith("/" + r.Name, StringComparison.OrdinalIgnoreCase));
        return def is { IsCustom: true } && def.Actions.Any(x => x == "*"
            || x.Equals("Microsoft.Authorization/*", StringComparison.OrdinalIgnoreCase)
            || x.Equals("Microsoft.Authorization/roleAssignments/write", StringComparison.OrdinalIgnoreCase)
            || x.Equals("Microsoft.Authorization/roleAssignments/*", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>The VM or app an exposure path ends at, or null (a PaaS service, AKS, APIM, Front Door or a subnet).</summary>
    public static string? WorkloadOf(Inventory inv, ExposureEntry e)
    {
        if (e.Kind == ExposureKind.WebApp) return e.TargetResourceId;
        if (e.TargetResourceId is not { } id) return null;
        var cut = id.IndexOf("/ipConfigurations/", StringComparison.OrdinalIgnoreCase);
        if (cut > 0) id = id[..cut];
        return inv.NetworkInterfaces.FirstOrDefault(n => n.Id.Equals(id, StringComparison.OrdinalIgnoreCase))?.VirtualMachineId;
    }

    private static List<string> PrincipalsOf(Inventory inv, string workloadId) =>
        inv.VirtualMachines.FirstOrDefault(v => v.Id.Equals(workloadId, StringComparison.OrdinalIgnoreCase))?.IdentityPrincipalIds
        ?? inv.WebApps.FirstOrDefault(w => w.Id.Equals(workloadId, StringComparison.OrdinalIgnoreCase))?.IdentityPrincipalIds
        ?? [];

    private static string ScopeText(AccessAssignment a, AccessReport access) => a.Level switch
    {
        ScopeLevel.Root => "the whole tenant (root)",
        ScopeLevel.ManagementGroup => $"management group {ResourceIds.NameOf(a.Scope)}",
        ScopeLevel.Subscription => $"subscription {(access.Subscriptions.FirstOrDefault(s => a.Scope.EndsWith(s.Id, StringComparison.OrdinalIgnoreCase))?.Name is { Length: > 0 } n ? n : ResourceIds.NameOf(a.Scope))}",
        ScopeLevel.ResourceGroup => $"resource group {ResourceIds.NameOf(a.Scope)}",
        _ => ResourceIds.NameOf(a.Scope),
    };

    /// <summary>
    /// Marks each exposure path whose workload's managed identity holds an active powerful role, and raises its risk
    /// one level (two for a role at subscription scope or above). Returns how many paths were marked.
    /// </summary>
    /// <summary>A note when the identity file is from another tenant than the network snapshot, so nothing can match.</summary>
    public static string? TenantMismatch(Snapshot snap, IdentitySnapshot identity) =>
        identity.Meta.TenantIds.Count > 0 && snap.Meta.TenantIds.Count > 0
        && !identity.Meta.TenantIds.Intersect(snap.Meta.TenantIds, StringComparer.OrdinalIgnoreCase).Any()
            ? "The open identity file is from another tenant than this network snapshot, so managed identity roles aren't joined to the exposure paths."
            : null;

    public static int Annotate(IEnumerable<ExposureEntry> entries, Inventory inv, AccessReport access)
    {
        int marked = 0;
        foreach (var e in entries)
        {
            if (WorkloadOf(inv, e) is not { } workload) continue;
            var principals = PrincipalsOf(inv, workload);
            if (principals.Count == 0) continue;
            // Directly, or through a group the identity is an active member of (nested groups included, from the identity file).
            bool Holds(AccessAssignment a) => principals.Contains(a.PrincipalId, StringComparer.OrdinalIgnoreCase)
                || AccessAnalyzer.ActiveMembers(access, a.PrincipalId).Any(m => principals.Contains(m.Id, StringComparer.OrdinalIgnoreCase));
            var held = access.Assignments
                .Where(a => a.State == AssignmentState.Active && IsPowerful(a, access) && Holds(a))
                .OrderBy(a => a.Level).ThenBy(a => a.RoleName, StringComparer.OrdinalIgnoreCase).ToList();
            if (held.Count == 0) continue;
            string Via(AccessAssignment a) => principals.Contains(a.PrincipalId, StringComparer.OrdinalIgnoreCase) ? ""
                : $" (through group {(access.Principal(a.PrincipalId)?.DisplayName is { Length: > 0 } g ? g : a.PrincipalId)})";
            var text = string.Join(", ", held.Take(3).Select(a => $"{a.RoleName} on {ScopeText(a, access)}{Via(a)}")) + (held.Count > 3 ? $" and {held.Count - 3} more" : "");
            e.IdentityRoles = text;
            e.Why += $" Its managed identity holds {text}, so whoever gets in can use that role.";
            bool broad = held.Any(a => a.Level <= ScopeLevel.Subscription);
            e.Risk = (ExposureRisk)Math.Min((int)ExposureRisk.High, (int)e.Risk + (broad ? 2 : 1));
            marked++;
        }
        return marked;
    }
}
