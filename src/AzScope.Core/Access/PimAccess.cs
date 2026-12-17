using System.Net;
using System.Text.Json;
using AzScope.Core.Discovery;

namespace AzScope.Core.Access;

/// <summary>
/// Reading PIM eligibility for Entra roles when the main sign-in can't. The Azure CLI's Graph token never carries
/// RoleEligibilitySchedule.Read.Directory (its Graph permissions are fixed by Microsoft, and being Global Administrator
/// doesn't add any), so eligible roles are refused even to an admin, and people who are only eligible for a role would be
/// missing from the role and least-privilege analysis. Microsoft Graph Command Line Tools, Microsoft's own
/// public client behind Connect-MgGraph, can ask for that permission by name. AzScope uses it only when the tenant
/// has already consented to a read permission that covers PIM for it: that's checked first with plain GETs, so the
/// sign-in never shows a consent prompt and nothing in the tenant changes. No app of ours is registered, and nothing is
/// activated.
/// </summary>
public static class PimAccess
{
    /// <summary>Microsoft Graph Command Line Tools (the Microsoft Graph PowerShell SDK's public client). First-party.</summary>
    public const string GraphToolsClientId = "14d82eec-204b-4c2f-b7e8-296a70dab67e";
    public const string GraphToolsName = "Microsoft Graph Command Line Tools";
    /// <summary>Microsoft Graph itself, the resource a grant gives permissions on.</summary>
    public const string GraphAppId = "00000003-0000-0000-c000-000000000000";

    public static string ServicePrincipalPath(string appId) => $"/v1.0/servicePrincipals?$filter=appId eq '{appId}'&$select=id,appId";
    public static string GrantsPath(string clientSpId) => $"/v1.0/oauth2PermissionGrants?$filter=clientId eq '{clientSpId}'";

    /// <summary>Read-only permissions that let Graph list eligible Entra roles, least privileged first (Microsoft Graph docs).</summary>
    public static readonly string[] EligibilityScopes = ["RoleEligibilitySchedule.Read.Directory", "RoleManagement.Read.Directory", "RoleManagement.Read.All"];
    /// <summary>Read-only permissions that let Graph list active (and activated) PIM assignments, least privileged first.</summary>
    public static readonly string[] AssignmentScheduleScopes = ["RoleAssignmentSchedule.Read.Directory", "RoleManagement.Read.Directory", "RoleManagement.Read.All"];

    /// <summary>
    /// The read permissions Graph Command Line Tools has been granted on Microsoft Graph in this tenant, for everyone
    /// (admin consent) or for this user. Empty when it has none, or isn't in the tenant at all. GET only.
    /// </summary>
    public static async Task<HashSet<string>> GrantedScopesAsync(GraphClient graph, string? userId, CancellationToken ct = default)
    {
        var granted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var client = (await graph.GetAllAsync(ServicePrincipalPath(GraphToolsClientId), ct)).Select(e => EntraDiscovery.Str(e, "id")).FirstOrDefault(id => id is { Length: > 0 });
        if (client is null) return granted;
        var resource = (await graph.GetAllAsync(ServicePrincipalPath(GraphAppId), ct)).Select(e => EntraDiscovery.Str(e, "id")).FirstOrDefault(id => id is { Length: > 0 });
        foreach (var g in await graph.GetAllAsync(GrantsPath(client), ct))
        {
            if (resource is not null && !string.Equals(EntraDiscovery.Str(g, "resourceId"), resource, StringComparison.OrdinalIgnoreCase)) continue;
            var everyone = string.Equals(EntraDiscovery.Str(g, "consentType"), "AllPrincipals", StringComparison.OrdinalIgnoreCase);
            var mine = userId is { Length: > 0 } && string.Equals(EntraDiscovery.Str(g, "principalId"), userId, StringComparison.OrdinalIgnoreCase);
            if (!everyone && !mine) continue;
            foreach (var s in (EntraDiscovery.Str(g, "scope") ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries)) granted.Add(s);
        }
        return granted;
    }

    /// <summary>
    /// What to ask Graph Command Line Tools for: the least privileged granted permission that reads eligibility, and one
    /// that reads activations when there is one. Empty when eligibility can't be read without a consent prompt.
    /// </summary>
    public static List<string> ScopesToRequest(IReadOnlySet<string> granted)
    {
        var eligibility = EligibilityScopes.FirstOrDefault(granted.Contains);
        if (eligibility is null) return [];
        var scopes = new List<string> { eligibility };
        if (AssignmentScheduleScopes.FirstOrDefault(granted.Contains) is { } active && !scopes.Contains(active)) scopes.Add(active);
        return scopes;
    }

    /// <summary>A refusal that a different token or a narrower read might get past (not a missing licence or an outage).</summary>
    public static bool IsRefusal(ArmException ex) => ex.Status is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized;

    /// <summary>Why Graph Command Line Tools couldn't be used, for the PIM note.</summary>
    public static string NoGrantNote =>
        $"The Azure CLI sign-in can't ask Microsoft Graph for {EligibilityScopes[0]}, whatever your role. AzScope reads it through {GraphToolsName} " +
        $"(Microsoft's own app, the one Connect-MgGraph uses; nothing to register) once the tenant has consented to {EligibilityScopes[0]} for that app. " +
        "AzScope never gives that consent or changes anything itself.";
}
