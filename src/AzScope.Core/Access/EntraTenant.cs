using System.Text.Json;
using AzScope.Core.Discovery;
using AzScope.Core.Model;

namespace AzScope.Core.Access;

/// <summary>G9: tenant-wide user and guest settings from the authorization policy.</summary>
public sealed class TenantSettings
{
    /// <summary>The app consent policies users may consent under (permissionGrantPoliciesAssigned). Empty: users can't consent.</summary>
    public List<string> UserConsentPolicies { get; set; } = [];
    /// <summary>none, adminsAndGuestInviters, adminsGuestInvitersAndAllMembers or everyone.</summary>
    public string AllowInvitesFrom { get; set; } = "";
    public string GuestUserRoleId { get; set; } = "";
    public bool? UsersCanCreateApps { get; set; }

    public const string GuestSameAsMembers = "a0b1b346-4d3e-4e8b-98f8-753987be4970";
    public const string GuestLimited = "10dae51f-b6af-4016-8d66-8c2a99b929b3";
    public const string GuestRestricted = "2af84b1e-32c8-42b7-82bc-daa82404023b";

    /// <summary>Users may consent to any app for the permissions it asks for (the legacy default).</summary>
    public bool AnyAppConsent => UserConsentPolicies.Any(p => p.EndsWith("microsoft-user-default-legacy", StringComparison.OrdinalIgnoreCase));
    public bool AnyUserConsent => UserConsentPolicies.Any(p => p.StartsWith("ManagePermissionGrantsForSelf.", StringComparison.OrdinalIgnoreCase));

    public string GuestAccessText => GuestUserRoleId.ToLowerInvariant() switch
    {
        GuestSameAsMembers => "same as members", GuestLimited => "limited", GuestRestricted => "restricted", _ => "unknown",
    };
}

/// <summary>G8: a service principal holding a high-risk Microsoft Graph application permission.</summary>
public sealed class AppPermissionGrant
{
    public string PrincipalId { get; set; } = "";
    public string PrincipalName { get; set; } = "";
    public string Permission { get; set; } = "";
    /// <summary>True when the permission is a direct path to Global Administrator.</summary>
    public bool TenantTakeover { get; set; }
}

/// <summary>Someone who owns an app with a high-risk permission, and so could add a credential and act as it.</summary>
public sealed class AppOwner
{
    public string AppPrincipalId { get; set; } = "";
    public string OwnerId { get; set; } = "";
    public string OwnerName { get; set; } = "";
    /// <summary>"enterprise app" (service principal) or "app registration".</summary>
    public string Of { get; set; } = "";
}

/// <summary>
/// G8 and G9: tenant settings (who may consent to apps and invite guests, what guests can see) and apps holding
/// privileged Microsoft Graph application permissions, with their owners. GET only, with $select, so no credentials
/// or key metadata are ever read. The offline script makes the same reads.
/// </summary>
public static class EntraTenant
{
    public const string AuthorizationPolicyPath = "/v1.0/policies/authorizationPolicy";
    public const string GraphAppId = "00000003-0000-0000-c000-000000000000";
    public const string GraphServicePrincipalPath = $"/v1.0/servicePrincipals?$filter=appId eq '{GraphAppId}'&$select=id,appId,appRoles";
    public const string AssignedToTemplate = "/v1.0/servicePrincipals/{id}/appRoleAssignedTo?$select=principalId,principalType,principalDisplayName,appRoleId&$top=999";
    public const string ServicePrincipalTemplate = "/v1.0/servicePrincipals/{id}?$select=id,appId,displayName";
    public const string OwnersTemplate = "/v1.0/servicePrincipals/{id}/owners?$select=id,displayName,userPrincipalName";
    public const string ApplicationTemplate = "/v1.0/applications?$filter=appId eq '{appId}'&$select=id";
    public const string ApplicationOwnersTemplate = "/v1.0/applications/{id}/owners?$select=id,displayName,userPrincipalName";
    /// <summary>Owners are looked up for at most this many apps.</summary>
    public const int MaxApps = 50;
    public const string Permission = "Policy.Read.All and Application.Read.All";

    /// <summary>Graph application permissions that lead straight to Global Administrator.</summary>
    public static readonly string[] TakeoverPermissions =
    [
        "RoleManagement.ReadWrite.Directory", "AppRoleAssignment.ReadWrite.All", "Application.ReadWrite.All",
        "PrivilegedAccess.ReadWrite.AzureADGroup", "PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup",
        "UserAuthenticationMethod.ReadWrite.All", "Domain.ReadWrite.All", "Policy.ReadWrite.AuthenticationMethod",
        // PIM for directory roles: assign itself or anyone an active or eligible directory role.
        "RoleAssignmentSchedule.ReadWrite.Directory", "RoleEligibilitySchedule.ReadWrite.Directory",
        // Write a permission grant policy that lets it consent to any permission.
        "Policy.ReadWrite.PermissionGrant",
    ];

    /// <summary>Other high-risk Graph application permissions: write the whole directory, or read and write everyone's data.</summary>
    public static readonly string[] HighRiskPermissions =
    [
        "Directory.ReadWrite.All", "User.ReadWrite.All", "Group.ReadWrite.All", "GroupMember.ReadWrite.All",
        "Policy.ReadWrite.ConditionalAccess", "Mail.ReadWrite", "Mail.Send", "Files.ReadWrite.All", "Sites.ReadWrite.All",
        "Sites.FullControl.All", "Device.ReadWrite.All", "ServicePrincipalEndpoint.ReadWrite.All",
        // Grant any app any delegated permission, tenant-wide.
        "DelegatedPermissionGrant.ReadWrite.All",
    ];

    public static bool IsRisky(string permission) =>
        TakeoverPermissions.Contains(permission, StringComparer.OrdinalIgnoreCase) || HighRiskPermissions.Contains(permission, StringComparer.OrdinalIgnoreCase);

    public static string Fill(string template, string id) => template.Replace("{id}", id).Replace("{appId}", id);

    public static TenantSettings ParseAuthorizationPolicy(JsonElement doc)
    {
        // v1.0 answers with the policy itself; some tenants wrap it in a value list.
        if (doc.TryGetProperty("value", out var list) && list.ValueKind == JsonValueKind.Array && list.GetArrayLength() > 0) doc = list[0];
        var perms = doc.TryGetProperty("defaultUserRolePermissions", out var d) ? d : default;
        return new TenantSettings
        {
            AllowInvitesFrom = EntraDiscovery.Str(doc, "allowInvitesFrom") ?? "",
            GuestUserRoleId = EntraDiscovery.Str(doc, "guestUserRoleId") ?? "",
            UsersCanCreateApps = perms.ValueKind == JsonValueKind.Object && perms.TryGetProperty("allowedToCreateApps", out var c) && c.ValueKind is JsonValueKind.True or JsonValueKind.False ? c.GetBoolean() : null,
            UserConsentPolicies = perms.ValueKind == JsonValueKind.Object && perms.TryGetProperty("permissionGrantPoliciesAssigned", out var g) && g.ValueKind == JsonValueKind.Array
                ? g.EnumerateArray().Select(x => x.GetString() ?? "").Where(x => x.Length > 0).ToList() : [],
        };
    }

    /// <summary>Reads the tenant settings and the privileged app permissions into the report. A refusal is a note.</summary>
    public static async Task ReadAsync(GraphClient graph, EntraReport r, CancellationToken ct)
    {
        try
        {
            using var doc = await graph.GetAsync(AuthorizationPolicyPath, ct);
            r.TenantSettings = ParseAuthorizationPolicy(doc.RootElement);
        }
        catch (ArmException ex) { r.TenantSettingsNote = EntraDiscovery.Note("The tenant's user and guest settings (authorization policy)", ex, "Policy.Read.All", "Global Reader or Security Reader", "no licence"); }

        try
        {
            var sp = await graph.GetAllAsync(GraphServicePrincipalPath, ct);
            if (sp.Count == 0) { r.AppPermissionsRead = true; return; }
            var graphSp = sp[0];
            var graphSpId = EntraDiscovery.Str(graphSp, "id") ?? "";
            var roles = graphSp.TryGetProperty("appRoles", out var ar) && ar.ValueKind == JsonValueKind.Array
                ? ar.EnumerateArray().Where(x => EntraDiscovery.Str(x, "id") is not null).ToDictionary(x => EntraDiscovery.Str(x, "id")!, x => EntraDiscovery.Str(x, "value") ?? "", StringComparer.OrdinalIgnoreCase)
                : [];
            foreach (var a in await graph.GetAllAsync(Fill(AssignedToTemplate, graphSpId), ct))
            {
                if (!string.Equals(EntraDiscovery.Str(a, "principalType"), "ServicePrincipal", StringComparison.OrdinalIgnoreCase)) continue;
                var perm = roles.GetValueOrDefault(EntraDiscovery.Str(a, "appRoleId") ?? "", "");
                if (!IsRisky(perm)) continue;
                r.AppPermissions.Add(new AppPermissionGrant
                {
                    PrincipalId = (EntraDiscovery.Str(a, "principalId") ?? "").ToLowerInvariant(), PrincipalName = EntraDiscovery.Str(a, "principalDisplayName") ?? "",
                    Permission = perm, TenantTakeover = TakeoverPermissions.Contains(perm, StringComparer.OrdinalIgnoreCase),
                });
            }
            r.AppPermissions = r.AppPermissions.OrderBy(x => x.PrincipalId, StringComparer.Ordinal).ThenBy(x => x.Permission, StringComparer.OrdinalIgnoreCase).ToList();
            r.AppPermissionsRead = true;
        }
        catch (ArmException ex)
        {
            r.AppPermissions.Clear();
            r.AppPermissionsNote = EntraDiscovery.Note("Microsoft Graph application permissions", ex, "Application.Read.All", "Global Reader or Application Administrator", "no licence");
            return;
        }

        // Owners of each app: they can add a credential and act as it. Owner lists only, never the app's credentials.
        foreach (var appSp in AppsToCheck(r))
        {
            try
            {
                foreach (var o in await graph.GetAllAsync(Fill(OwnersTemplate, appSp), ct)) r.AppOwners.Add(Owner(appSp, o, "enterprise app"));
                using var spDoc = await graph.GetAsync(Fill(ServicePrincipalTemplate, appSp), ct);
                if (EntraDiscovery.Str(spDoc.RootElement, "appId") is { Length: > 0 } appId && Guid.TryParse(appId, out _))
                {
                    var apps = await graph.GetAllAsync(Fill(ApplicationTemplate, appId.ToLowerInvariant()), ct);   // empty for another tenant's app
                    if (apps.Count > 0 && EntraDiscovery.Str(apps[0], "id") is { } appObjectId)
                        foreach (var o in await graph.GetAllAsync(Fill(ApplicationOwnersTemplate, appObjectId), ct)) r.AppOwners.Add(Owner(appSp, o, "app registration"));
                    else if (apps.Count == 0) r.ExternalApps.Add(appSp);
                }
                r.AppOwnersRead.Add(appSp);
            }
            catch (ArmException ex) { r.AppPermissionsNote ??= $"Owners of some apps couldn't be read: {ex.Message}"; }
        }
    }

    /// <summary>The apps whose owners are read: every service principal with a risky grant, sorted, at most <see cref="MaxApps"/>.</summary>
    public static List<string> AppsToCheck(EntraReport r) =>
        r.AppPermissions.Select(a => a.PrincipalId).Where(id => Guid.TryParse(id, out _)).Distinct().Order(StringComparer.Ordinal).Take(MaxApps).ToList();

    private static AppOwner Owner(string appSp, JsonElement o, string of) => new()
    {
        AppPrincipalId = appSp, OwnerId = EntraDiscovery.Str(o, "id") ?? "", Of = of,
        OwnerName = EntraDiscovery.Str(o, "userPrincipalName") ?? EntraDiscovery.Str(o, "displayName") ?? "",
    };

    public static IEnumerable<Finding> Findings(EntraReport e)
    {
        // Tenant-wide findings point at the tenant itself (its id when known), not at an Azure resource.
        var tenantId = e.TenantId is { Length: > 0 } tid ? $"/tenants/{tid}" : "tenant";
        if (e.TenantSettings is { } t)
        {
            // Microsoft's low-impact and recommended policies are what this finding recommends; only the legacy one and custom
            // policies are flagged.
            var custom = t.UserConsentPolicies.Where(p => p.StartsWith("ManagePermissionGrantsForSelf.", StringComparison.OrdinalIgnoreCase)
                && !p.EndsWith("microsoft-user-default-low", StringComparison.OrdinalIgnoreCase)
                && !p.EndsWith("microsoft-user-default-recommended", StringComparison.OrdinalIgnoreCase)
                && !p.EndsWith("microsoft-user-default-legacy", StringComparison.OrdinalIgnoreCase)).ToList();
            if (t.AnyAppConsent)
                yield return F(tenantId, "ENTRA-USER-CONSENT", Severity.Medium, "Users can consent to any app",
                    "Any user can grant any multi-tenant app access to their data, for every delegated permission it asks for (the legacy consent setting). This is how consent phishing gets in. Allow consent only for verified publishers and low-impact permissions, or require admin consent.");
            else if (custom.Count > 0)
                yield return F(tenantId, "ENTRA-USER-CONSENT", Severity.Low, "Users can consent to apps under a custom policy",
                    $"Users can consent under {string.Join(", ", custom)}. Check that this is limited to verified publishers and low-impact permissions, with an admin consent workflow for the rest.");
            if (t.AllowInvitesFrom.Equals("everyone", StringComparison.OrdinalIgnoreCase))
                yield return F(tenantId, "ENTRA-GUEST-INVITE", Severity.Low, "Anyone, including guests, can invite guests",
                    "Guest invitations are open to every user and to guests themselves (the default). Limit them to admins and the Guest Inviter role, or to members.");
            if (t.GuestUserRoleId.Equals(TenantSettings.GuestSameAsMembers, StringComparison.OrdinalIgnoreCase))
                yield return F(tenantId, "ENTRA-GUEST-ACCESS", Severity.Medium, "Guests can see the directory like members",
                    "Guest user access is \"same as member users\", so every guest can list users, groups and their members, and apps. Set it to limited or restricted access.");
            if (t.UsersCanCreateApps == true)
                yield return F(tenantId, "ENTRA-USERS-CREATE-APPS", Severity.Low, "Any user can register apps",
                    "Every user can create app registrations, which become an unmanaged place to hold credentials and ask for consent. Turn off \"Users can register applications\" and use the Application Developer role.");
        }

        foreach (var app in e.AppPermissions.GroupBy(a => a.PrincipalId, StringComparer.OrdinalIgnoreCase))
        {
            var name = app.First().PrincipalName is { Length: > 0 } n ? n : app.Key;
            bool takeover = app.Any(a => a.TenantTakeover);
            var owners = e.AppOwners.Where(o => o.AppPrincipalId.Equals(app.Key, StringComparison.OrdinalIgnoreCase))
                .Select(o => $"{o.OwnerName} ({o.Of})").Distinct().ToList();
            var perms = string.Join(", ", app.Select(a => a.Permission).Distinct(StringComparer.OrdinalIgnoreCase));
            yield return new Finding
            {
                Code = "ENTRA-APP-PRIVILEGED", Severity = takeover ? Severity.High : Severity.Medium, ResourceId = app.Key,
                Title = takeover ? $"App {name} can make itself Global Administrator" : $"App {name} holds high-risk Graph permissions",
                Detail = $"It has these Microsoft Graph application permissions, used without any signed-in user: {perms}. "
                    + (takeover ? "Any of the first group lets it grant itself, or anyone, a directory role or new permissions. " : "")
                    + (owners.Count > 0 ? $"Its owners can add a credential and act as it: {string.Join(", ", owners.Take(5))}{(owners.Count > 5 ? " and others" : "")}. Treat them as privileged too. "
                       : !e.AppOwnersRead.Contains(app.Key, StringComparer.OrdinalIgnoreCase) ? $"Its owners weren't read (owners are looked up for at most {MaxApps} apps, or the lookup failed). "
                       : e.ExternalApps.Contains(app.Key, StringComparer.OrdinalIgnoreCase) ? "It is registered in another tenant, so its publisher holds the app registration and its credentials; its enterprise app has no owners here. "
                       : "It has no owners, which keeps its credentials with admins. ")
                    + "Check that the app needs these permissions, and remove the ones it doesn't.",
            };
        }
    }

    private static Finding F(string resourceId, string code, Severity s, string title, string detail) =>
        new() { Code = code, Severity = s, Title = title, Detail = detail, ResourceId = resourceId };
}
