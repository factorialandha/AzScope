using System.Text.Json;
using AzScope.Core.Discovery;
using AzScope.Core.Model;
using AzScope.Core.Offline;

namespace AzScope.Core.Access;

/// <summary>
/// The Access module's offline collection script: standalone PowerShell 7 with the Azure CLI, every choice a parameter,
/// so it runs without AzScope installed and without the network script. It makes the same ARM reads as
/// <see cref="AccessDiscovery"/>, so <see cref="AccessImport"/> replays them through the same code.
/// </summary>
public static class AccessCollectionScript
{
    public const string FileName = "collect-access.ps1";
    public const string Module = "access";

    public static readonly string[] Limits =
    [
        "Only the tenant the Azure CLI is signed in to is read. For another tenant, run az login --tenant <id> and collect again.",
        $"Group members are read for up to {GraphDirectory.MaxGroups} groups that hold a role (groups with an Entra role first).",
        "Entra roles and Conditional Access are read for the signed-in tenant only.",
    ];

    /// <summary>A PowerShell single-quoted literal: nothing in it is expanded.</summary>
    private static string Literal(string s) => "'" + s.Replace("'", "''") + "'";

    public static string PowerShell()
    {
        using var stream = typeof(AccessCollectionScript).Assembly.GetManifestResourceStream("offline/collect-access.ps1")
            ?? throw new InvalidOperationException("The access collection script is missing.");
        var text = new StreamReader(stream).ReadToEnd()
            .Replace("__TOOL_VERSION__", typeof(AccessCollectionScript).Assembly.GetName().Version?.ToString(3) ?? "0.0.0")
            .Replace("__API_AUTHORIZATION__", AccessDiscovery.ApiAuthorization)
            .Replace("__API_PIM__", AccessDiscovery.ApiPim)
            .Replace("__API_RESOURCES__", AccessDiscovery.ApiResources)
            .Replace("__API_MANAGEMENT_GROUPS__", AccessDiscovery.ApiManagementGroups)
            .Replace("__MAX_GROUPS__", GraphDirectory.MaxGroups.ToString(System.Globalization.CultureInfo.InvariantCulture))
            .Replace("__API_RESOURCE_LIST__", AccessDiscovery.ApiResourceList)
            .Replace("__ENTRA_READS__", string.Join(", ", EntraDiscovery.Reads.Select(Literal)))
            .Replace("__ENTRA_PATHS__", string.Join("\n",
                $"$EntraRolesPath = {Literal(EntraDiscovery.RolesPath)}",
                $"$EntraAssignmentsPath = {Literal(EntraDiscovery.AssignmentsPath)}",
                $"$EntraEligiblePath = {Literal(EntraDiscovery.EligiblePath)}",
                $"$EntraActivePath = {Literal(EntraDiscovery.ActivePath)}",
                $"$GraphToolsClientId = {Literal(PimAccess.GraphToolsClientId)}",
                $"$GraphAppId = {Literal(PimAccess.GraphAppId)}",
                $"$PimEligibilityScopes = @({string.Join(", ", PimAccess.EligibilityScopes.Select(Literal))})",
                $"$PimAssignmentScopes = @({string.Join(", ", PimAccess.AssignmentScheduleScopes.Select(Literal))})",
                $"$EntraRegistrationPath = {Literal(EntraDiscovery.RegistrationPath)}",
                $"$AuditPathTemplate = {Literal(EntraDiscovery.AuditPathTemplate)}",
                $"$AuditMaxPages = {EntraDiscovery.AuditMaxPages}",
                $"$AuditMaxPrincipals = {EntraDiscovery.AuditMaxPrincipals}",
                $"$TenantAuthorizationPath = {Literal(EntraTenant.AuthorizationPolicyPath)}",
                $"$TenantGraphSpPath = {Literal(EntraTenant.GraphServicePrincipalPath)}",
                $"$TenantAssignedToTemplate = {Literal(EntraTenant.AssignedToTemplate)}",
                $"$TenantSpTemplate = {Literal(EntraTenant.ServicePrincipalTemplate)}",
                $"$TenantOwnersTemplate = {Literal(EntraTenant.OwnersTemplate)}",
                $"$TenantAppTemplate = {Literal(EntraTenant.ApplicationTemplate)}",
                $"$TenantAppOwnersTemplate = {Literal(EntraTenant.ApplicationOwnersTemplate)}",
                $"$TenantMaxApps = {EntraTenant.MaxApps}",
                $"$MembersTemplate = {Literal(GraphDirectory.MembersPath("{id}"))}",
                $"$MaxMemberGroups = {GraphDirectory.MaxGroups}",
                $"$EligibleTemplate = {Literal(GraphDirectory.EligiblePath("{id}"))}",
                $"$GroupEligibleScopes = @({string.Join(", ", GraphDirectory.EligibleScopes.Select(Literal))})",
                $"$RiskyAppPermissions = @({string.Join(", ", EntraTenant.TakeoverPermissions.Concat(EntraTenant.HighRiskPermissions).Select(Literal))})"));
        return text.Replace("\r\n", "\n");
    }
}

/// <summary>Turns an access collection into an <see cref="AccessReport"/>. Nothing connects anywhere.</summary>
public static class AccessImport
{
    public static bool IsGraph(RecordedCall c) => c.Path.StartsWith("/v1.0/", StringComparison.OrdinalIgnoreCase) || c.Path.StartsWith("/beta/", StringComparison.OrdinalIgnoreCase);

    /// <summary>A principal lookup (users, groups or servicePrincipals filtered by id), as opposed to an Entra read.</summary>
    public static bool IsPrincipalLookup(RecordedCall c) => IsGraph(c) && GraphDirectory.Collections.Any(x =>
        c.Path.Split('?')[0].Equals($"/v1.0/{x.Collection}", StringComparison.OrdinalIgnoreCase))
        && Uri.UnescapeDataString(c.Path).Contains("$filter=id in (", StringComparison.OrdinalIgnoreCase);   // not a lookup by appId

    /// <summary>A read of one group's members (transitiveMembers), answered by the recorded directory.</summary>
    public static bool IsMemberRead(RecordedCall c) => IsGraph(c)
        && System.Text.RegularExpressions.Regex.IsMatch(Uri.UnescapeDataString(c.Path).Split('?')[0], "^/v1\\.0/groups/[^/]+/transitiveMembers$", System.Text.RegularExpressions.RegexOptions.IgnoreCase);

    /// <summary>A read of one group's PIM for Groups eligibility, answered by the recorded directory.</summary>
    public static bool IsEligibleRead(RecordedCall c) => IsGraph(c)
        && Uri.UnescapeDataString(c.Path).Split('?')[0].Equals("/v1.0/identityGovernance/privilegedAccess/group/eligibilityScheduleInstances", StringComparison.OrdinalIgnoreCase);

    public static async Task<AccessReport> ReadAsync(CollectionManifest m, IProgress<string>? progress = null, CancellationToken ct = default)
    {
        var replay = new ReplayHandler(m.Calls.Where(c => !IsGraph(c)));
        using var arm = new ArmClient(new OfflineImport.RecordedUser(m.User, m.TenantId), string.IsNullOrWhiteSpace(m.Subscription) ? null : m.Subscription, inner: replay);
        // Entra reads replay through the same Graph client a live scan uses, answered from the recorded calls.
        var graphReplay = new ReplayHandler(m.Calls.Where(c => IsGraph(c) && !IsPrincipalLookup(c) && !IsMemberRead(c)));
        using var graph = m.Entra == "read" ? new GraphClient(new OfflineImport.RecordedUser(m.User, m.TenantId), m.TenantId, graphReplay) : null;
        var entra = graph is null ? null : m.AuditSince is { } since
            ? new EntraDiscovery(graph) { AuditFrom = since, AuditDays = m.AuditDays }
            : new EntraDiscovery(graph) { ReadAudit = false };
        var tenant = m.TenantId.Length > 0 ? m.TenantId : null;
        var discovery = new AccessDiscovery(arm, Directory(m), progress, entra: entra)
            { EntraTenantId = tenant, ReadResources = m.Resources == "read", ReadDenyAssignments = m.DenyAssignments == "read" };
        var targets = m.TenantOnly ? []
            : !string.IsNullOrWhiteSpace(m.ManagementGroup) ? await discovery.ResolveManagementGroupAsync(m.ManagementGroup, tenant, ct)
            : await discovery.ResolveTargetsAsync(m.Subscription, m.Subscriptions, tenant, ct);
        var report = await discovery.ReadAsync(targets, ct);
        report.CollectedAt = m.CollectedAt;
        if (report.RbacScannedAt is not null) report.RbacScannedAt = m.CollectedAt;
        if (report.EntraScannedAt is not null) report.EntraScannedAt = m.CollectedAt;
        report.CollectedBy = m.User;
        report.Source = $"Offline collection (Azure CLI {m.AzCliVersion})".Replace(" ()", "");
        for (var i = 0; i < m.Warnings.Count; i++) report.Warnings.Insert(i, $"Offline collection incomplete: {m.Warnings[i]}");
        foreach (var limit in AccessCollectionScript.Limits) report.Warnings.Add($"Offline collection: {limit}");
        var missing = replay.Missing.Concat(graphReplay.Missing).ToList();
        if (missing.Count > 0)
            report.Warnings.Add($"{missing.Count} read{(missing.Count == 1 ? " was" : "s were")} not in the collection, for example {missing[0]}. A script from this version of AzScope collects them.");
        if (m.Entra is null && m.Directory != "skipped")
            report.Warnings.Add("Offline collection: this collection was made before Entra roles and Conditional Access were collected. Run the access script from this version to add them.");
        return report;
    }

    /// <summary>Principals the script recorded from Microsoft Graph, or none when it skipped or was refused.</summary>
    public static IDirectoryLookup Directory(CollectionManifest m)
    {
        var graph = m.Calls.Where(IsPrincipalLookup).ToList();
        if (graph.Count == 0)
            return new RecordedDirectory([], false, m.Directory == "skipped"
                ? "The collection was made with -SkipDirectory, so principals show by id."
                : "The collection didn't read the directory, so principals show by id.");
        var objects = new List<DirectoryPrincipal>();
        string? note = null;
        foreach (var c in graph)
        {
            if (c.Status != 200)
            {
                note ??= $"The directory couldn't be read when the collection ran (status {c.Status}{ErrorText(c.Body)}). Principal names show as ids.";
                continue;
            }
            var collection = c.Path.Split('?')[0].Split('/')[^1];
            using var doc = JsonDocument.Parse(c.Body);
            if (doc.RootElement.TryGetProperty("value", out var v) && v.ValueKind == JsonValueKind.Array)
                foreach (var o in v.EnumerateArray()) objects.Add(GraphDirectory.Parse(o, collection));
        }
        return new RecordedDirectory(objects, note is null, note, m.Calls.Where(IsMemberRead).ToList(), m.Calls.Where(IsEligibleRead).ToList());
    }

    private static string ErrorText(string body)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            return doc.RootElement.TryGetProperty("error", out var e) && e.TryGetProperty("message", out var msg) ? $": {msg.GetString()}" : "";
        }
        catch (JsonException) { return ""; }
    }

    /// <summary>An access-only snapshot: no network data, just the Access module.</summary>
    /// <summary>The identity snapshot an Access collection imports to. It holds identity data only.</summary>
    public static IdentitySnapshot ToIdentity(AccessReport report, CollectionManifest m)
    {
        var targets = report.Subscriptions.Select(s => new AccessTarget(s.Id, s.Name, s.TenantId));
        var id = IdentitySnapshot.From(report, targets, string.IsNullOrWhiteSpace(m.Subscription) ? null : m.Subscription, report.Source);
        id.Meta.TakenAt = m.CollectedAt;
        id.Meta.ScannedBy = m.User;
        if (!string.IsNullOrEmpty(m.TenantId)) id.Meta.TenantIds = [m.TenantId];
        id.Meta.Warnings.Add($"Imported from an Access offline collection made with the Azure CLI on {m.CollectedAt:dd MMM yyyy HH:mm} UTC. AzScope didn't connect to Azure.");
        return id;
    }
}
