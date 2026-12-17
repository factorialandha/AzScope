using System.Text.Json;
using System.Text.RegularExpressions;
using AzScope.Core.Discovery;
using AzScope.Core.Model;

namespace AzScope.Core.Access;

/// <summary>One subscription to read access for.</summary>
public sealed record AccessTarget(string Id, string Name = "", string TenantId = "", string? TokenTenantId = null);

/// <summary>
/// Reads Azure RBAC as the signed-in user: role assignments (at, above and below each subscription), role definitions,
/// and PIM eligible and activated assignments. Principals are looked up in the directory. GET only; the offline script
/// (<see cref="AccessCollectionScript"/>) makes exactly the same ARM requests, so an import replays through this code.
/// </summary>
public sealed class AccessDiscovery(ArmClient arm, IDirectoryLookup? directory, IProgress<string>? progress = null, IProgress<ScanProgress>? steps = null, EntraDiscovery? entra = null)
{
    public const string ApiAuthorization = "2022-04-01";
    public const string ApiPim = "2020-10-01";
    public const string ApiResources = "2022-12-01";

    private static readonly Regex Guid_ = new("^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$");

    public static string AssignmentsPath(string sub) => $"/subscriptions/{sub}/providers/Microsoft.Authorization/roleAssignments?api-version={ApiAuthorization}";
    public static string DefinitionsPath(string sub) => $"/subscriptions/{sub}/providers/Microsoft.Authorization/roleDefinitions?api-version={ApiAuthorization}";
    public static string DefinitionPath(string sub, string guid) => $"/subscriptions/{sub}/providers/Microsoft.Authorization/roleDefinitions/{guid}?api-version={ApiAuthorization}";
    /// <summary>Resource groups and resources: listed so every one gets a place in the scope tree (ARM GET).</summary>
    public const string ApiResourceList = "2021-04-01";
    public static string ResourceGroupsPath(string sub) => $"/subscriptions/{sub}/resourcegroups?api-version={ApiResourceList}";
    public static string ResourcesPath(string sub) => $"/subscriptions/{sub}/resources?api-version={ApiResourceList}";
    public static string DenyAssignmentsPath(string sub) => $"/subscriptions/{sub}/providers/Microsoft.Authorization/denyAssignments?api-version={ApiAuthorization}";
    public static string EligiblePath(string sub) => $"/subscriptions/{sub}/providers/Microsoft.Authorization/roleEligibilityScheduleInstances?api-version={ApiPim}";
    public static string ActivatedPath(string sub) => $"/subscriptions/{sub}/providers/Microsoft.Authorization/roleAssignmentScheduleInstances?api-version={ApiPim}";

    /// <summary>
    /// The tenant whose Entra roles, PIM and Conditional Access are read: the sign-in's tenant. Entra is tenant-wide, so it
    /// doesn't depend on which subscriptions are read (or whether any are); without it, the first subscription's tenant.
    /// </summary>
    public string? EntraTenantId { get; init; }
    /// <summary>List resource groups and resources too, for the per-resource view. On unless asked not to.</summary>
    public bool ReadResources { get; init; } = true;
    /// <summary>Read deny assignments. False when replaying a collection made before they were collected.</summary>
    public bool ReadDenyAssignments { get; init; } = true;

    private void Report(string s) => progress?.Report(s);

    /// <summary>For the progress panel: step 1 reads each subscription (to 80%), step 2 reads Entra, step 3 looks principals up.</summary>
    private void Step(int step, string name, string detail, int done, int total)
    {
        if (steps is null) return;
        var pct = step switch { 1 => 80.0 * (total > 0 ? (double)done / total : 0), 2 => 85, _ => 95 };
        steps.Report(new ScanProgress(ScanStage.Details, step, 3, name, detail, done, total, Math.Round(pct, 1)));
    }

    public const string ApiManagementGroups = "2020-05-01";
    public static string ManagementGroupDescendantsPath(string mg) => $"/providers/Microsoft.Management/managementGroups/{Uri.EscapeDataString(mg)}/descendants?api-version={ApiManagementGroups}";

    /// <summary>Every subscription under a management group, at any depth (ARM GET). The Azure RBAC read then covers them.</summary>
    public async Task<List<AccessTarget>> ResolveManagementGroupAsync(string managementGroup, string? tenantId, CancellationToken ct)
    {
        var list = await arm.GetAllAsync(ManagementGroupDescendantsPath(managementGroup), tenantId, ct);
        return list.Where(x => string.Equals(Str(x, "type"), "Microsoft.Management/managementGroups/subscriptions", StringComparison.OrdinalIgnoreCase))
            .Select(x => new AccessTarget((Str(x, "name") ?? "").ToLowerInvariant(),
                x.TryGetProperty("properties", out var p) ? Str(p, "displayName") ?? "" : "", tenantId ?? "", tenantId))
            .Where(t => Guid_.IsMatch(t.Id)).DistinctBy(t => t.Id).ToList();
    }

    /// <summary>Resolves the subscriptions to read when the network scan didn't: one by id, or every one the sign-in sees.</summary>
    public async Task<List<AccessTarget>> ResolveTargetsAsync(string? single, IReadOnlyCollection<string>? only, string? tenantId, CancellationToken ct)
    {
        if (single is { Length: > 0 })
        {
            if (!Guid_.IsMatch(single)) throw new ArgumentException($"\"{single}\" is not a subscription id. Use the subscription GUID (az account show --query id -o tsv).");
            using var doc = await arm.GetAsync($"/subscriptions/{single.ToLowerInvariant()}?api-version={ApiResources}", tenantId, ct);
            var r = doc.RootElement;
            return [new(single.ToLowerInvariant(), Str(r, "displayName") ?? single, Str(r, "tenantId") ?? tenantId ?? "", tenantId)];
        }
        var list = await arm.GetAllAsync($"/subscriptions?api-version={ApiResources}", tenantId, ct);
        return list.Select(s => new AccessTarget((Str(s, "subscriptionId") ?? "").ToLowerInvariant(), Str(s, "displayName") ?? "", Str(s, "tenantId") ?? tenantId ?? "", tenantId))
            .Where(s => s.Id.Length > 0 && (only is null || only.Count == 0 || only.Contains(s.Id, StringComparer.OrdinalIgnoreCase)))
            .DistinctBy(s => s.Id).ToList();
    }

    public async Task<AccessReport> ReadAsync(IReadOnlyList<AccessTarget> targets, CancellationToken ct = default)
    {
        var report = new AccessReport();
        var assignments = new Dictionary<string, AccessAssignment>(StringComparer.OrdinalIgnoreCase);
        var roles = new Dictionary<string, RoleDef>(StringComparer.OrdinalIgnoreCase);
        var resources = new List<AccessResource>();
        var denies = new List<DenyAssignment>();
        var hints = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        // Subscriptions in a fixed order, so the first one (whose full role list is read) is the same in the offline script.
        var ordered = targets.Select(t => t with { Id = t.Id.ToLowerInvariant() }).DistinctBy(t => t.Id).OrderBy(t => t.Id, StringComparer.Ordinal).ToList();

        for (var i = 0; i < ordered.Count; i++)
        {
            var t = ordered[i];
            var sub = new AccessSubscription { Id = t.Id, Name = t.Name, TenantId = t.TenantId };
            report.Subscriptions.Add(sub);
            var tenant = t.TokenTenantId ?? (t.TenantId.Length > 0 ? t.TenantId : null);
            Report($"Reading role assignments in {(t.Name.Length > 0 ? t.Name : t.Id)} ({i + 1} of {ordered.Count})");
            Step(1, "Reading role assignments", t.Name.Length > 0 ? t.Name : t.Id, i, ordered.Count);

            // Built-in roles are the same everywhere, so the full list is read once; custom roles elsewhere are read by id.
            if (i == 0)
            {
                try { foreach (var d in await arm.GetAllAsync(DefinitionsPath(t.Id), tenant, ct)) Add(roles, ParseRole(d)); }
                catch (ArmException ex) { report.Warnings.Add($"Role definitions in {sub.Name} couldn't be read: {ex.Message}"); }
            }

            List<JsonElement> raw;
            try { raw = await arm.GetAllAsync(AssignmentsPath(t.Id), tenant, ct); sub.AssignmentsRead = true; }
            catch (ArmException ex)
            {
                sub.Note = ex.IsForbidden ? "Your sign-in can't read role assignments here (needs Microsoft.Authorization/roleAssignments/read, which Reader has)." : ex.Message;
                report.Warnings.Add($"Role assignments in {sub.Name}: {sub.Note}");
                continue;
            }
            foreach (var a in raw.Select(ParseAssignment).Where(a => a.Id.Length > 0))
            {
                if (!assignments.TryGetValue(a.Id, out var existing)) assignments[a.Id] = existing = a;
                if (!existing.SubscriptionIds.Contains(t.Id)) existing.SubscriptionIds.Add(t.Id);
            }

            // Deny assignments (managed applications, deployment stacks, Blueprints): they block actions whatever role is held.
            if (ReadDenyAssignments)
            {
                try { foreach (var d in await arm.GetAllAsync(DenyAssignmentsPath(t.Id), tenant, ct)) { var x = ParseDeny(d); x.SubscriptionIds.Add(t.Id); denies.Add(x); } }
                catch (ArmException ex) { report.Warnings.Add($"Deny assignments in {sub.Name} couldn't be read ({ex.Message}), so access shown there may be overstated."); }
            }

            // PIM: eligible assignments, and which active ones are time-bound activations. Needs Entra ID P2 to have any.
            List<JsonElement> eligible = [], activated = [];
            try
            {
                eligible = await arm.GetAllAsync(EligiblePath(t.Id), tenant, ct);
                activated = await arm.GetAllAsync(ActivatedPath(t.Id), tenant, ct);
                sub.PimRead = true;
            }
            catch (ArmException ex)
            {
                sub.Note = $"PIM schedules couldn't be read ({ex.Message}). Eligible assignments aren't shown.";
            }
            foreach (var e in eligible)
            {
                var a = ParseSchedule(e, AssignmentState.Eligible, hints);
                if (a.Id.Length == 0) continue;
                if (!assignments.TryGetValue(a.Id, out var existing)) assignments[a.Id] = existing = a;
                if (!existing.SubscriptionIds.Contains(t.Id)) existing.SubscriptionIds.Add(t.Id);
            }
            foreach (var x in activated)
            {
                var p = Props(x);
                var hintless = ParseSchedule(x, AssignmentState.Active, hints);
                if (!string.Equals(Str(p, "assignmentType"), "Activated", StringComparison.OrdinalIgnoreCase)) continue;
                var origin = Str(p, "originRoleAssignmentId");
                var match = origin is not null && assignments.TryGetValue(origin, out var byId) ? byId
                    : assignments.Values.FirstOrDefault(a => a.State == AssignmentState.Active && Same(a, hintless));
                if (match is null) continue;
                match.PimActivated = true;
                match.EndsAt = hintless.EndsAt;
            }

            // Resource groups and resources, so each one's effective access can be shown (not only scopes with assignments).
            if (ReadResources)
            {
                try
                {
                    foreach (var g in await arm.GetAllAsync(ResourceGroupsPath(t.Id), tenant, ct)) resources.Add(ParseResource(g, t.Id, "Microsoft.Resources/resourceGroups"));
                    foreach (var x in await arm.GetAllAsync(ResourcesPath(t.Id), tenant, ct)) resources.Add(ParseResource(x, t.Id, null));
                    sub.ResourcesRead = true;
                }
                catch (ArmException ex)
                {
                    report.Warnings.Add($"Resources in {sub.Name} couldn't be listed ({ex.Message}). Access is shown only for the scopes that have assignments there.");
                }
            }

            // Custom roles assigned here but defined elsewhere (or not listed in the first subscription): read by id.
            var missing = assignments.Values.Where(a => a.SubscriptionIds.Contains(t.Id)).Select(a => AccessIds.RoleGuid(a.RoleDefinitionId))
                .Where(g => g.Length > 0 && !roles.ContainsKey(g)).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList();
            foreach (var g in missing)
            {
                try { using var doc = await arm.GetAsync(DefinitionPath(t.Id, g.ToLowerInvariant()), tenant, ct); Add(roles, ParseRole(doc.RootElement)); }
                catch (ArmException) { /* shown as an unknown role */ }
            }
        }

        report.DenyAssignments = denies.Where(d => d.Id.Length > 0).GroupBy(d => d.Id, StringComparer.OrdinalIgnoreCase)
            .Select(g => { var first = g.First(); first.SubscriptionIds = g.SelectMany(x => x.SubscriptionIds).Distinct(StringComparer.OrdinalIgnoreCase).ToList(); return first; })
            .OrderBy(d => d.Scope, StringComparer.OrdinalIgnoreCase).ThenBy(d => d.Name, StringComparer.OrdinalIgnoreCase).ToList();
        report.Resources = resources.Where(x => x.Id.Length > 0).DistinctBy(x => x.Id, StringComparer.OrdinalIgnoreCase)
            .OrderBy(x => x.Id, StringComparer.OrdinalIgnoreCase).ToList();
        report.Roles = roles.Values.OrderBy(r => r.IsCustom).ThenBy(r => r.RoleName, StringComparer.OrdinalIgnoreCase).ToList();
        foreach (var a in assignments.Values)
        {
            var role = roles.GetValueOrDefault(AccessIds.RoleGuid(a.RoleDefinitionId));
            a.RoleName = role?.RoleName ?? (a.RoleName.Length > 0 ? a.RoleName : $"Unknown role {AccessIds.RoleGuid(a.RoleDefinitionId)}");
            if (a.PrincipalHint is null && hints.TryGetValue(a.PrincipalId, out var h)) a.PrincipalHint = h;
        }
        report.Assignments = assignments.Values
            .OrderBy(a => a.Level).ThenBy(a => a.Scope, StringComparer.OrdinalIgnoreCase).ThenBy(a => a.RoleName, StringComparer.OrdinalIgnoreCase).ThenBy(a => a.PrincipalId)
            .ToList();

        // Entra ID roles, PIM role settings and Conditional Access (tenant-wide, from Microsoft Graph).
        if (entra is not null)
        {
            Report("Reading Entra roles, PIM settings and Conditional Access");
            Step(2, "Reading Entra roles", "Roles, PIM and Conditional Access", 0, 0);
            var tenantId = !string.IsNullOrWhiteSpace(EntraTenantId) ? EntraTenantId : ordered.FirstOrDefault()?.TenantId ?? "";
            try
            {
                report.Entra = await entra.ReadAsync(tenantId, ct, (done, total) =>
                {
                    if (done % 10 == 0) Report($"Audit log: {done} of {total} role holders");
                    Step(2, "Reading the audit log", $"Audit log: {done} of {total} role holders", done, total);
                });
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Never lose the Azure RBAC read over the Entra one.
                report.Entra = new EntraReport { TenantId = tenantId, RolesNote = $"Entra roles and Conditional Access couldn't be read: {Auth.DelegatedCredential.CleanMessage(ex.Message)}" };
            }
            foreach (var n in report.Entra.Notes()) report.EntraWarnings.Add(n);
            report.EntraScannedAt = DateTimeOffset.UtcNow;
        }

        // Principals
        var wanted = report.Assignments.Select(a => (Id: a.PrincipalId, ArmType: a.PrincipalType))
            .Concat(report.Entra is { } en ? EntraDiscovery.Principals(en) : [])
            .Where(p => p.Id.Length > 0)
            .DistinctBy(p => p.Id.ToLowerInvariant()).ToList();
        if (directory is null)
        {
            report.DirectoryNote = "The directory wasn't read, so principals show by id.";
        }
        else if (wanted.Count > 0)
        {
            Report($"Looking up {wanted.Count} principal{(wanted.Count == 1 ? "" : "s")} in the directory");
            Step(3, "Looking up principals", $"{wanted.Count} in the directory", 0, 0);
            DirectoryLookupResult found;
            try { found = await directory.LookupAsync(wanted, ct); }
            catch (Exception ex) when (ex is Azure.Identity.AuthenticationFailedException or Azure.Identity.CredentialUnavailableException or HttpRequestException)
            {
                found = new DirectoryLookupResult { Readable = false, Note = $"The directory couldn't be read: {Auth.DelegatedCredential.CleanMessage(ex.Message)}" };
            }
            report.DirectoryRead = found.Readable;
            report.DirectoryNote = found.Note;
            var byId = found.Found.Where(p => p.Id.Length > 0).DistinctBy(p => p.Id.ToLowerInvariant()).ToDictionary(p => p.Id, StringComparer.OrdinalIgnoreCase);
            foreach (var (id, type) in wanted)
            {
                if (byId.TryGetValue(id, out var p)) { report.Principals.Add(p); continue; }
                var hint = report.Assignments.FirstOrDefault(a => a.PrincipalId.Equals(id, StringComparison.OrdinalIgnoreCase) && a.PrincipalHint is not null)?.PrincipalHint
                           ?? report.Entra?.Assignments.FirstOrDefault(a => a.PrincipalId.Equals(id, StringComparison.OrdinalIgnoreCase) && a.PrincipalHint is not null)?.PrincipalHint;
                report.Principals.Add(new DirectoryPrincipal
                {
                    Id = id, DisplayName = hint ?? "", Kind = KindOf(type),
                    // Only call it deleted when the directory was read and the lookup covered its collection.
                    Found = !found.Readable,
                });
            }

            // Everyone inside the groups that hold a role, so a role given to a group is seen as the people it reaches.
            var groups = found.Readable ? found.Found.Where(p => p.Kind == PrincipalKind.Group).Select(p => p.Id).ToList() : [];
            if (groups.Count > 0)
            {
                // Groups holding an Entra role first, so if there are more than the cap, it's Azure-only groups that are left out.
                var entraGroups = report.Entra?.Assignments.Select(a => a.PrincipalId).ToList() ?? [];
                var reading = Math.Min(groups.Count, GraphDirectory.MaxGroups);
                Report($"Reading the members of {reading} group{(reading == 1 ? "" : "s")} that hold a role");
                Step(3, "Reading group members", $"{reading} group{(reading == 1 ? "" : "s")}", 0, reading * 2);
                var memberProgress = new Progress<(int Done, int Total)>(p =>
                    Step(3, "Reading group members", $"Group members and PIM for Groups: {p.Done} of {p.Total} reads", p.Done, p.Total));
                try
                {
                    var members = await directory.MembersAsync(groups, entraGroups, memberProgress, ct);
                    report.GroupMembers = members.Members;
                    report.GroupMembersRead = members.Read;
                    report.GroupMembersNote = members.Note;
                    report.GroupEligibleRead = members.EligibleRead;
                    report.GroupEligibleNote = members.EligibleNote;
                    report.GroupEligibleVia = members.EligibleVia;
                }
                catch (Exception ex) when (ex is Azure.Identity.AuthenticationFailedException or Azure.Identity.CredentialUnavailableException or HttpRequestException)
                {
                    report.GroupMembersNote = $"Group members couldn't be read: {Auth.DelegatedCredential.CleanMessage(ex.Message)}";
                }
                if (report.GroupMembersNote is { } gm) report.Warnings.Add(gm);
                if (report.GroupEligibleNote is { } ge && report.GroupMembersRead.Count > 0) report.Warnings.Add(ge);

                // Least privilege: the people inside groups with an Entra role use it too, so their audit log is read as well.
                if (entra is not null && report.Entra is { AuditRead: true } er)
                {
                    var people = EntraDiscovery.AuditMembers(er, report.GroupMembers);
                    if (people.Count > 0)
                    {
                        Report($"Audit log: {people.Count} people inside groups that hold an Entra role");
                        await entra.ReadAuditAsync(er, people, (done, total) =>
                        {
                            if (done % 10 == 0) Report($"Audit log: {done} of {total} group members");
                            Step(3, "Reading the audit log", $"Audit log: {done} of {total} group members", done, total);
                        }, ct);
                        if (er.AuditNote is { } an && !report.EntraWarnings.Contains(an)) report.EntraWarnings.Add(an);
                    }
                }
            }
        }
        else report.DirectoryRead = true;
        if (!report.DirectoryRead && report.DirectoryNote is { } note) report.Warnings.Add(note);

        if (ordered.Count > 0) report.RbacScannedAt = report.CollectedAt;
        else if (entra is not null) report.Warnings.Add("Tenant only: Entra roles, PIM and Conditional Access were read; no subscription was chosen, so there is no Azure RBAC.");
        report.Findings = AccessAnalyzer.Analyze(report);
        var done = $"Access: {report.Assignments.Count} assignments{(report.Entra is { } entraDone ? $", {entraDone.Assignments.Count} Entra role assignments" : "")}, {report.Findings.Count} findings";
        Report(done);
        steps?.Report(new ScanProgress(ScanStage.Done, 3, 3, "Done", done, 0, 0, 100));
        return report;
    }

    private static bool Same(AccessAssignment a, AccessAssignment b) =>
        a.PrincipalId.Equals(b.PrincipalId, StringComparison.OrdinalIgnoreCase)
        && AccessIds.RoleGuid(a.RoleDefinitionId).Equals(AccessIds.RoleGuid(b.RoleDefinitionId), StringComparison.OrdinalIgnoreCase)
        && a.Scope.TrimEnd('/').Equals(b.Scope.TrimEnd('/'), StringComparison.OrdinalIgnoreCase);

    private static void Add(Dictionary<string, RoleDef> roles, RoleDef r) { if (r.Name.Length > 0) roles[r.Name] = r; }

    public static PrincipalKind KindOf(string armType) => armType.ToLowerInvariant() switch
    {
        "user" => PrincipalKind.User,
        "group" or "foreigngroup" => PrincipalKind.Group,
        "serviceprincipal" => PrincipalKind.ServicePrincipal,
        _ => PrincipalKind.Unknown,
    };

    private static JsonElement Props(JsonElement e) => e.TryGetProperty("properties", out var p) && p.ValueKind == JsonValueKind.Object ? p : e;

    private static string? Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static DateTimeOffset? Date(JsonElement e, string name) =>
        Str(e, name) is { } s && DateTimeOffset.TryParse(s, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var d) ? d : null;

    private static List<string> Strings(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Array
            ? v.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!).ToList() : [];

    public static RoleDef ParseRole(JsonElement d)
    {
        var p = Props(d);
        var perms = p.TryGetProperty("permissions", out var pa) && pa.ValueKind == JsonValueKind.Array ? pa.EnumerateArray().ToList() : [];
        return new RoleDef
        {
            Id = Str(d, "id") ?? "",
            Name = Str(d, "name") ?? AccessIds.RoleGuid(Str(d, "id") ?? ""),
            RoleName = Str(p, "roleName") ?? "",
            IsCustom = string.Equals(Str(p, "type"), "CustomRole", StringComparison.OrdinalIgnoreCase),
            Description = Str(p, "description") ?? "",
            Actions = perms.SelectMany(x => Strings(x, "actions")).ToList(),
            NotActions = perms.SelectMany(x => Strings(x, "notActions")).ToList(),
            DataActions = perms.SelectMany(x => Strings(x, "dataActions")).ToList(),
            NotDataActions = perms.SelectMany(x => Strings(x, "notDataActions")).ToList(),
            AssignableScopes = Strings(p, "assignableScopes"),
        };
    }

    public static AccessResource ParseResource(JsonElement x, string subscriptionId, string? type) => new()
    {
        Id = (Str(x, "id") ?? "").TrimEnd('/'),
        Name = Str(x, "name") ?? "",
        Type = type ?? Str(x, "type") ?? "",
        Location = Str(x, "location") ?? "",
        SubscriptionId = subscriptionId,
    };

    public static DenyAssignment ParseDeny(JsonElement d)
    {
        var p = Props(d);
        List<string> Strs(JsonElement e, string name) => e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Array
            ? v.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!).ToList() : [];
        List<string> Ids(string name) => p.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Array
            ? v.EnumerateArray().Select(x => Str(x, "id") ?? "").Where(x => x.Length > 0).Select(x => x.ToLowerInvariant()).ToList() : [];
        var perms = p.TryGetProperty("permissions", out var pv) && pv.ValueKind == JsonValueKind.Array ? pv.EnumerateArray().ToList() : [];
        bool B(string name) => p.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.True;
        return new DenyAssignment
        {
            Id = Str(d, "id") ?? "", Name = Str(p, "denyAssignmentName") ?? Str(d, "name") ?? "", Scope = Str(p, "scope") ?? "",
            Description = Str(p, "description") ?? "",
            Actions = perms.SelectMany(x => Strs(x, "actions")).Distinct().ToList(),
            NotActions = perms.SelectMany(x => Strs(x, "notActions")).Distinct().ToList(),
            DataActions = perms.SelectMany(x => Strs(x, "dataActions")).Distinct().ToList(),
            Principals = Ids("principals"), ExcludePrincipals = Ids("excludePrincipals"),
            DoNotApplyToChildScopes = B("doNotApplyToChildScopes"), IsSystemProtected = B("isSystemProtected"),
        };
    }

    public static AccessAssignment ParseAssignment(JsonElement a)
    {
        var p = Props(a);
        var scope = Str(p, "scope") ?? "";
        return new AccessAssignment
        {
            Id = Str(a, "id") ?? "",
            Scope = scope.Length == 0 ? "/" : scope,
            Level = AccessIds.LevelOf(scope),
            RoleDefinitionId = Str(p, "roleDefinitionId") ?? "",
            PrincipalId = Str(p, "principalId") ?? "",
            PrincipalType = Str(p, "principalType") ?? "",
            State = AssignmentState.Active,
            Condition = Str(p, "condition"),
            CreatedOn = Date(p, "createdOn"),
        };
    }

    /// <summary>A PIM schedule instance (eligible or active). Its expanded properties name the principal and role.</summary>
    private static AccessAssignment ParseSchedule(JsonElement e, AssignmentState state, Dictionary<string, string> hints)
    {
        var p = Props(e);
        var scope = Str(p, "scope") ?? "";
        string? principalName = null, principalType = null, roleName = null;
        if (p.TryGetProperty("expandedProperties", out var x) && x.ValueKind == JsonValueKind.Object)
        {
            if (x.TryGetProperty("principal", out var pr) && pr.ValueKind == JsonValueKind.Object)
            {
                principalName = Str(pr, "displayName");
                principalType = Str(pr, "type");
                if (Str(pr, "email") is { Length: > 0 } mail && principalName is not null) principalName = $"{principalName} ({mail})";
            }
            if (x.TryGetProperty("roleDefinition", out var rd) && rd.ValueKind == JsonValueKind.Object) roleName = Str(rd, "displayName");
        }
        var principalId = Str(p, "principalId") ?? "";
        if (principalName is not null && principalId.Length > 0) hints[principalId] = principalName;
        return new AccessAssignment
        {
            Id = Str(e, "id") ?? "",
            Scope = scope.Length == 0 ? "/" : scope,
            Level = AccessIds.LevelOf(scope),
            RoleDefinitionId = Str(p, "roleDefinitionId") ?? "",
            RoleName = roleName ?? "",
            PrincipalId = principalId,
            PrincipalType = Str(p, "principalType") ?? principalType ?? "",
            PrincipalHint = principalName,
            State = state,
            EndsAt = Date(p, "endDateTime"),
            Condition = Str(p, "condition"),
            CreatedOn = Date(p, "createdOn"),
        };
    }

    /// <summary>
    /// An identity scan of these subscriptions, as its own <see cref="IdentitySnapshot"/>. Never throws apart from
    /// cancellation: anything else (a refused sign-in, an app token, a guard refusal, a bad page, a timeout) becomes a
    /// warning on the identity snapshot, so a caller that also scanned the network never loses that scan.
    /// </summary>
    public static async Task<IdentitySnapshot> ScanAsync(ArmClient arm, IReadOnlyList<AccessTarget> targets, Func<IDirectoryLookup?> directory,
        IProgress<string>? progress = null, IProgress<ScanProgress>? steps = null, CancellationToken ct = default, Func<EntraDiscovery?>? entra = null,
        string? single = null, string authMethod = "", string fallbackUser = "", string? entraTenant = null, bool readResources = true)
    {
        AccessReport report;
        try
        {
            report = await new AccessDiscovery(arm, directory(), progress, steps, entra?.Invoke()) { EntraTenantId = entraTenant, ReadResources = readResources }.ReadAsync(targets, ct);
            report.CollectedBy = arm.LastUser ?? fallbackUser;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            report = new AccessReport { CollectedBy = arm.LastUser ?? fallbackUser };
            report.Warnings.Add($"Access wasn't read: {Auth.DelegatedCredential.CleanMessage(ex.Message)}");
        }
        return IdentitySnapshot.From(report, targets, single, authMethod);
    }

    /// <summary>The subscriptions of a network snapshot, for an identity scan of the same scope.</summary>
    public static List<AccessTarget> TargetsOf(Snapshot snap) =>
        snap.Inventory.Subscriptions.Select(s => new AccessTarget(s.Id, s.Name, s.TenantId, s.TokenTenantId)).ToList();
}
