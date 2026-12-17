using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using AzScope.Core.Discovery;

namespace AzScope.Core.Access;

/// <summary>
/// Reads Entra ID roles (active, PIM-eligible and activated), each role's PIM settings, Conditional Access policies and
/// security defaults from Microsoft Graph, as the signed-in user. GET only. The offline script makes exactly the same
/// reads (<see cref="Reads"/>), so an import replays them through this code.
/// </summary>
public sealed class EntraDiscovery(GraphClient graph)
{
    public const string RolesPath = "/v1.0/roleManagement/directory/roleDefinitions";
    // No $expand=principal: an expanded service principal or application carries passwordCredentials and keyCredentials
    // metadata (secret hints, key ids, thumbprints). Principals are looked up separately, with $select, instead.
    public const string AssignmentsPath = "/v1.0/roleManagement/directory/roleAssignments";
    public const string EligiblePath = "/v1.0/roleManagement/directory/roleEligibilityScheduleInstances";
    public const string ActivePath = "/v1.0/roleManagement/directory/roleAssignmentScheduleInstances";
    public const string SettingsPath = "/v1.0/policies/roleManagementPolicyAssignments?$filter=scopeId eq '/' and scopeType eq 'DirectoryRole'&$expand=policy($expand=rules)";
    public const string PoliciesPath = "/v1.0/identity/conditionalAccess/policies";
    public const string SecurityDefaultsPath = "/v1.0/policies/identitySecurityDefaultsEnforcementPolicy";
    /// <summary>Which sign-in methods the tenant allows, and for whom (one object, no secrets).</summary>
    public const string AuthMethodsPolicyPath = "/v1.0/policies/authenticationMethodsPolicy";
    /// <summary>Who has registered which methods: MFA, passwordless, SSPR. Enabled users only. Needs Entra ID P1.</summary>
    public const string RegistrationPath = "/v1.0/reports/authenticationMethods/userRegistrationDetails";
    /// <summary>At most this many users are read from the registration report; the rest aren't counted.</summary>
    public const int MaxRegistrations = 100_000;

    /// <summary>
    /// Whether a user's row is kept: they're an admin or hold a privileged Entra role, or they're a member who can't do
    /// MFA. Everyone else is only counted, so the snapshot doesn't list every user in the tenant.
    /// </summary>
    public static bool KeepRegistration(UserRegistration u, IReadOnlySet<string> privileged) =>
        u.IsAdmin || privileged.Contains(u.Id) || (!u.Guest && !u.MfaCapable);

    /// <summary>The directory audit log for one role holder. {id} and {since} are filled in; the script uses the same template.</summary>
    public const string AuditPathTemplate = "/v1.0/auditLogs/directoryAudits?$filter=initiatedBy/user/id eq '{id}' and activityDateTime ge {since}&$top=200";
    public const int AuditMaxPages = 5;
    public const int AuditMaxPrincipals = 100;
    public const string AuditPermission = "AuditLog.Read.All";

    /// <summary>
    /// Read every role holder's directory audit log up front (the CLI and an imported collection). The app leaves it off
    /// and reads one person's log when they're selected (<see cref="AuditLookup"/>).
    /// </summary>
    public bool ReadAudit { get; init; } = true;
    public const int DefaultAuditDays = 30;
    /// <summary>How many days of the audit log to read (Entra keeps 7 days on the free tier, 30 with P1).</summary>
    public int AuditDays { get; init; } = DefaultAuditDays;
    /// <summary>
    /// The start of the window, when it must be a given one (an import replays the script's window). Otherwise midnight
    /// UTC, AuditDays back, so a script run and a live read the same day name the same window.
    /// </summary>
    public DateTimeOffset? AuditFrom { get; init; }

    public static DateTimeOffset DefaultAuditSince(DateTimeOffset now, int days) => new DateTimeOffset(now.UtcDateTime.Date, TimeSpan.Zero).AddDays(-days);

    public static string AuditPath(string principalId, DateTimeOffset since) =>
        AuditPathTemplate.Replace("{id}", principalId.ToLowerInvariant()).Replace("{since}", since.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture));

    /// <summary>The role holders whose audit log is read: every Entra role principal, sorted, at most <see cref="AuditMaxPrincipals"/>.</summary>
    public static List<string> AuditPrincipals(EntraReport r) =>
        r.Assignments.Select(a => a.PrincipalId.ToLowerInvariant()).Where(id => Guid.TryParse(id, out _)).Distinct().Order(StringComparer.Ordinal).Take(AuditMaxPrincipals).ToList();

    /// <summary>
    /// The people inside groups that hold an Entra role, whose audit log is read after the role holders' own (their
    /// membership is only known once the directory was read): enabled users, current or PIM-eligible members, not read yet,
    /// sorted, up to what is left of <see cref="AuditMaxPrincipals"/>. The offline script picks the same ones.
    /// </summary>
    public static List<string> AuditMembers(EntraReport r, IEnumerable<GroupMember> members)
    {
        var groups = r.Assignments.Select(a => a.PrincipalId).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var done = AuditPrincipals(r).ToHashSet(StringComparer.Ordinal);
        var room = Math.Max(0, AuditMaxPrincipals - done.Count);
        return members.Where(m => groups.Contains(m.GroupId) && m.Kind == PrincipalKind.User && m.Enabled != false)
            .Select(m => m.Id.ToLowerInvariant()).Where(id => Guid.TryParse(id, out _) && !done.Contains(id))
            .Distinct().Order(StringComparer.Ordinal).Take(room).ToList();
    }

    /// <summary>
    /// Reads what each of these people changed, one at a time (directoryAudits is heavily throttled), into
    /// <see cref="EntraReport.Activity"/>. The first refusal turns the review off with a note.
    /// </summary>
    public async Task ReadAuditAsync(EntraReport r, IReadOnlyList<string> ids, Action<int, int>? progress, CancellationToken ct)
    {
        if (r.AuditRead != true || r.AuditSince is not { } since) return;
        for (var i = 0; i < ids.Count; i++)
        {
            progress?.Invoke(i, ids.Count);
            try
            {
                var (items, more) = await graph.GetPagesAsync(AuditPath(ids[i], since), AuditMaxPages, ct);
                r.Activity.Add(Summarise(ids[i], items, more));
            }
            catch (ArmException ex)
            {
                r.AuditRead = false;
                r.Activity.Clear();
                r.AuditNote = AuditRefusedNote(ex);
                break;
            }
        }
    }

    /// <summary>Every Graph read this module makes for Entra, in order. The offline script makes the same ones.</summary>
    public static readonly string[] Reads = [RolesPath, AssignmentsPath, EligiblePath, ActivePath, SettingsPath, PoliciesPath, SecurityDefaultsPath, AuthMethodsPolicyPath, RegistrationPath];

    /// <summary>The delegated Graph permission each read needs, named in the notes. The token is the first-party Azure CLI client's (scope .default).</summary>
    public const string RolesPermission = "RoleManagement.Read.Directory";
    public const string PimPermission = "RoleEligibilitySchedule.Read.Directory and RoleAssignmentSchedule.Read.Directory";
    public const string SettingsPermission = "RoleManagementPolicy.Read.Directory";
    public const string PoliciesPermission = "Policy.Read.All";
    public const string RegistrationPermission = "AuditLog.Read.All";

    internal static readonly Regex Licence = new(@"licen[cs]e|premium", RegexOptions.IgnoreCase);

    /// <param name="auditProgress">Called before each role holder's audit log is read, with (done, total): it can take minutes.</param>
    public async Task<EntraReport> ReadAsync(string tenantId, CancellationToken ct = default, Action<int, int>? auditProgress = null)
    {
        var r = new EntraReport { TenantId = tenantId };
        try
        {
            // 1. Role definitions and active assignments (any member can read these with Directory Readers).
            try
            {
                foreach (var d in await graph.GetAllAsync(RolesPath, ct)) r.Roles.Add(ParseRole(d));
                foreach (var a in await graph.GetAllAsync(AssignmentsPath, ct)) r.Assignments.Add(ParseAssignment(a));
                r.RolesRead = true;
            }
            catch (ArmException ex) { r.RolesNote = Note("Entra role assignments", ex, RolesPermission, "Directory Readers or Global Reader", "no licence"); }

            // 2. PIM: eligible roles, and which active ones are time-bound activations. Read-only: nothing is activated.
            await ReadPimAsync(r, ct);

            // 3. Each role's PIM settings: MFA, approval, how long an activation lasts, permanent assignments.
            try
            {
                foreach (var p in await graph.GetAllAsync(SettingsPath, ct)) r.RoleSettings.Add(ParseSetting(p));
                r.RoleSettingsRead = true;
            }
            catch (ArmException ex) { r.RoleSettingsNote = Note("PIM role settings", ex, SettingsPermission, "Global Reader, Security Reader or Privileged Role Administrator", "Entra ID P2 (or Entra ID Governance)"); }

            // 4. Conditional Access and security defaults.
            try
            {
                foreach (var p in await graph.GetAllAsync(PoliciesPath, ct)) r.Policies.Add(ParsePolicy(p));
                r.ConditionalAccessRead = true;
            }
            catch (ArmException ex) { r.ConditionalAccessNote = Note("Conditional Access", ex, PoliciesPermission, "Global Reader, Security Reader or Conditional Access Administrator", "Entra ID P1"); }
            try
            {
                using var doc = await graph.GetAsync(SecurityDefaultsPath, ct);
                if (doc.RootElement.TryGetProperty("isEnabled", out var on) && on.ValueKind is JsonValueKind.True or JsonValueKind.False) r.SecurityDefaults = on.GetBoolean();
            }
            catch (ArmException) { /* not known; only used to soften the MFA findings */ }

            // 5. Authentication methods: what the tenant allows, and what each user has registered.
            try
            {
                using var doc = await graph.GetAsync(AuthMethodsPolicyPath, ct);
                ParseAuthMethodsPolicy(doc.RootElement, r);
                r.AuthMethodsPolicyRead = true;
            }
            catch (ArmException ex) { r.AuthMethodsPolicyNote = Note("The authentication methods policy", ex, PoliciesPermission, "Global Reader, Security Reader or Authentication Policy Administrator", "no licence"); }
            try
            {
                var privileged = r.Assignments.Where(a => r.IsPrivileged(a.RoleDefinitionId)).Select(a => a.PrincipalId).ToHashSet(StringComparer.OrdinalIgnoreCase);
                var totals = new RegistrationTotals();
                var (more, stoppedBy) = await graph.PageAsync(RegistrationPath, page =>
                {
                    foreach (var json in page)
                    {
                        if (totals.Users >= MaxRegistrations) break;
                        var u = ParseRegistration(json);
                        totals.Add(u);
                        if (KeepRegistration(u, privileged)) r.Registrations.Add(u);
                    }
                    return totals.Users < MaxRegistrations;
                }, ct);
                r.RegistrationRead = true;
                r.RegistrationTruncated = more;
                r.RegistrationTotals = totals;
                if (stoppedBy is not null)
                    r.RegistrationNote = $"The authentication methods registration report stopped after {totals.Users:N0} users ({stoppedBy.Message}). Users after that aren't counted.";
                else if (more)
                    r.RegistrationNote = $"The authentication methods registration report was read for the first {MaxRegistrations:N0} users only.";
            }
            catch (ArmException ex)
            {
                r.Registrations.Clear();
                r.RegistrationTotals = null;
                r.RegistrationNote = Note("The authentication methods registration report", ex, RegistrationPermission, "Reports Reader, Security Reader or Global Reader", "Entra ID P1") +
                                     " Who has registered MFA isn't shown.";
            }

            // 5b. Tenant settings (consent, guests) and apps with privileged Graph application permissions, with their owners.
            await EntraTenant.ReadAsync(graph, r, ct);

            // 6. What each role holder changed, from the directory audit log (least privilege). Stops at the first refusal.
            if (ReadAudit && r.RolesRead)
            {
                var since = AuditFrom ?? DefaultAuditSince(DateTimeOffset.UtcNow, AuditDays);
                r.AuditSince = since;
                r.AuditDays = AuditDays;
                r.AuditRead = true;
                await ReadAuditAsync(r, AuditPrincipals(r), auditProgress, ct);
            }
        }
        catch (Exception ex) when (ex is Azure.Identity.AuthenticationFailedException or Azure.Identity.CredentialUnavailableException or HttpRequestException)
        {
            var note = $"Microsoft Graph couldn't be reached for Entra roles and Conditional Access: {Auth.DelegatedCredential.CleanMessage(ex.Message)}";
            if (!r.RolesRead) r.RolesNote ??= note;
            if (!r.PimRead) r.PimNote ??= note;
            if (!r.RoleSettingsRead) r.RoleSettingsNote ??= note;
            if (!r.ConditionalAccessRead) r.ConditionalAccessNote ??= note;
            if (!r.AuthMethodsPolicyRead) r.AuthMethodsPolicyNote ??= note;
            if (!r.RegistrationRead) r.RegistrationNote ??= note;
            if (r.TenantSettings is null) r.TenantSettingsNote ??= note;
            if (r.AppPermissionsRead != true) r.AppPermissionsNote ??= note;
        }

        // No tenant was given (a tenant-only scan without --tenant): it's the one the Graph token was issued for.
        if (r.TenantId.Length == 0 && graph.TokenTenantId is { Length: > 0 } tid) r.TenantId = tid;
        foreach (var a in r.Assignments) a.RoleName = r.RoleName(a.RoleDefinitionId);
        foreach (var s in r.RoleSettings) s.RoleName = r.RoleName(s.RoleDefinitionId);
        r.Assignments = r.Assignments.Where(a => a.Id.Length > 0)
            .OrderBy(a => r.IsPrivileged(a.RoleDefinitionId) ? 0 : 1).ThenBy(a => a.RoleName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(a => a.State).ThenBy(a => a.PrincipalHint ?? a.PrincipalId, StringComparer.OrdinalIgnoreCase).ThenBy(a => a.Id, StringComparer.Ordinal).ToList();
        r.RoleSettings = r.RoleSettings.OrderBy(s => s.RoleName, StringComparer.OrdinalIgnoreCase).ToList();
        r.Policies = r.Policies.OrderBy(p => p.DisplayName, StringComparer.OrdinalIgnoreCase).ToList();
        r.Roles = r.Roles.OrderBy(x => x.DisplayName, StringComparer.OrdinalIgnoreCase).ToList();
        r.AuthMethods = r.AuthMethods.OrderBy(m => m.DisplayName, StringComparer.OrdinalIgnoreCase).ToList();
        r.AppOwnersRead = r.AppOwnersRead.Distinct().Order(StringComparer.Ordinal).ToList();
        r.ExternalApps = r.ExternalApps.Distinct().Order(StringComparer.Ordinal).ToList();
        r.AppOwners = r.AppOwners.OrderBy(o => o.AppPrincipalId, StringComparer.Ordinal).ThenBy(o => o.Of, StringComparer.Ordinal).ThenBy(o => o.OwnerName, StringComparer.OrdinalIgnoreCase).ThenBy(o => o.OwnerId, StringComparer.Ordinal).ToList();
        r.Registrations = r.Registrations.OrderBy(u => u.UserPrincipalName, StringComparer.OrdinalIgnoreCase).ThenBy(u => u.Id, StringComparer.Ordinal).ToList();
        return r;
    }

    /// <summary>
    /// When the main sign-in is refused PIM (the Azure CLI's token never carries its permission), a Graph client for
    /// Microsoft Graph Command Line Tools asking for these permissions by name. Only called when the tenant has already
    /// granted them to that app, so the sign-in shows no consent prompt. Null: no second sign-in is tried.
    /// </summary>
    public Func<IReadOnlyList<string>, GraphClient>? PimClient { get; init; }

    /// <summary>
    /// Everyone's eligible Entra roles, then which active assignments are PIM activations, so someone who is only eligible
    /// (for Global Administrator, say) is still a role holder: their audit log is read and the least-privilege review
    /// compares what they did with every role they hold, active or eligible. Tries the main sign-in, then Graph Command
    /// Line Tools where the tenant already consented to it (<see cref="PimAccess"/>). A refusal or missing licence is a note.
    /// </summary>
    private async Task ReadPimAsync(EntraReport r, CancellationToken ct)
    {
        GraphClient? extra = null;
        string? extraNote = null;
        try
        {
            var reader = graph;
            List<JsonElement>? eligible = null;
            ArmException? refused = null;
            try { eligible = await graph.GetAllAsync(EligiblePath, ct); }
            catch (ArmException ex) { refused = ex; }

            // The main sign-in was refused: Graph Command Line Tools, but only where it was already granted a read permission.
            if (eligible is null && PimAccess.IsRefusal(refused!) && !Licence.IsMatch(refused!.Message) && PimClient is not null)
            {
                try
                {
                    var scopes = PimAccess.ScopesToRequest(await PimAccess.GrantedScopesAsync(graph, graph.SignedInUserId, ct));
                    if (scopes.Count == 0) extraNote = PimAccess.NoGrantNote;
                    else
                    {
                        extra = PimClient(scopes);
                        try { eligible = await extra.GetAllAsync(EligiblePath, ct); reader = extra; r.PimVia = PimAccess.GraphToolsName; }
                        catch (ArmException ex) when (PimAccess.IsRefusal(ex)) { refused = ex; }
                    }
                }
                catch (ArmException ex) { extraNote = $"Whether {PimAccess.GraphToolsName} may read PIM couldn't be checked ({ex.Message})."; }
                catch (Exception ex) when (ex is Azure.Identity.AuthenticationFailedException or Azure.Identity.CredentialUnavailableException)
                {
                    extraNote = $"The sign-in for {PimAccess.GraphToolsName} didn't complete: {Auth.DelegatedCredential.CleanMessage(ex.Message)}";
                    extra?.Dispose(); extra = null;
                }
            }

            if (eligible is null) throw refused!;
            foreach (var e in eligible) r.Assignments.Add(ParseInstance(e, AssignmentState.Eligible));

            try
            {
                var active = await reader.GetAllAsync(ActivePath, ct);
                foreach (var x in active.Select(x => ParseInstance(x, AssignmentState.Active)).Where(x => x.PimActivated))
                {
                    var match = r.Assignments.FirstOrDefault(a => a.State == AssignmentState.Active && Same(a, x));
                    if (match is null) { if (!r.RolesRead) r.Assignments.Add(x); continue; }
                    match.PimActivated = true;
                    match.EndsAt = x.EndsAt;
                    match.StartsAt = x.StartsAt;
                    match.MemberType ??= x.MemberType;
                }
            }
            catch (ArmException ex)
            {
                r.PimNote = $"Eligible Entra roles were read{(r.PimVia is null ? "" : $" through {PimAccess.GraphToolsName}")}, but which active roles are PIM activations couldn't be ({ex.Message}).";
            }
            r.PimRead = true;
            if (r.PimVia is not null && r.PimNote is null) r.PimNote = $"Eligible Entra roles were read through {PimAccess.GraphToolsName}, because the main sign-in can't read PIM.";
        }
        catch (ArmException ex)
        {
            r.PimNote = Note("PIM for Entra roles", ex, PimPermission, "Global Reader, Security Reader or Privileged Role Administrator", "Entra ID P2 (or Entra ID Governance)") +
                        " Eligible Entra roles aren't shown, so people who are only eligible aren't in the least-privilege review." + (extraNote is null ? "" : " " + extraNote);
        }
        finally { extra?.Dispose(); }
    }

    /// <summary>Self-service and PIM activations say nothing about the admin work a role is needed for.</summary>
    public static bool IsAdminChange(string activity, string service) =>
        !(activity.Contains("PIM activation", StringComparison.OrdinalIgnoreCase) || activity.Contains("activat", StringComparison.OrdinalIgnoreCase) && service.Equals("PIM", StringComparison.OrdinalIgnoreCase)
          || activity.Contains("security info", StringComparison.OrdinalIgnoreCase) || activity.Contains("self-service", StringComparison.OrdinalIgnoreCase)
          || activity.Contains("changed password", StringComparison.OrdinalIgnoreCase) || activity.Contains("Change user password", StringComparison.OrdinalIgnoreCase)
          || BulkJobs.ReadsOnly(activity)     // a bulk download or export only reads
          || BulkJobs.CoveredByItsChanges(activity)); // its changes are logged (and mapped) one by one

    /// <summary>One holder's audit entries, counted by category and activity. Only successful admin changes count.</summary>
    public static PrincipalActivity Summarise(string principalId, IEnumerable<JsonElement> items, bool truncated)
    {
        var t = new ActivityTally(principalId);
        t.AddGraph(items);
        return t.ToActivity(truncated);
    }

    /// <summary>Why the directory audit log couldn't be read: the permission, directory role or licence it needs.</summary>
    public static string AuditRefusedNote(ArmException ex) =>
        Note("The directory audit log", ex, AuditPermission, "Reports Reader, Security Reader or Global Reader", "Entra ID P1") + " The least-privilege review isn't shown.";

    /// <summary>A missing permission or licence, said plainly.</summary>
    public static string Note(string what, ArmException ex, string permission, string roles, string licence)
    {
        if (licence != "no licence" && Licence.IsMatch(ex.Message) && ex.Status is HttpStatusCode.Forbidden or HttpStatusCode.BadRequest)
            return $"{what} couldn't be read: the tenant needs {licence}. ({ex.Message})";
        if (ex.Status is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized)
            return $"Your sign-in can't read {what}: it needs the {permission} permission and a directory role such as {roles}. {ex.Message}";
        return $"{what} couldn't be read: {ex.Message}";
    }

    private static bool Same(EntraAssignment a, EntraAssignment b) =>
        a.PrincipalId.Equals(b.PrincipalId, StringComparison.OrdinalIgnoreCase) && a.RoleDefinitionId.Equals(b.RoleDefinitionId, StringComparison.OrdinalIgnoreCase)
        && (a.DirectoryScopeId.Length == 0 ? "/" : a.DirectoryScopeId).Equals(b.DirectoryScopeId.Length == 0 ? "/" : b.DirectoryScopeId, StringComparison.OrdinalIgnoreCase);

    internal static string? Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static bool? Bool(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind is JsonValueKind.True or JsonValueKind.False ? v.GetBoolean() : null;

    internal static DateTimeOffset? Date(JsonElement e, string name) =>
        Str(e, name) is { } s && DateTimeOffset.TryParse(s, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var d) ? d : null;

    private static JsonElement Obj(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Object ? v : default;

    private static List<string> Strings(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Array
            ? v.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!).ToList() : [];

    public static EntraRoleDef ParseRole(JsonElement d)
    {
        var actions = d.TryGetProperty("rolePermissions", out var rp) && rp.ValueKind == JsonValueKind.Array
            ? rp.EnumerateArray().SelectMany(p => Strings(p, "allowedResourceActions")).Distinct(StringComparer.OrdinalIgnoreCase).ToList() : [];
        return new EntraRoleDef
        {
            Id = Str(d, "id") ?? "",
            TemplateId = Str(d, "templateId") ?? Str(d, "id") ?? "",
            DisplayName = Str(d, "displayName") ?? "",
            Description = Str(d, "description") ?? "",
            IsBuiltIn = Bool(d, "isBuiltIn") ?? true,
            IsPrivileged = Bool(d, "isPrivileged"),
            Actions = actions,
        };
    }

    public static EntraAssignment ParseAssignment(JsonElement a)
    {
        var p = Obj(a, "principal");
        string? hint = null;
        if (p.ValueKind == JsonValueKind.Object && Str(p, "displayName") is { Length: > 0 } name)
            hint = Str(p, "userPrincipalName") is { Length: > 0 } upn && !upn.Equals(name, StringComparison.OrdinalIgnoreCase) ? $"{name} ({upn})" : name;
        return new EntraAssignment
        {
            Id = Str(a, "id") ?? "",
            RoleDefinitionId = Str(a, "roleDefinitionId") ?? "",
            PrincipalId = Str(a, "principalId") ?? "",
            PrincipalType = EntraRoles.TypeFromOData(p.ValueKind == JsonValueKind.Object ? Str(p, "@odata.type") : null),
            PrincipalHint = hint,
            DirectoryScopeId = Str(a, "directoryScopeId") ?? "/",
            State = AssignmentState.Active,
        };
    }

    /// <summary>A PIM schedule instance: eligible, or active (Assigned or Activated).</summary>
    public static EntraAssignment ParseInstance(JsonElement e, AssignmentState state) => new()
    {
        Id = Str(e, "id") ?? "",
        RoleDefinitionId = Str(e, "roleDefinitionId") ?? "",
        PrincipalId = Str(e, "principalId") ?? "",
        DirectoryScopeId = Str(e, "directoryScopeId") ?? "/",
        State = state,
        PimActivated = state == AssignmentState.Active && string.Equals(Str(e, "assignmentType"), "Activated", StringComparison.OrdinalIgnoreCase),
        StartsAt = Date(e, "startDateTime"),
        EndsAt = Date(e, "endDateTime"),
        MemberType = Str(e, "memberType"),
    };

    public static EntraRoleSetting ParseSetting(JsonElement a)
    {
        var s = new EntraRoleSetting { RoleDefinitionId = Str(a, "roleDefinitionId") ?? "" };
        var policy = Obj(a, "policy");
        if (policy.ValueKind != JsonValueKind.Object || !policy.TryGetProperty("rules", out var rules) || rules.ValueKind != JsonValueKind.Array) return s;
        foreach (var rule in rules.EnumerateArray())
        {
            switch (Str(rule, "id"))
            {
                case "Expiration_EndUser_Assignment":
                    if (Str(rule, "maximumDuration") is { } d) try { s.MaxActivation = System.Xml.XmlConvert.ToTimeSpan(d); } catch (FormatException) { }
                    break;
                case "Enablement_EndUser_Assignment":
                    var on = Strings(rule, "enabledRules");
                    s.RequiresMfa = on.Contains("MultiFactorAuthentication", StringComparer.OrdinalIgnoreCase);
                    s.RequiresJustification = on.Contains("Justification", StringComparer.OrdinalIgnoreCase);
                    s.RequiresTicket = on.Contains("Ticketing", StringComparer.OrdinalIgnoreCase);
                    break;
                case "AuthenticationContext_EndUser_Assignment":
                    s.RequiresAuthContext = Bool(rule, "isEnabled") == true && Str(rule, "claimValue") is { Length: > 0 };
                    break;
                case "Approval_EndUser_Assignment":
                    s.RequiresApproval = Bool(Obj(rule, "setting"), "isApprovalRequired") == true;
                    break;
                case "Expiration_Admin_Eligibility":
                    s.PermanentEligibleAllowed = Bool(rule, "isExpirationRequired") == false;
                    break;
                case "Expiration_Admin_Assignment":
                    s.PermanentActiveAllowed = Bool(rule, "isExpirationRequired") == false;
                    break;
            }
        }
        return s;
    }

    public static CaPolicy ParsePolicy(JsonElement p)
    {
        var c = Obj(p, "conditions");
        var users = Obj(c, "users");
        var apps = Obj(c, "applications");
        var locations = Obj(c, "locations");
        var platforms = Obj(c, "platforms");
        var grant = Obj(p, "grantControls");
        var session = Obj(p, "sessionControls");
        var strength = Obj(grant, "authenticationStrength");
        var policy = new CaPolicy
        {
            Id = Str(p, "id") ?? "",
            DisplayName = Str(p, "displayName") ?? "",
            State = Str(p, "state") ?? "",
            IncludeUsers = Strings(users, "includeUsers"),
            ExcludeUsers = Strings(users, "excludeUsers"),
            IncludeGroups = Strings(users, "includeGroups"),
            ExcludeGroups = Strings(users, "excludeGroups"),
            IncludeRoles = Strings(users, "includeRoles"),
            ExcludeRoles = Strings(users, "excludeRoles"),
            IncludesGuests = Obj(users, "includeGuestsOrExternalUsers").ValueKind == JsonValueKind.Object || Strings(users, "includeUsers").Contains("GuestsOrExternalUsers", StringComparer.OrdinalIgnoreCase),
            ExcludesGuests = Obj(users, "excludeGuestsOrExternalUsers").ValueKind == JsonValueKind.Object || Strings(users, "excludeUsers").Contains("GuestsOrExternalUsers", StringComparer.OrdinalIgnoreCase),
            IncludeApplications = Strings(apps, "includeApplications"),
            ExcludeApplications = Strings(apps, "excludeApplications"),
            UserActions = Strings(apps, "includeUserActions"),
            ClientAppTypes = Strings(c, "clientAppTypes"),
            IncludeLocations = Strings(locations, "includeLocations"),
            ExcludeLocations = Strings(locations, "excludeLocations"),
            UserRisk = Strings(c, "userRiskLevels"),
            SignInRisk = Strings(c, "signInRiskLevels"),
            Platforms = Strings(platforms, "includePlatforms").Where(x => !x.Equals("all", StringComparison.OrdinalIgnoreCase)).ToList(),
            Grant = Strings(grant, "builtInControls"),
            GrantOperator = Str(grant, "operator") ?? "OR",
            AuthenticationStrength = strength.ValueKind == JsonValueKind.Object ? Str(strength, "displayName") ?? "Authentication strength" : null,
        };
        // "All" locations with exclusions (trusted locations) still narrows the policy.
        if (policy.IncludeLocations.Count == 1 && policy.IncludeLocations[0].Equals("All", StringComparison.OrdinalIgnoreCase) && policy.ExcludeLocations.Count == 0)
            policy.IncludeLocations.Clear();
        if (session.ValueKind == JsonValueKind.Object)
            foreach (var prop in session.EnumerateObject())
                if (prop.Value.ValueKind == JsonValueKind.Object && Bool(prop.Value, "isEnabled") != false) policy.Session.Add(prop.Name);
                else if (prop.Value.ValueKind == JsonValueKind.True) policy.Session.Add(prop.Name);
        return policy;
    }

    /// <summary>The authentication methods policy: each method on or off, and who it's for.</summary>
    public static void ParseAuthMethodsPolicy(JsonElement p, EntraReport r)
    {
        r.AuthMethodsMigration = Str(p, "policyMigrationState");
        if (!p.TryGetProperty("authenticationMethodConfigurations", out var list) || list.ValueKind != JsonValueKind.Array) return;
        static List<string> Ids(JsonElement m, string name) =>
            m.TryGetProperty(name, out var t) && t.ValueKind == JsonValueKind.Array ? t.EnumerateArray().Select(x => Str(x, "id")).OfType<string>().ToList() : [];
        foreach (var m in list.EnumerateArray())
            r.AuthMethods.Add(new AuthMethodSetting
            {
                Id = Str(m, "id") ?? "",
                Enabled = string.Equals(Str(m, "state"), "enabled", StringComparison.OrdinalIgnoreCase),
                Targets = Ids(m, "includeTargets"),
                ExcludeTargets = Ids(m, "excludeTargets"),
            });
    }

    public static UserRegistration ParseRegistration(JsonElement u) => new()
    {
        Id = Str(u, "id") ?? "",
        UserPrincipalName = Str(u, "userPrincipalName") ?? "",
        DisplayName = Str(u, "userDisplayName") ?? "",
        UserType = Str(u, "userType") ?? "",
        IsAdmin = Bool(u, "isAdmin") == true,
        MfaRegistered = Bool(u, "isMfaRegistered") == true,
        MfaCapable = Bool(u, "isMfaCapable") == true,
        PasswordlessCapable = Bool(u, "isPasswordlessCapable") == true,
        SsprRegistered = Bool(u, "isSsprRegistered") == true,
        Methods = Strings(u, "methodsRegistered"),
        DefaultMethod = Str(u, "userPreferredMethodForSecondaryAuthentication") is { Length: > 0 } d ? d : null,
    };

    /// <summary>Principals to look up in the directory: Entra role holders, and users and groups Conditional Access names.</summary>
    public static List<(string Id, string ArmType)> Principals(EntraReport r)
    {
        var list = new List<(string, string)>();
        list.AddRange(r.Assignments.Select(a => (a.PrincipalId, a.PrincipalType)));
        foreach (var p in r.Policies)
        {
            list.AddRange(p.IncludeUsers.Concat(p.ExcludeUsers).Select(u => (u, "User")));
            list.AddRange(p.IncludeGroups.Concat(p.ExcludeGroups).Select(g => (g, "Group")));
        }
        return list.Where(x => Guid.TryParse(x.Item1, out _)).ToList();
    }
}
