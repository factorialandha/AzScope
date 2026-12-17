using AzScope.Core.Model;

namespace AzScope.Core.Access;

/// <summary>
/// Risky Azure RBAC findings. Each one is something to review, not proof of misuse: the tool only reports and never
/// changes an assignment.
/// </summary>
public static class AccessAnalyzer
{
    public const int MaxOwners = 3;

    /// <summary>Owner, User Access Administrator, RBAC Administrator, or a custom role that can write role assignments.</summary>
    public static bool CanGrantAccess(AccessReport r, AccessAssignment a)
    {
        var guid = AccessIds.RoleGuid(a.RoleDefinitionId);
        if (AccessIds.GrantsAccess.Contains(guid)) return true;
        return r.Role(a.RoleDefinitionId) is { IsCustom: true } role && WritesAuthorization(role);
    }

    /// <summary>Owner, Contributor, User Access Administrator, RBAC Administrator, or a custom role with broad write.</summary>
    public static bool IsPrivileged(AccessReport r, AccessAssignment a)
    {
        if (CanGrantAccess(r, a)) return true;
        var guid = AccessIds.RoleGuid(a.RoleDefinitionId);
        if (guid.Equals(AccessIds.Contributor, StringComparison.OrdinalIgnoreCase)) return true;
        return r.Role(a.RoleDefinitionId) is { IsCustom: true } role && HasWildcard(role);
    }

    public static bool HasWildcard(RoleDef role) => role.Actions.Any(x => x.Trim() is "*" or "*/write" or "*/delete" or "*/action");

    public static bool WritesAuthorization(RoleDef role) => role.Actions.Any(x =>
    {
        var a = x.Trim();
        return a == "*" || a.Equals("Microsoft.Authorization/*", StringComparison.OrdinalIgnoreCase)
               || a.Equals("Microsoft.Authorization/*/write", StringComparison.OrdinalIgnoreCase)
               || a.Equals("Microsoft.Authorization/roleAssignments/*", StringComparison.OrdinalIgnoreCase)
               || a.Equals("Microsoft.Authorization/roleAssignments/write", StringComparison.OrdinalIgnoreCase)
               || a.Equals("Microsoft.Authorization/roleDefinitions/write", StringComparison.OrdinalIgnoreCase);
    }) && !role.NotActions.Any(n => n.Trim().Equals("Microsoft.Authorization/*/write", StringComparison.OrdinalIgnoreCase)
                                     || n.Trim().Equals("Microsoft.Authorization/roleAssignments/write", StringComparison.OrdinalIgnoreCase));

    public static string Describe(AccessReport r, AccessAssignment a)
    {
        var p = r.Principal(a.PrincipalId);
        return PrincipalLabel(a, p);
    }

    public static string PrincipalLabel(AccessAssignment a, DirectoryPrincipal? p) => Label(p, a.PrincipalHint, a.PrincipalId);

    /// <summary>A principal's name (and sign-in name), else the hint ARM, PIM or Graph gave, else its id.</summary>
    public static string Label(DirectoryPrincipal? p, string? hint, string id)
    {
        if (p is not null && p.DisplayName.Length > 0)
            return p.UserPrincipalName is { Length: > 0 } upn && !upn.Equals(p.DisplayName, StringComparison.OrdinalIgnoreCase) ? $"{p.DisplayName} ({upn})" : p.DisplayName;
        return hint ?? id;
    }

    public static string KindLabel(AccessAssignment a, DirectoryPrincipal? p)
    {
        if (p is { Found: false }) return "Deleted principal";
        var kind = p?.Kind is { } k && k != PrincipalKind.Unknown ? k : AccessDiscovery.KindOf(a.PrincipalType);
        var text = kind switch
        {
            PrincipalKind.User => p?.Guest == true ? "Guest user" : "User",
            PrincipalKind.Group => "Group",
            PrincipalKind.ServicePrincipal => "Service principal",
            PrincipalKind.ManagedIdentity => "Managed identity",
            _ => a.PrincipalType.Length > 0 ? a.PrincipalType : "Unknown",
        };
        return p?.Enabled == false ? $"{text} (disabled)" : text;
    }

    /// <summary>Up to five people by name, then how many more: "a@x, b@x and 3 more".</summary>
    public static string Names(IReadOnlyCollection<GroupMember> members)
    {
        var shown = members.Select(m => m.Label).Order(StringComparer.OrdinalIgnoreCase).Take(5).ToList();
        var rest = members.Count - shown.Count;
        return rest > 0 ? $"{string.Join(", ", shown)} and {rest} more"
            : shown.Count > 1 ? $"{string.Join(", ", shown.Take(shown.Count - 1))} and {shown[^1]}" : shown.FirstOrDefault() ?? "";
    }

    /// <summary>"Group (3 members)" for a group whose members were read; otherwise the kind as it is.</summary>
    public static string WithMembers(AccessReport r, string principalId, string kind)
    {
        if (kind != "Group" || !r.MembersRead(principalId)) return kind;
        var all = r.MembersOf(principalId);
        var n = all.Count(m => !m.Eligible);
        var eligible = all.Count - n;
        return $"Group ({n} {(n == 1 ? "member" : "members")}{(eligible > 0 ? $", {eligible} eligible" : "")})";
    }

    /// <summary>
    /// The ids that a role holder stands for: the enabled people and apps inside a group whose members were read, otherwise
    /// the holder itself. A disabled account can't sign in, so it doesn't use the role.
    /// </summary>
    public static IEnumerable<string> Holders(AccessReport r, string principalId) =>
        r.MembersRead(principalId) ? ActiveMembers(r, principalId).Select(m => m.Id.ToLowerInvariant()) : [principalId.ToLowerInvariant()];

    /// <summary>The group's members that can sign in (Enabled not false).</summary>
    public static List<GroupMember> ActiveMembers(AccessReport r, string groupId) => r.MembersOf(groupId).Where(m => m.Enabled != false).ToList();

    /// <summary>"Group X holds Owner at …, and its members include guests: …" when a group with a privileged role has guests in it.</summary>
    public static string GuestsInGroup(string who, string how, string role, string where, List<GroupMember> guests) =>
        $"{who} {how} {role}{where}, and {Names(guests)} {(guests.Count == 1 ? "is a guest (B2B) account" : "are guest (B2B) accounts")} in it" +
        " (nested groups included), so they get the role too. Their sign-in and leavers process belong to another directory. Review whether they still need to be in the group.";

    /// <summary>
    /// Entra findings (roles, PIM for Entra roles, Conditional Access, least privilege) belong on the Entra page; the
    /// rest (ACC-*) are Azure resource access.
    /// </summary>
    public static bool IsEntraCode(string code) =>
        code.StartsWith("ENTRA-", StringComparison.Ordinal) || code.StartsWith("PIM-", StringComparison.Ordinal)
        || code.StartsWith("CA-", StringComparison.Ordinal) || code.StartsWith("LP-", StringComparison.Ordinal)
        || code.StartsWith("AUTH-", StringComparison.Ordinal);

    public static IEnumerable<Finding> ResourceFindings(AccessReport r) => r.Findings.Where(f => !IsEntraCode(f.Code));
    public static IEnumerable<Finding> EntraFindings(AccessReport r) => r.Findings.Where(f => IsEntraCode(f.Code));

    public static List<Finding> Analyze(AccessReport r)
    {
        var list = new List<Finding>();
        var tenants = r.Subscriptions.Select(s => s.TenantId).Where(t => t.Length > 0).Distinct().ToList();

        void Add(string code, Severity sev, AccessAssignment a, string title, string detail) => list.Add(new Finding
        {
            Code = code, Severity = sev, Title = title, Detail = detail, ResourceId = a.Id,
            SubscriptionId = a.SubscriptionIds.FirstOrDefault(),
        });

        foreach (var a in r.Assignments)
        {
            var p = r.Principal(a.PrincipalId);
            var who = PrincipalLabel(a, p);
            var where = $"{AccessIds.LevelText(a.Level).ToLowerInvariant()} {AccessIds.ScopeName(a.Scope, r)}";
            var eligible = a.State == AssignmentState.Eligible;
            var how = eligible ? "is eligible for" : a.PimActivated ? "has activated" : "holds";
            var grants = CanGrantAccess(r, a);
            var privileged = grants || IsPrivileged(r, a);
            bool above = a.Level is ScopeLevel.Root or ScopeLevel.ManagementGroup;
            var root = a.Level == ScopeLevel.Root || AccessIds.IsTenantRootGroup(a.Scope, tenants);
            var standing = a.State == AssignmentState.Active && !a.PimActivated;

            // 1. Privileged roles high up the hierarchy reach every subscription below.
            if (privileged && above)
            {
                var sev = grants || root ? Severity.High : Severity.Medium;
                Add("ACC-HIGH-SCOPE", eligible ? Lower(sev) : sev, a, $"{a.RoleName} at {(root ? "the tenant root" : "a management group")}",
                    $"{who} {how} {a.RoleName} at {where}. It applies to every subscription below ({a.SubscriptionIds.Count} in this scan). " +
                    "Prefer assignments at the subscription or resource group that needs them" + (standing ? ", and make privileged ones PIM-eligible." : "."));
            }
            // 2. Standing access-granting roles at a subscription.
            else if (grants && a.Level == ScopeLevel.Subscription && standing && p?.Kind != PrincipalKind.ManagedIdentity)
            {
                Add("ACC-STANDING-OWNER", Severity.Medium, a, $"Standing {a.RoleName} on a subscription",
                    $"{who} holds {a.RoleName} on {AccessIds.ScopeName(a.Scope, r)} permanently. This role can grant access to anyone. " +
                    "Make it PIM-eligible so it's activated only when needed, or assign it to a group that is reviewed.");
            }

            // 3. Guests with privileged roles.
            if (p is { Guest: true } && privileged)
                Add("ACC-GUEST-PRIV", Severity.High, a, $"Guest with {a.RoleName}",
                    $"{who} is a guest (B2B) account and {how} {a.RoleName} at {where}. Guests are managed by another directory, so " +
                    "their sign-in policies and leavers process aren't yours. Review whether it's still needed.");

            // 3b. Guests inside a group with a privileged role.
            if (privileged && p?.Kind == PrincipalKind.Group && ActiveMembers(r, a.PrincipalId).Where(m => m.Guest).ToList() is { Count: > 0 } guests)
                Add("ACC-GROUP-GUEST", Severity.High, a, $"Guest in a group with {a.RoleName}", GuestsInGroup(who, how, a.RoleName, $" at {where}", guests));

            // 4. Service principals with roles that can grant access.
            if (p?.Kind is PrincipalKind.ServicePrincipal or PrincipalKind.ManagedIdentity || (p is null && AccessDiscovery.KindOf(a.PrincipalType) == PrincipalKind.ServicePrincipal))
            {
                if (grants && a.Level <= ScopeLevel.Subscription)
                    Add("ACC-SP-GRANT", above ? Severity.High : Severity.Medium, a, $"{(p?.Kind == PrincipalKind.ManagedIdentity ? "Managed identity" : "Service principal")} with {a.RoleName}",
                        $"{who} {how} {a.RoleName} at {where}. Whoever controls its credentials (or the resource it belongs to) can grant themselves any access there. " +
                        "Pipelines rarely need more than Contributor on a resource group, plus a scoped role assignment condition when they must assign roles.");
            }

            // 5. Deleted principals.
            if (p is { Found: false })
                Add("ACC-ORPHANED", privileged ? Severity.Medium : Severity.Low, a, "Assignment to a deleted principal",
                    $"{a.RoleName} at {where} is assigned to {a.PrincipalId}, which no longer exists in the directory. It does nothing today, " +
                    "but leaves clutter that hides real assignments. Remove it in the portal (AzScope only reports).");

            // 6. Disabled accounts that still hold roles.
            if (p is { Enabled: false, Found: true })
                Add("ACC-DISABLED", privileged ? Severity.Medium : Severity.Low, a, $"Disabled account still {(eligible ? "eligible for" : "holds")} {a.RoleName}",
                    $"{who} is disabled in the directory but {how} {a.RoleName} at {where}. Re-enabling the account would restore the access at once.");
        }

        // 7. Owners per subscription (Microsoft's guidance: more than one, at most three).
        foreach (var s in r.Subscriptions.Where(s => s.AssignmentsRead))
        {
            var owners = r.Assignments.Where(a => a.State == AssignmentState.Active && a.SubscriptionIds.Contains(s.Id, StringComparer.OrdinalIgnoreCase)
                                                  && a.Level <= ScopeLevel.Subscription
                                                  && AccessIds.RoleGuid(a.RoleDefinitionId).Equals(AccessIds.Owner, StringComparison.OrdinalIgnoreCase)
                                                  && r.Principal(a.PrincipalId) is not { Found: false })
                .Select(a => a.PrincipalId.ToLowerInvariant()).Distinct().Count();
            var anchor = new AccessAssignment { Id = $"/subscriptions/{s.Id}", SubscriptionIds = [s.Id] };
            if (owners > MaxOwners)
                Add("ACC-MANY-OWNERS", Severity.Medium, anchor, $"{owners} owners on {s.Name}",
                    $"{owners} principals hold Owner on {s.Name} (directly or inherited). Microsoft recommends at most {MaxOwners}. " +
                    "Each one can change anything and grant access; move the rest to Contributor or PIM-eligible Owner.");
            else if (owners == 1)
                Add("ACC-ONE-OWNER", Severity.Low, anchor, $"Only one owner on {s.Name}",
                    $"Only one principal holds Owner on {s.Name}. If that account is lost or leaves, nobody can manage access. Microsoft recommends more than one.");
        }

        // 8. Custom roles that are too broad.
        foreach (var role in r.Roles.Where(x => x.IsCustom))
        {
            var used = r.Assignments.Count(a => AccessIds.RoleGuid(a.RoleDefinitionId).Equals(role.Name, StringComparison.OrdinalIgnoreCase));
            var anchor = new AccessAssignment { Id = role.Id, SubscriptionIds = role.AssignableScopes.Where(x => AccessIds.LevelOf(x) == ScopeLevel.Subscription).Select(x => x.Split('/')[^1]).Take(1).ToList() };
            var usedText = used == 0 ? "It isn't assigned in this scan." : $"It is assigned {used} time{(used == 1 ? "" : "s")} in this scan.";
            if (role.Actions.Any(x => x.Trim() == "*"))
                Add("ACC-CUSTOM-WILDCARD", Severity.High, anchor, $"Custom role {role.RoleName} allows every action",
                    $"{role.RoleName} has \"*\" in its actions, which is as powerful as Owner. {usedText} Replace it with a built-in role or list the actions it needs.");
            else if (WritesAuthorization(role))
                Add("ACC-CUSTOM-GRANTS", Severity.High, anchor, $"Custom role {role.RoleName} can grant access",
                    $"{role.RoleName} can write role assignments or definitions, so anyone holding it can give themselves more. {usedText}");
            else if (HasWildcard(role))
                Add("ACC-CUSTOM-BROAD", Severity.Medium, anchor, $"Custom role {role.RoleName} uses a wildcard on every provider",
                    $"{role.RoleName} includes {string.Join(", ", role.Actions.Where(x => x.Trim().StartsWith("*/", StringComparison.Ordinal)))}. {usedText}");
        }

        list.AddRange(EntraAnalyzer.Analyze(r));
        return list.OrderByDescending(f => f.Severity).ThenBy(f => f.Code, StringComparer.Ordinal).ThenBy(f => f.Title, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static Severity Lower(Severity s) => s switch { Severity.High => Severity.Medium, Severity.Medium => Severity.Low, _ => s };

    public static string Summary(AccessReport r)
    {
        int high = r.Findings.Count(f => f.Severity == Severity.High), med = r.Findings.Count(f => f.Severity == Severity.Medium);
        var eligible = r.Assignments.Count(a => a.State == AssignmentState.Eligible);
        return $"{r.Assignments.Count} role assignment{(r.Assignments.Count == 1 ? "" : "s")}{(eligible > 0 ? $" ({eligible} PIM-eligible)" : "")} across " +
               $"{r.Subscriptions.Count} subscription{(r.Subscriptions.Count == 1 ? "" : "s")} · {high} high, {med} medium, {r.Findings.Count - high - med} other finding{(r.Findings.Count - high - med == 1 ? "" : "s")}";
    }
}
