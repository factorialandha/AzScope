using AzScope.Core.Model;

namespace AzScope.Core.Access;

/// <summary>Where a role assignment is made. Root and management groups are above every subscription.</summary>
public enum ScopeLevel { Root, ManagementGroup, Subscription, ResourceGroup, Resource }

/// <summary>Active: the principal holds the role now. Eligible: PIM lets them activate it.</summary>
public enum AssignmentState { Active, Eligible }

public enum PrincipalKind { User, Group, ServicePrincipal, ManagedIdentity, Unknown }

/// <summary>
/// The Access module's data (Azure RBAC): who holds which role where, read as the signed-in user. Kept apart from the
/// network inventory so it can be collected, imported and refreshed on its own.
/// </summary>
public sealed class AccessReport
{
    public DateTimeOffset CollectedAt { get; set; } = DateTimeOffset.UtcNow;
    public string CollectedBy { get; set; } = "";
    /// <summary>"Live scan" or "Offline collection (…)".</summary>
    public string Source { get; set; } = "Live scan";
    public List<AccessSubscription> Subscriptions { get; set; } = [];
    public List<RoleDef> Roles { get; set; } = [];
    public List<AccessAssignment> Assignments { get; set; } = [];
    /// <summary>Every resource group and resource in the scanned subscriptions, so each one's effective access can be shown.</summary>
    public List<AccessResource> Resources { get; set; } = [];
    /// <summary>
    /// Deny assignments in the scanned subscriptions (made by managed applications, deployment stacks and Blueprints;
    /// nobody can create them by hand). They block actions even for an Owner.
    /// </summary>
    public List<DenyAssignment> DenyAssignments { get; set; } = [];
    public List<DirectoryPrincipal> Principals { get; set; } = [];
    /// <summary>True when principal names and types came from Microsoft Graph.</summary>
    public bool DirectoryRead { get; set; }
    /// <summary>Why the directory couldn't be read (permission, network), when it couldn't.</summary>
    public string? DirectoryNote { get; set; }
    /// <summary>
    /// The people and apps inside each group that holds a role (transitive, so nested groups count), read from
    /// Microsoft Graph. Empty when the directory wasn't read.
    /// </summary>
    public List<GroupMember> GroupMembers { get; set; } = [];
    /// <summary>Why some groups' members weren't read (permission, the group limit), when they weren't.</summary>
    public string? GroupMembersNote { get; set; }
    /// <summary>Entra ID roles, PIM role settings and Conditional Access, when Microsoft Graph was read for them.</summary>
    public EntraReport? Entra { get; set; }
    /// <summary>Azure RBAC and directory notes. The Entra read's own notes are in <see cref="EntraWarnings"/>.</summary>
    public List<string> Warnings { get; set; } = [];
    /// <summary>The Entra read's notes (a missing permission or licence), kept apart so a resource rescan doesn't drop them.</summary>
    public List<string> EntraWarnings { get; set; } = [];
    /// <summary>When Azure RBAC was read (null when this snapshot has none, such as a tenant-only Entra scan).</summary>
    public DateTimeOffset? RbacScannedAt { get; set; }
    /// <summary>When Entra roles, PIM and Conditional Access were read (null when they weren't).</summary>
    public DateTimeOffset? EntraScannedAt { get; set; }

    /// <summary>
    /// The Entra notes to show: <see cref="EntraWarnings"/>, or the Entra read's own notes for a snapshot saved before
    /// they were kept apart.
    /// </summary>
    public IReadOnlyList<string> EntraNotes() =>
        EntraWarnings.Count > 0 ? EntraWarnings : Entra?.Notes().ToList() ?? [];

    /// <summary>Azure RBAC and directory notes, without the Entra ones that older snapshots kept in the same list.</summary>
    public IEnumerable<string> ResourceNotes()
    {
        var entra = EntraNotes().ToHashSet(StringComparer.Ordinal);
        return Warnings.Where(w => !entra.Contains(w));
    }
    public List<Finding> Findings { get; set; } = [];

    public DirectoryPrincipal? Principal(string id) => Principals.FirstOrDefault(p => p.Id.Equals(id, StringComparison.OrdinalIgnoreCase));

    /// <summary>Everyone inside a group (nested groups included), or none when its members weren't read.</summary>
    public List<GroupMember> MembersOf(string groupId) => GroupMembers.Where(m => m.GroupId.Equals(groupId, StringComparison.OrdinalIgnoreCase)).ToList();

    /// <summary>True when this group's members were read (a group with no members still counts).</summary>
    public bool MembersRead(string groupId) => GroupMembersRead.Contains(groupId, StringComparer.OrdinalIgnoreCase);

    /// <summary>The groups whose members were read.</summary>
    public List<string> GroupMembersRead { get; set; } = [];
    /// <summary>The groups whose PIM for Groups eligible members were read (their eligible members are in <see cref="GroupMembers"/>).</summary>
    public List<string> GroupEligibleRead { get; set; } = [];
    /// <summary>Why PIM for Groups eligibility wasn't read, when it wasn't.</summary>
    public string? GroupEligibleNote { get; set; }
    /// <summary>"Microsoft Graph Command Line Tools" when eligibility was read through it.</summary>
    public string? GroupEligibleVia { get; set; }

    public RoleDef? Role(string roleDefinitionId)
    {
        var guid = AccessIds.RoleGuid(roleDefinitionId);
        return Roles.FirstOrDefault(r => r.Name.Equals(guid, StringComparison.OrdinalIgnoreCase));
    }

    public string SubscriptionName(string id) =>
        Subscriptions.FirstOrDefault(s => s.Id.Equals(id, StringComparison.OrdinalIgnoreCase))?.Name is { Length: > 0 } n ? n : id;
}

public sealed class AccessSubscription
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string TenantId { get; set; } = "";
    public bool AssignmentsRead { get; set; }
    /// <summary>PIM schedules (eligible and activated assignments) were readable.</summary>
    public bool PimRead { get; set; }
    /// <summary>Its resource groups and resources were listed, so access can be shown for every one of them.</summary>
    public bool ResourcesRead { get; set; }
    public string? Note { get; set; }
}

/// <summary>A deny assignment: who it blocks from which actions at a scope, and who it leaves out.</summary>
public sealed class DenyAssignment
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Scope { get; set; } = "";
    public string Description { get; set; } = "";
    public List<string> Actions { get; set; } = [];
    public List<string> NotActions { get; set; } = [];
    public List<string> DataActions { get; set; } = [];
    /// <summary>The principal ids it applies to (lowercase); the all-zero id (<see cref="Everyone"/>) means everyone.</summary>
    public List<string> Principals { get; set; } = [];
    public List<string> ExcludePrincipals { get; set; } = [];
    public bool DoNotApplyToChildScopes { get; set; }
    public bool IsSystemProtected { get; set; }
    /// <summary>The scanned subscriptions whose list returned it: for one set at a management group or the tenant root, the subscriptions below it.</summary>
    public List<string> SubscriptionIds { get; set; } = [];

    public const string Everyone = "00000000-0000-0000-0000-000000000000";

    /// <summary>"Everyone except 2 principals is denied */write, */delete".</summary>
    public string Summary =>
        $"{(Principals.Contains(Everyone, StringComparer.OrdinalIgnoreCase) ? "Everyone" : $"{Principals.Count} principal{(Principals.Count == 1 ? "" : "s")}")}" +
        $"{(ExcludePrincipals.Count > 0 ? $" except {ExcludePrincipals.Count} principal{(ExcludePrincipals.Count == 1 ? "" : "s")}" : "")} " +
        $"{(Principals.Count > 1 && !Principals.Contains(Everyone, StringComparer.OrdinalIgnoreCase) ? "are" : "is")} denied {string.Join(", ", Actions.Concat(DataActions).DefaultIfEmpty("nothing"))}" +
        $"{(NotActions.Count > 0 ? $" (but not {string.Join(", ", NotActions)})" : "")}";
}

/// <summary>A resource group or resource in a scanned subscription (ARM GET; only its id, name, type and location).</summary>
public sealed class AccessResource
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    /// <summary>The resource type, such as Microsoft.Storage/storageAccounts, or Microsoft.Resources/resourceGroups.</summary>
    public string Type { get; set; } = "";
    public string Location { get; set; } = "";
    public string SubscriptionId { get; set; } = "";
}

public sealed class RoleDef
{
    /// <summary>Full id as ARM returned it.</summary>
    public string Id { get; set; } = "";
    /// <summary>The role's GUID.</summary>
    public string Name { get; set; } = "";
    public string RoleName { get; set; } = "";
    public bool IsCustom { get; set; }
    public string Description { get; set; } = "";
    public List<string> Actions { get; set; } = [];
    public List<string> NotActions { get; set; } = [];
    public List<string> DataActions { get; set; } = [];
    public List<string> NotDataActions { get; set; } = [];
    public List<string> AssignableScopes { get; set; } = [];
}

public sealed class AccessAssignment
{
    /// <summary>The role assignment id, or the PIM eligibility instance id.</summary>
    public string Id { get; set; } = "";
    public string Scope { get; set; } = "";
    public ScopeLevel Level { get; set; }
    public string RoleDefinitionId { get; set; } = "";
    public string RoleName { get; set; } = "";
    public string PrincipalId { get; set; } = "";
    /// <summary>ARM's principalType: User, Group, ServicePrincipal, ForeignGroup, Device, Unknown.</summary>
    public string PrincipalType { get; set; } = "";
    /// <summary>A name ARM or PIM gave for the principal, used when the directory can't be read.</summary>
    public string? PrincipalHint { get; set; }
    public AssignmentState State { get; set; }
    /// <summary>Active because someone activated a PIM eligibility (time-bound).</summary>
    public bool PimActivated { get; set; }
    public DateTimeOffset? EndsAt { get; set; }
    public string? Condition { get; set; }
    public DateTimeOffset? CreatedOn { get; set; }
    /// <summary>The scanned subscriptions this assignment applies to (several for one made at a management group).</summary>
    public List<string> SubscriptionIds { get; set; } = [];
}

public sealed class DirectoryPrincipal
{
    public string Id { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string? UserPrincipalName { get; set; }
    public PrincipalKind Kind { get; set; } = PrincipalKind.Unknown;
    public bool Guest { get; set; }
    /// <summary>False for a disabled user or service principal; null when not known.</summary>
    public bool? Enabled { get; set; }
    public string? AppId { get; set; }
    /// <summary>False when the directory was read but has no such object: the principal was deleted.</summary>
    public bool Found { get; set; } = true;
}

/// <summary>Someone (or an app) inside a group that holds a role. Nested groups are flattened.</summary>
public sealed class GroupMember
{
    public string GroupId { get; set; } = "";
    public string Id { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string? UserPrincipalName { get; set; }
    public PrincipalKind Kind { get; set; } = PrincipalKind.Unknown;
    public bool Guest { get; set; }
    /// <summary>False for a disabled account; null when not known.</summary>
    public bool? Enabled { get; set; }
    /// <summary>
    /// Not in the group now, but PIM for Groups lets them activate a membership. Counted as holding what the group holds,
    /// as an eligible Entra role is.
    /// </summary>
    public bool Eligible { get; set; }
    /// <summary>When the eligibility ends; null for permanent eligibility.</summary>
    public DateTimeOffset? EligibleUntil { get; set; }
    /// <summary>The nested group they are eligible through, when the eligibility was given to a group they are in.</summary>
    public string? Through { get; set; }

    public string Label => !string.IsNullOrWhiteSpace(UserPrincipalName) ? UserPrincipalName! : DisplayName.Length > 0 ? DisplayName : Id;
}

public static class AccessIds
{
    public const string Owner = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635";
    public const string Contributor = "b24988ac-6180-42a0-ab88-20f7382dd24c";
    public const string UserAccessAdministrator = "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9";
    public const string RbacAdministrator = "f58310d9-a9f6-439a-9e8d-f62e7b41a168";

    /// <summary>Roles that can grant access to others (Owner, User Access Administrator, RBAC Administrator).</summary>
    public static readonly HashSet<string> GrantsAccess = new(StringComparer.OrdinalIgnoreCase) { Owner, UserAccessAdministrator, RbacAdministrator };

    public static string RoleGuid(string roleDefinitionId) => roleDefinitionId.TrimEnd('/').Split('/')[^1];

    public static ScopeLevel LevelOf(string scope)
    {
        var s = scope.Trim().TrimEnd('/');
        if (s.Length == 0) return ScopeLevel.Root;
        var parts = s.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 2 && parts[0].Equals("providers", StringComparison.OrdinalIgnoreCase)
            && parts[1].Equals("Microsoft.Management", StringComparison.OrdinalIgnoreCase)) return ScopeLevel.ManagementGroup;
        if (parts.Length >= 1 && parts[0].Equals("subscriptions", StringComparison.OrdinalIgnoreCase))
        {
            if (parts.Length <= 2) return ScopeLevel.Subscription;
            if (parts.Length <= 4 && parts[2].Equals("resourceGroups", StringComparison.OrdinalIgnoreCase)) return ScopeLevel.ResourceGroup;
            return ScopeLevel.Resource;
        }
        return ScopeLevel.Root;
    }

    /// <summary>A short name for a scope: "Tenant root", the management group, subscription, group or resource name.</summary>
    public static string ScopeName(string scope, AccessReport? report = null)
    {
        var s = scope.TrimEnd('/');
        return LevelOf(s) switch
        {
            ScopeLevel.Root => "Tenant root (/)",
            ScopeLevel.ManagementGroup => s.Split('/')[^1],
            ScopeLevel.Subscription => report?.SubscriptionName(s.Split('/')[^1]) ?? s.Split('/')[^1],
            ScopeLevel.ResourceGroup => s.Split('/')[^1],
            _ => s.Split('/')[^1],
        };
    }

    public static string LevelText(ScopeLevel l) => l switch
    {
        ScopeLevel.Root => "Root",
        ScopeLevel.ManagementGroup => "Management group",
        ScopeLevel.Subscription => "Subscription",
        ScopeLevel.ResourceGroup => "Resource group",
        _ => "Resource",
    };

    /// <summary>A management group named after the tenant id is the tenant root group.</summary>
    public static bool IsTenantRootGroup(string scope, IEnumerable<string> tenantIds) =>
        LevelOf(scope) == ScopeLevel.ManagementGroup && tenantIds.Any(t => scope.TrimEnd('/').EndsWith("/" + t, StringComparison.OrdinalIgnoreCase));
}
