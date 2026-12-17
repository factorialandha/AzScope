using AzScope.Core.Model;

namespace AzScope.Core.Access;

/// <summary>The two halves of an identity snapshot, each with its own scan: Azure resource access (RBAC) and Entra (tenant).</summary>
public enum IdentityHalf { Resources, Entra }

/// <summary>
/// "Scan resource access" and "Scan Entra" each replace only their own half of the open identity snapshot, so one file
/// keeps both: some findings use both halves (a service principal's grants, least privilege) and the principal lookup is
/// shared. A scan of another tenant starts a new snapshot instead.
/// </summary>
public static class IdentityMerge
{
    public static IReadOnlySet<string> Tenants(IdentitySnapshot s) =>
        s.Meta.TenantIds.Concat(s.Access.Entra?.TenantId is { Length: > 0 } t ? [t] : Array.Empty<string>())
            .Where(t => t.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>The same tenant, or one side doesn't say which tenant it is.</summary>
    public static bool SameTenant(IdentitySnapshot a, IdentitySnapshot b)
    {
        var (ta, tb) = (Tenants(a), Tenants(b));
        return ta.Count == 0 || tb.Count == 0 || ta.Overlaps(tb);
    }

    /// <summary>
    /// The open snapshot with <paramref name="half"/> replaced by the fresh scan's, as a new object (the open one may still
    /// be on screen). The other half, its notes and its scan time are kept; findings are worked out again over both; the
    /// snapshot's time is the newer of the two. With nothing open, or another tenant, the fresh scan is returned as it is.
    /// </summary>
    public static IdentitySnapshot Merge(IdentitySnapshot? open, IdentitySnapshot fresh, IdentityHalf half)
    {
        if (open is null || ReferenceEquals(open, fresh) || !SameTenant(open, fresh)) return fresh;
        var merged = IdentitySnapshot.FromJson(open.ToJson());
        var a = merged.Access;
        var f = fresh.Access;
        // A snapshot saved before the halves were split kept its Entra notes in Warnings and has no Entra scan time.
        if (a.Entra is not null && a.EntraWarnings.Count == 0)
        {
            a.EntraWarnings = [.. a.Entra.Notes()];
            a.Warnings = [.. a.ResourceNotes()];
        }
        if (a.Entra is not null) a.EntraScannedAt ??= a.CollectedAt;
        if (half == IdentityHalf.Entra)
        {
            a.Entra = f.Entra;
            a.EntraWarnings = f.EntraWarnings;
            a.EntraScannedAt = f.EntraScannedAt;
            a.DirectoryRead |= f.DirectoryRead;
        }
        else
        {
            a.Subscriptions = f.Subscriptions;
            a.Roles = f.Roles;
            a.Assignments = f.Assignments;
            a.Resources = f.Resources;
            a.DenyAssignments = f.DenyAssignments;
            a.Warnings = f.Warnings;
            a.RbacScannedAt = f.RbacScannedAt;
            a.DirectoryRead = f.DirectoryRead;
            a.DirectoryNote = f.DirectoryNote;
            merged.Meta.Scope = fresh.Meta.Scope;
        }
        // The fresh lookup wins for anyone it found; people only the other half knows are kept.
        a.Principals = [.. f.Principals, .. a.Principals.Where(p => f.Principal(p.Id) is null)];
        // Group members likewise: the fresh read wins for the groups it read.
        var freshGroups = f.GroupMembersRead.ToHashSet(StringComparer.OrdinalIgnoreCase);
        a.GroupMembers = [.. f.GroupMembers, .. a.GroupMembers.Where(m => !freshGroups.Contains(m.GroupId))];
        a.GroupMembersRead = [.. f.GroupMembersRead, .. a.GroupMembersRead.Where(g => !freshGroups.Contains(g))];
        a.GroupEligibleRead = [.. f.GroupEligibleRead, .. a.GroupEligibleRead.Where(g => !freshGroups.Contains(g))];
        a.GroupEligibleNote = f.GroupEligibleNote;
        a.GroupEligibleVia = f.GroupEligibleVia;
        a.GroupMembersNote = f.GroupMembersNote;
        merged.Meta.TenantIds = merged.Meta.TenantIds.Concat(fresh.Meta.TenantIds).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (fresh.Meta.TakenAt > merged.Meta.TakenAt) merged.Meta.TakenAt = fresh.Meta.TakenAt;
        if (f.CollectedAt > a.CollectedAt) { a.CollectedAt = f.CollectedAt; a.CollectedBy = f.CollectedBy; a.Source = f.Source; }
        a.Findings = AccessAnalyzer.Analyze(a);
        return merged;
    }
}
