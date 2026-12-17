using System.Text.Json;
using AzScope.Core.Access;
using AzScope.Core.Analysis;
using AzScope.Core.Discovery;
using AzScope.Core.Model;
using AzScope.Core.Sample;
using Xunit;

namespace AzScope.Core.Tests;

/// <summary>G15: exposed workloads whose managed identity holds a powerful role rank higher when an identity file is open.</summary>
public class IdentityExposureTests
{
    private const string JumpMi = "aaaaaaaa-0000-4000-8000-000000000001";
    private static readonly string JumpVm = $"/subscriptions/{SampleEstate.SubApp}/resourceGroups/rg-app-prod/providers/Microsoft.Compute/virtualMachines/vm-jump-01";

    private static (Inventory Inv, List<ExposureEntry> Entries) Exposure()
    {
        var snap = SampleEstate.Create();
        snap.Inventory.VirtualMachines.Add(new() { Id = JumpVm, Name = "vm-jump-01", IdentityPrincipalIds = [JumpMi] });
        return (snap.Inventory, new ExposureAnalyzer(new NetworkIndex(snap.Inventory)).Run());
    }

    private static AccessReport Access(string role, ScopeLevel level, string scope, AssignmentState state = AssignmentState.Active, RoleDef? def = null)
    {
        var r = new AccessReport { Subscriptions = [new() { Id = SampleEstate.SubApp, Name = "sub-app-prod" }] };
        if (def is not null) r.Roles.Add(def);
        r.Assignments.Add(new()
        {
            Id = "ra1", Scope = scope, Level = level, RoleName = role, RoleDefinitionId = def?.Id ?? "/providers/Microsoft.Authorization/roleDefinitions/x",
            PrincipalId = JumpMi, PrincipalType = "ServicePrincipal", State = state,
        });
        return r;
    }

    private static ExposureEntry Jump(List<ExposureEntry> entries) => entries.Single(e => e.Entry.Contains("pip-vm-jump-01") || e.PublicIp == "20.68.14.7");

    [Fact]
    public void A_contributor_identity_on_the_subscription_raises_the_vm_path_to_high()
    {
        var (inv, entries) = Exposure();
        var n = IdentityExposure.Annotate(entries, inv, Access("Contributor", ScopeLevel.Subscription, $"/subscriptions/{SampleEstate.SubApp}"));
        Assert.Equal(1, n);
        var e = Jump(entries);
        Assert.Equal(ExposureRisk.High, e.Risk);
        Assert.Equal("Contributor on subscription sub-app-prod", e.IdentityRoles);
        Assert.Contains("managed identity holds Contributor on subscription sub-app-prod", e.Why);
    }

    [Fact]
    public void A_resource_group_role_raises_one_level()
    {
        var (inv, entries) = Exposure();
        var before = Jump(entries).Risk;
        IdentityExposure.Annotate(entries, inv, Access("Owner", ScopeLevel.ResourceGroup, $"/subscriptions/{SampleEstate.SubApp}/resourceGroups/rg-app-prod"));
        Assert.Equal((ExposureRisk)Math.Min(2, (int)before + 1), Jump(entries).Risk);
        Assert.Equal("Owner on resource group rg-app-prod", Jump(entries).IdentityRoles);
    }

    [Fact]
    public void Reader_eligible_or_other_principals_change_nothing()
    {
        foreach (var access in new[]
        {
            Access("Reader", ScopeLevel.Subscription, $"/subscriptions/{SampleEstate.SubApp}"),
            Access("Owner", ScopeLevel.Subscription, $"/subscriptions/{SampleEstate.SubApp}", AssignmentState.Eligible),
        })
        {
            var (inv, entries) = Exposure();
            Assert.Equal(0, IdentityExposure.Annotate(entries, inv, access));
            Assert.Null(Jump(entries).IdentityRoles);
        }
    }

    [Fact]
    public void A_custom_role_that_writes_role_assignments_counts_as_powerful()
    {
        var def = new RoleDef { Id = "/subscriptions/s/providers/Microsoft.Authorization/roleDefinitions/c1", Name = "c1", RoleName = "Ops grant", IsCustom = true,
            Actions = ["Microsoft.Authorization/roleAssignments/write"] };
        var (inv, entries) = Exposure();
        Assert.Equal(1, IdentityExposure.Annotate(entries, inv, Access("Ops grant", ScopeLevel.Subscription, $"/subscriptions/{SampleEstate.SubApp}", def: def)));
    }

    [Fact]
    public void Managed_identities_are_read_from_the_graph_row()
    {
        using var doc = JsonDocument.Parse("""
        {"id":"/subscriptions/s/resourceGroups/r/providers/Microsoft.Compute/virtualMachines/vm1","name":"vm1","type":"microsoft.compute/virtualmachines",
         "identity":{"type":"SystemAssigned, UserAssigned","principalId":"AAAAAAAA-0000-4000-8000-000000000009",
           "userAssignedIdentities":{"/subscriptions/s/resourceGroups/r/providers/Microsoft.ManagedIdentity/userAssignedIdentities/u1":{"principalId":"bbbbbbbb-0000-4000-8000-000000000002","clientId":"c"}}},
         "properties":{"imageReference":{"publisher":"canonical"}}}
        """);
        Assert.Equal(["aaaaaaaa-0000-4000-8000-000000000009", "bbbbbbbb-0000-4000-8000-000000000002"], Mappers.VirtualMachine(doc.RootElement).IdentityPrincipalIds);
        Assert.Contains("sku, identity, properties", DiscoveryService.GraphQuery);
    }

    [Fact]
    public void A_role_held_through_a_group_counts_only_for_active_members()
    {
        const string group = "99999999-9999-4999-8999-999999999999";
        AccessReport Via(bool? enabled)
        {
            var r = Access("Owner", ScopeLevel.Subscription, $"/subscriptions/{SampleEstate.SubApp}");
            r.Assignments[0].PrincipalId = group; r.Assignments[0].PrincipalType = "Group";
            r.Principals.Add(new() { Id = group, DisplayName = "grp-automation", Kind = PrincipalKind.Group });
            r.GroupMembers.Add(new() { GroupId = group, Id = JumpMi, DisplayName = "vm-jump-01", Enabled = enabled });
            r.GroupMembersRead.Add(group);
            return r;
        }
        var (inv, entries) = Exposure();
        Assert.Equal(1, IdentityExposure.Annotate(entries, inv, Via(true)));
        Assert.Equal("Owner on subscription sub-app-prod (through group grp-automation)", Jump(entries).IdentityRoles);
        (inv, entries) = Exposure();
        Assert.Equal(0, IdentityExposure.Annotate(entries, inv, Via(false)));
    }

    [Fact]
    public void An_identity_file_from_another_tenant_is_called_out()
    {
        var snap = SampleEstate.Create();
        snap.Meta.TenantIds = ["11111111-0000-4000-8000-000000000001"];
        Assert.NotNull(IdentityExposure.TenantMismatch(snap, new IdentitySnapshot { Meta = new() { TenantIds = ["22222222-0000-4000-8000-000000000002"] } }));
        Assert.Null(IdentityExposure.TenantMismatch(snap, new IdentitySnapshot { Meta = new() { TenantIds = ["11111111-0000-4000-8000-000000000001"] } }));
        Assert.Null(IdentityExposure.TenantMismatch(snap, new IdentitySnapshot()));
    }
}
