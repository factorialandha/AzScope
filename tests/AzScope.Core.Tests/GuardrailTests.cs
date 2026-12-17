using AzScope.Core.Analysis;
using AzScope.Core.Export;
using AzScope.Core.Model;
using AzScope.Core.Sample;

namespace AzScope.Core.Tests;

/// <summary>F3 Guardrails against the sample estate. Reads the snapshot only.</summary>
public class GuardrailTests
{
    private static GuardrailReport Run(Action<Inventory>? change = null, IEnumerable<string>? off = null)
    {
        var snap = SampleEstate.Create(analyze: false);
        change?.Invoke(snap.Inventory);
        return new GuardrailEvaluator(new NetworkIndex(snap.Inventory)).Run(off: off);
    }

    private static GuardrailCell Cell(GuardrailReport r, string rule, string sub) =>
        r.Results.Single(x => x.Rule.Id == rule).Cells.Single(c => c.SubscriptionId == sub);

    private static string Statuses(GuardrailReport r, string rule) =>
        string.Join(" ", r.Results.Single(x => x.Rule.Id == rule).Cells.Select(c => Csv.StatusText(c.Status)));

    [Fact]
    public void The_sample_estate_gives_the_expected_grid()
    {
        var r = Run();
        // Columns: connectivity, app, data, dev-test.
        Assert.Equal("n/a Pass Fail Fail", Statuses(r, "egress"));
        Assert.Equal("n/a Fail Pass n/a", Statuses(r, "mgmt"));
        Assert.Equal("n/a Pass Pass Fail", Statuses(r, "nsg"));
        Assert.Equal("n/a Pass Fail n/a", Statuses(r, "onprem"));
        Assert.Equal("Pass Fail Pass n/a", Statuses(r, "pip"));
        Assert.Equal("Pass n/a n/a n/a", Statuses(r, "dns"));
        Assert.Equal("5 of 6 rules failing in 3 subscriptions · 6 failures", r.Summary);
        Assert.True(r.AnyFailing);
    }

    [Fact]
    public void A_spoke_that_egresses_by_nat_gateway_fails_with_its_path()
    {
        var f = Assert.Single(Cell(Run(), "egress", SampleEstate.SubData).Failures);
        Assert.Equal("snet-batch", f.Resource);
        Assert.Contains("NAT gateway ng-batch", f.What);
        Assert.Contains("not inspected", f.Why);
        Assert.NotNull(f.Evidence);
    }

    [Fact]
    public void Egress_and_onprem_do_not_apply_without_a_firewall_or_appliance()
    {
        var r = Run(inv => { inv.Firewalls.Clear(); inv.FirewallPolicies.Clear(); inv.NetworkInterfaces.ForEach(n => n.EnableIpForwarding = false); });
        Assert.Equal("n/a n/a n/a n/a", Statuses(r, "egress"));
        Assert.Equal("n/a n/a n/a n/a", Statuses(r, "onprem"));
        Assert.Equal("No hub firewall or gateway in scope", Cell(r, "egress", SampleEstate.SubApp).Note);
    }

    [Fact]
    public void Ssh_from_any_source_fails_and_a_narrowed_source_passes()
    {
        var f = Assert.Single(Cell(Run(), "mgmt", SampleEstate.SubApp).Failures);
        Assert.Equal("nsg-web › allow-ssh-any", f.Resource);
        Assert.StartsWith("Allows TCP 22 from", f.What);
        Assert.Contains("priority 300", f.What);

        var narrowed = Run(inv => inv.NetworkSecurityGroups.Single(n => n.Name == "nsg-web").Rules.Single(x => x.Name == "allow-ssh-any").SourceAddressPrefixes = ["198.51.100.0/24"]);
        Assert.Equal(GuardrailStatus.Pass, Cell(narrowed, "mgmt", SampleEstate.SubApp).Status);
    }

    [Fact]
    public void A_port_range_covering_rdp_fails()
    {
        var r = Run(inv => inv.NetworkSecurityGroups.Single(n => n.Name == "nsg-batch").Rules.Add(new()
        {
            Name = "allow-admin-range", Priority = 310, Direction = "Inbound", Access = "Allow", Protocol = "Tcp",
            SourceAddressPrefixes = ["Internet"], SourcePortRanges = ["*"], DestinationAddressPrefixes = ["*"], DestinationPortRanges = ["3000-4000"],
        }));
        var f = Assert.Single(Cell(r, "mgmt", SampleEstate.SubData).Failures);
        Assert.Contains("TCP 3389", f.What);
        Assert.Contains("RDP", f.Why);
    }

    [Fact]
    public void Platform_subnets_are_exempt_from_the_nsg_rule()
    {
        var r = Run();
        Assert.Equal(GuardrailStatus.NotApplicable, Cell(r, "nsg", SampleEstate.SubConn).Status);   // the hub holds only platform subnets
        var f = Assert.Single(Cell(r, "nsg", SampleEstate.SubDev).Failures);
        Assert.Equal("vnet-dev-test/snet-dev", f.Resource);
        Assert.Null(f.Evidence);   // a configuration fact
    }

    [Fact]
    public void On_premises_traffic_straight_to_the_gateway_fails()
    {
        var f = Assert.Single(Cell(Run(), "onprem", SampleEstate.SubData).Failures);
        Assert.Equal("snet-batch", f.Resource);
        Assert.Contains("ergw-hub", f.What);
    }

    [Fact]
    public void Public_ips_on_vm_nics_fail_and_on_infrastructure_and_public_load_balancers_pass()
    {
        var r = Run(inv =>
        {
            var rg = $"/subscriptions/{SampleEstate.SubData}/resourceGroups/rg-data-prod/providers/Microsoft.Network";
            inv.PublicIps.Add(new() { Id = $"{rg}/publicIPAddresses/pip-lb-batch", Name = "pip-lb-batch", Sku = "Standard", AttachedToId = $"{rg}/loadBalancers/lb-batch-pub" });
            inv.PublicIps.Add(new() { Id = $"{rg}/publicIPAddresses/pip-bastion", Name = "pip-bastion", Sku = "Standard", AttachedToId = $"{rg}/bastionHosts/bas-data" });
        });
        var vm = Assert.Single(Cell(r, "pip", SampleEstate.SubApp).Failures);
        Assert.Equal("pip-vm-jump-01", vm.Resource);
        Assert.Equal("Public IP attached to VM vm-jump-01's NIC", vm.What);
        Assert.Contains("Bastion", vm.Why);
        Assert.Equal(GuardrailStatus.Pass, Cell(r, "pip", SampleEstate.SubData).Status);
        Assert.Equal(GuardrailStatus.Pass, Cell(r, "pip", SampleEstate.SubConn).Status);
    }

    [Fact]
    public void A_single_subscription_spoke_whose_default_route_leaves_the_scan_passes_as_inferred()
    {
        // Scan only sub-app-prod: the hub firewall, gateways and peered VNets are outside it.
        var r = Run(inv =>
        {
            inv.Subscriptions.RemoveAll(s => s.Id != SampleEstate.SubApp);
            inv.VirtualNetworks.RemoveAll(v => v.Id != SampleEstate.AppVnet);
            inv.Firewalls.Clear();
            inv.Gateways.Clear();
            inv.NetworkInterfaces.RemoveAll(n => !n.Id.Contains(SampleEstate.SubApp));
        });
        var egress = Cell(r, "egress", SampleEstate.SubApp);
        Assert.Equal(GuardrailStatus.Pass, egress.Status);
        Assert.Contains("the next hop is outside this scan", egress.Note);
    }

    [Fact]
    public void An_estate_with_no_hub_is_not_applicable_for_egress_and_onprem()
    {
        // One VNet, no firewall, no appliance and no gateway: nothing is a spoke.
        var r = Run(inv =>
        {
            inv.Firewalls.Clear();
            inv.FirewallPolicies.Clear();
            inv.Gateways.Clear();
            inv.NetworkInterfaces.ForEach(n => n.EnableIpForwarding = false);
            inv.VirtualNetworks.RemoveAll(v => v.Id != SampleEstate.DataVnet);
            inv.VirtualNetworks.Single().Peerings.Clear();
            inv.RouteTables.ForEach(t => t.Routes.Clear());
            inv.EffectiveRoutes.Clear();
        });
        Assert.Equal("n/a n/a n/a n/a", Statuses(r, "egress"));
        Assert.Equal("n/a n/a n/a n/a", Statuses(r, "onprem"));
        Assert.Equal("No hub firewall or gateway in scope", Cell(r, "egress", SampleEstate.SubData).Note);
    }

    [Fact]
    public void A_privatelink_zone_not_linked_to_the_hub_fails()
    {
        var r = Run(inv =>
        {
            var rg = $"/subscriptions/{SampleEstate.SubApp}/resourceGroups/rg-app-prod/providers/Microsoft.Network";
            inv.PrivateDnsZones.Add(new() { Id = $"{rg}/privateDnsZones/privatelink.vaultcore.azure.net", Name = "privatelink.vaultcore.azure.net", LinkedVnetIds = [SampleEstate.AppVnet] });
            inv.PrivateDnsZones.Add(new() { Id = $"{rg}/privateDnsZones/contoso.internal", Name = "contoso.internal" });   // not privatelink: ignored
        });
        var f = Assert.Single(Cell(r, "dns", SampleEstate.SubApp).Failures);
        Assert.Equal("privatelink.vaultcore.azure.net", f.Resource);
        Assert.Equal("Linked to vnet-app-prod, not to a hub", f.What);
    }

    [Fact]
    public void A_rule_turned_off_is_still_evaluated_but_left_out_of_the_summary_and_csv()
    {
        var r = Run(off: ["mgmt", "PIP"]);
        Assert.False(r.Results.Single(x => x.Rule.Id == "mgmt").Enabled);
        Assert.True(r.Results.Single(x => x.Rule.Id == "mgmt").Failing);
        Assert.Equal("3 of 4 rules failing in 2 subscriptions · 4 failures", r.Summary);

        var snap = SampleEstate.Create();
        var csv = Csv.Guardrails(snap, ["mgmt", "pip"]);
        Assert.DoesNotContain("allow-ssh-any", csv);
        Assert.DoesNotContain("\npip,", csv);
        Assert.Contains("egress,Spokes egress through the firewall,sub-data-prod,Fail,snet-batch", csv);
        Assert.Contains("guardrails.csv", Csv.All(snap).Select(x => x.Name));
    }

    [Fact]
    public void All_rules_off_or_all_passing_read_plainly()
    {
        Assert.Equal("All rules are turned off", Run(off: GuardrailEvaluator.Rules.Select(x => x.Id)).Summary);
        Assert.Equal("The 1 rule turned on passes", Run(off: ["egress", "mgmt", "nsg", "onprem", "pip"]).Summary);
    }
}
