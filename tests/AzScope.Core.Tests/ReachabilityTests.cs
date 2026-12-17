using AzScope.Core.Analysis;
using AzScope.Core.Model;
using AzScope.Core.Sample;

namespace AzScope.Core.Tests;

/// <summary>F1 Reachability against the sample estate. The checker reads the snapshot only.</summary>
public class ReachabilityTests
{
    private static string S(string vnet, string name) => $"{vnet}/subnets/{name}";

    private static (Snapshot Snap, ReachabilityChecker Checker) Sample(Action<Inventory>? change = null)
    {
        var snap = SampleEstate.Create(analyze: false);
        change?.Invoke(snap.Inventory);
        return (snap, new ReachabilityChecker(new NetworkIndex(snap.Inventory)));
    }

    /// <summary>Adds a spoke-to-spoke network rule for SQL to the prod policy.</summary>
    private static void AllowAppToSql(Inventory inv)
    {
        var rcg = inv.FirewallPolicies.Single(p => p.Name == "fwp-prod").RuleCollectionGroups[0];
        rcg.RuleCollections.Insert(0, new()
        {
            Name = "net-spoke-to-spoke", Priority = 150, Kind = "Filter", Action = "Allow",
            Rules = [new() { Name = "app-to-sql", RuleType = "NetworkRule", SourceAddresses = ["10.10.0.0/16"], DestinationAddresses = ["10.20.1.0/24"], DestinationPorts = ["1433"], Protocols = ["TCP"] }],
        });
    }

    [Fact]
    public void Spoke_to_spoke_through_the_firewall_names_every_hop()
    {
        var (_, c) = Sample(AllowAppToSql);
        var r = c.Check(new(S(SampleEstate.AppVnet, "snet-api"), "10.20.1.10", "TCP", 1433));

        Assert.Equal(ReachVerdict.Allowed, r.Verdict);
        Assert.Contains("through afw-hub-uks", r.Headline);
        Assert.Equal(["NSG nsg-api, outbound", "Route table rt-spoke", "Azure Firewall afw-hub-uks", "Peering route", "Peering vnet-hub-uks → vnet-data-prod", "NSG nsg-sql, inbound", "snet-sql"],
            r.Hops.Select(h => h.Title));
        Assert.Contains("net-spoke-to-spoke › app-to-sql", r.Hops[2].Detail);
        Assert.Contains("allow-sql-from-app", r.Hops[5].Detail);
        Assert.All(r.Hops, h => Assert.NotEqual(HopVerdict.Deny, h.Verdict));
    }

    [Fact]
    public void Without_a_firewall_rule_the_implicit_deny_blocks_it()
    {
        var (_, c) = Sample();
        var r = c.Check(new(S(SampleEstate.AppVnet, "snet-api"), "10.20.1.10", "TCP", 1433));
        Assert.Equal(ReachVerdict.Blocked, r.Verdict);
        Assert.Equal("Azure Firewall afw-hub-uks", r.Hops[^1].Title);
        Assert.Contains("implicit deny", r.Hops[^1].Detail);
    }

    [Fact]
    public void A_peering_that_refuses_forwarded_traffic_drops_it_after_the_firewall()
    {
        var (_, c) = Sample(inv =>
        {
            AllowAppToSql(inv);
            inv.VirtualNetworks.Single(v => v.Id == SampleEstate.DataVnet).Peerings.Single(p => p.RemoteVnetId == SampleEstate.HubVnet).AllowForwardedTraffic = false;
        });
        var r = c.Check(new(S(SampleEstate.AppVnet, "snet-api"), "10.20.1.10", "TCP", 1433));
        Assert.Equal(ReachVerdict.Blocked, r.Verdict);
        Assert.Equal(HopVerdict.Drop, r.Hops[^1].Verdict);
        Assert.Contains("allowForwardedTraffic is off", r.Hops[^1].Detail);
    }

    [Fact]
    public void The_first_nsg_deny_decides_it()
    {
        var (_, c) = Sample();
        var r = c.Check(new(S(SampleEstate.DataVnet, "snet-sql"), "Internet", "TCP", 443));
        Assert.Equal(ReachVerdict.Blocked, r.Verdict);
        var only = Assert.Single(r.Hops);
        Assert.Equal("NSG nsg-sql, outbound", only.Title);
        Assert.Contains("deny-internet-out (priority 4000)", only.Detail);
    }

    [Fact]
    public void A_nat_gateway_route_to_the_internet_is_flagged_as_bypassing_the_firewall()
    {
        var (_, c) = Sample();
        var r = c.Check(new(S(SampleEstate.DataVnet, "snet-batch"), "Internet", "TCP", 443));
        Assert.Equal(ReachVerdict.AllowedBypassesFirewall, r.Verdict);
        Assert.Contains(r.Hops, h => h.Title == "NAT gateway ng-batch" && h.Verdict == HopVerdict.Bypass);
        Assert.Equal("Allowed, bypasses firewall", r.VerdictText);
    }

    /// <summary>snet-batch without its NAT gateway: no UDR, so its 0.0.0.0/0 is the system route to Internet.</summary>
    private static ReachResult BatchToInternet(bool? defaultOutbound, bool vm = true, bool publicIp = false, bool privateEndpointOnly = false)
    {
        var (_, c) = Sample(inv =>
        {
            var sn = inv.VirtualNetworks.Single(v => v.Id == SampleEstate.DataVnet).Subnets.Single(x => x.Name == "snet-batch");
            sn.NatGatewayId = null;
            sn.DefaultOutboundAccess = defaultOutbound;
            if (vm || privateEndpointOnly)
                inv.NetworkInterfaces.Add(new NetworkInterface
                {
                    Id = $"{SampleEstate.DataVnet}/nic-batch-01", Name = "nic-batch-01", SubnetId = sn.Id, PrivateIpAddress = "10.20.4.4", PrivateIpAddresses = ["10.20.4.4"],
                    PublicIpIds = publicIp ? [$"{SampleEstate.DataVnet}/pip-batch-01"] : [],
                    PrivateEndpointId = privateEndpointOnly ? $"{SampleEstate.DataVnet}/pe-monitor" : null,
                    VirtualMachineId = privateEndpointOnly ? null : $"{SampleEstate.DataVnet}/vm-batch-01",
                });
        });
        return c.Check(new(S(SampleEstate.DataVnet, "snet-batch"), "Internet", "TCP", 443));
    }

    [Fact]
    public void A_private_subnet_with_no_outbound_method_has_no_internet_egress()
    {
        var r = BatchToInternet(defaultOutbound: false);
        Assert.Equal(ReachVerdict.Blocked, r.Verdict);
        Assert.StartsWith("snet-batch has no internet egress for the internet on TCP 443", r.Headline);
        Assert.Equal(HopVerdict.Drop, r.Hops[^1].Verdict);
        Assert.Contains("defaultOutboundAccess is false", r.Hops[^1].Detail);
        Assert.Null(r.Egress);
    }

    [Fact]
    public void A_subnet_with_only_private_endpoints_has_no_internet_egress()
    {
        foreach (var r in new[] { BatchToInternet(defaultOutbound: null, vm: false), BatchToInternet(defaultOutbound: null, vm: false, privateEndpointOnly: true) })
        {
            Assert.Equal(ReachVerdict.Blocked, r.Verdict);
            Assert.Equal("No VMs to egress", r.Hops[^1].Title);
            Assert.Contains("a VM added here later would get it", r.Hops[^1].Detail);
        }
    }

    [Fact]
    public void Default_outbound_access_is_its_own_egress_type_with_the_flag_as_evidence()
    {
        var r = BatchToInternet(defaultOutbound: null);
        Assert.Equal(ReachVerdict.AllowedBypassesFirewall, r.Verdict);
        Assert.Equal(ReachabilityChecker.DefaultOutboundName, r.Egress);
        Assert.Equal("Allowed by default outbound, bypasses firewall", r.VerdictText);
        Assert.Contains("through Azure's default outbound access, without passing the firewall", r.Headline);
        var hop = r.Hops.Single(h => h.Title == ReachabilityChecker.DefaultOutboundName);
        Assert.Contains("defaultOutboundAccess isn't set", hop.Detail);
        Assert.Contains("defaultOutboundAccess is true", BatchToInternet(defaultOutbound: true).Hops.Single(h => h.Title == ReachabilityChecker.DefaultOutboundName).Detail);
    }

    [Fact]
    public void A_public_ip_on_the_nic_is_used_even_on_a_private_subnet()
    {
        var r = BatchToInternet(defaultOutbound: false, publicIp: true);
        Assert.Equal(ReachVerdict.AllowedBypassesFirewall, r.Verdict);
        Assert.Equal("an instance public IP", r.Egress);
        Assert.Contains(r.Hops, h => h.Title == "Instance public IP" && h.Detail.Contains("pip-batch-01"));
    }

    [Fact]
    public void Effective_state_marks_hops_confirmed_and_config_marks_them_inferred()
    {
        var (_, c) = Sample();
        var r = c.Check(new(S(SampleEstate.AppVnet, "snet-web"), "10.10.2.5", "TCP", 8443));
        Assert.Equal(ReachVerdict.Allowed, r.Verdict);
        Assert.Equal(Evidence.Confirmed, r.Hops[0].Evidence);   // effective NSG rules on vm-web-01-nic
        Assert.Equal(Evidence.Confirmed, r.Hops[1].Evidence);   // effective routes on vm-web-01-nic
        Assert.Equal(Evidence.Inferred, r.Hops.Single(h => h.Title == "NSG nsg-api, inbound").Evidence); // no effective state in snet-api
        Assert.Equal($"2 of {r.Hops.Count} hops confirmed", r.EvidenceSummary);
    }

    [Fact]
    public void Internet_through_the_firewall_with_only_application_rules_says_it_depends_on_the_fqdn()
    {
        var (_, c) = Sample();
        var r = c.Check(new(S(SampleEstate.AppVnet, "snet-web"), "Internet", "TCP", 443));
        Assert.Equal(ReachVerdict.Unknown, r.Verdict);
        Assert.Contains("application rule", r.Hops[^1].Detail);
    }

    [Fact]
    public void On_premises_stops_at_the_gateway()
    {
        var (_, c) = Sample();
        var r = c.Check(new(S(SampleEstate.AppVnet, "snet-api"), "10.100.1.5", "TCP", 443));
        Assert.Equal(ReachVerdict.Allowed, r.Verdict);
        Assert.StartsWith("Gateway ", r.Hops[^1].Title);
        Assert.Contains("spokes-to-dc", r.Hops.Single(h => h.Title.StartsWith("Azure Firewall")).Detail);
    }

    [Fact]
    public void Bad_input_is_answered_without_hops()
    {
        var (_, c) = Sample();
        Assert.Empty(c.Check(new("/nope", "10.0.0.1")).Hops);
        var r = c.Check(new(S(SampleEstate.AppVnet, "snet-api"), "sql.contoso.example"));
        Assert.Equal(ReachVerdict.Unknown, r.Verdict);
        Assert.Contains("not an IP address", r.Headline);
    }
}
