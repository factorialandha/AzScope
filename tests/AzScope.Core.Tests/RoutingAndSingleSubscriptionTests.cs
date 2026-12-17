using AzScope.Core.Analysis;
using AzScope.Core.Model;
using AzScope.Core.Sample;

namespace AzScope.Core.Tests;

public class RoutingTests
{
    [Theory]
    [InlineData("10.0.0.0/8", "10.20.4.9", true)]
    [InlineData("10.20.4.0/24", "10.20.5.1", false)]
    [InlineData("0.0.0.0/0", "8.8.8.8", true)]
    [InlineData("fd00::/8", "fd00::1", true)]
    [InlineData("fd00::/8", "10.0.0.1", false)]
    public void Prefix_containment(string prefix, string ip, bool expected) =>
        Assert.Equal(expected, IpPrefix.Parse(prefix).Contains(ip));

    [Fact]
    public void Longest_prefix_wins_and_user_beats_system_on_ties()
    {
        var routes = new List<ComputedRoute>
        {
            new() { Source = "Default", AddressPrefix = "0.0.0.0/0", NextHopType = "Internet" },
            new() { Source = "User", AddressPrefix = "10.0.0.0/8", NextHopType = "VirtualAppliance", NextHopIp = "10.0.1.4" },
            new() { Source = "Default", AddressPrefix = "10.20.0.0/16", NextHopType = "VnetLocal" },
            new() { Source = "VirtualNetworkGateway", AddressPrefix = "10.100.0.0/14", NextHopType = "VirtualNetworkGateway" },
            new() { Source = "User", AddressPrefix = "10.100.0.0/14", NextHopType = "VirtualAppliance", NextHopIp = "10.0.1.4" },
        };
        Assert.Equal("VnetLocal", RouteResolver.Match(routes, "10.20.4.9")!.NextHopType);
        Assert.Equal("VirtualAppliance", RouteResolver.Match(routes, "10.30.0.1")!.NextHopType);
        Assert.Equal("User", RouteResolver.Match(routes, "10.100.1.1")!.Source);
        Assert.Equal("Internet", RouteResolver.Match(routes, "1.1.1.1")!.NextHopType);
    }

    [Theory]
    [InlineData("VnetLocal")]
    [InlineData("VNetPeering")]
    public void Vnet_and_peering_routes_beat_a_more_specific_bgp_route(string hop)
    {
        var routes = new List<ComputedRoute>
        {
            new() { Source = "Default", AddressPrefix = "0.0.0.0/0", NextHopType = "Internet" },
            new() { Source = "Default", AddressPrefix = "10.20.0.0/16", NextHopType = hop },
            new() { Source = "VirtualNetworkGateway", AddressPrefix = "10.20.4.0/24", NextHopType = "VirtualNetworkGateway" },
            new() { Source = "VirtualNetworkGateway", AddressPrefix = "10.0.0.0/8", NextHopType = "VirtualNetworkGateway" },
        };
        Assert.Equal(hop, RouteResolver.Match(routes, "10.20.4.9")!.NextHopType);
        // Outside the preferred system route, BGP still wins.
        Assert.Equal("10.0.0.0/8", RouteResolver.Match(routes, "10.30.0.1")!.AddressPrefix);
        // A more specific UDR keeps its precedence over the system route.
        routes.Add(new() { Source = "User", AddressPrefix = "10.20.4.0/24", NextHopType = "VirtualAppliance", NextHopIp = "10.0.1.4" });
        Assert.Equal("User", RouteResolver.Match(routes, "10.20.4.9")!.Source);
    }

    [Fact]
    public void Computed_routes_invalidate_bgp_routes_inside_vnet_or_peering_space()
    {
        var snap = SampleEstate.Create();
        var er = snap.Inventory.Gateways.First(g => g.IsExpressRoute);
        snap.Inventory.LearnedRoutes[er.Id] =
        [
            new LearnedRoute { Network = "10.0.4.0/24", NextHop = "10.0.2.4", Origin = "EBgp" },     // inside the hub (peering from the spoke)
            new LearnedRoute { Network = "10.20.9.0/24", NextHop = "10.0.2.4", Origin = "EBgp" },    // inside the data VNet itself
            new LearnedRoute { Network = "10.100.0.0/14", NextHop = "10.0.2.4", Origin = "EBgp" },   // on-premises
        ];
        foreach (var g in snap.Inventory.Gateways.Where(g => !g.IsExpressRoute)) snap.Inventory.LearnedRoutes.Remove(g.Id);
        var index = new NetworkIndex(snap.Inventory);
        var batch = snap.Inventory.VirtualNetworks.SelectMany(v => v.Subnets).Single(s => s.Name == "snet-batch");
        var routes = new RouteResolver(index).Compute(batch);

        Assert.Equal("Invalid", routes.Single(r => r.AddressPrefix == "10.0.4.0/24" && r.Source == "VirtualNetworkGateway").State);
        Assert.Equal("Invalid", routes.Single(r => r.AddressPrefix == "10.20.9.0/24" && r.Source == "VirtualNetworkGateway").State);
        Assert.Equal("VNetPeering", RouteResolver.Match(routes, "10.0.4.5")!.NextHopType);
        Assert.Equal("VnetLocal", RouteResolver.Match(routes, "10.20.9.5")!.NextHopType);
        var onprem = RouteResolver.Match(routes, "10.100.1.1")!;
        Assert.Equal("VirtualNetworkGateway", onprem.Source);
        Assert.Equal("Active", onprem.State);
    }

    [Fact]
    public void Udr_with_same_prefix_invalidates_system_route()
    {
        var snap = SampleEstate.Create();
        var api = snap.Paths.Single(p => p.SubnetName == "snet-api");
        var sys = api.RouteTable.Single(r => r.Source == "Default" && r.AddressPrefix == "0.0.0.0/0");
        Assert.Equal("Invalid", sys.State);
    }

    [Fact]
    public void Firewall_rules_follow_parent_policy_then_priority()
    {
        var snap = SampleEstate.Create();
        var index = new NetworkIndex(snap.Inventory);
        var rules = new FirewallRules(index).Flatten(index.Firewalls[SampleEstate.Firewall]);
        Assert.Equal("NatRule", rules[0].Rule.RuleType);
        var network = rules.Where(r => r.Rule.RuleType == "NetworkRule").ToList();
        Assert.True(network[0].Inherited);                     // fwp-global first
        Assert.Equal("allow-dns", network[0].Rule.Name);

        var hit = new FirewallRules(index).FirstMatch(rules, new FlowQuery("10.10.2.5", "10.100.4.20", 1433, "TCP"));
        Assert.Equal("spokes-to-dc", hit!.Rule.Name);
        var app = new FirewallRules(index).FirstMatch(rules, new FlowQuery("10.10.2.5", "pastebin.com", 443, null));
        Assert.Equal("Deny", app!.Action);
    }

    [Fact]
    public void Ip_groups_are_expanded()
    {
        var snap = SampleEstate.Create();
        var index = new NetworkIndex(snap.Inventory);
        var rules = new FirewallRules(index).Flatten(index.Firewalls[SampleEstate.Firewall]);
        Assert.Contains("10.20.0.0/16", rules.First(r => r.Rule.Name == "spokes-to-dc").Sources);
    }
}

public class SingleSubscriptionTests
{
    /// <summary>What a user with Reader on sub-app-prod only would see.</summary>
    private static Snapshot AppOnly()
    {
        var full = SampleEstate.Create(analyze: false);
        var inv = full.Inventory;
        var sub = SampleEstate.SubApp;
        bool In(string id) => ResourceIds.InSubscription(id, sub);
        var only = new Inventory
        {
            Subscriptions = inv.Subscriptions.Where(s => s.Id == sub).ToList(),
            VirtualNetworks = inv.VirtualNetworks.Where(v => In(v.Id)).ToList(),
            RouteTables = inv.RouteTables.Where(v => In(v.Id)).ToList(),
            NetworkSecurityGroups = inv.NetworkSecurityGroups.Where(v => In(v.Id)).ToList(),
            NetworkInterfaces = inv.NetworkInterfaces.Where(v => In(v.Id)).ToList(),
        };
        // Peering carries the remote address space even when the remote VNet is unreadable.
        only.VirtualNetworks[0].Peerings[0].RemoteAddressPrefixes = ["10.0.0.0/16"];
        Discovery.DiscoveryService.CollectExternalReferences(only);
        var snap = new Snapshot { Inventory = only };
        snap.Meta.Scope.SingleSubscriptionId = sub;
        snap.Meta.Scope.SingleSubscriptionName = "sub-app-prod";
        Analyzer.Analyze(snap);
        return snap;
    }

    [Fact]
    public void Hub_vnet_becomes_an_external_reference()
    {
        var snap = AppOnly();
        Assert.Contains(snap.Inventory.ExternalReferences, e => e.Id == SampleEstate.HubVnet);
    }

    [Fact]
    public void Firewall_next_hop_outside_scope_is_an_external_appliance()
    {
        var p = AppOnly().Paths.Single(x => x.SubnetName == "snet-api");
        Assert.Equal(InternetEgress.ExternalAppliance, p.Internet);
        Assert.True(p.InternetPath.PartlyOutsideScope);
        Assert.Contains("10.0.1.4", p.InternetPath.Summary);
    }

    [Fact]
    public void Remote_gateway_outside_scope_is_partly_outside_scope()
    {
        var p = AppOnly().Paths.Single(x => x.SubnetName == "snet-api");
        Assert.True(p.OnPremisesPath.PartlyOutsideScope);
    }

    [Fact]
    public void Scope_is_described_for_header_and_exports()
    {
        Assert.Equal("Scope: sub-app-prod only", AppOnly().Meta.Scope.Describe());
    }
}
