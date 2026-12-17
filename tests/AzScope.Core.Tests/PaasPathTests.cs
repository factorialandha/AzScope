using System.Text.Json;
using AzScope.Core.Analysis;
using AzScope.Core.Discovery;
using AzScope.Core.Layout;
using AzScope.Core.Model;
using AzScope.Core.Sample;

namespace AzScope.Core.Tests;

/// <summary>Service endpoints and private endpoint /32 routes that skip the firewall.</summary>
public class PaasPathTests
{
    private static Subnet SubnetNamed(Inventory inv, string name) => inv.VirtualNetworks.SelectMany(v => v.Subnets).Single(s => s.Name == name);
    private static SubnetPaths Path(Snapshot s, string subnet) => s.Paths.Single(p => p.SubnetName == subnet);

    private static Snapshot With(Action<Inventory> change)
    {
        var snap = SampleEstate.Create();
        change(snap.Inventory);
        Analyzer.Analyze(snap);
        return snap;
    }

    /// <summary>A private endpoint in a new hub subnet, and a UDR on snet-api that sends the hub range through the firewall.</summary>
    private static void HubPrivateEndpoint(Inventory inv, string policies) => HubPrivateEndpoint(inv, policies, "10.0.4.0/24");

    private static void HubPrivateEndpoint(Inventory inv, string policies, string? udrPrefix)
    {
        var hub = inv.VirtualNetworks.Single(v => v.Name == "vnet-hub-uks");
        var pe = new Subnet { Id = $"{hub.Id}/subnets/snet-pe", Name = "snet-pe", AddressPrefixes = ["10.0.4.0/24"], PrivateEndpointNetworkPolicies = policies, PrivateEndpointCount = 1 };
        hub.Subnets.Add(pe);
        var rg = $"/subscriptions/{hub.SubscriptionId}/resourceGroups/{hub.ResourceGroup}/providers/Microsoft.Network";
        inv.NetworkInterfaces.Add(new NetworkInterface
        {
            Id = $"{rg}/networkInterfaces/pe-kv.nic", Name = "pe-kv.nic", SubnetId = pe.Id, PrivateIpAddress = "10.0.4.5", PrivateIpAddresses = ["10.0.4.5"],
            PrivateEndpointId = $"{rg}/privateEndpoints/pe-kv",
        });
        if (udrPrefix is null) return;
        var api = SubnetNamed(inv, "snet-api");
        inv.RouteTables.Single(r => r.Id.Equals(api.RouteTableId, StringComparison.OrdinalIgnoreCase)).Routes
            .Add(new RouteEntry { Name = "hub-via-fw", AddressPrefix = udrPrefix, NextHopType = "VirtualAppliance", NextHopIpAddress = "10.0.1.4" });
    }

    [Fact]
    public void Service_endpoint_on_an_inspected_subnet_bypasses_the_firewall()
    {
        var snap = With(inv => SubnetNamed(inv, "snet-api").ServiceEndpoints.Add("Microsoft.Storage"));
        var se = Assert.Single(Path(snap, "snet-api").PaasPaths);
        Assert.Equal(PaasKind.ServiceEndpoint, se.Kind);
        Assert.True(se.BypassesInspection);
        Assert.Contains(snap.Findings, f => f.Code == "SERVICE-ENDPOINT-BYPASS" && f.Title.Contains("Microsoft.Storage"));

        var d = DiagramLayout.Build(snap);
        Assert.Contains(d.Connectors, c => c.ToId == PathClassifier.InternetNode && c.Dashed && c.Label == "service endpoint · Storage");
    }

    [Fact]
    public void Service_endpoint_on_a_native_subnet_is_listed_without_a_finding()
    {
        var snap = With(inv => SubnetNamed(inv, "snet-dev").ServiceEndpoints.Add("Microsoft.Sql"));
        Assert.False(Assert.Single(Path(snap, "snet-dev").PaasPaths).BypassesInspection);
        Assert.DoesNotContain(snap.Findings, f => f.Code == "SERVICE-ENDPOINT-BYPASS");
    }

    [Fact]
    public void Private_endpoint_route_beats_a_broader_udr_and_skips_the_firewall()
    {
        var snap = With(inv => HubPrivateEndpoint(inv, "Disabled"));
        var api = Path(snap, "snet-api");
        Assert.Contains(api.RouteTable, r => r.AddressPrefix == "10.0.4.5/32" && r.NextHopType == "InterfaceEndpoint" && r.State == "Active");
        var pe = Assert.Single(api.PaasPaths, x => x.Kind == PaasKind.PrivateEndpoint);
        Assert.True(pe.BypassesInspection);
        Assert.Contains("hub-via-fw", pe.Summary);
        Assert.Contains(snap.Findings, f => f.Code == "PRIVATE-ENDPOINT-BYPASS" && f.ResourceId == api.SubnetId);

        var d = DiagramLayout.Build(snap);
        Assert.Contains(d.Connectors, c => c.Layer == DiagramLayer.EastWest && c.Dashed && c.Label == "private endpoint /32" && c.SubnetIds.Contains(api.SubnetId));
    }

    [Fact]
    public void Network_policies_on_the_endpoint_subnet_let_the_udr_win()
    {
        var snap = With(inv => HubPrivateEndpoint(inv, "RouteTableEnabled"));
        var api = Path(snap, "snet-api");
        var route = Assert.Single(api.RouteTable, r => r.AddressPrefix == "10.0.4.5/32");
        Assert.Equal("Invalid", route.State);
        Assert.Contains("hub-via-fw", route.Note);
        Assert.DoesNotContain(api.PaasPaths, x => x.Kind == PaasKind.PrivateEndpoint);
        Assert.DoesNotContain(snap.Findings, f => f.Code == "PRIVATE-ENDPOINT-BYPASS");
    }

    [Fact]
    public void A_default_route_to_the_firewall_does_not_override_the_endpoint_route_even_with_policies_on()
    {
        // snet-api's route table already sends 0.0.0.0/0 to the firewall; no hub-range UDR is added.
        var snap = With(inv => HubPrivateEndpoint(inv, "RouteTableEnabled", null));
        var api = Path(snap, "snet-api");
        Assert.Contains(api.RouteTable, r => r.Source == "User" && r.AddressPrefix == "0.0.0.0/0" && r.NextHopType == "VirtualAppliance" && r.State == "Active");
        var route = Assert.Single(api.RouteTable, r => r.AddressPrefix == "10.0.4.5/32");
        Assert.Equal("Active", route.State);
        Assert.DoesNotContain("overridden", route.Note);
        Assert.Equal("InterfaceEndpoint", RouteResolver.Match(api.RouteTable, "10.0.4.5")!.NextHopType);
        // The endpoint is still listed as a PaaS path from the subnet (without it, the hub range would go over peering, not the firewall).
        Assert.Contains(api.PaasPaths, x => x.Kind == PaasKind.PrivateEndpoint && x.Address == "10.0.4.5");
    }

    [Theory]
    [InlineData("Disabled", "Active", "Invalid", "InterfaceEndpoint")]          // route policies off: the endpoint's /32 stands
    [InlineData("RouteTableEnabled", "Invalid", "Active", "VirtualAppliance")]  // route policies on: the same-prefix UDR takes over
    public void A_same_prefix_udr_overrides_the_endpoint_only_when_route_policies_are_on(string policies, string peState, string udrState, string hop)
    {
        var snap = With(inv => HubPrivateEndpoint(inv, policies, "10.0.4.5/32"));
        var api = Path(snap, "snet-api");
        var pe = Assert.Single(api.RouteTable, r => r.AddressPrefix == "10.0.4.5/32" && r.NextHopType == "InterfaceEndpoint");
        var udr = Assert.Single(api.RouteTable, r => r.AddressPrefix == "10.0.4.5/32" && r.Source == "User");
        Assert.Equal(peState, pe.State);
        Assert.Equal(udrState, udr.State);
        Assert.Equal(hop, RouteResolver.Match(api.RouteTable, "10.0.4.5")!.NextHopType);
        if (policies == "Disabled")
        {
            Assert.Contains("network policies are off", udr.Note);
            Assert.Contains("hub-via-fw", Assert.Single(api.PaasPaths, x => x.Kind == PaasKind.PrivateEndpoint).Summary);
            Assert.Contains(snap.Findings, f => f.Code == "PRIVATE-ENDPOINT-BYPASS" && f.ResourceId == api.SubnetId);
        }
        else
        {
            Assert.Contains("hub-via-fw", pe.Note);
            Assert.DoesNotContain(snap.Findings, f => f.Code == "PRIVATE-ENDPOINT-BYPASS");
        }
    }

    [Theory]
    [InlineData("10.0.0.0/8", "Active")]      // broader than the hub's 10.0.0.0/16 address space: cannot override
    [InlineData("10.0.0.0/16", "Invalid")]    // equal to the hosting address-space prefix: overrides
    [InlineData("10.0.4.0/24", "Invalid")]    // more specific than it: overrides
    public void Only_a_udr_at_least_as_specific_as_the_hosting_vnet_space_overrides_the_endpoint(string udr, string expected)
    {
        var snap = With(inv => HubPrivateEndpoint(inv, "RouteTableEnabled", udr));
        var route = Assert.Single(Path(snap, "snet-api").RouteTable, r => r.AddressPrefix == "10.0.4.5/32");
        Assert.Equal(expected, route.State);
        if (expected == "Invalid") Assert.Contains("hub-via-fw", route.Note);
    }

    [Fact]
    public void Private_endpoint_routes_reach_peered_vnets_but_not_unpeered_ones()
    {
        var snap = With(inv => HubPrivateEndpoint(inv, "Disabled"));
        Assert.Contains(Path(snap, "snet-batch").RouteTable, r => r.AddressPrefix == "10.0.4.5/32");
        Assert.DoesNotContain(Path(snap, "snet-dev").RouteTable, r => r.AddressPrefix == "10.0.4.5/32");
    }

    [Fact]
    public void Mappers_read_private_endpoint_nic_and_subnet_policies()
    {
        var nic = Mappers.Nic(JsonDocument.Parse("""
        { "id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/pe.nic", "name": "pe.nic",
          "properties": { "privateEndpoint": { "id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/privateEndpoints/pe" },
            "ipConfigurations": [ { "properties": { "privateIPAddress": "10.1.0.5", "subnet": { "id": "/x/subnets/s" } } } ] } }
        """).RootElement);
        Assert.EndsWith("/privateEndpoints/pe", nic.PrivateEndpointId);

        var vnet = Mappers.Vnet(JsonDocument.Parse("""
        { "id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v", "name": "v",
          "properties": { "addressSpace": { "addressPrefixes": [ "10.1.0.0/16" ] },
            "subnets": [ { "id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v/subnets/s", "name": "s",
              "properties": { "addressPrefix": "10.1.0.0/24", "privateEndpointNetworkPolicies": "RouteTableEnabled" } } ] } }
        """).RootElement);
        Assert.True(vnet.Subnets.Single().PrivateEndpointRoutePolicies);
    }
}

/// <summary>A BGP default route from on-premises could override the system internet route.</summary>
public class BgpDefaultTests
{
    [Fact]
    public void Subnets_on_the_system_route_behind_a_bgp_gateway_are_flagged_once_per_vnet()
    {
        var snap = SampleEstate.Create();
        var flagged = snap.Paths.Where(p => p.PossibleBgpDefault).Select(p => p.SubnetName).ToList();
        Assert.Contains("AzureFirewallSubnet", flagged);
        Assert.Contains("snet-batch", flagged);
        Assert.DoesNotContain("GatewaySubnet", flagged);
        Assert.DoesNotContain("snet-api", flagged);   // UDR to the firewall beats a BGP default
        Assert.DoesNotContain("snet-dev", flagged);   // no gateway reachable
        var hub = Assert.Single(snap.Findings, f => f.Code == "BGP-DEFAULT-POSSIBLE" && f.Title.StartsWith("vnet-hub-uks"));
        Assert.Equal(Severity.Medium, hub.Severity);
        Assert.Contains("AzureFirewallSubnet", hub.Detail);
        Assert.True(hub.Inferred);
        Assert.StartsWith("Inferred: a gateway is present and route propagation is on", hub.Detail);
        var html = AzScope.Core.Export.HtmlReport.Render(snap);
        Assert.Contains("class=\"inferred\"", html);
    }

    [Fact]
    public void Learned_routes_for_every_bgp_gateway_or_propagation_off_clear_the_flag()
    {
        var snap = SampleEstate.Create();
        foreach (var g in snap.Inventory.Gateways)
            snap.Inventory.LearnedRoutes.TryAdd(g.Id, [new LearnedRoute { Network = "192.168.0.0/16", NextHop = "10.0.2.4", Origin = "EBgp" }]);
        Analyzer.Analyze(snap);
        Assert.DoesNotContain(snap.Paths, p => p.PossibleBgpDefault);
        Assert.DoesNotContain(snap.Findings, f => f.Code == "BGP-DEFAULT-POSSIBLE");
    }

    [Fact]
    public void A_learned_default_route_forces_the_tunnel()
    {
        var snap = SampleEstate.Create();
        var er = snap.Inventory.Gateways.First(g => g.IsExpressRoute);
        snap.Inventory.LearnedRoutes[er.Id] = [new LearnedRoute { Network = "0.0.0.0/0", NextHop = "10.0.2.4", Origin = "EBgp" }];
        Analyzer.Analyze(snap);
        var batch = snap.Paths.Single(p => p.SubnetName == "snet-batch");
        Assert.Equal(InternetEgress.ForcedTunnelExpressRoute, batch.Internet);
        Assert.False(batch.PossibleBgpDefault);
    }
}
