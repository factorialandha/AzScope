using System.Text.Json;
using AzScope.Core.Analysis;
using AzScope.Core.Discovery;
using AzScope.Core.Model;
using AzScope.Core.Sample;

namespace AzScope.Core.Tests;

/// <summary>Gateway transit on both sides, forwarded traffic, peering sync and subnet peering.</summary>
public class PeeringFlagTests
{
    private static Snapshot With(Action<Inventory> change)
    {
        var snap = SampleEstate.Create();
        change(snap.Inventory);
        Analyzer.Analyze(snap);
        return snap;
    }

    private static VnetPeering Peer(Inventory inv, string name) =>
        inv.VirtualNetworks.SelectMany(v => v.Peerings).Single(p => p.Name == name);

    private static SubnetPaths Path(Snapshot s, string subnet) => s.Paths.Single(p => p.SubnetName == subnet);

    [Fact]
    public void Sample_has_no_peering_flag_findings()
    {
        var snap = SampleEstate.Create();
        Assert.DoesNotContain(snap.Findings, f => f.Code is "GATEWAY-TRANSIT-OFF" or "HUB-GATEWAY-UNUSED" or "PEERING-OUT-OF-SYNC" or "FORWARDED-TRAFFIC-BLOCKED");
    }

    [Fact]
    public void Use_remote_gateways_without_transit_on_the_hub_learns_no_gateway_routes()
    {
        var snap = With(inv => Peer(inv, "peer-hub-to-app").AllowGatewayTransit = false);
        Assert.Contains(snap.Findings, f => f.Code == "GATEWAY-TRANSIT-OFF" && f.ResourceId.EndsWith("peer-app-to-hub"));
        Assert.DoesNotContain(Path(snap, "snet-api").RouteTable, r => r.Source == "VirtualNetworkGateway");
        Assert.Contains(Path(snap, "snet-batch").RouteTable, r => r.Source == "VirtualNetworkGateway");
    }

    [Fact]
    public void Spoke_that_ignores_offered_transit_gets_a_finding()
    {
        var snap = With(inv => Peer(inv, "peer-app-to-hub").UseRemoteGateways = false);
        Assert.Contains(snap.Findings, f => f.Code == "HUB-GATEWAY-UNUSED" && f.ResourceId.EndsWith("peer-app-to-hub"));
        Assert.DoesNotContain(Path(snap, "snet-api").RouteTable, r => r.Source == "VirtualNetworkGateway");
    }

    [Fact]
    public void Out_of_sync_peering_is_a_finding()
    {
        var snap = With(inv => Peer(inv, "peer-data-to-hub").PeeringSyncLevel = "RemoteNotInSync");
        Assert.Contains(snap.Findings, f => f.Code == "PEERING-OUT-OF-SYNC" && f.Title.Contains("RemoteNotInSync"));
    }

    [Fact]
    public void Spoke_to_spoke_via_the_firewall_is_dropped_when_the_far_spoke_refuses_forwarded_traffic()
    {
        var snap = With(inv => Peer(inv, "peer-data-to-hub").AllowForwardedTraffic = false);
        var ew = Path(snap, "snet-api").EastWest.Single(e => e.RemoteVnetName == "vnet-data-prod");
        Assert.Equal(EastWestRoute.ViaAzureFirewall, ew.Route);
        Assert.True(ew.ForwardingBlocked);
        Assert.Contains("doesn't allow forwarded traffic", ew.Summary);
        Assert.Single(snap.Findings, f => f.Code == "FORWARDED-TRAFFIC-BLOCKED" && f.Title.StartsWith("vnet-app-prod to vnet-data-prod"));
    }

    [Fact]
    public void Subnet_peering_routes_only_the_listed_subnets_to_the_peered_remote_ranges()
    {
        var snap = With(inv =>
        {
            var p = Peer(inv, "peer-data-to-hub");
            p.PeerCompleteVnets = false;
            p.LocalSubnetNames = ["snet-sql"];
            p.RemoteAddressPrefixes = ["10.0.1.0/26"];
        });
        Assert.DoesNotContain(Path(snap, "snet-batch").RouteTable, r => r.NextHopType == "VNetPeering");
        var sql = Path(snap, "snet-sql");
        Assert.False(sql.Verified);
        Assert.Equal(["10.0.1.0/26"], sql.RouteTable.Where(r => r.NextHopType == "VNetPeering").Select(r => r.AddressPrefix));
    }

    [Fact]
    public void Route_table_with_disable_peering_route_drops_peering_routes()
    {
        var snap = With(inv =>
        {
            var sql = inv.VirtualNetworks.SelectMany(v => v.Subnets).Single(s => s.Name == "snet-sql");
            inv.RouteTables.Single(r => r.Id.Equals(sql.RouteTableId, StringComparison.OrdinalIgnoreCase)).DisablePeeringRoute = true;
        });
        Assert.DoesNotContain(Path(snap, "snet-sql").RouteTable, r => r.NextHopType == "VNetPeering");
        Assert.Contains(Path(snap, "snet-batch").RouteTable, r => r.NextHopType == "VNetPeering");
    }

    [Fact]
    public void Mapper_reads_sync_level_and_subnet_peering()
    {
        var json = """
        {
          "id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/a/virtualNetworkPeerings/p", "name": "p",
          "properties": {
            "remoteVirtualNetwork": { "id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/b" },
            "peeringState": "Connected", "peeringSyncLevel": "LocalNotInSync",
            "peerCompleteVnets": false, "localSubnetNames": [ "snet-1", "snet-2" ],
            "remoteAddressSpace": { "addressPrefixes": [ "10.9.1.0/24" ] }
          }
        }
        """;
        var p = Mappers.Peering(JsonDocument.Parse(json).RootElement);
        Assert.Equal("LocalNotInSync", p.PeeringSyncLevel);
        Assert.False(p.PeerCompleteVnets);
        Assert.Equal(["snet-1", "snet-2"], p.LocalSubnetNames);
    }
}
