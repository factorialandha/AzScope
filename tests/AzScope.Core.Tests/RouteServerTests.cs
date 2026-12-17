using System.Text.Json;
using AzScope.Core.Analysis;
using AzScope.Core.Discovery;
using AzScope.Core.Model;
using AzScope.Core.Sample;
using Xunit;

namespace AzScope.Core.Tests;

/// <summary>G12: Route Server peers, and the routes NVAs inject through it.</summary>
public class RouteServerTests
{
    private const string Peer = "/subscriptions/44444444-4444-4444-8444-444444444444/resourceGroups/rg-dev/providers/Microsoft.Network/virtualHubs/rs-dev/bgpConnections/nva1";

    /// <summary>The sample's dev VNet (native egress, no route table) with a Route Server and one NVA peer.</summary>
    private static Snapshot Sample(bool learned)
    {
        var snap = SampleEstate.Create(analyze: false);
        snap.Inventory.VirtualHubs.Add(new VirtualHub
        {
            Id = "/subscriptions/44444444-4444-4444-8444-444444444444/resourceGroups/rg-dev/providers/Microsoft.Network/virtualHubs/rs-dev",
            Name = "rs-dev", IsRouteServer = true, RouterIps = ["10.30.2.4", "10.30.2.5"], RouterAsn = 65515,
            BgpPeers = [new BgpPeer { Id = Peer, Name = "nva1", PeerIp = "10.30.3.4", PeerAsn = 65001 }],
        });
        if (learned)
            snap.Inventory.LearnedRoutes[Peer] = [new LearnedRoute { Network = "0.0.0.0/0", NextHop = "10.30.3.4", Origin = "EBgp", AsPath = "65001", SourcePeer = "10.30.3.4" }];
        Analyzer.Analyze(snap);
        return snap;
    }

    [Fact]
    public void Without_learned_routes_the_route_server_is_called_out_once()
    {
        var snap = Sample(learned: false);
        var f = Assert.Single(snap.Findings, f => f.Code == "ROUTESERVER-ROUTES-UNKNOWN");
        Assert.True(f.Inferred);
        Assert.Contains("nva1 10.30.3.4 AS 65001", f.Detail);
        Assert.Contains("in vnet-dev-test", f.Detail);
        Assert.Equal(InternetEgress.NativeInternet, snap.Paths.Single(p => p.SubnetName == "snet-dev").Internet);
        Assert.True(DiagramTopologyIsNotVwan(snap));   // a Route Server is not a Virtual WAN
    }

    private static bool DiagramTopologyIsNotVwan(Snapshot snap) => !Layout.DiagramLayout.Topology(snap.Inventory).StartsWith("Virtual WAN");

    [Fact]
    public void The_peer_with_the_shortest_as_path_wins_a_shared_prefix()
    {
        var snap = SampleEstate.Create(analyze: false);
        var rs = new VirtualHub
        {
            Id = "/subscriptions/44444444-4444-4444-8444-444444444444/resourceGroups/rg-dev/providers/Microsoft.Network/virtualHubs/rs-dev",
            Name = "rs-dev", IsRouteServer = true, RouterIps = ["10.30.2.4", "10.30.2.5"], RouterAsn = 65515,
            BgpPeers = [new BgpPeer { Id = Peer, Name = "nva1", PeerIp = "10.30.3.4", PeerAsn = 65001 },
                        new BgpPeer { Id = Peer + "b", Name = "nva2", PeerIp = "10.30.3.5", PeerAsn = 65001 }],
        };
        snap.Inventory.VirtualHubs.Add(rs);
        // nva1 is the passive one: it prepends its AS path.
        snap.Inventory.LearnedRoutes[Peer] = [new LearnedRoute { Network = "0.0.0.0/0", NextHop = "10.30.3.4", Origin = "EBgp", AsPath = "65001 65001 65001" }];
        snap.Inventory.LearnedRoutes[Peer + "b"] = [new LearnedRoute { Network = "0.0.0.0/0", NextHop = "10.30.3.5", Origin = "EBgp", AsPath = "65001" }];
        var index = new NetworkIndex(snap.Inventory);
        var subnet = index.Subnets.Values.Single(s => s.Name == "snet-dev");
        var route = RouteResolver.Match(new RouteResolver(index).Compute(subnet), "8.8.8.8")!;
        Assert.Equal("10.30.3.5", route.NextHopIp);
    }

    [Fact]
    public void A_default_route_from_an_nva_changes_egress()
    {
        var snap = Sample(learned: true);
        Assert.DoesNotContain(snap.Findings, f => f.Code == "ROUTESERVER-ROUTES-UNKNOWN");
        var index = new NetworkIndex(snap.Inventory);
        var subnet = index.Subnets.Values.Single(s => s.Name == "snet-dev");
        var route = RouteResolver.Match(new RouteResolver(index).Compute(subnet), "8.8.8.8")!;
        Assert.Equal(("VirtualNetworkGateway", "VirtualAppliance", "10.30.3.4"), (route.Source, route.NextHopType, route.NextHopIp));
        Assert.Contains("Route Server rs-dev", route.Note);
        Assert.NotEqual(InternetEgress.NativeInternet, snap.Paths.Single(p => p.SubnetName == "snet-dev").Internet);
    }

    [Fact]
    public void Route_server_hubs_are_told_apart_from_virtual_wan_hubs()
    {
        static JsonElement P(string json) => JsonDocument.Parse(json).RootElement;
        Assert.True(Mappers.IsRouteServer(P("""{"virtualRouterIps":["10.0.4.4"],"virtualRouterAsn":65515}""")));
        Assert.False(Mappers.IsRouteServer(P("""{"addressPrefix":"10.200.0.0/24","virtualWan":{"id":"/x"},"virtualRouterIps":["10.200.0.68"]}""")));
        Assert.False(Mappers.IsRouteServer(P("""{"addressPrefix":"10.200.0.0/24"}""")));

        // Both router instances report the same route: it counts once.
        var routes = Mappers.RouteServerLearned(P("""{"RouteServiceRole_IN_0":[{"network":"172.16.0.0/16","nextHop":"10.0.5.4","origin":"EBgp","asPath":"65001"}],"RouteServiceRole_IN_1":[{"network":"172.16.0.0/16","nextHop":"10.0.5.4","origin":"EBgp","asPath":"65001"}]}"""));
        Assert.Equal("172.16.0.0/16", Assert.Single(routes).Network);
        Assert.True(ReadOnlyGuardHandler.IsAllowed(HttpMethod.Post, Peer + "/learnedRoutes"));
    }
}
