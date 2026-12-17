using AzScope.Core.Analysis;
using AzScope.Core.Layout;
using AzScope.Core.Model;
using Xunit;

namespace AzScope.Core.Tests;

/// <summary>Hub and spoke when the hub and its spokes are VNets in one subscription (a common estate layout).</summary>
public class VnetHubAndSpokeTests
{
    const string Hub = "00000000-0000-4000-8000-000000000000", Other = "00000001-0000-4000-8000-000000000000";

    /// <summary>A hub VNet with a firewall and <paramref name="spokes"/> peered spoke VNets, all in the hub's subscription.</summary>
    internal static Snapshot OneSubscription(int spokes)
    {
        var json = SyntheticEstate.Create(subscriptions: 2, vnetsPerSubscription: spokes, subnetsPerVnet: 2, nicsPerSubnet: 1).ToJson().Replace(Other, Hub);
        var snap = Snapshot.FromJson(json);
        snap.Inventory.Subscriptions.RemoveAll(s => s.Name != "sub-hub");
        snap.Meta.Scope.SubscriptionIds = [Hub];
        Analyzer.Analyze(snap);
        return snap;
    }

    [Fact]
    public void Spoke_vnets_in_the_hub_subscription_stand_beside_the_hub()
    {
        var d = DiagramLayout.Build(OneSubscription(6));
        Assert.Equal(DiagramArrangement.HubAndSpoke, d.Arrangement);   // Auto: 6 spoke VNets
        var sub = Assert.Single(d.Shapes, s => s.Kind == ShapeKind.Subscription);
        var hubVnet = Assert.Single(d.Shapes, s => s.Kind == ShapeKind.Vnet && s.ParentId == sub.Id);
        Assert.StartsWith("vnet-hub", hubVnet.Label);
        var spokes = d.Shapes.Where(DiagramLayout.IsSpoke).ToList();
        Assert.Equal(6, spokes.Count);
        Assert.All(spokes, s => { Assert.Equal(ShapeKind.Vnet, s.Kind); Assert.Null(s.ParentId); Assert.Contains("in sub-hub", s.Label); });
        Assert.Contains(spokes, s => s.X + s.W < sub.X);
        Assert.Contains(spokes, s => s.X > sub.X + sub.W);
        Assert.Contains("6 spoke VNets in the hub's subscription", d.ArrangementReason);
        Assert.Empty(RoutingClearanceTests.Crossings(d));
        Assert.Equal(0, d.RoutingFallbacks);
    }

    [Fact]
    public void An_unpeered_vnet_stays_in_the_hub_subscription_block()
    {
        var snap = OneSubscription(6);
        var lonely = snap.Inventory.VirtualNetworks.First(v => !v.Name.StartsWith("vnet-hub"));
        lonely.Peerings.Clear();
        foreach (var v in snap.Inventory.VirtualNetworks)
            v.Peerings.RemoveAll(p => p.RemoteVnetId.Equals(lonely.Id, StringComparison.OrdinalIgnoreCase));
        var d = DiagramLayout.Build(snap, new LayoutOptions { Arrangement = DiagramArrangement.HubAndSpoke });
        var sub = Assert.Single(d.Shapes, s => s.Kind == ShapeKind.Subscription);
        Assert.Contains(d.Shapes, s => s.Kind == ShapeKind.Vnet && s.ParentId == sub.Id && s.Label.StartsWith(lonely.Name));
        Assert.Equal(5, d.Shapes.Count(DiagramLayout.IsSpoke));
        Assert.DoesNotContain(d.Shapes.Where(DiagramLayout.IsSpoke), s => s.Label.StartsWith(lonely.Name));
    }

    [Fact]
    public void A_spoke_vnet_folds_to_a_card_and_its_lines_end_on_it()
    {
        var snap = OneSubscription(8);
        var d = DiagramLayout.Build(snap, new LayoutOptions { FoldSpokesAbove = 6 });
        var cards = d.Shapes.Where(DiagramLayout.IsFolded).ToList();
        Assert.Equal(8, cards.Count);
        Assert.All(cards, c => Assert.Equal(ShapeKind.Vnet, c.Kind));
        Assert.DoesNotContain(d.Shapes, s => s.Kind == ShapeKind.External);
        Assert.DoesNotContain(d.Shapes, s => s.Kind == ShapeKind.Subnet && s.Id.Contains("vnet-001-00"));
        var card = cards[0];
        Assert.Contains(card.Lines, l => l.StartsWith("2 subnets · in sub-hub"));
        Assert.Contains(d.Connectors, c => c.FromId == card.Id);   // its internet and on-premises paths
        Assert.DoesNotContain(d.Connectors, c => c.FromId == c.ToId);

        var open = DiagramLayout.Build(snap, new LayoutOptions { FoldSpokesAbove = 6, FoldOverrides = new() { [card.Id] = false } });
        Assert.False(DiagramLayout.IsFolded(open.Find(card.Id)!));
        Assert.Contains(open.Shapes, s => s.Kind == ShapeKind.Subnet && s.ParentId == card.Id);
        Assert.Equal(7, open.Shapes.Count(DiagramLayout.IsFolded));
    }

    [Fact]
    public void Columns_keep_every_vnet_in_its_subscription()
    {
        var d = DiagramLayout.Build(OneSubscription(6), new LayoutOptions { Arrangement = DiagramArrangement.Columns });
        var sub = Assert.Single(d.Shapes, s => s.Kind == ShapeKind.Subscription);
        Assert.All(d.Shapes.Where(s => s.Kind == ShapeKind.Vnet), v => Assert.Equal(sub.Id, v.ParentId));
    }

    [Fact]
    public void A_route_server_makes_a_hub()
    {
        var snap = OneSubscription(5);
        snap.Inventory.Firewalls.Clear(); snap.Inventory.Gateways.Clear();
        snap.Inventory.VirtualNetworks.First(v => v.Name == "vnet-hub").Subnets[0].Name = "RouteServerSubnet";
        Analyzer.Analyze(snap);
        var d = DiagramLayout.Build(snap);
        Assert.Equal(DiagramArrangement.HubAndSpoke, d.Arrangement);
        Assert.Equal(5, d.Shapes.Count(DiagramLayout.IsSpoke));
    }
}
