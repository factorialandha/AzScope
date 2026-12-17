using AzScope.Core.Analysis;
using AzScope.Core.Layout;
using Xunit;

namespace AzScope.Core.Tests;

public class HubAndSpokeLayoutTests
{
    private static Model.Snapshot Estate(int spokes)
    {
        var snap = SyntheticEstate.Create(subscriptions: spokes + 1, vnetsPerSubscription: 2, subnetsPerVnet: 2, nicsPerSubnet: 1);
        Analyzer.Analyze(snap);
        return snap;
    }

    private static List<DiagramShape> Subs(Diagram d) => d.Shapes.Where(s => s.Kind == ShapeKind.Subscription).ToList();

    [Fact]
    public void The_hub_sits_between_a_column_of_spokes_on_each_side()
    {
        var d = DiagramLayout.Build(Estate(8));
        var hub = Assert.Single(Subs(d), s => !DiagramLayout.IsSpoke(s));
        var spokes = Subs(d).Where(DiagramLayout.IsSpoke).ToList();
        Assert.Equal(8, spokes.Count);
        var left = spokes.Where(s => s.X + s.W < hub.X).ToList();
        var right = spokes.Where(s => s.X > hub.X + hub.W).ToList();
        Assert.Equal(8, left.Count + right.Count);
        Assert.InRange(left.Count, 3, 5);
        // About half as long as stacking all spokes in one column.
        Assert.True(spokes.Max(s => s.Y + s.H) < spokes.Sum(s => s.H + DiagramLayout.Gap) * 0.7);
        // Internet sits above the hub column, clear of the spokes.
        var internet = d.Find(PathClassifier.InternetNode)!;
        Assert.True(internet.X > left.Max(s => s.X + s.W) && internet.X + internet.W < right.Min(s => s.X));
        Assert.True(internet.Y + internet.H < hub.Y);
        // No two subscriptions overlap.
        foreach (var a in Subs(d)) foreach (var b in Subs(d).Where(b => b != a))
            Assert.False(a.X < b.X + b.W && b.X < a.X + a.W && a.Y < b.Y + b.H && b.Y < a.Y + a.H, $"{a.Label} overlaps {b.Label}");
    }

    [Fact]
    public void A_folded_spoke_is_a_card_and_its_lines_end_on_it()
    {
        var snap = Estate(8);
        var d = DiagramLayout.Build(snap, new LayoutOptions { FoldSpokesAbove = 6 });
        var spokes = Subs(d).Where(DiagramLayout.IsSpoke).ToList();
        Assert.All(spokes, s => Assert.True(DiagramLayout.IsFolded(s)));
        Assert.DoesNotContain(d.Shapes, s => s.Kind is ShapeKind.Vnet or ShapeKind.Subnet && s.Id.Contains("vnet-001"));
        Assert.DoesNotContain(d.Shapes, s => s.Kind == ShapeKind.External);   // nothing inside a folded spoke is "outside scope"
        var card = spokes.First();
        Assert.Contains("2 VNets · 4 subnets", card.Lines);
        Assert.Contains(d.Connectors, c => c.FromId == card.Id || c.ToId == card.Id);
        Assert.DoesNotContain(d.Connectors, c => c.FromId == c.ToId);
        Assert.All(d.Connectors, c => Assert.NotNull(d.Find(c.FromId)));
        Assert.All(d.Connectors, c => Assert.NotNull(d.Find(c.ToId)));

        // One opened by hand draws in full; the rest stay folded.
        var open = DiagramLayout.Build(snap, new LayoutOptions { FoldSpokesAbove = 6, FoldOverrides = new() { [card.Id] = false } });
        Assert.False(DiagramLayout.IsFolded(open.Find(card.Id)!));
        Assert.Equal(7, Subs(open).Count(DiagramLayout.IsFolded));
        Assert.Contains(open.Shapes, s => s.Kind == ShapeKind.Vnet && s.ParentId == card.Id);
    }

    [Fact]
    public void A_public_app_gateway_in_a_folded_spoke_keeps_its_internet_line()
    {
        var snap = SyntheticEstate.Create(subscriptions: 9, vnetsPerSubscription: 2, subnetsPerVnet: 2, nicsPerSubnet: 1);
        var subnet = snap.Inventory.VirtualNetworks.First(v => v.Name == "vnet-001-00").Subnets[0];
        var sub = Model.ResourceIds.SubscriptionOf(subnet.Id);
        var pip = $"/subscriptions/{sub}/resourceGroups/rg-net/providers/Microsoft.Network/publicIPAddresses/pip-agw";
        snap.Inventory.PublicIps.Add(new() { Id = pip, Name = "pip-agw", IpAddress = "20.0.0.1" });
        snap.Inventory.ApplicationGateways.Add(new()
        {
            Id = $"/subscriptions/{sub}/resourceGroups/rg-net/providers/Microsoft.Network/applicationGateways/agw-001",
            Name = "agw-001", Sku = "WAF_v2", SubnetId = subnet.Id, PublicIpIds = [pip], ListenerCount = 2,
        });
        Analyzer.Analyze(snap);
        var d = DiagramLayout.Build(snap, new LayoutOptions { FoldSpokesAbove = 6 });
        var card = Assert.Single(Subs(d), s => s.Label == "sub-spoke-001");
        Assert.True(DiagramLayout.IsFolded(card));
        Assert.Contains(d.Connectors, c => c.FromId == PathClassifier.InternetNode && c.ToId == card.Id && c.Label == "inbound · 2 listeners");
    }

    [Fact]
    public void Exports_draw_every_spoke_open()
    {
        var d = DiagramLayout.Build(Estate(8));
        Assert.DoesNotContain(Subs(d), DiagramLayout.IsFolded);
    }

    [Fact]
    public void A_few_spokes_keep_the_column_layout()
    {
        var d = DiagramLayout.Build(Estate(DiagramLayout.HubAndSpokeMinSpokes - 1));
        var hub = Assert.Single(Subs(d), s => s.Label == "sub-hub");
        Assert.All(Subs(d).Where(s => s != hub), s => Assert.True(s.X > hub.X + hub.W));
        Assert.DoesNotContain(Subs(d), DiagramLayout.IsSpoke);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(0)]
    public void Hub_and_spoke_chosen_by_hand_applies_with_one_spoke_or_none(int spokes)
    {
        var d = DiagramLayout.Build(Estate(spokes), new LayoutOptions { Arrangement = DiagramArrangement.HubAndSpoke });
        Assert.Equal(DiagramArrangement.HubAndSpoke, d.Arrangement);
        Assert.Equal(spokes, Subs(d).Count(DiagramLayout.IsSpoke));
        Assert.StartsWith("Hub and spoke", d.ArrangementReason);
    }

    [Fact]
    public void Hub_and_spoke_by_hand_picks_one_hub_when_every_subscription_has_hub_kit()
    {
        var snap = SyntheticEstate.Create(subscriptions: 3, vnetsPerSubscription: 1, subnetsPerVnet: 2, nicsPerSubnet: 1);
        foreach (var v in snap.Inventory.VirtualNetworks.Where(v => v.Name != "vnet-hub"))
            snap.Inventory.Gateways.Add(new() { Id = v.Id.Replace("/virtualNetworks/" + v.Name, "/virtualNetworkGateways/gw-" + v.Name), Name = "gw-" + v.Name, SubnetId = v.Subnets[0].Id, GatewayType = "Vpn", Sku = "VpnGw1" });
        Analyzer.Analyze(snap);
        var d = DiagramLayout.Build(snap, new LayoutOptions { Arrangement = DiagramArrangement.HubAndSpoke });
        Assert.Equal(DiagramArrangement.HubAndSpoke, d.Arrangement);
        Assert.Equal("sub-hub", Assert.Single(Subs(d), s => !DiagramLayout.IsSpoke(s)).Label);   // most peered
    }

    [Fact]
    public void Auto_says_why_it_kept_columns()
    {
        var d = DiagramLayout.Build(Estate(2));
        Assert.Equal(DiagramArrangement.Columns, d.Arrangement);
        Assert.Contains("2 spoke subscriptions", d.ArrangementReason);
        Assert.Contains($"switches at {DiagramLayout.HubAndSpokeMinSpokes}", d.ArrangementReason);
    }
}
