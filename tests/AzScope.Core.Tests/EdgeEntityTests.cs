using AzScope.Core.Analysis;
using AzScope.Core.Layout;
using AzScope.Core.Sample;
using Xunit;

namespace AzScope.Core.Tests;

public class EdgeEntityTests
{
    [Fact]
    public void Firewall_stands_on_its_own_and_points_back_to_its_subnet()
    {
        var d = DiagramLayout.Build(SampleEstate.Create());
        var fw = Assert.Single(d.Shapes, s => s.Kind == ShapeKind.Firewall);
        Assert.Null(fw.ParentId);
        var host = d.Find(fw.Data["HostSubnet"])!;
        Assert.Equal("AzureFirewallSubnet", host.Label);
        Assert.Contains($"hosts {fw.Label}", host.Lines);
        Assert.Contains(fw.Lines, l => l.Contains("AzureFirewallSubnet"));
        // Between the internet column and the subscriptions.
        var internet = d.Find(PathClassifier.InternetNode)!;
        var firstSub = d.Shapes.Where(s => s.Kind == ShapeKind.Subscription).Min(s => s.X);
        Assert.True(fw.X > internet.X + internet.W && fw.X + fw.W < firstSub);
        // Spoke traffic visibly passes through it on the way out.
        Assert.Contains(d.Connectors, c => c.ToId == fw.Id && c.Layer == DiagramLayer.Internet);
        Assert.Contains(d.Connectors, c => c.FromId == fw.Id && c.ToId == internet.Id);
        // Clicking either lights the other.
        Assert.Contains(host.Id, DiagramFocus.ForShape(d, fw.Id)!.Shapes);
        Assert.Contains(fw.Id, DiagramFocus.ForShape(d, host.Id)!.Shapes);
    }

    [Fact]
    public void Hybrid_flows_run_gateway_then_tunnel_then_on_premises()
    {
        var d = DiagramLayout.Build(SampleEstate.Create());
        var group = Assert.Single(d.Shapes, s => s.Kind == ShapeKind.EdgeGroup);
        var gws = d.Shapes.Where(s => s.Kind == ShapeKind.Gateway).ToList();
        Assert.NotEmpty(gws);
        Assert.All(gws, g => Assert.Equal(group.Id, g.ParentId));
        var tunnels = d.Shapes.Where(s => s.Kind == ShapeKind.Tunnel).ToList();
        Assert.NotEmpty(tunnels);
        // No gateway with tunnels goes straight to on-premises; each tunnel does.
        Assert.DoesNotContain(d.Connectors, c => c.ToId == PathClassifier.OnPremNode && tunnels.Any(t => t.Data["Gateway"] == c.FromId));
        var er = Assert.Single(d.Connectors, c => c.ToId == PathClassifier.OnPremNode && c.Label.StartsWith("ExpressRoute"));
        var erTunnel = d.Find(er.FromId)!;
        Assert.Equal(ShapeKind.Tunnel, erTunnel.Kind);
        Assert.Contains(d.Connectors, c => c.FromId == erTunnel.Data["Gateway"] && c.ToId == erTunnel.Id);
        // Clicking the gateway brings its tunnel lines with it.
        var f = DiagramFocus.ForShape(d, erTunnel.Data["Gateway"])!;
        Assert.Contains(er.Id, f.Connectors);
    }
}
