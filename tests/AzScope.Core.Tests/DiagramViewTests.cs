using AzScope.Core.Analysis;
using AzScope.Core.Export;
using AzScope.Core.Layout;
using AzScope.Core.Sample;
using Xunit;

namespace AzScope.Core.Tests;

/// <summary>The diagram's views: All connections, Ingress, Egress and Security.</summary>
public class DiagramViewTests
{
    private static Diagram Build(DiagramView view) => DiagramLayout.Build(SampleEstate.Create(), new LayoutOptions { View = view });

    [Fact]
    public void All_is_the_default_and_draws_every_layer()
    {
        var all = Build(DiagramView.All);
        Assert.Equal(DiagramLayout.Build(SampleEstate.Create()).Connectors.Count, all.Connectors.Count);
        Assert.Null(all.Emphasized);
        foreach (var layer in Enum.GetValues<DiagramLayer>()) Assert.Contains(all.Connectors, c => c.Layer == layer);
    }

    [Fact]
    public void Ingress_draws_only_traffic_that_starts_outside()
    {
        var d = Build(DiagramView.Ingress);
        Assert.NotEmpty(d.Connectors);
        Assert.Contains(d.Connectors, c => c.Layer == DiagramLayer.Inbound);
        Assert.Contains(d.Connectors, c => c.Label == "public IP");
        Assert.All(d.Connectors, c => Assert.True(c.Layer == DiagramLayer.Inbound
            || c.Layer == DiagramLayer.Internet && (c.FromId == PathClassifier.InternetNode || d.Find(c.FromId)?.Kind == ShapeKind.ExposedNic)));
        Assert.Empty(RoutingClearanceTests.Crossings(d));
    }

    [Fact]
    public void Egress_draws_the_ways_out_and_nothing_inbound()
    {
        var d = Build(DiagramView.Egress);
        Assert.Contains(d.Connectors, c => c.Layer == DiagramLayer.Internet);
        Assert.Contains(d.Connectors, c => c.Layer == DiagramLayer.OnPremises);
        Assert.DoesNotContain(d.Connectors, c => c.Layer is DiagramLayer.Inbound or DiagramLayer.EastWest or DiagramLayer.Peering);
        Assert.DoesNotContain(d.Connectors, c => c.FromId == PathClassifier.InternetNode);
    }

    [Fact]
    public void Security_keeps_exposure_points_and_dims_the_rest()
    {
        var snap = SampleEstate.Create();
        var d = DiagramLayout.Build(snap, new LayoutOptions { View = DiagramView.Security });
        Assert.NotNull(d.Emphasized);
        Assert.Contains(d.Connectors, c => c.Layer == DiagramLayer.Inbound);
        // A subnet whose egress bypasses the firewall stands out, with its way out.
        var bypass = snap.Paths.First(p => p.PolicyCheck == "Bypass");
        var subnet = d.Shapes.Single(s => s.ResourceId == bypass.SubnetId);
        Assert.Contains(subnet.Id, d.Emphasized!);
        Assert.Contains(d.Connectors, c => c.Layer == DiagramLayer.Internet && c.SubnetIds.Contains(bypass.SubnetId));
        Assert.DoesNotContain(d.Connectors, c => c.Layer is DiagramLayer.EastWest or DiagramLayer.Peering or DiagramLayer.OnPremises);
        // Something without exposure is dimmed, in the app and the SVG alike.
        var lit = DiagramFocus.LitFor(d, null)!;
        Assert.Contains(d.Shapes, s => DiagramFocus.ShapeOpacity(s, lit) < 1);
        Assert.Contains("<g opacity=\"0.4\">", SvgExporter.Render(d));
    }
}
