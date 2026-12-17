using AzScope.Core.Analysis;
using AzScope.Core.Export;
using AzScope.Core.Model;
using AzScope.Core.Layout;
using AzScope.Core.Sample;
using Xunit;

namespace AzScope.Core.Tests;

public class DiagramRoutingTests
{
    private static bool IsSolid(DiagramShape s) => s.Kind is not (ShapeKind.Subscription or ShapeKind.Vnet or ShapeKind.ExternalColumn);

    private static HashSet<string> Lineage(Diagram d, DiagramShape s)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (DiagramShape? cur = s; cur is not null; cur = cur.ParentId is { } p ? d.Find(p) : null) set.Add(cur.Id);
        return set;
    }

    [Fact]
    public void Lines_go_round_boxes_not_through_them()
    {
        var d = DiagramLayout.Build(SampleEstate.Create());
        Assert.NotEmpty(d.Connectors);
        foreach (var c in d.Connectors.Where(c => c.Points.Count >= 2))
        {
            var mine = Lineage(d, d.Find(c.FromId)!);
            mine.UnionWith(Lineage(d, d.Find(c.ToId)!));
            for (int i = 0; i + 1 < c.Points.Count; i++)
            {
                var (p, q) = (c.Points[i], c.Points[i + 1]);
                Assert.True(p.X == q.X || p.Y == q.Y, $"{c.Id} has a diagonal run");
                foreach (var s in d.Shapes.Where(s => IsSolid(s) && !mine.Contains(s.Id)))
                {
                    double x0 = Math.Min(p.X, q.X), x1 = Math.Max(p.X, q.X), y0 = Math.Min(p.Y, q.Y), y1 = Math.Max(p.Y, q.Y);
                    bool crosses = x1 > s.X + 1 && x0 < s.X + s.W - 1 && y1 > s.Y + 1 && y0 < s.Y + s.H - 1;
                    Assert.False(crosses, $"{c.Id} ({c.FromId} → {c.ToId}) runs through {s.Label}");
                }
            }
        }
    }

    [Fact]
    public void Routes_are_the_same_every_time()
    {
        var a = DiagramLayout.Build(SampleEstate.Create());
        var b = DiagramLayout.Build(SampleEstate.Create());
        Assert.Equal(a.Connectors.Select(c => DiagramLayout.PathData(c.Points)), b.Connectors.Select(c => DiagramLayout.PathData(c.Points)));
    }

    [Fact]
    public void Vms_sit_in_their_subnet_with_the_nic_folded_in()
    {
        var d = DiagramLayout.Build(SampleEstate.Create());
        var vm = Assert.Single(d.Shapes, s => s.Label == "vm-web-01");
        Assert.Equal(ShapeKind.Workload, vm.Kind);
        Assert.Equal("vm", vm.Icon);
        Assert.Equal("snet-web", d.Find(vm.ParentId!)!.Label);
        Assert.Contains("10.10.1.4", vm.Lines);
        // VM → subnet, not VM → network interface → subnet.
        Assert.DoesNotContain(d.Shapes, s => s.Label.EndsWith("-nic"));
        Assert.DoesNotContain(vm.Lines, l => l.Contains("-nic"));
        Assert.Equal("vm-web-01-nic", vm.Data["NetworkInterfaces"]);
        Assert.Contains("vm-web-01", SvgExporter.Render(d));
    }

    [Fact]
    public void Nothing_is_dimmed_until_something_is_clicked()
    {
        var d = DiagramLayout.Build(SampleEstate.Create());
        var er = Assert.Single(d.Connectors, c => c.Layer == DiagramLayer.OnPremises && c.Label.StartsWith("ExpressRoute"));
        var (_, width, opacity) = DiagramFocus.Emphasis(er, null);
        Assert.True(width >= 2.25 && opacity >= 0.9);
        Assert.Contains(er.Label, SvgExporter.Render(d));
    }

    [Fact]
    public void Clicking_an_item_highlights_it_and_its_connections()
    {
        var d = DiagramLayout.Build(SampleEstate.Create());
        var onprem = d.Find(PathClassifier.OnPremNode)!;
        var f = DiagramFocus.ForShape(d, onprem.Id)!;
        var touching = d.Connectors.Where(c => c.FromId == onprem.Id || c.ToId == onprem.Id).ToList();
        Assert.NotEmpty(touching);
        Assert.All(touching, c => Assert.Contains(c.Id, f.Connectors));
        Assert.All(touching, c => Assert.Contains(c.FromId == onprem.Id ? c.ToId : c.FromId, f.Shapes));
        Assert.DoesNotContain(d.Connectors, c => f.Connectors.Contains(c.Id) && !touching.Contains(c));
        var other = d.Connectors.First(c => !f.Connectors.Contains(c.Id));
        Assert.True(DiagramFocus.Emphasis(other, f).Opacity < 0.3);

        // A VM brings its subnet's paths with it.
        var vm = d.Shapes.Single(s => s.Label == "vm-web-01");
        var vf = DiagramFocus.ForShape(d, vm.Id)!;
        Assert.Contains(d.Connectors, c => vf.Connectors.Contains(c.Id) && c.SubnetIds.Any(id => id.EndsWith("/subnets/snet-web")));
        Assert.Contains(vm.ParentId!, vf.Lit(d));
    }

    [Fact]
    public void Clicking_a_line_highlights_it_and_both_ends()
    {
        var d = DiagramLayout.Build(SampleEstate.Create());
        var c = d.Connectors.First(x => x.Points.Count >= 2);
        var f = DiagramFocus.ForConnector(d, c.Id)!;
        Assert.Equal([c.Id], f.Connectors);
        Assert.Equal(new HashSet<string>([c.FromId, c.ToId], StringComparer.OrdinalIgnoreCase), f.Shapes);
        Assert.True(DiagramFocus.Emphasis(c, f).Width > 4);
    }

    [Fact]
    public void A_dragged_shape_moves_with_its_contents_and_its_lines_follow()
    {
        var snap = SampleEstate.Create();
        var before = DiagramLayout.Build(snap);
        var onprem = before.Find(PathClassifier.OnPremNode)!;
        snap.DiagramOffsets = new() { [onprem.Id] = new ShapeOffset { Dx = 0, Dy = 300 } };
        var after = DiagramLayout.Build(snap);
        var moved = after.Find(PathClassifier.OnPremNode)!;
        Assert.Equal(onprem.Y + 300, moved.Y);
        foreach (var c in after.Connectors.Where(c => c.ToId == moved.Id && c.Points.Count >= 2))
        {
            var end = c.Points[^1];
            Assert.InRange(end.Y, moved.Y, moved.Y + moved.H);
        }
        // Survives a save and reload, so exports carry it.
        var again = DiagramLayout.Build(Snapshot.FromJson(snap.ToJson()));
        Assert.Equal(moved.Y, again.Find(PathClassifier.OnPremNode)!.Y);

        // A subnet dragged out of its VNet grows the VNet round it.
        var sn = after.Shapes.First(s => s.Kind == ShapeKind.Subnet && s.Label == "snet-dev");
        snap.DiagramOffsets[sn.Id] = new ShapeOffset { Dx = 400, Dy = 0 };
        var grown = DiagramLayout.Build(snap);
        var sn2 = grown.Find(sn.Id)!; var vnet = grown.Find(sn2.ParentId!)!;
        Assert.True(vnet.X + vnet.W >= sn2.X + sn2.W);
    }
}
