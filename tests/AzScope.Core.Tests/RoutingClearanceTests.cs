using AzScope.Core.Analysis;
using AzScope.Core.Layout;
using Xunit;
using Xunit.Abstractions;

namespace AzScope.Core.Tests;

public class RoutingClearanceTests(ITestOutputHelper output)
{
    /// <summary>Lines that cut through a box that is neither end of the line nor holds either end.</summary>
    internal static List<string> Crossings(Diagram d)
    {
        var byId = d.Shapes.ToDictionary(s => s.Id, StringComparer.OrdinalIgnoreCase);
        HashSet<string> Family(string id)
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (var cur = byId.GetValueOrDefault(id); cur is not null; cur = cur.ParentId is { } p ? byId.GetValueOrDefault(p) : null) set.Add(cur.Id);
            foreach (var s in d.Shapes) for (var cur = s; cur is not null; cur = cur.ParentId is { } p ? byId.GetValueOrDefault(p) : null)
                if (cur.Id.Equals(id, StringComparison.OrdinalIgnoreCase)) { set.Add(s.Id); break; }
            return set;
        }
        var solid = d.Shapes.Where(s => s.Kind is not (ShapeKind.Subscription or ShapeKind.Vnet or ShapeKind.ExternalColumn) || DiagramLayout.IsFolded(s)).ToList();
        var bad = new List<string>();
        foreach (var c in d.Connectors.Where(c => c.Points.Count >= 2))
        {
            var skip = Family(c.FromId); skip.UnionWith(Family(c.ToId));
            for (int i = 0; i + 1 < c.Points.Count; i++)
            {
                var (p, q) = (c.Points[i], c.Points[i + 1]);
                double x0 = Math.Min(p.X, q.X), x1 = Math.Max(p.X, q.X), y0 = Math.Min(p.Y, q.Y), y1 = Math.Max(p.Y, q.Y);
                foreach (var s in solid)
                    if (!skip.Contains(s.Id) && x1 > s.X + 1 && x0 < s.X + s.W - 1 && y1 > s.Y + 1 && y0 < s.Y + s.H - 1)
                        bad.Add($"{c.FromId} -> {c.ToId} crosses {s.Label}");
            }
        }
        return bad.Distinct().ToList();
    }

    [Theory]
    [InlineData(8, false)]
    [InlineData(8, true)]
    [InlineData(20, false)]
    
    
    public void Lines_go_round_boxes_on_a_busy_hub(int spokes, bool folded)
    {
        var snap = SyntheticEstate.Create(subscriptions: spokes + 1, vnetsPerSubscription: 3, subnetsPerVnet: 4, nicsPerSubnet: 1);
        Analyzer.Analyze(snap);
        var d = DiagramLayout.Build(snap, new LayoutOptions { FoldSpokesAbove = folded ? 6 : null });
        var bad = Crossings(d);
        output.WriteLine($"{d.Connectors.Count} lines, {d.RoutingFallbacks} fallbacks, {bad.Count} crossings");
        foreach (var b in bad.Take(10)) output.WriteLine(b);
        Assert.Equal(0, d.RoutingFallbacks);
        Assert.Empty(bad);
    }
}
