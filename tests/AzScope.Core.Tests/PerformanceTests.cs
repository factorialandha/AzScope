using System.Diagnostics;
using AzScope.Core.Analysis;
using AzScope.Core.Export;
using AzScope.Core.Layout;
using Xunit;
using Xunit.Abstractions;

namespace AzScope.Core.Tests;

public class PerformanceTests(ITestOutputHelper output)
{
    [Fact]
    public void Fifty_subscriptions_and_500_vnets_analyse_and_draw_quickly()
    {
        var snap = SyntheticEstate.Create();
        Assert.Equal(491, snap.Inventory.VirtualNetworks.Count); // 49 spoke subscriptions x 10, plus the hub
        var sw = Stopwatch.StartNew();
        Analyzer.Analyze(snap);
        var analyse = sw.Elapsed;
        var d = DiagramLayout.Build(snap);
        var layout = sw.Elapsed - analyse;
        var svg = SvgExporter.Render(d);
        var total = sw.Elapsed;
        output.WriteLine($"analyse {analyse.TotalSeconds:F1}s, layout {layout.TotalSeconds:F1}s, total {total.TotalSeconds:F1}s, {snap.Paths.Count} subnets, {d.Connectors.Count} connectors");

        Assert.Equal(491 * 6 - 6 * 1 + 2, snap.Paths.Count);
        Assert.All(snap.Paths.Where(p => p.SubnetName.StartsWith("snet-")), p => Assert.Equal(Model.InternetEgress.AzureFirewall, p.Internet));
        Assert.NotEmpty(svg);
        // The 5-minute budget (P1-7) is mostly network; the offline part should be a small share of it, even on a slow CI worker.
        Assert.True(total < TimeSpan.FromSeconds(45), $"took {total}");
    }
}

