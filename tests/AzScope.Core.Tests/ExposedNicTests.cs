using AzScope.Core.Analysis;
using AzScope.Core.Export;
using AzScope.Core.Layout;
using AzScope.Core.Sample;
using Xunit;

namespace AzScope.Core.Tests;

public class ExposedNicTests
{
    [Fact]
    public void Vm_with_public_ip_is_drawn_in_its_subnet_and_linked_to_the_internet()
    {
        var d = DiagramLayout.Build(SampleEstate.Create());
        var jump = Assert.Single(d.Shapes, s => s.Kind == ShapeKind.ExposedNic);
        Assert.Equal("vm-jump-01", jump.Label);
        Assert.Contains("pip-vm-jump-01 20.68.14.7", jump.Lines);
        Assert.Equal("snet-web", d.Find(jump.ParentId!)!.Label);

        var c = Assert.Single(d.Connectors, c => c.FromId == jump.Id);
        Assert.Equal(PathClassifier.InternetNode, c.ToId);
        Assert.Equal(DiagramLayer.Internet, c.Layer);
        Assert.Equal("public IP", c.Label);
        Assert.Contains(c.SubnetIds, id => id.EndsWith("/subnets/snet-web"));

        // The subnet grows to hold it, inside its VNet.
        var subnet = d.Find(jump.ParentId!)!;
        Assert.True(jump.Y + jump.H <= subnet.Y + subnet.H);
    }

    [Fact]
    public void Many_exposed_nics_are_summed_up()
    {
        var snap = SampleEstate.Create(analyze: false);
        var inv = snap.Inventory;
        var web = $"{SampleEstate.AppVnet}/subnets/snet-web";
        for (int i = 0; i < 5; i++)
        {
            var pip = $"/subscriptions/x/resourceGroups/r/providers/Microsoft.Network/publicIPAddresses/pip-{i}";
            inv.PublicIps.Add(new() { Id = pip, Name = $"pip-{i}", IpAddress = $"20.0.0.{i}" });
            inv.NetworkInterfaces.Add(new() { Id = $"/subscriptions/x/resourceGroups/r/providers/Microsoft.Network/networkInterfaces/nic-{i}", Name = $"nic-{i}", SubnetId = web, PublicIpIds = [pip] });
        }
        Analyzer.Analyze(snap);
        var d = DiagramLayout.Build(snap);
        var exposed = d.Shapes.Where(s => s.Kind == ShapeKind.ExposedNic).ToList();
        Assert.Equal(DiagramLayout.MaxExposedNics + 1, exposed.Count);
        Assert.Equal("3 more with public IPs", exposed[^1].Label);
    }

    [Fact]
    public void Exports_include_the_exposed_nic()
    {
        var snap = SampleEstate.Create();
        var d = DiagramLayout.Build(snap);
        Assert.Contains("vm-jump-01", SvgExporter.Render(d));
        Assert.Contains("vm-jump-01", DrawioExporter.Render(snap));
    }
}
