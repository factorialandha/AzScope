using AzScope.Core.Analysis;
using AzScope.Core.Export;
using AzScope.Core.Layout;
using AzScope.Core.Model;
using AzScope.Core.Sample;
using Xunit;

namespace AzScope.Core.Tests;

/// <summary>VMs with a public IP and no NSG on the NIC or subnet are flagged in the findings and on the diagram.</summary>
public class UnprotectedNicTests
{
    private static readonly string Web = $"{SampleEstate.AppVnet}/subnets/snet-web";

    /// <summary>The sample with snet-web's NSG removed, so vm-jump-01 (public IP, no NIC NSG) has no NSG at all.</summary>
    private static Snapshot JumpWithoutNsg(string sku = "Standard", string? nicNsg = null)
    {
        var snap = SampleEstate.Create(analyze: false);
        var inv = snap.Inventory;
        inv.VirtualNetworks.SelectMany(v => v.Subnets).Single(s => s.Id == Web).NetworkSecurityGroupId = null;
        inv.PublicIps.Single(p => p.Name == "pip-vm-jump-01").Sku = sku;
        inv.NetworkInterfaces.Single(n => n.Name == "vm-jump-01-nic").NetworkSecurityGroupId = nicNsg;
        Analyzer.Analyze(snap);
        return snap;
    }

    [Fact]
    public void Sample_has_no_unprotected_vm()
    {
        var snap = SampleEstate.Create();
        Assert.DoesNotContain(snap.Findings, f => f.Code == "VM-PUBLIC-IP-NO-NSG");
        Assert.DoesNotContain(DiagramLayout.Build(snap).Shapes, s => s.Lines.Contains(DiagramLayout.NoNsgLine));
    }

    [Fact]
    public void Standard_public_ip_with_no_nsg_is_a_medium_finding()
    {
        var f = Assert.Single(JumpWithoutNsg().Findings, f => f.Code == "VM-PUBLIC-IP-NO-NSG");
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal("VM vm-jump-01 has a public IP and no NSG", f.Title);
        Assert.EndsWith("/virtualMachines/vm-jump-01", f.ResourceId);
        Assert.Contains("pip-vm-jump-01 (20.68.14.7)", f.Detail);
        Assert.Contains("isn't reachable from the internet today", f.Detail);
        Assert.False(f.Inferred);
    }

    [Fact]
    public void Basic_or_unknown_sku_is_high_because_every_port_is_open()
    {
        var basic = Assert.Single(JumpWithoutNsg("Basic").Findings, f => f.Code == "VM-PUBLIC-IP-NO-NSG");
        Assert.Equal(Severity.High, basic.Severity);
        Assert.Contains("every port", basic.Detail);

        var unknown = Assert.Single(JumpWithoutNsg("").Findings, f => f.Code == "VM-PUBLIC-IP-NO-NSG");
        Assert.Equal(Severity.High, unknown.Severity);
        Assert.True(unknown.Inferred);
    }

    [Fact]
    public void A_nic_nsg_is_enough()
    {
        var nsg = SampleEstate.Create(analyze: false).Inventory.NetworkSecurityGroups[0].Id;
        var snap = JumpWithoutNsg(nicNsg: nsg);
        Assert.DoesNotContain(snap.Findings, f => f.Code == "VM-PUBLIC-IP-NO-NSG");
        Assert.False(DiagramLayout.Build(snap).Shapes.Single(s => s.Label == "vm-jump-01").Warning);
    }

    [Fact]
    public void Diagram_flags_the_vm_and_the_security_view_emphasises_it()
    {
        var snap = JumpWithoutNsg();
        var jump = DiagramLayout.Build(snap).Shapes.Single(s => s.Label == "vm-jump-01");
        Assert.True(jump.Warning);
        Assert.Contains(DiagramLayout.NoNsgLine, jump.Lines);

        var security = DiagramLayout.Build(snap, new LayoutOptions { View = DiagramView.Security });
        Assert.Contains(security.Shapes.Single(s => s.Label == "vm-jump-01").Id, security.Emphasized!);
    }

    [Fact]
    public void Unprotected_vms_are_drawn_before_others_and_the_summary_counts_hidden_ones()
    {
        var snap = SampleEstate.Create(analyze: false);
        var inv = snap.Inventory;
        inv.VirtualNetworks.SelectMany(v => v.Subnets).Single(s => s.Id == Web).NetworkSecurityGroupId = null;
        var nsg = inv.NetworkSecurityGroups[0].Id;
        inv.NetworkInterfaces.Single(n => n.Name == "vm-jump-01-nic").NetworkSecurityGroupId = nsg;
        for (int i = 0; i < 6; i++)
        {
            var pip = $"/subscriptions/x/resourceGroups/r/providers/Microsoft.Network/publicIPAddresses/pip-{i}";
            inv.PublicIps.Add(new() { Id = pip, Name = $"pip-{i}", IpAddress = $"20.0.0.{i}", Sku = "Standard" });
            // a-0 .. a-2 keep a NIC NSG and sort first by name; z-3 .. z-5 have none.
            inv.NetworkInterfaces.Add(new() { Id = $"/subscriptions/x/resourceGroups/r/providers/Microsoft.Network/networkInterfaces/{(i < 3 ? "a" : "z")}-{i}", Name = $"{(i < 3 ? "a" : "z")}-{i}",
                SubnetId = Web, PublicIpIds = [pip], NetworkSecurityGroupId = i < 3 ? nsg : null });
        }
        Analyzer.Analyze(snap);
        Assert.Equal(3, snap.Findings.Count(f => f.Code == "VM-PUBLIC-IP-NO-NSG"));

        var exposed = DiagramLayout.Build(snap).Shapes.Where(s => s.Kind == ShapeKind.ExposedNic).ToList();
        Assert.Equal(["z-3", "z-4", "z-5"], exposed.Take(3).Select(s => s.Label));
        Assert.All(exposed.Take(3), s => Assert.True(s.Warning));
        Assert.False(exposed[^1].Warning);   // the hidden ones all have NSGs

        // Four unprotected now (a-0, a-1, z-4, z-5): three are drawn, and the summary warns about the one it hides.
        foreach (var n in inv.NetworkInterfaces.Where(n => n.Name is "z-3")) n.NetworkSecurityGroupId = nsg;
        foreach (var n in inv.NetworkInterfaces.Where(n => n.Name is "a-0" or "a-1")) n.NetworkSecurityGroupId = null;
        Analyzer.Analyze(snap);
        exposed = DiagramLayout.Build(snap).Shapes.Where(s => s.Kind == ShapeKind.ExposedNic).ToList();
        Assert.Equal(["a-0", "a-1", "z-4"], exposed.Take(3).Select(s => s.Label));
        var group = exposed[^1];
        Assert.True(DiagramLayout.IsGroupId(group.Id));
        Assert.True(group.Warning);
        Assert.Contains("1 with no NSG", group.Lines);
    }

    [Fact]
    public void Html_report_lists_the_finding_and_links_it_to_the_vm()
    {
        var snap = JumpWithoutNsg();
        var html = HtmlReport.Render(snap);
        var jump = DiagramLayout.Build(snap).Shapes.Single(s => s.Label == "vm-jump-01");
        Assert.Contains("VM vm-jump-01 has a public IP and no NSG", html);
        Assert.Contains($"data-trace=\"{jump.Id}\">vm-jump-01</button>", html);
        Assert.Contains(DiagramLayout.NoNsgLine, html);
    }
}
