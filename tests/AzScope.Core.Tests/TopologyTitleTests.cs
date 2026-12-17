using AzScope.Core.Layout;
using AzScope.Core.Model;
using AzScope.Core.Sample;
using Xunit;

namespace AzScope.Core.Tests;

public class TopologyTitleTests
{
    [Fact]
    public void Sample_estate_is_hub_and_spoke()
    {
        var inv = SampleEstate.Create(analyze: false).Inventory;
        Assert.Equal($"hub and spoke, {inv.VirtualNetworks.Count} VNets", DiagramLayout.Topology(inv));
    }

    [Fact]
    public void A_single_vnet_is_not_called_hub_and_spoke()
    {
        var inv = new Inventory { VirtualNetworks = [new VirtualNetwork { Id = "/subscriptions/s/resourceGroups/r/providers/Microsoft.Network/virtualNetworks/v1", Name = "v1" }] };
        Assert.Equal("1 VNet", DiagramLayout.Topology(inv));
    }

    [Fact]
    public void Peered_vnets_without_a_gateway_or_firewall_are_just_peered()
    {
        var a = new VirtualNetwork { Id = "/subscriptions/s/resourceGroups/r/providers/Microsoft.Network/virtualNetworks/a", Name = "a" };
        var b = new VirtualNetwork { Id = "/subscriptions/s/resourceGroups/r/providers/Microsoft.Network/virtualNetworks/b", Name = "b" };
        a.Peerings.Add(new VnetPeering { RemoteVnetId = b.Id });
        Assert.Equal("peered VNets, 2 VNets", DiagramLayout.Topology(new Inventory { VirtualNetworks = [a, b] }));
    }
}
