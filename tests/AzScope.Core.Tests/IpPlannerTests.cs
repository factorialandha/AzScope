using AzScope.Core.Analysis;
using AzScope.Core.Export;
using AzScope.Core.Model;
using AzScope.Core.Sample;

namespace AzScope.Core.Tests;

/// <summary>F4 IP address planner against the sample estate. Reads the snapshot only.</summary>
public class IpPlannerTests
{
    private static IpPlanner Planner(Action<Inventory>? change = null)
    {
        var snap = SampleEstate.Create(analyze: false);
        change?.Invoke(snap.Inventory);
        return new IpPlanner(new NetworkIndex(snap.Inventory));
    }

    private static Subnet Sub(Inventory inv, string vnetId, string name) =>
        inv.VirtualNetworks.Single(v => v.Id == vnetId).Subnets.Single(s => s.Name == name);

    [Fact]
    public void Usage_counts_azure_reserved_addresses_and_prefers_azures_own_count()
    {
        var web = Planner().Usage().Single(u => u.Subnet == "snet-web");
        Assert.Equal(251, web.Usable);           // /24 minus the 5 Azure keeps
        Assert.Equal(2, web.Used);               // the NICs in the snapshot
        Assert.Equal(Evidence.Inferred, web.Evidence);

        var list = Planner(inv => Sub(inv, SampleEstate.DataVnet, "snet-batch").IpConfigurationCount = 200).Usage();
        var batch = list[0];                      // fullest first
        Assert.Equal("snet-batch", batch.Subnet);
        Assert.Equal(200, batch.Used);
        Assert.Equal(51, batch.Free);
        Assert.Equal(79.7, batch.Percent);
        Assert.Equal(Evidence.Confirmed, batch.Evidence);
    }

    [Fact]
    public void Free_ranges_are_the_largest_aligned_blocks_and_fill_the_vnet_with_the_subnets()
    {
        var free = Planner().FreeRanges().Where(f => f.Vnet == "vnet-app-prod").Select(f => f.Prefix).ToList();
        Assert.Equal(["10.10.0.0/24", "10.10.3.0/24", "10.10.4.0/22", "10.10.8.0/21", "10.10.16.0/20", "10.10.32.0/19", "10.10.64.0/18", "10.10.128.0/17"], free);
        // Free blocks plus the two /24 subnets add up to the whole /16.
        Assert.Equal(65536 - 2 * 256, Planner().FreeRanges().Where(f => f.Vnet == "vnet-app-prod").Sum(f => f.Addresses));
    }

    [Fact]
    public void A_fully_used_vnet_has_no_free_ranges()
    {
        var free = Planner(inv =>
        {
            var v = inv.VirtualNetworks.Single(x => x.Id == SampleEstate.DevVnet);
            v.AddressPrefixes = ["10.30.1.0/24"];
        }).FreeRanges();
        Assert.DoesNotContain(free, f => f.Vnet == "vnet-dev-test");
    }

    [Fact]
    public void Check_lists_what_a_proposed_prefix_overlaps()
    {
        var p = Planner();
        Assert.Empty(p.Check("10.50.0.0/16"));
        var vnet = Assert.Single(p.Check("10.10.0.0/15"));
        Assert.Equal(("VNet", "vnet-app-prod", "10.10.0.0/16"), (vnet.Kind, vnet.Name, vnet.Prefix));
        // Configured on the local network gateway and also advertised over BGP to ergw-hub.
        var onPrem = p.Check("10.101.0.0/16");
        Assert.Equal(["On-premises", "Learned over BGP"], onPrem.Select(c => c.Kind));
        Assert.Equal("lng-london-dc", onPrem[0].Name);
        Assert.Throws<ArgumentException>(() => p.Check("10.10.0.1"));
        Assert.Throws<ArgumentException>(() => p.Check("not-a-prefix"));
    }

    [Fact]
    public void Check_names_peered_and_learned_prefixes_it_collides_with()
    {
        var p = Planner(inv =>
        {
            inv.LearnedRoutes[SampleEstate.ErGateway] = [new() { Network = "172.16.0.0/16", NextHop = "10.0.2.4", Origin = "EBgp", SourcePeer = "192.168.255.1" }];
            inv.VirtualNetworks.Single(v => v.Id == SampleEstate.AppVnet).Peerings.Add(new()
            {
                Name = "peer-to-partner", RemoteVnetId = "/subscriptions/99999999-9999-4999-8999-999999999999/resourceGroups/r/providers/Microsoft.Network/virtualNetworks/vnet-partner",
                PeeringState = "Connected", RemoteAddressPrefixes = ["10.60.0.0/16"],
            });
        });
        var learned = Assert.Single(p.Check("172.16.4.0/24"));
        Assert.Equal("Learned over BGP", learned.Kind);
        Assert.Equal("ergw-hub from 192.168.255.1", learned.Name);
        var peered = Assert.Single(p.Check("10.60.128.0/17"));
        Assert.Equal(("Peered VNet outside the scan", "vnet-partner"), (peered.Kind, peered.Name));
    }

    [Fact]
    public void Free_ranges_are_given_per_address_space()
    {
        var free = Planner(inv => inv.VirtualNetworks.Single(v => v.Id == SampleEstate.DevVnet).AddressPrefixes.Add("192.168.50.0/24")).FreeRanges()
            .Where(f => f.Vnet == "vnet-dev-test").ToList();
        Assert.Equal(["10.30.0.0/16", "192.168.50.0/24"], free.Select(f => f.VnetPrefix).Distinct());
        Assert.Equal("192.168.50.0/24", free.Single(f => f.VnetPrefix == "192.168.50.0/24").Prefix);
    }

    [Fact]
    public void Overlaps_say_whether_they_break_routing_today()
    {
        var p = Planner(inv =>
        {
            inv.VirtualNetworks.Single(v => v.Id == SampleEstate.DevVnet).AddressPrefixes.Add("10.10.200.0/24");   // inside vnet-app-prod, not peered
            inv.VirtualNetworks.Single(v => v.Id == SampleEstate.DataVnet).AddressPrefixes.Add("10.100.5.0/24");   // inside the on-premises range
        });
        var overlaps = p.Overlaps();
        var vv = Assert.Single(overlaps, o => o.Kind == "VNet and VNet");
        Assert.False(vv.Breaks);
        Assert.Contains("without NAT", vv.Why);
        var op = Assert.Single(overlaps, o => o.Kind == "VNet and on-premises");
        Assert.Equal("vnet-data-prod", op.A);
        Assert.True(op.Breaks);   // lng-london-dc has a live connection
    }

    [Fact]
    public void Ip_usage_csv_has_a_row_per_subnet()
    {
        var snap = SampleEstate.Create();
        var csv = Csv.IpUsage(snap);
        Assert.Contains("sub-app-prod,vnet-app-prod,snet-web,10.10.1.0/24,251,2,249,0.8,NICs in the snapshot", csv);
        Assert.Contains("ip-usage.csv", Csv.All(snap).Select(x => x.Name));
    }
}
