using AzScope.Core.Analysis;
using AzScope.Core.Model;
using AzScope.Core.Sample;
using Xunit;

namespace AzScope.Core.Tests;

/// <summary>G25: flow log coverage of VNets with internet-facing resources.</summary>
public class FlowLogTests
{
    private static Snapshot Sample(Action<Inventory> change)
    {
        var snap = SampleEstate.Create(analyze: false);
        change(snap.Inventory);
        Analyzer.Analyze(snap);
        return snap;
    }

    private static FlowLog Log(string target, bool enabled = true) => new()
    {
        Id = $"/subscriptions/{SampleEstate.SubApp}/resourceGroups/NetworkWatcherRG/providers/Microsoft.Network/networkWatchers/NetworkWatcher_uksouth/flowLogs/fl-{Guid.NewGuid():N}",
        Name = "fl-test", TargetId = target, Enabled = enabled,
    };

    [Fact]
    public void Sample_flags_only_the_exposed_vnet_without_a_flow_log()
    {
        var snap = SampleEstate.Create();
        var f = Assert.Single(snap.Findings, f => f.Code == "FLOWLOG-MISSING");
        Assert.Equal(SampleEstate.AppVnet, f.ResourceId);
        Assert.Equal(Severity.Low, f.Severity);
        Assert.Contains("vm-jump-01-nic", f.Detail);
    }

    [Theory]
    [InlineData("vnet")]
    [InlineData("subnet")]
    [InlineData("nic")]
    public void A_flow_log_on_the_vnet_subnet_or_nic_covers_it(string on)
    {
        var target = on switch
        {
            "vnet" => SampleEstate.AppVnet,
            "subnet" => $"{SampleEstate.AppVnet}/subnets/snet-web",
            _ => $"/subscriptions/{SampleEstate.SubApp}/resourceGroups/rg-app-prod/providers/Microsoft.Network/networkInterfaces/vm-jump-01-nic",
        };
        var snap = Sample(inv => inv.FlowLogs.Add(Log(target)));
        Assert.DoesNotContain(snap.Findings, f => f.Code == "FLOWLOG-MISSING");
    }

    [Fact]
    public void A_flow_log_on_the_subnet_nsg_covers_it_but_a_disabled_one_does_not()
    {
        var snap = SampleEstate.Create(analyze: false);
        var nsg = snap.Inventory.VirtualNetworks.Single(v => v.Id == SampleEstate.AppVnet).Subnets.Single(s => s.Name == "snet-web").NetworkSecurityGroupId;
        Assert.NotNull(nsg);
        Assert.DoesNotContain(Sample(inv => inv.FlowLogs.Add(Log(nsg!))).Findings, f => f.Code == "FLOWLOG-MISSING");
        Assert.Contains(Sample(inv => inv.FlowLogs.Add(Log(SampleEstate.AppVnet, enabled: false))).Findings, f => f.Code == "FLOWLOG-MISSING");
    }

    [Fact]
    public void Firewall_public_ips_are_not_flagged()
    {
        // Flow logs don't record Azure Firewall traffic (its diagnostic logs do), so the hub's firewall IP isn't a gap.
        var snap = Sample(inv => inv.FlowLogs.RemoveAll(f => f.TargetId == SampleEstate.HubVnet));
        Assert.DoesNotContain(snap.Findings, f => f.Code == "FLOWLOG-MISSING" && f.ResourceId == SampleEstate.HubVnet);
    }

    [Fact]
    public void Only_a_subnet_or_vnet_flow_log_covers_a_gateway()
    {
        const string gwNsg = "/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/rg-hub-uks/providers/Microsoft.Network/networkSecurityGroups/nsg-gw";
        void Setup(Inventory inv)
        {
            inv.FlowLogs.RemoveAll(f => f.TargetId == SampleEstate.HubVnet);
            inv.PublicIps.Add(new() { Id = SampleEstate.VpnGateway + "-pip", Name = "pip-vpngw", IpAddress = "20.50.1.20", AttachedToId = SampleEstate.VpnGateway });
            if (inv.Gateways.All(g => g.Id != SampleEstate.VpnGateway))
                inv.Gateways.Add(new() { Id = SampleEstate.VpnGateway, Name = "vpngw-hub", GatewayType = "Vpn", SubnetId = $"{SampleEstate.HubVnet}/subnets/GatewaySubnet" });
            inv.VirtualNetworks.Single(v => v.Id == SampleEstate.HubVnet).Subnets.Single(x => x.Name == "GatewaySubnet").NetworkSecurityGroupId = gwNsg;
        }
        Assert.Contains(Sample(Setup).Findings, f => f.Code == "FLOWLOG-MISSING" && f.ResourceId == SampleEstate.HubVnet);
        // An NSG flow log doesn't record gateway traffic.
        Assert.Contains(Sample(inv => { Setup(inv); inv.FlowLogs.Add(Log(gwNsg)); }).Findings, f => f.Code == "FLOWLOG-MISSING" && f.ResourceId == SampleEstate.HubVnet);
        Assert.DoesNotContain(Sample(inv => { Setup(inv); inv.FlowLogs.Add(Log($"{SampleEstate.HubVnet}/subnets/GatewaySubnet")); }).Findings,
            f => f.Code == "FLOWLOG-MISSING" && f.ResourceId == SampleEstate.HubVnet);
    }

    [Fact]
    public void Nothing_is_flagged_when_flow_logs_were_not_read()
    {
        var snap = Sample(inv => { inv.FlowLogsRead = false; inv.FlowLogs.Clear(); });
        Assert.DoesNotContain(snap.Findings, f => f.Code == "FLOWLOG-MISSING");
    }

    [Fact]
    public void Flow_logs_are_mapped_from_resource_graph()
    {
        using var doc = System.Text.Json.JsonDocument.Parse("""
        {"id":"/subscriptions/s/resourceGroups/NetworkWatcherRG/providers/Microsoft.Network/networkWatchers/nw/flowLogs/fl1","name":"fl1",
         "type":"microsoft.network/networkwatchers/flowlogs","location":"uksouth",
         "properties":{"targetResourceId":"/subscriptions/s/resourceGroups/r/providers/Microsoft.Network/virtualNetworks/v","enabled":true,
           "retentionPolicy":{"days":90,"enabled":true},
           "flowAnalyticsConfiguration":{"networkWatcherFlowAnalyticsConfiguration":{"enabled":true}}}}
        """);
        var fl = AzScope.Core.Discovery.Mappers.FlowLog(doc.RootElement);
        Assert.EndsWith("/virtualNetworks/v", fl.TargetId);
        Assert.True(fl.Enabled);
        Assert.True(fl.TrafficAnalytics);
        Assert.Equal(90, fl.RetentionDays);
    }
}
