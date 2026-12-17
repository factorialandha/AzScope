using AzScope.Core.Analysis;
using AzScope.Core.Model;
using AzScope.Core.Sample;

namespace AzScope.Core.Tests;

/// <summary>With a 0.0.0.0/0 UDR or forced tunnelling, the VirtualNetwork tag includes 0.0.0.0/0 (CAF segmentation guidance).</summary>
public class VnetTagDefaultTests
{
    private static readonly string Api = $"{SampleEstate.AppVnet}/subnets/snet-api";

    private static SecurityRule Rule(string name, int prio, string access, string dst) => new()
    {
        Name = name, Priority = prio, Direction = "Outbound", Access = access, Protocol = "*",
        SourceAddressPrefixes = ["VirtualNetwork"], DestinationAddressPrefixes = [dst], SourcePortRanges = ["*"], DestinationPortRanges = ["*"],
    };

    [Fact]
    public void VirtualNetwork_matches_internet_addresses_only_when_the_tag_holds_a_default_route()
    {
        Assert.True(NsgEvaluator.AddressMatches("VirtualNetwork", "8.8.8.8", true, ["10.10.0.0/16", "0.0.0.0/0"]));
        Assert.False(NsgEvaluator.AddressMatches("VirtualNetwork", "8.8.8.8", true, ["10.10.0.0/16"]));
    }

    [Fact]
    public void The_reason_names_the_udr_or_the_gateway()
    {
        Assert.Equal("UDR default-via-fw in rt-spoke", NsgEvaluator.TagDefaultReason([new ComputedRoute { Source = "User", AddressPrefix = "0.0.0.0/0", NextHopType = "VirtualAppliance", RouteName = "default-via-fw", OriginId = "/x/routeTables/rt-spoke" }]));
        Assert.StartsWith("a 0.0.0.0/0 route learned from the gateway", NsgEvaluator.TagDefaultReason([new ComputedRoute { Source = "VirtualNetworkGateway", AddressPrefix = "0.0.0.0/0", NextHopType = "VirtualNetworkGateway" }]));
        Assert.Null(NsgEvaluator.TagDefaultReason([new ComputedRoute { Source = "Default", AddressPrefix = "0.0.0.0/0", NextHopType = "Internet" }]));
    }

    [Fact]
    public void A_custom_vnet_to_vnet_allow_lets_internet_traffic_past_a_deny_internet_rule()
    {
        var snap = SampleEstate.Create(analyze: false);
        var nsg = snap.Inventory.NetworkSecurityGroups.Single(n => n.Name == "nsg-api");
        nsg.Rules.Add(Rule("allow-vnet-all", 200, "Allow", "VirtualNetwork"));
        nsg.Rules.Add(Rule("deny-internet", 4000, "Deny", "Internet"));
        var r = new ReachabilityChecker(new NetworkIndex(snap.Inventory)).Check(new(Api, "Internet", "TCP", 443));

        var hop = r.Hops[0];
        Assert.Equal(HopVerdict.Allow, hop.Verdict);
        Assert.Equal("Allowed by allow-vnet-all (priority 200). VirtualNetwork includes 0.0.0.0/0 because of UDR default-via-fw in rt-spoke", hop.Detail);
    }

    [Fact]
    public void Custom_virtualnetwork_allows_on_a_default_routed_subnet_are_a_warning()
    {
        var snap = SampleEstate.Create(analyze: false);
        snap.Inventory.NetworkSecurityGroups.Single(n => n.Name == "nsg-api").Rules.Add(Rule("allow-vnet-all", 200, "Allow", "VirtualNetwork"));
        Analyzer.Analyze(snap);

        var f = Assert.Single(snap.Findings, x => x.Code == "VNET-TAG-INCLUDES-DEFAULT" && x.ResourceId == Api);
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Contains("nsg-api/allow-vnet-all (outbound, priority 200)", f.Detail);
        Assert.Contains("UDR default-via-fw in rt-spoke", f.Detail);
    }

    [Fact]
    public void With_only_the_default_rule_it_is_info_once_per_vnet_and_absent_without_a_default_route()
    {
        var snap = SampleEstate.Create();
        var tag = snap.Findings.Where(x => x.Code == "VNET-TAG-INCLUDES-DEFAULT").ToList();
        Assert.All(tag, x => Assert.Equal(Severity.Info, x.Severity));
        Assert.Single(tag, x => x.ResourceId == SampleEstate.AppVnet);
        Assert.Equal(tag.Count, tag.Select(x => x.ResourceId).Distinct().Count());
        // snet-batch uses the system default route to the internet, so its tag is unchanged and there is no data-VNet finding from it.
        Assert.DoesNotContain(tag, x => x.Detail.Contains("snet-batch"));
    }
}
