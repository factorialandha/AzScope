using AzScope.Core.Analysis;
using AzScope.Core.Model;
using AzScope.Core.Sample;
using Xunit;

namespace AzScope.Core.Tests;

/// <summary>G10: public ranges routed around the firewall on a subnet whose internet traffic goes through it.</summary>
public class MixedEgressTests
{
    private static Snapshot Sample(params RouteEntry[] extra)
    {
        var snap = SampleEstate.Create(analyze: false);
        snap.Inventory.RouteTables.Single(t => t.Name == "rt-data").Routes.AddRange(extra);
        Analyzer.Analyze(snap);
        return snap;
    }

    [Fact]
    public void Sample_has_no_mixed_egress() =>
        Assert.DoesNotContain(SampleEstate.Create().Findings, f => f.Code == "MIXED-EGRESS");

    [Fact]
    public void A_public_range_straight_to_internet_is_flagged()
    {
        var snap = Sample(new RouteEntry { Name = "m365-direct", AddressPrefix = "52.96.0.0/14", NextHopType = "Internet" });
        var f = Assert.Single(snap.Findings, f => f.Code == "MIXED-EGRESS");
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Contains("52.96.0.0/14 → Internet (m365-direct)", f.Detail);
        Assert.Contains("0.0.0.0/0 to VirtualAppliance 10.0.1.4", f.Detail);
    }

    [Fact]
    public void Split_default_to_internet_is_flagged()
    {
        var snap = Sample(new RouteEntry { Name = "upper", AddressPrefix = "128.0.0.0/1", NextHopType = "Internet" });
        Assert.Single(snap.Findings, f => f.Code == "MIXED-EGRESS");
    }

    [Fact]
    public void A_different_appliance_is_low_and_private_ranges_are_ignored()
    {
        var snap = Sample(new RouteEntry { Name = "other-nva", AddressPrefix = "51.140.0.0/24", NextHopType = "VirtualAppliance", NextHopIpAddress = "10.0.5.4" },
            new RouteEntry { Name = "lab", AddressPrefix = "10.250.0.0/16", NextHopType = "Internet" });
        var f = Assert.Single(snap.Findings, f => f.Code == "MIXED-EGRESS");
        Assert.Equal(Severity.Low, f.Severity);
        Assert.DoesNotContain("10.250.0.0/16", f.Detail);
    }

    [Fact]
    public void Azure_kms_activation_routes_are_expected_not_a_finding()
    {
        var snap = Sample(MixedEgress.AzureKms.Select((p, i) => new RouteEntry { Name = $"kms-{i}", AddressPrefix = p, NextHopType = "Internet" }).ToArray());
        Assert.DoesNotContain(snap.Findings, f => f.Code == "MIXED-EGRESS");
    }

    [Fact]
    public void A_service_tag_route_is_low_and_named_as_such()
    {
        var snap = Sample(new RouteEntry { Name = "to-storage", AddressPrefix = "Storage.UKSouth", NextHopType = "Internet" });
        var f = Assert.Single(snap.Findings, f => f.Code == "MIXED-EGRESS");
        Assert.Equal(Severity.Low, f.Severity);
        Assert.Contains("Azure service tag route to-storage", f.Detail);

        // With a plain public range as well, it's Medium and the tag route is still called out apart.
        var both = Sample(new RouteEntry { Name = "to-storage", AddressPrefix = "Storage.UKSouth", NextHopType = "Internet" },
            new RouteEntry { Name = "m365-direct", AddressPrefix = "52.96.0.0/14", NextHopType = "Internet" });
        var g = Assert.Single(both.Findings, f => f.Code == "MIXED-EGRESS");
        Assert.Equal(Severity.Medium, g.Severity);
        Assert.Contains("Also: Azure service tag route to-storage", g.Detail);
    }

    [Theory]
    [InlineData("203.0.113.0/24", false)]
    [InlineData("240.0.0.0/8", false)]
    [InlineData("198.18.0.0/16", false)]
    [InlineData("52.96.0.0/14", true)]
    [InlineData("10.0.0.0/8", false)]
    [InlineData("172.20.0.0/16", false)]
    [InlineData("100.64.1.0/24", false)]
    [InlineData("0.0.0.0/1", true)]
    public void Public_ranges(string prefix, bool expected) => Assert.Equal(expected, MixedEgress.IsPublic(prefix));
}
