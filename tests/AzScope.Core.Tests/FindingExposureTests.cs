using AzScope.Core.Analysis;
using AzScope.Core.Sample;

namespace AzScope.Core.Tests;

/// <summary>Inbound exposure and outbound firewall bypass are told apart on the Findings view.</summary>
public class FindingExposureTests
{
    private const string Sub = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v/subnets/";
    private const string WebSubnet = Sub + "web", DevSubnet = Sub + "dev", AppSubnet = Sub + "app";
    private const string WebNic = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/web-nic";
    private const string DevNic = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/dev-nic";

    private static FindingExposure Exposure() => new(
        inboundIds: [WebSubnet],
        bypassSubnetIds: [DevSubnet, WebSubnet],
        subnetOf: id => id == WebNic ? WebSubnet : id == DevNic ? DevSubnet : id.StartsWith(Sub) ? id : null);

    [Fact]
    public void A_subnet_that_only_bypasses_the_firewall_outbound_is_not_called_reachable()
    {
        var x = Exposure();
        Assert.Equal(FindingExposureKind.OutboundBypass, x.Of(DevSubnet));
        Assert.Equal(FindingExposureKind.OutboundBypass, x.Of(DevNic + "/ipConfigurations/ipconfig1"));
        Assert.Equal(FindingExposureKind.Inbound | FindingExposureKind.OutboundBypass, x.Of(WebNic));
        Assert.Equal(FindingExposureKind.None, x.Of(AppSubnet));
        Assert.Equal(FindingExposureKind.None, x.Of(null));
    }

    [Fact]
    public void Each_filter_shows_only_its_own_kind_and_inbound_sorts_first()
    {
        var x = Exposure();
        var dev = x.Of(DevSubnet); var web = x.Of(WebNic); var app = x.Of(AppSubnet);
        // Neither ticked: everything.
        Assert.All(new[] { dev, web, app }, k => Assert.True(FindingExposure.Passes(k, false, false)));
        // Inbound only: the outbound-only subnet is left out.
        Assert.False(FindingExposure.Passes(dev, true, false));
        Assert.True(FindingExposure.Passes(web, true, false));
        Assert.False(FindingExposure.Passes(app, true, false));
        // Bypass only.
        Assert.True(FindingExposure.Passes(dev, false, true));
        Assert.True(FindingExposure.Passes(web, false, true));
        Assert.False(FindingExposure.Passes(app, false, true));
        // Both: either kind.
        Assert.True(FindingExposure.Passes(dev, true, true));
        Assert.False(FindingExposure.Passes(app, true, true));
        Assert.Equal([web, dev, app], new[] { app, dev, web }.OrderBy(FindingExposure.Rank));
    }

    [Fact]
    public void Bypass_subnets_come_from_the_path_check()
    {
        var snap = SampleEstate.Create();
        Analyzer.Analyze(snap);
        var bypass = FindingExposure.BypassSubnets(snap).ToList();
        Assert.Equal(snap.Paths.Where(p => p.PolicyCheck == "Bypass").Select(p => p.SubnetId), bypass);
        var x = new FindingExposure([], bypass, id => id);
        Assert.All(bypass, id => Assert.Equal(FindingExposureKind.OutboundBypass, x.Of(id)));
    }
}
