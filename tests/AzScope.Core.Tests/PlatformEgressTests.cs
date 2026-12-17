using System.Text.Json;
using AzScope.Core.Analysis;
using AzScope.Core.Discovery;
using AzScope.Core.Model;
using AzScope.Core.Sample;
using Xunit;

namespace AzScope.Core.Tests;

/// <summary>G11: AKS outbound type and App Service VNet integration in the subnet egress class.</summary>
public class PlatformEgressTests
{
    private static readonly string DevSubnet = $"{SampleEstate.DevVnet}/subnets/snet-dev";
    private static readonly string WebSubnet = $"{SampleEstate.AppVnet}/subnets/snet-web";

    private static SubnetPaths Run(string subnet, Action<Inventory> change)
    {
        var snap = SampleEstate.Create(analyze: false);
        change(snap.Inventory);
        Analyzer.Analyze(snap);
        return snap.Paths.Single(p => p.SubnetId == subnet);
    }

    private static AksCluster Aks(string outbound, string subnet) => new()
    {
        Id = $"/subscriptions/{SampleEstate.SubDev}/resourceGroups/rg-aks/providers/Microsoft.ContainerService/managedClusters/aks-dev",
        Name = "aks-dev", OutboundType = outbound, NodeSubnetIds = [subnet],
    };

    private static WebEntry App(bool? routeAll) => new()
    {
        Id = $"/subscriptions/{SampleEstate.SubApp}/resourceGroups/rg-web/providers/Microsoft.Web/sites/app-orders",
        Name = "app-orders", Type = "microsoft.web/sites", VnetIntegrationSubnetId = WebSubnet, VnetRouteAll = routeAll,
    };

    [Fact]
    public void Sample_dev_subnet_is_native_internet()
    {
        Assert.Equal(InternetEgress.NativeInternet, Run(DevSubnet, _ => { }).Internet);
    }

    [Fact]
    public void Aks_load_balancer_outbound_is_classified_as_load_balancer_egress()
    {
        var sp = Run(DevSubnet, inv => inv.AksClusters.Add(Aks("loadBalancer", DevSubnet)));
        Assert.Equal(InternetEgress.LoadBalancerOutbound, sp.Internet);
        Assert.Contains("AKS cluster aks-dev's outbound load balancer", sp.InternetPath.Summary);
    }

    [Fact]
    public void Aks_managed_nat_gateway_is_classified_as_nat_gateway()
    {
        var sp = Run(DevSubnet, inv => inv.AksClusters.Add(Aks("managedNATGateway", DevSubnet)));
        Assert.Equal(InternetEgress.NatGateway, sp.Internet);
        Assert.Contains("AKS-managed NAT gateway of cluster aks-dev", sp.InternetPath.Summary);
    }

    [Fact]
    public void Aks_udr_cluster_whose_subnet_goes_straight_to_internet_is_called_out()
    {
        var sp = Run(DevSubnet, inv => inv.AksClusters.Add(Aks("userDefinedRouting", DevSubnet)));
        Assert.Equal(InternetEgress.NativeInternet, sp.Internet);
        Assert.Contains("outboundType userDefinedRouting, but this subnet's default route goes straight to Internet", sp.InternetPath.Summary);
    }

    [Fact]
    public void Aks_udr_cluster_behind_the_firewall_gets_no_note()
    {
        var sp = Run(WebSubnet, inv => inv.AksClusters.Add(Aks("userDefinedRouting", WebSubnet)));
        Assert.Equal(InternetEgress.AzureFirewall, sp.Internet);
        Assert.DoesNotContain("userDefinedRouting", sp.InternetPath.Summary);
    }

    [Fact]
    public void App_service_without_route_all_bypasses_the_subnet_path()
    {
        var off = Run(WebSubnet, inv => inv.WebApps.Add(App(false)));
        Assert.Equal(InternetEgress.AzureFirewall, off.Internet);
        Assert.Contains("app-orders is integrated here without route all", off.InternetPath.Summary);
        Assert.DoesNotContain("app-orders", Run(WebSubnet, inv => inv.WebApps.Add(App(true))).InternetPath.Summary);
        Assert.Contains("wasn't read", Run(WebSubnet, inv => inv.WebApps.Add(App(null))).InternetPath.Summary);
    }

    [Theory]
    [InlineData("""{"virtualNetworkSubnetId":"/x/subnets/s","outboundVnetRouting":{"allTraffic":true},"vnetRouteAllEnabled":false}""", true)]
    [InlineData("""{"virtualNetworkSubnetId":"/x/subnets/s","vnetRouteAllEnabled":false}""", false)]
    [InlineData("""{"virtualNetworkSubnetId":"/x/subnets/s"}""", null)]
    public void Route_all_is_read_from_the_site(string props, bool? expected)
    {
        using var doc = JsonDocument.Parse($$"""{"id":"/s/app","name":"app","kind":"app","properties":{{props}}}""");
        Assert.Equal(expected, Mappers.WebApp(doc.RootElement).VnetRouteAll);
    }

    [Fact]
    public void Route_all_from_the_site_config_fills_in_when_the_site_did_not_say()
    {
        using var site = JsonDocument.Parse("""{"id":"/s/app","name":"app","properties":{"virtualNetworkSubnetId":"/x/subnets/s"}}""");
        using var config = JsonDocument.Parse("""{"properties":{"vnetRouteAllEnabled":true,"ipSecurityRestrictions":[]}}""");
        var w = Mappers.WebApp(site.RootElement);
        Mappers.ApplySiteConfig(w, config.RootElement);
        Assert.True(w.VnetRouteAll);
    }

    [Fact]
    public void Aks_block_and_none_outbound_types_are_shown()
    {
        var blocked = Run(DevSubnet, inv => inv.AksClusters.Add(Aks("block", DevSubnet)));
        Assert.Equal(InternetEgress.Blocked, blocked.Internet);
        Assert.Contains("outboundType block", blocked.InternetPath.Summary);
        var none = Run(DevSubnet, inv => inv.AksClusters.Add(Aks("none", DevSubnet)));
        Assert.Contains("outboundType none", none.InternetPath.Summary);
    }
}
