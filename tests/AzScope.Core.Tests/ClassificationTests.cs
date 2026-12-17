using AzScope.Core.Analysis;
using AzScope.Core.Model;
using AzScope.Core.Sample;

namespace AzScope.Core.Tests;

public class ClassificationTests
{
    private static readonly Snapshot Snap = SampleEstate.Create();
    private static SubnetPaths Path(string subnet) => Snap.Paths.Single(p => p.SubnetName == subnet);

    [Fact]
    public void Spoke_with_default_udr_to_firewall_egresses_via_azure_firewall()
    {
        var p = Path("snet-api");
        Assert.Equal(InternetEgress.AzureFirewall, p.Internet);
        Assert.Equal("default-via-fw", p.InternetPath.DecidingRoute!.RouteName);
        Assert.Contains(p.InternetPath.Hops, h => h.Label == "afw-hub-uks");
        Assert.Equal("Ok", p.PolicyCheck);
    }

    [Fact]
    public void Subnet_with_nat_gateway_and_no_udr_egresses_natively_and_bypasses_firewall()
    {
        var p = Path("snet-batch");
        Assert.Equal(InternetEgress.NatGateway, p.Internet);
        Assert.Equal("Bypass", p.PolicyCheck);
        Assert.Contains(Snap.Findings, f => f.Code == "EGRESS-BYPASS" && f.ResourceId.EndsWith("snet-batch"));
    }

    [Fact]
    public void Effective_routes_mark_the_subnet_verified()
    {
        Assert.True(Path("snet-web").Verified);
        Assert.False(Path("snet-api").Verified);
    }

    [Fact]
    public void Spoke_reaches_onprem_through_firewall_then_expressroute()
    {
        var p = Path("snet-web");
        Assert.Equal(OnPremRoute.AzureFirewallThenGateway, p.OnPremises);
        Assert.Contains(p.OnPremisesPath.Hops, h => h.Label == "ergw-hub");
        Assert.Contains(p.OnPremisesPath.Hops, h => h.Label == "er-lon-equinix");
    }

    [Fact]
    public void Subnet_without_udr_uses_bgp_route_to_expressroute()
    {
        var p = Path("snet-batch");
        Assert.Equal(OnPremRoute.ExpressRoute, p.OnPremises);
        Assert.Equal("VirtualNetworkGateway", p.OnPremisesPath.DecidingRoute!.Source);
    }

    [Fact]
    public void Gateway_subnet_sending_spoke_to_firewall_while_spoke_goes_direct_is_asymmetric()
    {
        Assert.Contains(Snap.Findings, f => f.Code == "ASYMMETRIC-ROUTING" && f.ResourceId.EndsWith("snet-batch"));
        Assert.DoesNotContain(Snap.Findings, f => f.Code == "ASYMMETRIC-ROUTING" && f.Title.Contains("snet-web"));
    }

    [Fact]
    public void Nsg_verdict_reports_the_denying_rule()
    {
        Assert.Equal("Deny by deny-internet-out (4000)", Path("snet-sql").InternetPath.NsgVerdict);
        // snet-api's 0.0.0.0/0 UDR puts 0.0.0.0/0 in its VirtualNetwork tag, so AllowVnetOutBound (65000) decides first.
        Assert.Equal("Allow by AllowVnetOutBound (VirtualNetwork includes 0.0.0.0/0 because of UDR default-via-fw in rt-spoke)", Path("snet-api").InternetPath.NsgVerdict);
    }

    [Fact]
    public void Initiated_peering_and_open_ssh_are_findings()
    {
        Assert.Contains(Snap.Findings, f => f.Code == "PEERING-NOT-CONNECTED");
        Assert.Contains(Snap.Findings, f => f.Code == "NSG-OPEN-INBOUND" && f.Title.Contains("allow-ssh-any"));
        Assert.Contains(Snap.Findings, f => f.Code == "SUBNET-NO-NSG" && f.Title.StartsWith("snet-dev"));
    }

    [Fact]
    public void Dev_subnet_without_routes_is_native_and_relies_on_default_outbound()
    {
        var p = Path("snet-dev");
        Assert.Equal(InternetEgress.NativeInternet, p.Internet);
        Assert.Equal(OnPremRoute.NoHybridConnectivity, p.OnPremises);
        Assert.Contains(Snap.Findings, f => f.Code == "DEFAULT-OUTBOUND" && f.Title.StartsWith("snet-dev"));
    }

    [Fact]
    public void Spoke_to_spoke_goes_via_hub_firewall()
    {
        var ew = Path("snet-api").EastWest;
        Assert.Contains(ew, e => e.RemoteVnetName == "vnet-hub-uks" && e.Route == EastWestRoute.DirectPeering);
        Assert.Contains(ew, e => e.RemoteVnetName == "vnet-data-prod" && e.Route == EastWestRoute.ViaAzureFirewall);
    }

    [Fact]
    public void Firewall_subnet_is_platform_and_egresses_natively()
    {
        var p = Path("AzureFirewallSubnet");
        Assert.Equal(InternetEgress.NativeInternet, p.Internet);
        Assert.Equal("NotApplicable", p.PolicyCheck);
        Assert.DoesNotContain(Snap.Findings, f => f.Code == "EGRESS-BYPASS" && f.ResourceId.EndsWith("AzureFirewallSubnet"));
    }

    [Fact]
    public void Analysis_is_deterministic()
    {
        var a = SampleEstate.Create();
        var b = SampleEstate.Create();
        Assert.Equal(a.ToJson(), b.ToJson());
    }

    [Fact]
    public void Snapshot_round_trips_through_json()
    {
        var json = Snap.ToJson();
        var back = Snapshot.FromJson(json);
        Assert.Equal(Snap.Paths.Count, back.Paths.Count);
        Assert.Equal(json, back.ToJson());
    }
}
