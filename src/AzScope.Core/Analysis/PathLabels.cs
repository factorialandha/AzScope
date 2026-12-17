using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

/// <summary>Display names for path classes, shared by the app and the exports.</summary>
public static class PathLabels
{
    public static string Internet(InternetEgress e) => e switch
    {
        InternetEgress.NativeInternet => "Native internet",
        InternetEgress.NatGateway => "NAT gateway",
        InternetEgress.AzureFirewall => "Azure Firewall",
        InternetEgress.ThirdPartyNva => "Third-party NVA",
        InternetEgress.ForcedTunnelVpn => "Forced tunnel (VPN)",
        InternetEgress.ForcedTunnelExpressRoute => "Forced tunnel (ExpressRoute)",
        InternetEgress.VirtualWanSecuredHub => "Secured virtual hub",
        InternetEgress.ExternalAppliance => "External appliance",
        InternetEgress.Blocked => "Blocked",
        InternetEgress.InstancePublicIp => "Instance public IP",
        InternetEgress.LoadBalancerOutbound => "Load balancer outbound",
        InternetEgress.NoOutbound => "No outbound (private subnet)",
        _ => "Unknown",
    };

    public static string OnPremises(OnPremRoute r) => r switch
    {
        OnPremRoute.ExpressRoute => "ExpressRoute",
        OnPremRoute.SiteToSiteVpn => "Site-to-site VPN",
        OnPremRoute.AzureFirewallThenGateway => "Azure Firewall, then gateway",
        OnPremRoute.NvaThenGateway => "NVA, then gateway",
        OnPremRoute.VirtualWanHub => "Virtual WAN hub",
        OnPremRoute.ExternalAppliance => "External appliance",
        OnPremRoute.NoRoute => "No route",
        OnPremRoute.NoHybridConnectivity => "No hybrid connectivity",
        _ => "Unknown",
    };

    public static string Coverage(Coverage c) => c switch
    {
        Model.Coverage.Full => "Full, with effective routes",
        Model.Coverage.ReadOnly => "Read only",
        Model.Coverage.None => "No access",
        _ => "Unknown",
    };

    public static string Route(ComputedRoute? r) => r is null ? "" :
        $"{r.AddressPrefix} → {r.NextHopType}{(r.NextHopIp is null ? "" : " " + r.NextHopIp)} ({r.Source}{(r.RouteName is null ? "" : ": " + r.RouteName)})";
}
