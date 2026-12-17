using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

/// <summary>
/// For each subnet, answers: how does internet traffic leave, how does it reach on-premises,
/// and how does it reach other VNets. Each answer keeps the route that decided it.
/// </summary>
public sealed class PathClassifier(NetworkIndex index)
{
    public const string InternetNode = "node:internet";
    public const string OnPremNode = "node:onprem";
    private const string InternetProbe = "8.8.8.8";
    private const string UpperHalfProbe = "151.101.1.1";

    private readonly RouteResolver _resolver = new(index);

    public List<SubnetPaths> ClassifyAll()
    {
        var list = new List<SubnetPaths>();
        foreach (var vnet in index.Inventory.VirtualNetworks.OrderBy(v => v.SubscriptionId).ThenBy(v => v.Name, StringComparer.OrdinalIgnoreCase))
            foreach (var sn in vnet.Subnets.OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase))
                list.Add(Classify(sn));
        return list;
    }

    public SubnetPaths Classify(Subnet subnet)
    {
        var vnet = index.VnetOf(subnet)!;
        var resolved = _resolver.Resolve(subnet);
        var sp = new SubnetPaths
        {
            SubnetId = subnet.Id, SubnetName = subnet.Name, VnetId = subnet.VnetId, SubscriptionId = subnet.SubscriptionId,
            Prefix = subnet.Prefix, RouteTable = resolved.Routes, Verified = resolved.Verified, SampleNicId = resolved.SampleNicId,
        };
        var vnetSpace = VnetServiceTagSpace(vnet, resolved.Routes);
        var nsg = subnet.NetworkSecurityGroupId is null ? null : index.Nsgs.GetValueOrDefault(subnet.NetworkSecurityGroupId);
        var src = IpPrefix.TryParse(subnet.Prefix, out var sprefix) ? sprefix.ProbeAddress : "10.0.0.4";

        ClassifyInternet(subnet, vnet, sp, resolved.Routes);
        NoteSplitDefault(sp, resolved.Routes);
        NotePlatformEgress(subnet, sp);
        NotePossibleBgpDefault(subnet, vnet, sp, resolved.Verified);
        if (subnet.NetworkSecurityGroupId is null) sp.InternetPath.NsgVerdict = "No NSG on subnet";
        else
        {
            var v = NsgEvaluator.Evaluate(nsg, new("Outbound", src, InternetProbe, 443, "Tcp", true), vnetSpace);
            sp.InternetPath.NsgVerdict = v.ToString()
                + (NsgEvaluator.UsesVirtualNetworkTag(v.Rule) && NsgEvaluator.TagDefaultReason(resolved.Routes, subnet.RouteTableId) is { } why
                    ? $" (VirtualNetwork includes 0.0.0.0/0 because of {why})" : "");
        }

        ClassifyOnPrem(subnet, vnet, sp, resolved.Routes);
        var onpremProbe = OnPremPrefixes(vnet, resolved.Routes).Select(p => IpPrefix.TryParse(p, out var pp) ? pp.ProbeAddress : null).FirstOrDefault(p => p is not null);
        if (onpremProbe is not null)
            sp.OnPremisesPath.NsgVerdict = subnet.NetworkSecurityGroupId is null ? "No NSG on subnet"
                : NsgEvaluator.Evaluate(nsg, new("Outbound", src, onpremProbe, 443, "Tcp", false), vnetSpace).ToString();

        ClassifyEastWest(vnet, sp, resolved.Routes);
        ApplyPolicy(subnet, sp);
        ClassifyPaas(subnet, sp, resolved.Routes);
        return sp;
    }

    // ----- Internet -----

    private void ClassifyInternet(Subnet subnet, VirtualNetwork vnet, SubnetPaths sp, List<ComputedRoute> routes)
    {
        var path = sp.InternetPath;
        path.Kind = PathKind.Internet;
        path.TargetNodeId = InternetNode;
        path.Hops.Add(Hop(subnet.Id, subnet.Name, subnet.Prefix));

        var route = RouteResolver.Match(routes, InternetProbe);
        path.DecidingRoute = route;
        var hub = index.HubFor(vnet);

        if (route is null)
        {
            sp.Internet = InternetEgress.Blocked;
            path.Summary = "No route to the internet";
            return;
        }

        // Virtual WAN secured hub with internet routing intent overrides a plain system route.
        if (route.Source == "Default" && route.NextHopType == "Internet" && hub is { RoutingIntentInternet: true, AzureFirewallId: not null })
        {
            sp.Internet = InternetEgress.VirtualWanSecuredHub;
            path.Summary = $"Secured hub {hub.Name} (routing intent)";
            path.Hops.Add(Hop(hub.AzureFirewallId, ResourceIds.NameOf(hub.AzureFirewallId), "hub firewall"));
            path.Hops.Add(Hop(InternetNode, "Internet", ""));
            return;
        }

        switch (route.NextHopType)
        {
            case "Internet":
                ClassifyNativeEgress(subnet, sp, route);
                break;

            case "VirtualAppliance":
                ClassifyAppliance(route, vnet, path, out var kind, out var outside);
                sp.Internet = kind switch
                {
                    IpOwnerKind.AzureFirewall => InternetEgress.AzureFirewall,
                    IpOwnerKind.HubFirewall => InternetEgress.VirtualWanSecuredHub,
                    IpOwnerKind.Nva or IpOwnerKind.LoadBalancedNva => InternetEgress.ThirdPartyNva,
                    _ => outside ? InternetEgress.ExternalAppliance : InternetEgress.ThirdPartyNva,
                };
                path.PartlyOutsideScope = outside;
                // Follow the firewall's own egress so forced tunnelling behind the firewall is visible.
                if (kind == IpOwnerKind.AzureFirewall && FirewallEgress(path.Hops[^1].NodeId) is { } fwEgress)
                {
                    path.Hops[^1].Detail += fwEgress.Detail;
                    if (fwEgress.ViaGateway is not null) path.Hops.Add(fwEgress.ViaGateway);
                }
                path.Hops.Add(Hop(InternetNode, "Internet", ""));
                path.Summary = sp.Internet switch
                {
                    InternetEgress.AzureFirewall => $"Azure Firewall {path.Hops[1].Label}",
                    InternetEgress.VirtualWanSecuredHub => $"Secured hub firewall {path.Hops[1].Label}",
                    InternetEgress.ThirdPartyNva => $"Third-party NVA {path.Hops[1].Label}" +
                        (kind is IpOwnerKind.Nva or IpOwnerKind.LoadBalancedNva && NvaVendors.OfOwner(index, index.OwnerOf(route.NextHopIp)!) is { } p ? $" ({p})" : ""),
                    _ => $"External appliance {route.NextHopIp} (partly outside scope)",
                };
                break;

            case "VirtualNetworkGateway":
                var gw = GatewayFor(route, vnet);
                sp.Internet = gw?.IsExpressRoute == true ? InternetEgress.ForcedTunnelExpressRoute : InternetEgress.ForcedTunnelVpn;
                path.Hops.Add(Hop(gw?.Id ?? "gateway", gw?.Name ?? "gateway", gw is null ? "" : $"{gw.GatewayType} {gw.Sku}", gw is null));
                path.Hops.Add(Hop(OnPremNode, "On-premises", "forced tunnel"));
                path.TargetNodeId = OnPremNode;
                path.Summary = $"Forced tunnel to on-premises over {(gw?.IsExpressRoute == true ? "ExpressRoute" : "VPN")}";
                break;

            case "None":
                sp.Internet = InternetEgress.Blocked;
                path.Summary = route.Source == "User" ? $"Blocked (UDR {route.RouteName}, next hop None)" : "Blocked (next hop None)";
                path.TargetNodeId = null;
                break;

            default:
                sp.Internet = InternetEgress.Unknown;
                path.Summary = $"Next hop {route.NextHopType}";
                break;
        }
    }

    /// <summary>
    /// Second stage, once the route says "Internet": which outbound method Azure uses, in its order of
    /// precedence. NAT gateway, then instance public IP, then load balancer outbound, then default outbound
    /// access (none at all on a private subnet). The class describes NICs without their own method, which is
    /// what a new VM in the subnet gets, unless every NIC has one.
    /// </summary>
    private void ClassifyNativeEgress(Subnet subnet, SubnetPaths sp, ComputedRoute route)
    {
        var path = sp.InternetPath;
        var via = route.Source == "User" ? $"UDR {route.RouteName}" : "system route";
        if (subnet.NatGatewayId is not null)
        {
            var nat = index.NatGateways.GetValueOrDefault(subnet.NatGatewayId);
            sp.Internet = InternetEgress.NatGateway;
            path.Summary = $"Native via NAT gateway {ResourceIds.NameOf(subnet.NatGatewayId)}";
            path.Hops.Add(Hop(subnet.NatGatewayId, ResourceIds.NameOf(subnet.NatGatewayId), nat is null ? "external" : PublicIpsText(nat.PublicIpIds), nat is null));
            path.Hops.Add(Hop(InternetNode, "Internet", ""));
            return;
        }

        if (NetworkIndex.PlatformSubnets.Contains(subnet.Name))
        {
            // Firewalls, gateways and Bastion egress on their own managed public IPs, not the outbound tiers below.
            sp.Internet = InternetEgress.NativeInternet;
            path.Summary = $"Native internet ({via}, {(subnet.Name == "AzureFirewallSubnet" ? "firewall public IPs" : "platform-managed")})";
            path.Hops.Add(Hop(InternetNode, "Internet", ""));
            return;
        }

        // AKS nodes are scale set instances, so their NICs aren't in the NIC list: the cluster's outbound type says
        // how they leave when the subnet's default route is Internet.
        var aks = index.AksIn(subnet.Id);
        if (aks.FirstOrDefault(a => a.OutboundType.Equals("block", StringComparison.OrdinalIgnoreCase)) is { } blockAks)
        {
            // Network-isolated cluster: AKS blocks all egress from its nodes.
            sp.Internet = InternetEgress.Blocked;
            path.Summary = $"Blocked: AKS cluster {blockAks.Name} is network-isolated (outboundType block), so its nodes can't reach the internet";
            path.TargetNodeId = null;
            return;
        }
        if (aks.FirstOrDefault(a => a.OutboundType.Equals("managedNATGateway", StringComparison.OrdinalIgnoreCase)) is { } natAks)
        {
            sp.Internet = InternetEgress.NatGateway;
            path.Summary = $"Native via the AKS-managed NAT gateway of cluster {natAks.Name} ({via}, outboundType managedNATGateway)";
            path.Hops.Add(Hop(natAks.Id, natAks.Name, "AKS-managed NAT gateway"));
            path.Hops.Add(Hop(InternetNode, "Internet", ""));
            return;
        }
        if (aks.FirstOrDefault(a => a.OutboundType.Length == 0 || a.OutboundType.Equals("loadBalancer", StringComparison.OrdinalIgnoreCase)) is { } lbAks)
        {
            sp.Internet = InternetEgress.LoadBalancerOutbound;
            path.Summary = $"Load balancer outbound ({via}): AKS cluster {lbAks.Name}'s outbound load balancer (outboundType loadBalancer)";
            path.Hops.Add(Hop(lbAks.Id, lbAks.Name, "AKS outbound load balancer"));
            path.Hops.Add(Hop(InternetNode, "Internet", ""));
            return;
        }

        // Private endpoint NICs never start connections, so only VM (and appliance) NICs decide the outbound method.
        var nics = index.NicsIn(subnet.Id).Where(n => n.PrivateEndpointId is null).ToList();
        var withPip = nics.Where(n => n.PublicIpIds.Count > 0).ToList();
        var withLb = nics.Where(n => n.PublicIpIds.Count == 0 && index.OutboundLoadBalancerFor(n.Id) is not null).ToList();
        int bare = nics.Count - withPip.Count - withLb.Count;
        bool privateSubnet = subnet.DefaultOutboundAccess == false;

        var exceptions = new List<string>();
        if (withPip.Count > 0) exceptions.Add($"{Count(withPip.Count, "NIC")} with an instance public IP ({PublicIpsText(withPip.SelectMany(n => n.PublicIpIds).Take(3))}{(withPip.Count > 3 ? ", …" : "")})");
        if (withLb.Count > 0) exceptions.Add($"{Count(withLb.Count, "NIC")} via load balancer {string.Join(", ", withLb.Select(n => index.OutboundLoadBalancerFor(n.Id)!.Name).Distinct())}");

        if (nics.Count > 0 && bare == 0)
        {
            sp.Internet = withLb.Count == 0 ? InternetEgress.InstancePublicIp : InternetEgress.LoadBalancerOutbound;
            path.Summary = $"{(sp.Internet == InternetEgress.InstancePublicIp ? "Instance public IP" : "Load balancer outbound")} ({via}): {string.Join("; ", exceptions)}";
            path.Hops.Add(Hop(InternetNode, "Internet", ""));
            return;
        }

        var others = exceptions.Count > 0 ? $". Exceptions: {string.Join("; ", exceptions)}" : "";
        if (privateSubnet)
        {
            sp.Internet = InternetEgress.NoOutbound;
            path.Summary = $"No outbound internet: private subnet (default outbound access off) with no NAT gateway{others}";
            path.TargetNodeId = null;
            return;
        }
        sp.Internet = InternetEgress.NativeInternet;
        var flag = subnet.DefaultOutboundAccess == true ? "defaultOutboundAccess true" : "defaultOutboundAccess not set";
        path.Summary = nics.Count == 0
            ? $"Native internet ({via}, default outbound access for any VM added; {flag}). No VMs here today, so nothing uses it yet"
            : $"Native internet ({via}, default outbound access; {flag}){others}";
        path.Hops.Add(Hop(InternetNode, "Internet", ""));
    }

    /// <summary>
    /// G11: platform services whose internet egress the subnet's routes don't fully describe. An AKS cluster built for
    /// userDefinedRouting whose subnet no longer sends 0.0.0.0/0 to an appliance, and App Service apps integrated
    /// here: without "route all" their internet traffic leaves from App Service's shared outbound IPs, not this path.
    /// </summary>
    private void NotePlatformEgress(Subnet subnet, SubnetPaths sp)
    {
        var notes = new List<string>();
        var direct = sp.InternetPath.DecidingRoute?.NextHopType == "Internet";
        foreach (var a in index.AksIn(subnet.Id).Where(a => a.OutboundType.Equals("userDefinedRouting", StringComparison.OrdinalIgnoreCase) && direct))
            notes.Add($"AKS cluster {a.Name} uses outboundType userDefinedRouting, but this subnet's default route goes straight to Internet");
        foreach (var a in index.AksIn(subnet.Id).Where(a => a.OutboundType.Equals("none", StringComparison.OrdinalIgnoreCase)))
            notes.Add($"AKS cluster {a.Name} uses outboundType none: it sets up no egress of its own, so its nodes leave only the way this subnet allows");
        var apps = index.WebAppsIntegratedIn(subnet.Id).OrderBy(w => w.Name, StringComparer.OrdinalIgnoreCase).ToList();
        var bypass = apps.Where(w => w.VnetRouteAll == false).Select(w => w.Name).ToList();
        var unknown = apps.Where(w => w.VnetRouteAll is null).Select(w => w.Name).ToList();
        if (bypass.Count > 0)
            notes.Add($"App Service {string.Join(", ", bypass)} {(bypass.Count == 1 ? "is" : "are")} integrated here without route all, so {(bypass.Count == 1 ? "its" : "their")} internet traffic leaves from App Service's shared outbound IPs, not this path");
        if (unknown.Count > 0)
            notes.Add($"App Service {string.Join(", ", unknown)} {(unknown.Count == 1 ? "is" : "are")} integrated here; whether {(unknown.Count == 1 ? "its" : "their")} internet traffic follows this path (route all) wasn't read");
        if (notes.Count > 0) sp.InternetPath.Summary += ". " + string.Join(". ", notes);
    }

    /// <summary>
    /// 0.0.0.0/1 plus 128.0.0.0/1 (a common NVA and VPN client pattern) beats 0.0.0.0/0. The internet probe
    /// sits in the lower half, so say so when the upper half goes somewhere else.
    /// </summary>
    private static void NoteSplitDefault(SubnetPaths sp, List<ComputedRoute> routes)
    {
        var low = sp.InternetPath.DecidingRoute;
        var high = RouteResolver.Match(routes, UpperHalfProbe);
        if (low is null || high is null || ReferenceEquals(low, high)) return;
        if (low.NextHopType == high.NextHopType && low.NextHopIp == high.NextHopIp) return;
        sp.InternetPath.Summary += $". Addresses from 128.0.0.0 up go to {high.NextHopType}{(high.NextHopIp is null ? "" : " " + high.NextHopIp)} ({high.AddressPrefix})";
    }

    /// <summary>
    /// PaaS traffic that doesn't follow the internet path. A service endpoint adds routes for the service's public
    /// ranges straight from the subnet, ahead of a 0.0.0.0/0 UDR. A private endpoint's /32 beats any broader UDR
    /// unless network policies are on for the endpoint's subnet. Either one skips the firewall when the subnet's
    /// other traffic goes through one.
    /// </summary>
    private static bool SamePrefix(string a, string b) =>
        IpPrefix.TryParse(a, out var pa) && IpPrefix.TryParse(b, out var pb) ? pa.ToString() == pb.ToString() : string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    private void ClassifyPaas(Subnet subnet, SubnetPaths sp, List<ComputedRoute> routes)
    {
        if (NetworkIndex.PlatformSubnets.Contains(subnet.Name)) return;
        bool inspected = sp.Internet is InternetEgress.AzureFirewall or InternetEgress.ThirdPartyNva or InternetEgress.VirtualWanSecuredHub
            or InternetEgress.ForcedTunnelVpn or InternetEgress.ForcedTunnelExpressRoute or InternetEgress.ExternalAppliance;
        foreach (var svc in subnet.ServiceEndpoints.Distinct(StringComparer.OrdinalIgnoreCase))
            sp.PaasPaths.Add(new PaasPath
            {
                Kind = PaasKind.ServiceEndpoint, Name = svc, BypassesInspection = inspected,
                Summary = inspected ? $"{svc} over a service endpoint, straight from the subnet instead of through {sp.InternetPath.Summary}"
                                    : $"{svc} over a service endpoint",
            });

        foreach (var pe in routes.Where(r => r.NextHopType == "InterfaceEndpoint" && r.State == "Active" && r.OriginId is not null))
        {
            var ip = pe.AddressPrefix.Split('/')[0];
            // Where would this address go without the endpoint's /32? Through an appliance means the /32 skips it.
            // A same-prefix UDR the endpoint route beat (route policies off) is where it would have gone.
            var without = routes.FirstOrDefault(r => r.Source == "User" && r.State == "Invalid" && SamePrefix(r.AddressPrefix, pe.AddressPrefix))
                ?? RouteResolver.Match(routes.Where(r => !ReferenceEquals(r, pe) && r.NextHopType != "InterfaceEndpoint"), ip);
            bool bypass = without?.NextHopType == "VirtualAppliance";
            var peNic = index.Inventory.NetworkInterfaces.FirstOrDefault(n => string.Equals(n.PrivateEndpointId, pe.OriginId, StringComparison.OrdinalIgnoreCase));
            sp.PaasPaths.Add(new PaasPath
            {
                Kind = PaasKind.PrivateEndpoint, Name = ResourceIds.NameOf(pe.OriginId ?? ""), EndpointId = pe.OriginId, Address = ip,
                EndpointVnetId = peNic?.SubnetId is null ? null : ResourceIds.Parent(peNic.SubnetId, 2), BypassesInspection = bypass,
                Summary = bypass
                    ? $"Private endpoint {ResourceIds.NameOf(pe.OriginId ?? "")} ({ip}) is reached directly; its /32 beats UDR {without!.RouteName} to {without.NextHopIp}"
                    : $"Private endpoint {ResourceIds.NameOf(pe.OriginId ?? "")} ({ip})",
            });
        }
    }

    /// <summary>
    /// A BGP default route from on-premises beats the system 0.0.0.0/0 (but not a UDR). When the gateway's learned
    /// routes weren't read, flag subnets whose internet path depends on nothing more than the system route.
    /// </summary>
    private void NotePossibleBgpDefault(Subnet subnet, VirtualNetwork vnet, SubnetPaths sp, bool verified)
    {
        if (verified || sp.InternetPath.DecidingRoute is not { Source: "Default", NextHopType: "Internet" }) return;
        // Gateways and Bastion manage their own egress; the firewall subnet is the one that matters.
        if (NetworkIndex.PlatformSubnets.Contains(subnet.Name) && subnet.Name != "AzureFirewallSubnet") return;
        var rt = subnet.RouteTableId is null ? null : index.RouteTables.GetValueOrDefault(subnet.RouteTableId);
        if (rt?.DisableBgpRoutePropagation == true) return;
        var bgp = index.GatewaysFor(vnet).Select(g => g.Gateway)
            .Where(g => g.IsExpressRoute || g.EnableBgp && index.ConnectionsOf(g).Any(c => c.EnableBgp)).ToList();
        if (bgp.Count == 0 || bgp.All(g => index.Inventory.LearnedRoutes.ContainsKey(g.Id))) return;
        sp.PossibleBgpDefault = true;
        sp.InternetPath.Summary += $". On-premises could override this with a BGP default route over {string.Join(", ", bgp.Select(g => g.Name))}";
    }

    private static string Count(int n, string noun) => $"{n} {noun}{(n == 1 ? "" : "s")}";

    private sealed record FwEgress(string Detail, PathHop? ViaGateway);

    private FwEgress? FirewallEgress(string firewallId)
    {
        if (!index.Firewalls.TryGetValue(firewallId, out var fw) || fw.SubnetId is null) return null;
        if (!index.Subnets.TryGetValue(fw.SubnetId, out var fwSubnet)) return null;
        var r = RouteResolver.Match(_resolver.Compute(fwSubnet), InternetProbe);
        var snat = fw.PublicIpIds.Count > 0 ? $" · SNAT {string.Join(", ", fw.PublicIpIds.Select(ResourceIds.NameOf))}" : "";
        if (r?.NextHopType == "VirtualNetworkGateway")
        {
            var gw = GatewayFor(r, index.VnetOf(fwSubnet)!);
            return new FwEgress(" · forced tunnel", Hop(gw?.Id ?? "gateway", gw?.Name ?? "gateway", "firewall forced tunnel", gw is null));
        }
        return new FwEgress(snat, null);
    }

    // ----- On-premises -----

    private IEnumerable<string> OnPremPrefixes(VirtualNetwork vnet, List<ComputedRoute> routes)
    {
        var fromRoutes = routes.Where(r => r.Source == "VirtualNetworkGateway" && r.AddressPrefix != "0.0.0.0/0").Select(r => r.AddressPrefix);
        // Also the static prefixes of any reachable VPN, even when BGP propagation is off for this subnet.
        var fromLng = index.GatewaysFor(vnet).SelectMany(g => index.ConnectionsOf(g.Gateway))
            .Select(c => c.LocalNetworkGatewayId is null ? null : index.LocalGateways.GetValueOrDefault(c.LocalNetworkGatewayId))
            .Where(l => l is not null).SelectMany(l => l!.AddressPrefixes);
        var learned = index.GatewaysFor(vnet).SelectMany(g => index.Inventory.LearnedRoutes.GetValueOrDefault(g.Gateway.Id) ?? [])
            .Where(l => !l.Origin.Equals("Network", StringComparison.OrdinalIgnoreCase)).Select(l => l.Network);
        return fromRoutes.Concat(learned).Concat(fromLng).Distinct(StringComparer.OrdinalIgnoreCase);
    }

    private void ClassifyOnPrem(Subnet subnet, VirtualNetwork vnet, SubnetPaths sp, List<ComputedRoute> routes)
    {
        var path = sp.OnPremisesPath;
        path.Kind = PathKind.OnPremises;
        path.TargetNodeId = OnPremNode;
        path.Hops.Add(Hop(subnet.Id, subnet.Name, subnet.Prefix));

        var gateways = index.GatewaysFor(vnet).ToList();
        var extPeer = index.ExternalGatewayPeering(vnet);
        var hub = index.HubFor(vnet);
        var prefixes = OnPremPrefixes(vnet, routes).ToList();

        if (gateways.Count == 0 && extPeer is null && hub is null)
        {
            // A UDR may still send traffic to an appliance that knows the way (e.g. an SD-WAN NVA).
            sp.OnPremises = OnPremRoute.NoHybridConnectivity;
            path.Summary = "No VPN or ExpressRoute gateway reachable from this VNet";
            path.TargetNodeId = null;
            return;
        }

        if (prefixes.Count == 0)
        {
            // Prefixes unknown (ExpressRoute without learned routes, or gateway outside scope).
            var rt = subnet.RouteTableId is null ? null : index.RouteTables.GetValueOrDefault(subnet.RouteTableId);
            bool propagate = rt is null || !rt.DisableBgpRoutePropagation;
            var gw = gateways.Select(g => g.Gateway).OrderByDescending(g => g.IsExpressRoute).FirstOrDefault();
            if (!propagate)
            {
                // Use a UDR that points private space outside every known VNet at an appliance: that is
                // almost always the on-premises route. Otherwise probe a private address.
                var known = index.Inventory.VirtualNetworks.SelectMany(v => v.AddressPrefixes.Concat(v.Peerings.SelectMany(index.RemotePrefixes)))
                    .Select(x => IpPrefix.TryParse(x, out var kp) ? kp : (IpPrefix?)null).Where(x => x is not null).Select(x => x!.Value).ToList();
                var candidate = routes.Where(x => x.Source == "User" && x.NextHopType == "VirtualAppliance" && x.AddressPrefix != "0.0.0.0/0")
                    .Select(x => IpPrefix.TryParse(x.AddressPrefix, out var cp) ? cp : (IpPrefix?)null)
                    .FirstOrDefault(x => x is not null && !known.Any(k => k.Overlaps(x.Value)));
                var r = RouteResolver.Match(routes, candidate?.ProbeAddress ?? "10.255.255.4");
                if (r?.NextHopType == "VirtualAppliance")
                {
                    ApplianceThenGateway(r, vnet, sp, path, gw);
                    path.Summary += candidate is null ? " (on-premises prefixes not known: computed from a private-range probe)" : $" (on-premises assumed to be {candidate})";
                    return;
                }
                sp.OnPremises = OnPremRoute.NoRoute;
                path.Summary = "No route: BGP propagation is off and no UDR covers on-premises";
                path.DecidingRoute = r;
                path.TargetNodeId = null;
                return;
            }
            if (gw is not null)
            {
                sp.OnPremises = gw.IsExpressRoute ? OnPremRoute.ExpressRoute : OnPremRoute.SiteToSiteVpn;
                AddGatewayHops(path, gw);
                path.Summary = $"{(gw.IsExpressRoute ? "ExpressRoute" : "Site-to-site VPN")} via {gw.Name} (prefixes learned over BGP, not fetched)";
                return;
            }
            sp.OnPremises = hub is not null ? OnPremRoute.VirtualWanHub : OnPremRoute.ExternalAppliance;
            path.PartlyOutsideScope = extPeer is not null;
            if (extPeer is not null) path.Hops.Add(Hop(extPeer.RemoteVnetId, ResourceIds.NameOf(extPeer.RemoteVnetId), "remote gateway (external)", true));
            if (hub is not null) path.Hops.Add(Hop(hub.Id, hub.Name, "Virtual WAN hub"));
            path.Hops.Add(Hop(OnPremNode, "On-premises", ""));
            path.Summary = hub is not null ? $"Virtual WAN hub {hub.Name}" : "Remote gateway in a peered VNet outside scope (partly outside scope)";
            return;
        }

        var probe = IpPrefix.Parse(prefixes[0]).ProbeAddress;
        var route = RouteResolver.Match(routes, probe);
        path.DecidingRoute = route;
        switch (route?.NextHopType)
        {
            case "VirtualNetworkGateway":
                var gw = GatewayFor(route, vnet);
                sp.OnPremises = gw?.IsExpressRoute == true ? OnPremRoute.ExpressRoute : OnPremRoute.SiteToSiteVpn;
                if (gw is not null) AddGatewayHops(path, gw); else path.Hops.Add(Hop(OnPremNode, "On-premises", ""));
                path.Summary = $"{(gw?.IsExpressRoute == true ? "ExpressRoute" : "Site-to-site VPN")} via {gw?.Name ?? "gateway"}";
                break;
            case "VirtualAppliance":
                var gw2 = gateways.Select(g => g.Gateway).OrderByDescending(g => g.IsExpressRoute).FirstOrDefault();
                ApplianceThenGateway(route, vnet, sp, path, gw2);
                break;
            default:
                sp.OnPremises = OnPremRoute.NoRoute;
                path.TargetNodeId = null;
                path.Summary = route is null ? $"No route to {prefixes[0]}"
                    : $"No route: {prefixes[0]} matches {route.AddressPrefix} → {route.NextHopType}";
                break;
        }
    }

    private void ApplianceThenGateway(ComputedRoute route, VirtualNetwork vnet, SubnetPaths sp, ResolvedPath path, VirtualNetworkGateway? gw)
    {
        ClassifyAppliance(route, vnet, path, out var kind, out var outside);
        path.PartlyOutsideScope = outside;
        sp.OnPremises = kind switch
        {
            IpOwnerKind.AzureFirewall => OnPremRoute.AzureFirewallThenGateway,
            IpOwnerKind.HubFirewall => OnPremRoute.VirtualWanHub,
            IpOwnerKind.Nva or IpOwnerKind.LoadBalancedNva => OnPremRoute.NvaThenGateway,
            _ => outside ? OnPremRoute.ExternalAppliance : OnPremRoute.NvaThenGateway,
        };
        var label = path.Hops[^1].Label;
        if (gw is not null) AddGatewayHops(path, gw); else path.Hops.Add(Hop(OnPremNode, "On-premises", ""));
        var via = gw is null ? "" : $" then {(gw.IsExpressRoute ? "ExpressRoute" : "VPN")} gateway {gw.Name}";
        path.Summary = sp.OnPremises switch
        {
            OnPremRoute.AzureFirewallThenGateway => $"Azure Firewall {label}{via}",
            OnPremRoute.NvaThenGateway => $"NVA {label}{via}",
            OnPremRoute.VirtualWanHub => $"Secured hub firewall {label}",
            _ => $"External appliance {route.NextHopIp}{via} (partly outside scope)",
        };
    }

    private void AddGatewayHops(ResolvedPath path, VirtualNetworkGateway gw)
    {
        path.Hops.Add(Hop(gw.Id, gw.Name, $"{(gw.IsExpressRoute ? "ExpressRoute" : "VPN")} · {gw.Sku}{(gw.ActiveActive ? " · active-active" : "")}"));
        foreach (var c in index.ConnectionsOf(gw).OrderByDescending(c => c.ConnectionType == "ExpressRoute").ThenBy(c => c.Name))
        {
            if (c.ExpressRouteCircuitId is not null)
            {
                var circuit = index.Circuits.GetValueOrDefault(c.ExpressRouteCircuitId);
                path.Hops.Add(Hop(c.ExpressRouteCircuitId, ResourceIds.NameOf(c.ExpressRouteCircuitId),
                    circuit is null ? "circuit (external)" : $"{circuit.ServiceProvider} {circuit.PeeringLocation} · {circuit.BandwidthMbps} Mbps", circuit is null));
                break;
            }
        }
        path.Hops.Add(Hop(OnPremNode, "On-premises", ""));
    }

    // ----- East-west -----

    private void ClassifyEastWest(VirtualNetwork vnet, SubnetPaths sp, List<ComputedRoute> routes)
    {
        var done = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var peer in vnet.Peerings.OrderBy(p => p.RemoteVnetId, StringComparer.OrdinalIgnoreCase))
        {
            done.Add(peer.RemoteVnetId);
            var ew = new EastWestPath
            {
                RemoteVnetId = peer.RemoteVnetId, RemoteVnetName = ResourceIds.NameOf(peer.RemoteVnetId),
                PartlyOutsideScope = !index.Vnets.ContainsKey(peer.RemoteVnetId),
            };
            if (!NetworkIndex.IsConnected(peer))
            {
                ew.Route = EastWestRoute.PeeringNotConnected;
                ew.Summary = $"Peering {peer.Name} is {peer.PeeringState}";
            }
            else
            {
                var prefix = index.RemotePrefixes(peer).FirstOrDefault();
                var r = prefix is null ? null : RouteResolver.Match(routes, IpPrefix.Parse(prefix).ProbeAddress);
                SetEastWest(ew, r, vnet);
            }
            sp.EastWest.Add(ew);
        }

        // Transitive spoke-to-spoke through an appliance (for example via the hub firewall).
        foreach (var other in index.Inventory.VirtualNetworks.Where(v => !v.Id.Equals(vnet.Id, StringComparison.OrdinalIgnoreCase) && !done.Contains(v.Id)))
        {
            var prefix = other.AddressPrefixes.FirstOrDefault();
            if (prefix is null || !IpPrefix.TryParse(prefix, out var pp)) continue;
            var r = RouteResolver.Match(routes, pp.ProbeAddress);
            if (r?.NextHopType != "VirtualAppliance") continue;
            var ew = new EastWestPath { RemoteVnetId = other.Id, RemoteVnetName = other.Name };
            SetEastWest(ew, r, vnet);
            sp.EastWest.Add(ew);
        }
    }

    private void SetEastWest(EastWestPath ew, ComputedRoute? r, VirtualNetwork vnet)
    {
        switch (r?.NextHopType)
        {
            case "VNetPeering":
            case "VnetLocal":
            case "InterfaceEndpoint":
                ew.Route = EastWestRoute.DirectPeering;
                ew.Summary = "Direct peering";
                break;
            case "VirtualAppliance":
                var owner = index.OwnerOf(r.NextHopIp);
                ew.ViaNodeId = owner?.Id;
                ew.Route = owner?.Kind switch
                {
                    IpOwnerKind.AzureFirewall => EastWestRoute.ViaAzureFirewall,
                    IpOwnerKind.HubFirewall => EastWestRoute.ViaVirtualWanHub,
                    _ => EastWestRoute.ViaNva,
                };
                ew.PartlyOutsideScope |= owner is null;
                ew.Summary = owner is null ? $"Via appliance {r.NextHopIp} (not in scope)" : $"Via {owner.Name}";
                // The appliance forwards into the remote VNet, which needs allowForwardedTraffic on its peering to the appliance's VNet.
                if (index.VnetOfOwner(owner) is { } applianceVnet && !applianceVnet.Equals(ew.RemoteVnetId, StringComparison.OrdinalIgnoreCase)
                    && index.Vnets.TryGetValue(ew.RemoteVnetId, out var remote)
                    && remote.Peerings.FirstOrDefault(x => x.RemoteVnetId.Equals(applianceVnet, StringComparison.OrdinalIgnoreCase)) is { AllowForwardedTraffic: false } inbound)
                {
                    ew.ForwardingBlocked = true;
                    ew.Summary += $", but peering {inbound.Name} on {remote.Name} doesn't allow forwarded traffic, so it is dropped";
                }
                break;
            default:
                ew.Route = EastWestRoute.NoRoute;
                ew.Summary = r is null ? "No route" : $"Next hop {r.NextHopType}";
                break;
        }
    }

    // ----- helpers -----

    private void ClassifyAppliance(ComputedRoute route, VirtualNetwork vnet, ResolvedPath path, out IpOwnerKind kind, out bool outside)
    {
        var owner = index.OwnerOf(route.NextHopIp);
        outside = false;
        kind = owner?.Kind ?? IpOwnerKind.None;
        if (owner is not null)
        {
            var detail = owner.Kind switch
            {
                IpOwnerKind.AzureFirewall or IpOwnerKind.HubFirewall => FirewallDetail(owner.Id),
                IpOwnerKind.LoadBalancedNva => $"internal load balancer {route.NextHopIp} in front of NVAs",
                _ => $"virtual appliance {route.NextHopIp}",
            };
            if (NvaVendors.OfOwner(index, owner) is { } product) detail += $" · {product}; its rules live in the appliance, outside Azure";
            path.Hops.Add(Hop(owner.Id, owner.Name, detail));
            return;
        }
        var where = route.NextHopIp is null ? null : index.VnetContaining(route.NextHopIp);
        // Unknown IP: outside scope if it sits in a peer we cannot read, or if this VNet has such peers.
        var externalPeer = vnet.Peerings.FirstOrDefault(p => !index.Vnets.ContainsKey(p.RemoteVnetId));
        outside = where is { InScope: false } || (where is null && externalPeer is not null);
        if (outside)
        {
            var inVnet = where is { InScope: false } ? where.Value.VnetId : externalPeer!.RemoteVnetId;
            path.Hops.Add(Hop($"external:{route.NextHopIp}", route.NextHopIp ?? "appliance",
                $"external virtual appliance, probably in {ResourceIds.NameOf(inVnet)}", true));
        }
        else
        {
            path.Hops.Add(Hop($"missing:{route.NextHopIp}", route.NextHopIp ?? "appliance", "next hop IP not found on any NIC, firewall or load balancer", false));
        }
    }

    private string FirewallDetail(string id)
    {
        if (!index.Firewalls.TryGetValue(id, out var fw)) return "";
        var policy = fw.FirewallPolicyId is null ? "classic rules" : $"policy {ResourceIds.NameOf(fw.FirewallPolicyId)}";
        return $"{fw.SkuTier} · {fw.PrivateIpAddress} · {policy}";
    }

    private VirtualNetworkGateway? GatewayFor(ComputedRoute route, VirtualNetwork vnet)
    {
        if (route.OriginId is not null && index.Gateways.TryGetValue(route.OriginId, out var g)) return g;
        return index.GatewaysFor(vnet).Select(x => x.Gateway).OrderByDescending(x => x.IsExpressRoute).FirstOrDefault();
    }

    private string PublicIpsText(IEnumerable<string> ids) =>
        string.Join(", ", ids.Select(id => index.PublicIps.TryGetValue(id, out var p) && p.IpAddress is not null ? $"{p.Name} {p.IpAddress}" : ResourceIds.NameOf(id)));

    /// <summary>
    /// The VirtualNetwork service tag: the VNet's space, peered and gateway-connected prefixes, and prefixes used
    /// on user-defined routes (per the service tags docs). With a 0.0.0.0/0 UDR or a 0.0.0.0/0 learned from a
    /// gateway (forced tunnelling), the tag includes 0.0.0.0/0, so VirtualNetwork rules match internet traffic too.
    /// </summary>
    internal static List<string> VnetServiceTagSpace(VirtualNetwork vnet, List<ComputedRoute> routes) =>
        routes.Where(r => r.State == "Active" && (r.Source == "User" || r.NextHopType is "VnetLocal" or "VNetPeering" or "VirtualNetworkGateway"))
            .Select(r => r.AddressPrefix).Concat(vnet.AddressPrefixes).Distinct().ToList();

    private void ApplyPolicy(Subnet subnet, SubnetPaths sp)
    {
        if (NetworkIndex.PlatformSubnets.Contains(subnet.Name) || !index.AnyFirewallOrNva)
        {
            sp.PolicyCheck = "NotApplicable";
            sp.PolicyNote = NetworkIndex.PlatformSubnets.Contains(subnet.Name) ? "Platform subnet" : "No firewall or NVA in scope";
            return;
        }
        switch (sp.Internet)
        {
            case InternetEgress.NativeInternet:
            case InternetEgress.NatGateway:
            case InternetEgress.InstancePublicIp:
            case InternetEgress.LoadBalancerOutbound:
                sp.PolicyCheck = "Bypass";
                sp.PolicyNote = sp.Internet switch
                {
                    InternetEgress.NatGateway => "Egresses via NAT gateway, bypasses the firewall",
                    InternetEgress.InstancePublicIp => "Egresses via instance public IPs, bypasses the firewall",
                    InternetEgress.LoadBalancerOutbound => "Egresses via load balancer outbound, bypasses the firewall",
                    _ => "Egresses natively, bypasses the firewall",
                };
                break;
            case InternetEgress.Blocked:
            case InternetEgress.NoOutbound:
                sp.PolicyCheck = "Ok";
                sp.PolicyNote = sp.Internet == InternetEgress.NoOutbound ? "No outbound internet" : "Internet blocked";
                break;
            default:
                sp.PolicyCheck = "Ok";
                sp.PolicyNote = "Egresses through an inspected hop";
                break;
        }
    }

    private static PathHop Hop(string id, string label, string detail, bool external = false) =>
        new() { NodeId = id, Label = label, Detail = detail, External = external };
}
