using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

/// <summary>Runs path classification and the findings checks over a snapshot's inventory.</summary>
public static class Analyzer
{
    public static void Analyze(Snapshot snapshot)
    {
        var index = new NetworkIndex(snapshot.Inventory);
        snapshot.Paths = new PathClassifier(index).ClassifyAll();
        snapshot.Findings = FindingsEngine.Run(index, snapshot.Paths);
    }
}

public static class FindingsEngine
{
    public static List<Finding> Run(NetworkIndex index, List<SubnetPaths> paths)
    {
        var f = new List<Finding>();
        var inv = index.Inventory;
        var resolver = new RouteResolver(index);
        bool anyFirewall = index.AnyFirewallOrNva;

        foreach (var p in paths)
        {
            var sn = index.Subnets[p.SubnetId];
            bool platform = NetworkIndex.PlatformSubnets.Contains(sn.Name);

            // Default outbound access is only given to VMs: a subnet with none has no internet path today.
            bool noVms = p.Internet == InternetEgress.NativeInternet && !index.NicsIn(sn.Id).Any(n => n.PrivateEndpointId is null);
            if (!platform && !noVms && anyFirewall && p.Internet is InternetEgress.NativeInternet or InternetEgress.NatGateway or InternetEgress.InstancePublicIp or InternetEgress.LoadBalancerOutbound)
                f.Add(New("EGRESS-BYPASS", Severity.High, $"{sn.Name} bypasses the firewall for internet traffic",
                    $"{p.InternetPath.Summary}. A firewall or NVA exists in scope, but this subnet's 0.0.0.0/0 route is {Describe(p.InternetPath.DecidingRoute)}.", sn.Id));

            if (!platform && p.Internet == InternetEgress.NativeInternet && sn.DefaultOutboundAccess != false)
                f.Add(noVms
                    ? New("DEFAULT-OUTBOUND", Severity.Low, $"{sn.Name} would give new VMs default outbound access",
                        $"There are no VMs in it today, so nothing reaches the internet from it. But its defaultOutboundAccess is {(sn.DefaultOutboundAccess == true ? "true" : "not set (the pre-2026 default)")} and it has no NAT gateway or route to a firewall, so a VM added later would get a Microsoft-owned public IP. Mark the subnet private, or add a NAT gateway or a route through the firewall.", sn.Id)
                    : New("DEFAULT-OUTBOUND", Severity.Medium, $"{sn.Name} relies on default outbound access",
                        $"VMs here have no NAT gateway, public IP or load balancer outbound rule, and the subnet's defaultOutboundAccess is {(sn.DefaultOutboundAccess == true ? "true" : "not set (the pre-2026 default)")}, so Azure gives them a Microsoft-owned public IP. Default outbound access is being retired and is off for new VNets; add a NAT gateway or route through the firewall.", sn.Id));

            if (!platform && p.Internet == InternetEgress.NoOutbound && index.NicsIn(sn.Id).Count > 0)
                f.Add(New("NO-OUTBOUND", Severity.Info, $"{sn.Name} has no internet egress",
                    "Default outbound access is off on this private subnet, and there is no NAT gateway, instance public IP, load balancer outbound rule or route to a firewall. VMs here can't reach the internet, including Windows Update and activation, unless that is intended.", sn.Id));

            foreach (var se in p.PaasPaths.Where(x => x.Kind == PaasKind.ServiceEndpoint && x.BypassesInspection))
                f.Add(New("SERVICE-ENDPOINT-BYPASS", Severity.Medium, $"{sn.Name} reaches {se.Name} around the firewall",
                    $"The subnet's internet traffic goes through {p.InternetPath.Summary}, but the {se.Name} service endpoint sends that service's traffic straight from the subnet. Use a private endpoint, or accept and document it.", sn.Id));
            var peBypass = p.PaasPaths.Where(x => x.Kind == PaasKind.PrivateEndpoint && x.BypassesInspection).ToList();
            if (peBypass.Count > 0)
                f.Add(New("PRIVATE-ENDPOINT-BYPASS", Severity.Medium, $"{sn.Name} reaches {peBypass.Count} private endpoint{(peBypass.Count == 1 ? "" : "s")} around the firewall",
                    $"UDRs send this range through an appliance, but each private endpoint's /32 route wins: {string.Join("; ", peBypass.Take(3).Select(x => $"{x.Name} {x.Address}"))}{(peBypass.Count > 3 ? "; …" : "")}. Turn on private endpoint network policies (route tables) on the endpoints' subnets if this traffic should be inspected.", sn.Id));

            if (p.InternetPath.Hops.Any(h => h.NodeId.StartsWith("missing:")) || p.OnPremisesPath.Hops.Any(h => h.NodeId.StartsWith("missing:")))
            {
                var ip = (p.InternetPath.DecidingRoute ?? p.OnPremisesPath.DecidingRoute)?.NextHopIp;
                f.Add(New("UDR-NEXTHOP-MISSING", Severity.High, $"{sn.Name} routes to {ip}, which nothing in scope owns",
                    "The UDR next hop IP does not belong to any NIC, firewall or load balancer that was read. Traffic may be dropped.", sn.RouteTableId ?? sn.Id));
            }

            if (!platform && p.OnPremises == OnPremRoute.NoRoute)
            {
                var rt = sn.RouteTableId is null ? null : index.RouteTables.GetValueOrDefault(sn.RouteTableId);
                f.Add(New("ONPREM-NO-ROUTE", Severity.Medium, $"{sn.Name} has no route to on-premises",
                    rt?.DisableBgpRoutePropagation == true
                        ? $"Gateway route propagation is disabled on {rt.Name} and no UDR covers the on-premises prefixes."
                        : p.OnPremisesPath.Summary, sn.Id));
            }

            if (!platform && sn.NetworkSecurityGroupId is null && sn.Delegations.Count == 0)
                f.Add(New("SUBNET-NO-NSG", Severity.Low, $"{sn.Name} has no NSG", "No network security group is attached to the subnet.", sn.Id));

            if (p.InternetPath.PartlyOutsideScope || p.OnPremisesPath.PartlyOutsideScope)
                f.Add(New("PARTLY-OUT-OF-SCOPE", Severity.Info, $"{sn.Name} has paths through resources outside scope",
                    "Part of this path runs through a resource in another subscription. It is classified from what is visible.", sn.Id));

            if (!platform && p.OnPremises is OnPremRoute.AzureFirewallThenGateway or OnPremRoute.NvaThenGateway or OnPremRoute.ExpressRoute or OnPremRoute.SiteToSiteVpn)
                CheckAsymmetric(index, resolver, p, sn, f);
        }

        // Peerings
        foreach (var v in inv.VirtualNetworks)
            foreach (var peer in v.Peerings.Where(x => !NetworkIndex.IsConnected(x)))
                f.Add(New("PEERING-NOT-CONNECTED", Severity.Medium, $"Peering {peer.Name} on {v.Name} is {peer.PeeringState}",
                    $"Traffic to {ResourceIds.NameOf(peer.RemoteVnetId)} will not flow until both sides are connected.", peer.Id));

        // VirtualNetwork tag widened to 0.0.0.0/0 by a default UDR or forced tunnelling
        var tagInfoVnets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in paths)
        {
            var sn = index.Subnets[p.SubnetId];
            if (NsgEvaluator.TagDefaultReason(p.RouteTable, sn.RouteTableId) is not { } why) continue;
            var nsgIds = new[] { sn.NetworkSecurityGroupId }.Concat(index.NicsIn(sn.Id).Select(n => n.NetworkSecurityGroupId))
                .Where(x => x is not null).Select(x => x!).Distinct(StringComparer.OrdinalIgnoreCase);
            var custom = nsgIds.Select(id => index.Nsgs.GetValueOrDefault(id)).Where(n => n is not null)
                .SelectMany(n => n!.Rules.Where(r => !r.IsDefault && r.Access.Equals("Allow", StringComparison.OrdinalIgnoreCase) && NsgEvaluator.UsesVirtualNetworkTag(r))
                    .Select(r => $"{n.Name}/{r.Name} ({r.Direction.ToLowerInvariant()}, priority {r.Priority})"))
                .Distinct().ToList();
            if (custom.Count > 0)
                f.Add(New("VNET-TAG-INCLUDES-DEFAULT", Severity.Medium, $"VirtualNetwork rules on {sn.Name} also match the internet",
                    $"Because of {why}, the VirtualNetwork service tag on {sn.Name} includes 0.0.0.0/0. These allow rules therefore also allow internet traffic: {string.Join(", ", custom.Take(5))}{(custom.Count > 5 ? ", …" : "")}. "
                    + "Use explicit prefixes (or the VNet and peer ranges) instead of VirtualNetwork if they are meant for internal traffic only.", sn.Id));
            else if (tagInfoVnets.Add(sn.VnetId))
                f.Add(New("VNET-TAG-INCLUDES-DEFAULT", Severity.Info, $"VirtualNetwork includes 0.0.0.0/0 in {ResourceIds.NameOf(sn.VnetId)}",
                    $"Because of {why}, the VirtualNetwork service tag on {sn.Name} (and other subnets with the same default route) includes 0.0.0.0/0, so the default AllowVnetOutBound rule also allows internet-bound traffic. No custom rule relies on the tag here.", sn.VnetId));
        }

        // Possible BGP default route, one finding per VNet
        foreach (var g in paths.Where(p => p.PossibleBgpDefault).GroupBy(p => p.VnetId, StringComparer.OrdinalIgnoreCase))
        {
            var names = g.Select(p => p.SubnetName).OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToList();
            bool firewall = names.Contains("AzureFirewallSubnet", StringComparer.OrdinalIgnoreCase);
            var bgp = New("BGP-DEFAULT-POSSIBLE", firewall ? Severity.Medium : Severity.Info, $"{ResourceIds.NameOf(g.Key)} could get a default route from on-premises (inferred)",
                "Inferred: a gateway is present and route propagation is on; grant the opt-in role to confirm. "
                + $"{string.Join(", ", names.Take(5))}{(names.Count > 5 ? ", …" : "")} reach the internet on the system 0.0.0.0/0 route, and a BGP gateway propagates routes to them. If on-premises advertises 0.0.0.0/0, that traffic goes on-premises instead. "
                + (firewall ? "That includes AzureFirewallSubnet, which breaks the firewall's own internet access unless it uses forced tunnelling. " : "")
                + "Scan with effective routes (the custom role) to confirm, or set a UDR or turn off gateway route propagation.", g.Key);
            bgp.Inferred = true;
            f.Add(bgp);
        }

        // Gateway transit and peering sync
        foreach (var v in inv.VirtualNetworks)
            foreach (var peer in v.Peerings.Where(NetworkIndex.IsConnected))
            {
                var back = index.ReversePeering(v, peer);
                var remoteName = ResourceIds.NameOf(peer.RemoteVnetId);
                if (peer.UseRemoteGateways && back is { AllowGatewayTransit: false })
                    f.Add(New("GATEWAY-TRANSIT-OFF", Severity.Medium, $"{v.Name} uses {remoteName}'s gateway, but {back.Name} doesn't allow gateway transit",
                        $"Peering {peer.Name} has useRemoteGateways on, but the other side doesn't have allowGatewayTransit, so {v.Name} learns no on-premises routes through {remoteName}.", peer.Id));
                else if (!peer.UseRemoteGateways && back is { AllowGatewayTransit: true }
                    && inv.Gateways.Any(g => g.VnetId.Equals(peer.RemoteVnetId, StringComparison.OrdinalIgnoreCase))
                    && !inv.Gateways.Any(g => g.VnetId.Equals(v.Id, StringComparison.OrdinalIgnoreCase)))
                    f.Add(New("HUB-GATEWAY-UNUSED", Severity.Low, $"{v.Name} doesn't use {remoteName}'s gateway",
                        $"{back.Name} offers gateway transit, but useRemoteGateways is off on {peer.Name}, so {v.Name} gets no on-premises routes over BGP and needs UDRs instead.", peer.Id));
                if (peer.PeeringSyncLevel.Length > 0 && !peer.PeeringSyncLevel.Equals("FullyInSync", StringComparison.OrdinalIgnoreCase))
                    f.Add(New("PEERING-OUT-OF-SYNC", Severity.Medium, $"Peering {peer.Name} on {v.Name} is {peer.PeeringSyncLevel}",
                        $"An address space changed on one side and the peering hasn't been synced, so routes to {remoteName} may be stale or missing. Sync the peering.", peer.Id));
            }

        // Forwarded traffic refused by the receiving VNet's peering (one finding per VNet pair)
        var forwarding = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in paths)
            foreach (var ew in p.EastWest.Where(e => e.ForwardingBlocked))
                if (forwarding.Add($"{p.VnetId}|{ew.RemoteVnetId}"))
                    f.Add(New("FORWARDED-TRAFFIC-BLOCKED", Severity.High, $"{ResourceIds.NameOf(p.VnetId)} to {ew.RemoteVnetName} is dropped at the peering",
                        $"{ew.Summary}. Turn on allowForwardedTraffic on {ew.RemoteVnetName}'s peering to the appliance's VNet.", ew.RemoteVnetId));

        // Overlapping address spaces
        var vnets = inv.VirtualNetworks.OrderBy(v => v.Id, StringComparer.OrdinalIgnoreCase).ToList();
        for (int i = 0; i < vnets.Count; i++)
            for (int j = i + 1; j < vnets.Count; j++)
                foreach (var a in vnets[i].AddressPrefixes)
                    foreach (var b in vnets[j].AddressPrefixes)
                        if (IpPrefix.TryParse(a, out var pa) && IpPrefix.TryParse(b, out var pb) && pa.Overlaps(pb))
                        {
                            bool peered = vnets[i].Peerings.Any(p => p.RemoteVnetId.Equals(vnets[j].Id, StringComparison.OrdinalIgnoreCase));
                            f.Add(New("ADDRESS-OVERLAP", peered ? Severity.High : Severity.Medium,
                                $"{vnets[i].Name} ({a}) overlaps {vnets[j].Name} ({b})",
                                peered ? "The VNets are peered, which Azure blocks for overlapping ranges." : "These VNets cannot be peered or routed to each other without NAT.", vnets[i].Id));
                        }

        // On-premises prefixes overlapping Azure address space
        foreach (var lng in inv.LocalGateways)
            foreach (var lp in lng.AddressPrefixes)
                foreach (var v in vnets)
                    foreach (var vp in v.AddressPrefixes)
                        if (IpPrefix.TryParse(lp, out var a) && IpPrefix.TryParse(vp, out var b) && a.Overlaps(b))
                            f.Add(New("ONPREM-OVERLAP", Severity.Medium, $"On-premises prefix {lp} ({lng.Name}) overlaps {v.Name} ({vp})",
                                "Overlapping on-premises and Azure ranges make routing ambiguous.", lng.Id));

        // NSGs open to the internet
        foreach (var nsg in inv.NetworkSecurityGroups)
            foreach (var r in NsgEvaluator.RiskyInbound(nsg))
                f.Add(New("NSG-OPEN-INBOUND", Severity.High, $"{nsg.Name} rule {r.Name} allows {string.Join(",", r.DestinationPortRanges)} from the internet",
                    $"Inbound Allow from {string.Join(",", r.SourceAddressPrefixes)} at priority {r.Priority}.", nsg.Id));

        // NSG rules that can never match
        foreach (var nsg in inv.NetworkSecurityGroups)
            foreach (var (rule, by) in NsgEvaluator.Shadowed(nsg))
                f.Add(New("NSG-SHADOWED-RULE", Severity.Low, $"{nsg.Name} rule {rule.Name} never matches",
                    $"{rule.Direction} rule {rule.Name} ({rule.Access}, {rule.Priority}) is fully covered by {by.Name} ({by.Access}, {by.Priority})"
                    + (rule.Access.Equals(by.Access, StringComparison.OrdinalIgnoreCase) ? ", so it is redundant." : ", so its intent is overridden."), nsg.Id));

        // Hybrid connections
        foreach (var c in inv.Connections.Where(c => c.ConnectionStatus.Length > 0 && !c.ConnectionStatus.Equals("Connected", StringComparison.OrdinalIgnoreCase)))
            f.Add(New("CONNECTION-DOWN", Severity.Medium, $"Connection {c.Name} is {c.ConnectionStatus}",
                $"{c.ConnectionType} connection from {ResourceIds.NameOf(c.GatewayId ?? "")}.", c.Id));

        foreach (var c in inv.Circuits.Where(c => c.ServiceProviderProvisioningState.Length > 0 && !c.ServiceProviderProvisioningState.Equals("Provisioned", StringComparison.OrdinalIgnoreCase)))
            f.Add(New("CIRCUIT-NOT-PROVISIONED", Severity.Medium, $"ExpressRoute circuit {c.Name} is {c.ServiceProviderProvisioningState} at the provider", "", c.Id));

        f.AddRange(AppGatewayFindings(index));
        f.AddRange(PaasExposure.Findings(inv));
        f.AddRange(EntryExposure.Findings(inv));
        f.AddRange(EdgeProtection.Findings(index));
        f.AddRange(DnsResolution.Findings(index));
        f.AddRange(RouteServers.Findings(index));
        f.AddRange(FlowLogs.Findings(index));
        f.AddRange(AdminRules.Findings(index));
        f.AddRange(MixedEgress.Findings(index, paths));
        f.AddRange(UnprotectedNics.Findings(index));

        foreach (var x in f) x.SubscriptionId ??= ResourceIds.SubscriptionOf(x.ResourceId);
        return f.OrderByDescending(x => x.Severity).ThenBy(x => x.Code).ThenBy(x => x.Title, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>
    /// Compares the spoke's route to on-premises with the GatewaySubnet's route back to the spoke.
    /// If exactly one direction goes through an appliance, the firewall sees half the flow and drops it.
    /// </summary>
    private static void CheckAsymmetric(NetworkIndex index, RouteResolver resolver, SubnetPaths p, Subnet sn, List<Finding> f)
    {
        var gwHop = p.OnPremisesPath.Hops.FirstOrDefault(h => index.Gateways.ContainsKey(h.NodeId));
        if (gwHop is null) return;
        var gw = index.Gateways[gwHop.NodeId];
        if (gw.SubnetId is null || !index.Subnets.TryGetValue(gw.SubnetId, out var gwSubnet)) return;
        var routes = resolver.Compute(gwSubnet);
        var back = RouteResolver.Match(routes, IpPrefix.TryParse(sn.Prefix, out var pp) ? pp.ProbeAddress : sn.Prefix);
        bool outViaAppliance = p.OnPremises is OnPremRoute.AzureFirewallThenGateway or OnPremRoute.NvaThenGateway;
        bool backViaAppliance = back?.NextHopType == "VirtualAppliance";
        if (outViaAppliance && !backViaAppliance)
            f.Add(New("ASYMMETRIC-ROUTING", Severity.High, $"Return traffic from on-premises to {sn.Name} skips the firewall",
                $"{sn.Name} sends on-premises traffic through the firewall, but {gwSubnet.Name} routes {sn.Prefix} via {Describe(back)}. Add a UDR on the GatewaySubnet pointing {sn.Prefix} at the firewall.", gwSubnet.Id));
        else if (!outViaAppliance && backViaAppliance)
            f.Add(New("ASYMMETRIC-ROUTING", Severity.High, $"Traffic from {sn.Name} to on-premises skips the firewall, but the return path uses it",
                $"{sn.Name} goes straight to {gw.Name}, while {gwSubnet.Name} sends {sn.Prefix} to {back!.NextHopIp}. The firewall only sees one direction and will drop the return traffic.", sn.Id));
    }

    private static string Describe(ComputedRoute? r) => r is null ? "no route"
        : $"{r.Source.ToLowerInvariant()} route {r.AddressPrefix} → {r.NextHopType}{(r.NextHopIp is null ? "" : " " + r.NextHopIp)}";

    private static IEnumerable<Finding> AppGatewayFindings(NetworkIndex index)
    {
        foreach (var a in index.Inventory.ApplicationGateways)
        {
            if (a.PublicIpIds.Count == 0) continue;
            var waf = AppGatewayWaf.Of(a, index.Inventory);
            if (waf.State == AppGatewayWafState.Off)
                yield return New("APPGW-NO-WAF", Severity.Medium, $"Application Gateway {a.Name} faces the internet with its WAF turned off",
                    $"WAF policy {waf.PolicyName} is disabled{(waf.Partial ? " and covers some of its listeners or paths" : "")}, so nothing inspects those requests. Turn the policy on, in prevention mode.", a.Id);
            else if (waf.State == AppGatewayWafState.None && waf.Partial)
                yield return New("APPGW-NO-WAF", Severity.Medium, $"Application Gateway {a.Name} has internet listeners without a WAF",
                    $"{a.ListenersWithoutPolicy} of its {a.ListenerCount} listeners have no WAF policy, and the gateway has none of its own. Put a WAF policy on the gateway, in prevention mode.", a.Id);
            else if (waf.State == AppGatewayWafState.None)
                yield return New("APPGW-NO-WAF", Severity.Medium, $"Application Gateway {a.Name} faces the internet without a WAF",
                    $"It has a public frontend and {a.ListenerCount} listener(s), but no WAF policy and no WAF configuration. Use the WAF_v2 SKU with a WAF policy in prevention mode.", a.Id);
            else if (waf.State == AppGatewayWafState.Detection)
                yield return New("APPGW-WAF-DETECTION", Severity.Low, $"Application Gateway {a.Name} WAF only detects",
                    $"{(waf.PolicyName is null ? "The WAF" : $"WAF policy {waf.PolicyName}")} is in detection mode{(waf.Partial ? " and covers some of its listeners or paths" : "")}, so it logs attacks but does not block them.", a.Id);
        }
    }

    private static Finding New(string code, Severity sev, string title, string detail, string id) =>
        new() { Code = code, Severity = sev, Title = title, Detail = detail, ResourceId = id };
}
