using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

/// <summary>
/// Builds the route table a subnet would get: system routes, gateway (BGP) routes and UDRs,
/// in Azure's precedence order. When an effective route table was fetched for a NIC in the
/// subnet, that is used instead and the result is marked verified (R-RBAC-2).
/// </summary>
public sealed class RouteResolver(NetworkIndex index)
{
    private static readonly string[] ReservedNone = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"];

    public sealed record Result(List<ComputedRoute> Routes, bool Verified, string? SampleNicId);

    public Result Resolve(Subnet subnet)
    {
        var nic = index.NicsIn(subnet.Id)
            .OrderBy(n => n.Name, StringComparer.OrdinalIgnoreCase)
            .FirstOrDefault(n => index.Inventory.EffectiveRoutes.ContainsKey(n.Id));
        if (nic is not null)
        {
            var eff = index.Inventory.EffectiveRoutes[nic.Id];
            var routes = eff.SelectMany(r => r.AddressPrefixes.Select(p => new ComputedRoute
            {
                Source = r.Source,
                AddressPrefix = p,
                NextHopType = NormalizeHop(r.NextHopType),
                NextHopIp = r.NextHopIpAddresses.FirstOrDefault(),
                State = r.State.Length == 0 ? "Active" : r.State,
            })).ToList();
            return new Result(routes, true, nic.Id);
        }
        return new Result(Compute(subnet), false, null);
    }

    // Hub subnets (firewall, gateway) carry a route per peered spoke and are looked up for every spoke, so cache them (P1-7).
    private readonly Dictionary<string, List<ComputedRoute>> _computed = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The computed route table for a subnet. Each call returns its own list; the routes themselves are shared.</summary>
    public List<ComputedRoute> Compute(Subnet subnet)
    {
        if (!_computed.TryGetValue(subnet.Id, out var cached)) _computed[subnet.Id] = cached = ComputeUncached(subnet);
        return [.. cached];
    }

    private List<ComputedRoute> ComputeUncached(Subnet subnet)
    {
        var routes = new List<ComputedRoute>();
        var vnet = index.VnetOf(subnet);
        var rt = subnet.RouteTableId is null ? null : index.RouteTables.GetValueOrDefault(subnet.RouteTableId);
        bool propagate = rt is null || !rt.DisableBgpRoutePropagation;

        if (vnet is not null)
        {
            foreach (var p in vnet.AddressPrefixes)
                routes.Add(new ComputedRoute { Source = "Default", AddressPrefix = p, NextHopType = "VnetLocal", OriginId = vnet.Id });

            foreach (var peer in vnet.Peerings.Where(p => rt?.DisablePeeringRoute != true && NetworkIndex.IsConnected(p) && !NetworkIndex.SubnetExcluded(p, subnet)))
                foreach (var p in index.RemotePrefixes(peer))
                    routes.Add(new ComputedRoute
                    {
                        Source = "Default", AddressPrefix = p, NextHopType = "VNetPeering", OriginId = peer.RemoteVnetId,
                        Note = $"peering to {ResourceIds.NameOf(peer.RemoteVnetId)}",
                    });

            routes.AddRange(PrivateEndpointRoutes(vnet, subnet, rt));

            if (propagate)
            {
                routes.AddRange(GatewayRoutes(vnet));
                routes.AddRange(RouteServerRoutes(vnet));
            }
        }

        routes.Add(new ComputedRoute { Source = "Default", AddressPrefix = "0.0.0.0/0", NextHopType = "Internet" });
        foreach (var p in ReservedNone)
            routes.Add(new ComputedRoute { Source = "Default", AddressPrefix = p, NextHopType = "None" });

        if (rt is not null)
            foreach (var r in rt.Routes)
                routes.Add(new ComputedRoute
                {
                    Source = "User", AddressPrefix = r.AddressPrefix, NextHopType = NormalizeHop(r.NextHopType),
                    NextHopIp = r.NextHopIpAddress, RouteName = r.Name, OriginId = rt.Id, Note = rt.Name,
                });

        // Equal prefixes: User beats gateway (BGP) beats system. VNet-local and peering routes
        // cannot be overridden by BGP, only by a UDR.
        // A UDR with the same prefix as a private endpoint's /32 is left out here: whether it overrides the endpoint
        // route depends on the endpoint subnet's route policies, which the private endpoint check below decides.
        foreach (var all in routes.GroupBy(r => Canon(r.AddressPrefix)))
        {
            var group = all.Any(r => r.NextHopType == "InterfaceEndpoint") ? all.Where(r => r.Source != "User").ToList() : all.ToList();
            if (group.Count == 0) continue;
            var winner = group.OrderBy(r => Rank(r)).First();
            foreach (var r in group.Where(r => r != winner))
                if (!(r.Source == "Default" && r.NextHopType is "VnetLocal" or "VNetPeering" && winner.Source == "VirtualNetworkGateway"))
                    r.State = "Invalid";
                else
                    winner.State = "Invalid";
        }
        // VNet-local and peering system routes are preferred over BGP routes even when the BGP prefix is longer
        // (learn.microsoft.com/azure/virtual-network/virtual-networks-udr-overview#how-azure-selects-routes-for-traffic-routing).
        // CIDRs either nest or are disjoint, so a BGP route that overlaps one of them from inside never wins.
        var preferredSystem = routes.Where(IsPreferredSystemRoute).Select(r => IpPrefix.TryParse(r.AddressPrefix, out var p) ? p : (IpPrefix?)null)
            .OfType<IpPrefix>().ToList();
        foreach (var bgp in routes.Where(r => r.Source == "VirtualNetworkGateway" && r.State == "Active"))
        {
            if (!IpPrefix.TryParse(bgp.AddressPrefix, out var bp)) continue;
            foreach (var sys in preferredSystem.Where(s => s.Contains(bp) && s.Length < bp.Length).Take(1))
            {
                bgp.State = "Invalid";
                bgp.Note = (bgp.Note is { Length: > 0 } n ? n + " " : "") + $"(VNet or peering route {sys} is preferred over BGP)";
            }
        }

        // A private endpoint's /32 wins over any UDR by prefix length, unless network policies are on for the
        // endpoint's subnet: then a UDR takes over if it covers the address and is at least as specific as the
        // hosting VNet's address-space prefix that holds the endpoint. A 0.0.0.0/0 UDR to a firewall never does
        // (learn.microsoft.com/azure/private-link/disable-private-endpoint-network-policy).
        foreach (var pe in routes.Where(r => r.NextHopType == "InterfaceEndpoint" && r.State == "Active").ToList())
        {
            var peNic = pe.OriginId is null ? null : index.Inventory.NetworkInterfaces.FirstOrDefault(n => string.Equals(n.PrivateEndpointId, pe.OriginId, StringComparison.OrdinalIgnoreCase));
            var peSubnet = peNic?.SubnetId is null ? null : index.Subnets.GetValueOrDefault(peNic.SubnetId);
            if (peSubnet?.PrivateEndpointRoutePolicies != true || !IpPrefix.TryParse(pe.AddressPrefix, out var pip)) continue;
            var space = HostingSpace(peSubnet, pip);
            if (space is null) continue;   // the hosting VNet's address space isn't known: Azure's default /32 stands
            var udr = routes.Where(r => r.Source == "User" && r.State == "Active" && IpPrefix.TryParse(r.AddressPrefix, out var up)
                    && up.Contains(pip) && up.Length >= space.Value.Length)
                .OrderByDescending(r => IpPrefix.Parse(r.AddressPrefix).Length).FirstOrDefault();
            if (udr is null) continue;
            pe.State = "Invalid";
            pe.Note += $" (overridden by UDR {udr.RouteName}: network policies are on for {peSubnet.Name})";
        }
        // An endpoint route that still stands beats a UDR with the same prefix (route policies off, or the hosting
        // address space unknown): Azure keeps the endpoint's /32.
        foreach (var pe in routes.Where(r => r.NextHopType == "InterfaceEndpoint" && r.State == "Active").ToList())
            foreach (var udr in routes.Where(r => r.Source == "User" && r.State == "Active" && Canon(r.AddressPrefix) == Canon(pe.AddressPrefix)))
            {
                udr.State = "Invalid";
                udr.Note = (udr.Note is { Length: > 0 } n ? n + " " : "") + "(the private endpoint route stands: network policies are off for its subnet)";
            }
        return routes;
    }

    /// <summary>The address-space prefix of the endpoint's hosting VNet that holds the endpoint's address (the most specific if several do).</summary>
    private IpPrefix? HostingSpace(Subnet peSubnet, IpPrefix address)
    {
        var host = index.VnetOf(peSubnet);
        if (host is null) return null;
        return host.AddressPrefixes.Select(p => IpPrefix.TryParse(p, out var sp) ? sp : (IpPrefix?)null).OfType<IpPrefix>()
            .Where(sp => sp.Contains(address)).OrderByDescending(sp => sp.Length).Cast<IpPrefix?>().FirstOrDefault();
    }

    /// <summary>System routes Azure prefers over BGP regardless of prefix length: VNet-local and peering.</summary>
    private static bool IsPreferredSystemRoute(ComputedRoute r) =>
        r.Source == "Default" && r.NextHopType is "VnetLocal" or "VNetPeering" && IpPrefix.TryParse(r.AddressPrefix, out _);

    /// <summary>/32 routes for private endpoints in this VNet and in VNets it has peering routes to.</summary>
    private IEnumerable<ComputedRoute> PrivateEndpointRoutes(VirtualNetwork vnet, Subnet subnet, RouteTable? rt)
    {
        var vnets = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { vnet.Id };
        if (rt?.DisablePeeringRoute != true)
            foreach (var p in vnet.Peerings.Where(p => NetworkIndex.IsConnected(p) && p.PeerCompleteVnets && !NetworkIndex.SubnetExcluded(p, subnet)))
                vnets.Add(p.RemoteVnetId);
        foreach (var nic in index.Inventory.NetworkInterfaces.Where(n => n.PrivateEndpointId is not null && n.SubnetId is not null))
        {
            var peVnet = ResourceIds.Parent(nic.SubnetId!, 2);
            if (!vnets.Contains(peVnet)) continue;
            foreach (var ip in nic.PrivateIpAddresses.DefaultIfEmpty(nic.PrivateIpAddress).Where(i => !string.IsNullOrEmpty(i)).Distinct())
                yield return new ComputedRoute
                {
                    Source = "Default", AddressPrefix = $"{ip}/32", NextHopType = "InterfaceEndpoint", OriginId = nic.PrivateEndpointId,
                    Note = $"private endpoint {ResourceIds.NameOf(nic.PrivateEndpointId!)}",
                };
        }
    }

    /// <summary>
    /// Routes NVAs advertise to a Route Server in this VNet, or in a VNet this one uses as its remote gateway. They reach
    /// every subnet with BGP propagation on, with the NVA as the next hop. Only known when the learned routes were read.
    /// </summary>
    private IEnumerable<ComputedRoute> RouteServerRoutes(VirtualNetwork vnet)
    {
        // Several NVAs can advertise the same prefix (active/passive pairs prepend their AS path): Azure prefers the
        // shortest AS path, so that one is kept; ties fall back to the peer name.
        var candidates =
            from rs in index.RouteServersFor(vnet)
            from peer in rs.BgpPeers ?? []
            from l in index.Inventory.LearnedRoutes.GetValueOrDefault(peer.Id) ?? []
            where !l.Origin.Equals("Network", StringComparison.OrdinalIgnoreCase)
            select (rs, peer, l);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (rs, peer, l) in candidates.OrderBy(c => AsPathLength(c.l.AsPath)).ThenBy(c => c.peer.Name, StringComparer.OrdinalIgnoreCase).ToList())
            if (seen.Add(l.Network))
                yield return new ComputedRoute
                {
                    Source = "VirtualNetworkGateway", AddressPrefix = l.Network, NextHopType = "VirtualAppliance",
                    NextHopIp = l.NextHop.Length > 0 ? l.NextHop : peer.PeerIp, OriginId = rs.Id,
                    Note = $"advertised by {peer.Name} ({peer.PeerIp}) to Route Server {rs.Name}" + (l.AsPath is { Length: > 0 } ? $" (AS {l.AsPath})" : ""),
                };
    }

    private static int AsPathLength(string? asPath) =>
        string.IsNullOrWhiteSpace(asPath) ? 0 : asPath.Split([' ', ','], StringSplitOptions.RemoveEmptyEntries).Length;

    private IEnumerable<ComputedRoute> GatewayRoutes(VirtualNetwork vnet)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (gw, _) in index.GatewaysFor(vnet))
        {
            if (index.Inventory.LearnedRoutes.TryGetValue(gw.Id, out var learned))
            {
                foreach (var l in learned.Where(l => !l.Origin.Equals("Network", StringComparison.OrdinalIgnoreCase)))
                    if (seen.Add(l.Network))
                        yield return new ComputedRoute
                        {
                            Source = "VirtualNetworkGateway", AddressPrefix = l.Network, NextHopType = "VirtualNetworkGateway",
                            NextHopIp = l.NextHop, OriginId = gw.Id, Note = $"learned by {gw.Name}" + (l.AsPath is { Length: > 0 } ? $" (AS {l.AsPath})" : ""),
                        };
                continue;
            }
            // Without learned routes, a VPN gateway's static local network gateway prefixes are still known.
            foreach (var conn in index.ConnectionsOf(gw))
                if (conn.LocalNetworkGatewayId is not null && index.LocalGateways.TryGetValue(conn.LocalNetworkGatewayId, out var lng))
                    foreach (var p in lng.AddressPrefixes.Where(seen.Add))
                        yield return new ComputedRoute
                        {
                            Source = "VirtualNetworkGateway", AddressPrefix = p, NextHopType = "VirtualNetworkGateway",
                            OriginId = gw.Id, Note = $"{lng.Name} via {gw.Name}",
                        };
        }
    }

    /// <summary>
    /// Longest-prefix match among active routes. Ties go to User, then gateway, then system. A BGP route never wins
    /// for an address inside a VNet-local or peering route, however long its prefix; UDRs keep their precedence.
    /// </summary>
    public static ComputedRoute? Match(IEnumerable<ComputedRoute> routes, string address)
    {
        if (!IpPrefix.TryParse(address, out var probe)) return null;
        var list = routes as IReadOnlyCollection<ComputedRoute> ?? routes.ToList();
        // VNet-local and peering routes beat BGP whatever the prefix length (this also covers effective route tables).
        bool systemPreferred = list.Any(r => IsPreferredSystemRoute(r) && IpPrefix.Parse(r.AddressPrefix).Contains(probe));
        ComputedRoute? best = null; int bestLen = -1;
        foreach (var r in list)
        {
            if (!r.State.Equals("Active", StringComparison.OrdinalIgnoreCase)) continue;
            if (systemPreferred && r.Source == "VirtualNetworkGateway") continue;
            if (!IpPrefix.TryParse(r.AddressPrefix, out var p) || !p.Contains(probe)) continue;
            if (p.Length > bestLen || (p.Length == bestLen && best is not null && Rank(r) < Rank(best)))
            {
                best = r; bestLen = p.Length;
            }
        }
        return best;
    }

    private static int Rank(ComputedRoute r) => r.Source switch
    {
        "User" => 0,
        "VirtualNetworkGateway" => 1,
        _ => 2,
    };

    private static string Canon(string prefix) => IpPrefix.TryParse(prefix, out var p) ? p.ToString() : prefix;

    public static string NormalizeHop(string hop) => hop switch
    {
        _ when hop.Equals("VirtualNetworkServiceEndpoint", StringComparison.OrdinalIgnoreCase) => "VirtualNetworkServiceEndpoint",
        _ when hop.Equals("VNetGlobalPeering", StringComparison.OrdinalIgnoreCase) => "VNetPeering",
        _ when hop.Equals("VnetPeering", StringComparison.OrdinalIgnoreCase) => "VNetPeering",
        _ when hop.Equals("VNetLocal", StringComparison.OrdinalIgnoreCase) => "VnetLocal",
        _ when hop.Equals("VirtualNetworkGateway", StringComparison.OrdinalIgnoreCase) => "VirtualNetworkGateway",
        _ when hop.Equals("VirtualAppliance", StringComparison.OrdinalIgnoreCase) => "VirtualAppliance",
        _ when hop.Equals("Internet", StringComparison.OrdinalIgnoreCase) => "Internet",
        _ when hop.Equals("None", StringComparison.OrdinalIgnoreCase) => "None",
        _ when hop.Equals("InterfaceEndpoint", StringComparison.OrdinalIgnoreCase) => "InterfaceEndpoint",
        _ => hop,
    };
}
