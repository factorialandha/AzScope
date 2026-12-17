using System.Numerics;
using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

/// <summary>How full a subnet is. Azure keeps 5 addresses in every IPv4 subnet.</summary>
public sealed record SubnetUsage(
    string SubnetId, string Vnet, string Subnet, string Prefix, string SubscriptionName,
    long Usable, long Used, Evidence Evidence)
{
    public double Percent => Usable <= 0 ? 0 : Math.Round(100.0 * Used / Usable, 1);
    public long Free => Math.Max(Usable - Used, 0);
}

/// <summary>Address space in a VNet that no subnet uses yet, as the largest aligned blocks.</summary>
public sealed record FreeRange(string VnetId, string Vnet, string VnetPrefix, string Prefix)
{
    public long Addresses => IpPrefix.TryParse(Prefix, out var p) ? (long)Math.Pow(2, p.Bits - p.Length) : 0;
}

/// <summary>Something a prefix overlaps: a VNet, a subnet, an on-premises range or a peered range outside the scan.</summary>
public sealed record PrefixConflict(string Kind, string Name, string Prefix, string? ResourceId);

/// <summary>Two address ranges that overlap, with whether that breaks routing today.</summary>
public sealed record AddressOverlap(string A, string APrefix, string B, string BPrefix, string Kind, bool Breaks, string Why);

/// <summary>
/// F4 IP address planner: overlaps, subnet use against size, free ranges per VNet, and a check for a proposed
/// prefix. Reads the snapshot only and never calls Azure. IPv4 only for free ranges and usage; IPv6 prefixes are
/// still checked for overlaps.
/// </summary>
public sealed class IpPlanner(NetworkIndex index)
{
    /// <summary>Azure reserves the first four addresses and the last one in each IPv4 subnet.</summary>
    public const int AzureReserved = 5;
    /// <summary>The smallest IPv4 subnet Azure allows.</summary>
    public const int SmallestSubnet = 29;

    public List<SubnetUsage> Usage()
    {
        var list = new List<SubnetUsage>();
        foreach (var v in index.Inventory.VirtualNetworks.Where(v => index.InScope(v.Id)))
            foreach (var s in v.Subnets)
            {
                var v4 = s.AddressPrefixes.Select(p => IpPrefix.TryParse(p, out var x) ? x : (IpPrefix?)null).Where(x => x is { IsV6: false }).Select(x => x!.Value).ToList();
                if (v4.Count == 0) continue;
                long usable = v4.Sum(p => (long)Math.Pow(2, 32 - p.Length) - AzureReserved);
                var nics = index.NicsIn(s.Id);
                long fromNics = nics.Sum(n => (long)Math.Max(n.PrivateIpAddresses.Count, n.PrivateIpAddress is null ? 0 : 1));
                // Azure's own count covers scale set instances, load balancer frontends and gateways that aren't NICs here.
                bool reported = s.IpConfigurationCount is not null;
                long used = Math.Max(reported ? s.IpConfigurationCount!.Value : 0, fromNics + (reported ? 0 : s.PrivateEndpointCount));
                list.Add(new(s.Id, v.Name, s.Name, string.Join(", ", v4), index.SubscriptionName(v.SubscriptionId), usable, used,
                    reported ? Evidence.Confirmed : Evidence.Inferred));
            }
        return list.OrderByDescending(u => u.Percent).ThenBy(u => u.Vnet, StringComparer.OrdinalIgnoreCase).ThenBy(u => u.Subnet, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public List<FreeRange> FreeRanges()
    {
        var list = new List<FreeRange>();
        foreach (var v in index.Inventory.VirtualNetworks.Where(v => index.InScope(v.Id)))
        {
            var taken = v.Subnets.SelectMany(s => s.AddressPrefixes).Select(p => IpPrefix.TryParse(p, out var x) ? x : (IpPrefix?)null)
                .Where(x => x is { IsV6: false }).Select(x => x!.Value).ToList();
            foreach (var vp in v.AddressPrefixes)
            {
                if (!IpPrefix.TryParse(vp, out var space) || space.IsV6) continue;
                foreach (var block in Free(space, taken))
                    list.Add(new(v.Id, v.Name, vp, block.ToString()));
            }
        }
        return list;
    }

    /// <summary>The largest aligned blocks of <paramref name="space"/> that no taken prefix touches, down to a /29.</summary>
    private static IEnumerable<IpPrefix> Free(IpPrefix space, List<IpPrefix> taken)
    {
        if (!taken.Any(t => t.Overlaps(space))) { yield return space; yield break; }
        if (taken.Any(t => t.Contains(space)) || space.Length >= SmallestSubnet) yield break;
        var half = BigInteger.One << (31 - space.Length);
        foreach (var child in new[] { new IpPrefix(space.Network, space.Length + 1, false), new IpPrefix(space.Network + half, space.Length + 1, false) })
            foreach (var f in Free(child, taken))
                yield return f;
    }

    /// <summary>Everything a proposed prefix would overlap. Empty means it is free everywhere the snapshot can see.</summary>
    public List<PrefixConflict> Check(string proposed)
    {
        if (!IpPrefix.TryParse(proposed, out var p) || !proposed.Contains('/'))
            throw new ArgumentException($"{proposed} is not a CIDR prefix, such as 10.40.0.0/16.");
        var list = new List<PrefixConflict>();
        foreach (var (kind, name, prefix, id) in Ranges())
            if (IpPrefix.TryParse(prefix, out var x) && x.Overlaps(p))
                list.Add(new(kind, name, prefix, id));
        // The same learned prefix shows on many NICs: keep one line per kind and prefix for those.
        return list.DistinctBy(c => c.Kind == "Learned over BGP" ? (c.Kind, "", c.Prefix) : (c.Kind, c.Name, c.Prefix)).ToList();
    }

    /// <summary>Overlapping ranges: VNet with VNet, VNet with on-premises, and VNet with a peered range outside the scan.</summary>
    public List<AddressOverlap> Overlaps()
    {
        var list = new List<AddressOverlap>();
        var vnets = index.Inventory.VirtualNetworks.OrderBy(v => v.Name, StringComparer.OrdinalIgnoreCase).ToList();
        for (int i = 0; i < vnets.Count; i++)
            for (int j = i + 1; j < vnets.Count; j++)
                foreach (var a in vnets[i].AddressPrefixes)
                    foreach (var b in vnets[j].AddressPrefixes)
                        if (IpPrefix.TryParse(a, out var pa) && IpPrefix.TryParse(b, out var pb) && pa.Overlaps(pb))
                        {
                            bool peered = vnets[i].Peerings.Any(x => x.RemoteVnetId.Equals(vnets[j].Id, StringComparison.OrdinalIgnoreCase))
                                       || vnets[j].Peerings.Any(x => x.RemoteVnetId.Equals(vnets[i].Id, StringComparison.OrdinalIgnoreCase));
                            list.Add(new(vnets[i].Name, a, vnets[j].Name, b, "VNet and VNet", peered,
                                peered ? "They are peered, which Azure refuses for overlapping ranges." : "They can't be peered or routed to each other without NAT."));
                        }
        foreach (var lng in index.Inventory.LocalGateways)
            foreach (var lp in lng.AddressPrefixes)
                foreach (var v in vnets)
                    foreach (var vp in v.AddressPrefixes)
                        if (IpPrefix.TryParse(lp, out var a) && IpPrefix.TryParse(vp, out var b) && a.Overlaps(b))
                            list.Add(new(v.Name, vp, $"{lng.Name} (on-premises)", lp, "VNet and on-premises",
                                index.Inventory.Connections.Any(c => string.Equals(c.LocalNetworkGatewayId, lng.Id, StringComparison.OrdinalIgnoreCase)),
                                "Routing to the overlapping part is ambiguous: the VNet's own range wins inside Azure."));
        foreach (var v in vnets)
            foreach (var peer in v.Peerings.Where(x => !index.Vnets.ContainsKey(x.RemoteVnetId)))
                foreach (var rp in peer.RemoteAddressPrefixes)
                    foreach (var w in vnets.Where(w => w.Id != v.Id))
                        foreach (var wp in w.AddressPrefixes)
                            if (IpPrefix.TryParse(rp, out var a) && IpPrefix.TryParse(wp, out var b) && a.Overlaps(b))
                                list.Add(new(w.Name, wp, $"{ResourceIds.NameOf(peer.RemoteVnetId)} (outside this scan)", rp, "VNet and peered range", false,
                                    $"{v.Name} peers with a VNet outside the scan whose range overlaps {w.Name}."));
        return list;
    }

    /// <summary>Every range the snapshot knows about, for <see cref="Check"/>.</summary>
    private IEnumerable<(string Kind, string Name, string Prefix, string? Id)> Ranges()
    {
        foreach (var v in index.Inventory.VirtualNetworks)
        {
            foreach (var p in v.AddressPrefixes) yield return ("VNet", v.Name, p, v.Id);
            foreach (var peer in v.Peerings.Where(x => !index.Vnets.ContainsKey(x.RemoteVnetId)))
                foreach (var p in peer.RemoteAddressPrefixes) yield return ("Peered VNet outside the scan", ResourceIds.NameOf(peer.RemoteVnetId), p, peer.RemoteVnetId);
        }
        foreach (var l in index.Inventory.LocalGateways)
            foreach (var p in l.AddressPrefixes) yield return ("On-premises", l.Name, p, l.Id);
        foreach (var h in index.Inventory.VirtualHubs.Where(h => h.AddressPrefix.Length > 0))
            yield return ("Virtual WAN hub", h.Name, h.AddressPrefix, h.Id);
        // Prefixes on-premises advertises over BGP, from gateway learned routes and NIC effective routes.
        foreach (var (gwId, routes) in index.Inventory.LearnedRoutes)
            foreach (var r in routes.Where(r => !r.Origin.Equals("Network", StringComparison.OrdinalIgnoreCase)))
                yield return ("Learned over BGP", $"{ResourceIds.NameOf(gwId)}{(r.SourcePeer is { Length: > 0 } peer ? $" from {peer}" : "")}", r.Network, gwId);
        foreach (var (nicId, routes) in index.Inventory.EffectiveRoutes)
            foreach (var r in routes.Where(r => r.Source.Equals("VirtualNetworkGateway", StringComparison.OrdinalIgnoreCase)))
                foreach (var p in r.AddressPrefixes)
                    yield return ("Learned over BGP", $"effective route on {ResourceIds.NameOf(nicId)}", p, nicId);
    }
}
