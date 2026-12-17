using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

/// <summary>
/// G10: a subnet whose internet traffic is sent through a firewall or appliance, but where narrower routes send some
/// public ranges somewhere else, usually straight to the internet. The egress class comes from one probe address,
/// so these ranges would otherwise go unnoticed.
/// </summary>
public static class MixedEgress
{
    // Private, shared, loopback, link-local, Azure platform, multicast and reserved ranges, plus "this network",
    // IETF protocol assignments, the three documentation ranges and benchmarking: none of them is a real internet destination.
    private static readonly IpPrefix[] NotPublic =
        new[] { "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "168.63.129.16/32", "224.0.0.0/4",
                "0.0.0.0/8", "192.0.0.0/24", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15", "240.0.0.0/4" }
        .Select(IpPrefix.Parse).ToArray();

    /// <summary>
    /// Azure KMS activation addresses. Microsoft's forced-tunnelling guidance adds /32 routes with next hop Internet for these
    /// so Windows VMs can activate ("Troubleshoot Windows VM activation"), so they are expected, not a bypass.
    /// </summary>
    public static readonly string[] AzureKms = ["20.118.99.224/32", "40.83.235.53/32", "23.102.135.246/32"];

    private static bool IsKms(string prefix) => AzureKms.Contains(prefix.Trim(), StringComparer.OrdinalIgnoreCase);

    /// <summary>UDR names in the subnet's route table whose address prefix is a service tag (e.g. AzureCloud.WestEurope).</summary>
    private static HashSet<string> TagRouteNames(NetworkIndex index, Subnet sn) =>
        sn.RouteTableId is { } rt && index.RouteTables.TryGetValue(rt, out var table)
            ? table.Routes.Where(r => r.AddressPrefix.Length > 0 && !IpPrefix.TryParse(r.AddressPrefix, out _)).Select(r => r.Name).ToHashSet(StringComparer.OrdinalIgnoreCase)
            : new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    /// <summary>True when the IPv4 prefix holds public addresses (it isn't inside a private or special range).</summary>
    public static bool IsPublic(string prefix) =>
        IpPrefix.TryParse(prefix, out var p) && !p.IsV6 && !NotPublic.Any(n => n.Contains(p));

    private static bool Inspected(InternetEgress e) => e is InternetEgress.AzureFirewall or InternetEgress.ThirdPartyNva
        or InternetEgress.VirtualWanSecuredHub or InternetEgress.ForcedTunnelVpn or InternetEgress.ForcedTunnelExpressRoute or InternetEgress.ExternalAppliance;

    public static IEnumerable<Finding> Findings(NetworkIndex index, IEnumerable<SubnetPaths> paths)
    {
        foreach (var p in paths)
        {
            if (!Inspected(p.Internet) || p.InternetPath.DecidingRoute is not { } main) continue;
            var sn = index.Subnets.GetValueOrDefault(p.SubnetId);
            if (sn is null || NetworkIndex.PlatformSubnets.Contains(sn.Name)) continue;
            var tagNames = TagRouteNames(index, sn);
            bool IsTag(ComputedRoute r) => r.Source == "User" && r.RouteName is { } n && tagNames.Contains(n);
            var other = p.RouteTable
                .Where(r => r.State.Equals("Active", StringComparison.OrdinalIgnoreCase) && !ReferenceEquals(r, main) && !IsKms(r.AddressPrefix)
                    && (IsPublic(r.AddressPrefix) || IsTag(r)))
                .Where(r => r.NextHopType is "Internet" || (r.NextHopType is "VirtualAppliance" && r.NextHopIp != main.NextHopIp && main.NextHopType == "VirtualAppliance"))
                .ToList();
            if (other.Count == 0) continue;
            string Text(ComputedRoute r) => $"{r.AddressPrefix} → {r.NextHopType}{(r.NextHopIp is null ? "" : " " + r.NextHopIp)}{(r.RouteName is null ? "" : $" ({r.RouteName})")}";
            // Service tag routes send one Azure service's traffic its own way on purpose; list them apart, at Low.
            var tagged = other.Where(IsTag).ToList();
            var plain = other.Where(r => !IsTag(r)).ToList();
            bool direct = plain.Any(r => r.NextHopType == "Internet");
            string List(List<ComputedRoute> rs) => string.Join("; ", rs.Take(4).Select(Text)) + (rs.Count > 4 ? $"; and {rs.Count - 4} more" : "");
            var mainText = $"{main.AddressPrefix} to {main.NextHopType}{(main.NextHopIp is null ? "" : " " + main.NextHopIp)}";
            var tagText = tagged.Count == 0 ? ""
                : tagged.Select(r => r.RouteName).Distinct().Count() == 1
                    ? $"Azure service tag route {tagged[0].RouteName} sends that service's addresses ({List(tagged)}) their own way, which is usually intended. "
                    : $"Azure service tag routes {string.Join(", ", tagged.Select(r => r.RouteName).Distinct())} send those services' addresses ({List(tagged)}) their own way, which is usually intended. ";
            if (plain.Count == 0)
            {
                yield return new Finding
                {
                    Code = "MIXED-EGRESS", Severity = Severity.Low, ResourceId = sn.Id,
                    Title = $"{sn.Name} sends an Azure service's traffic around the firewall",
                    Detail = $"Most internet traffic follows {mainText}, but {tagText}Check that sending it without inspection is what you want.",
                };
                continue;
            }
            yield return new Finding
            {
                Code = "MIXED-EGRESS", Severity = direct ? Severity.Medium : Severity.Low, ResourceId = sn.Id,
                Title = direct ? $"{sn.Name} sends some internet ranges around the firewall" : $"{sn.Name} sends some internet ranges to a different appliance",
                Detail = $"Most internet traffic follows {mainText}, but narrower routes win for these public ranges: {List(plain)}. "
                    + (direct ? "Traffic to them leaves without inspection. Remove the routes, or point them at the firewall, unless the bypass is intended and documented."
                              : "Check that both appliances apply the same rules.")
                    + (tagText.Length > 0 ? " Also: " + tagText.TrimEnd() : ""),
            };
        }
    }
}
