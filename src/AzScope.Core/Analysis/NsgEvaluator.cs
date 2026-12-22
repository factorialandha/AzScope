using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

/// <summary>Evaluates a single flow against an NSG's rules (custom plus Azure's default rules).</summary>
public static class NsgEvaluator
{
    public sealed record Flow(string Direction, string SourceIp, string DestinationIp, int Port, string Protocol, bool DestinationIsInternet, bool SourceIsInternet = false,
        IReadOnlyCollection<string>? SourceAsgs = null, IReadOnlyCollection<string>? DestinationAsgs = null);

    public sealed record Verdict(bool Allowed, SecurityRule Rule)
    {
        public override string ToString() => $"{(Allowed ? "Allow" : "Deny")} by {Rule.Name}" + (Rule.IsDefault ? "" : $" ({Rule.Priority})");
    }

    public static IReadOnlyList<SecurityRule> DefaultRules { get; } =
    [
        Rule("AllowVnetInBound", 65000, "Inbound", "Allow", ["VirtualNetwork"], ["VirtualNetwork"]),
        Rule("AllowAzureLoadBalancerInBound", 65001, "Inbound", "Allow", ["AzureLoadBalancer"], ["*"]),
        Rule("DenyAllInBound", 65500, "Inbound", "Deny", ["*"], ["*"]),
        Rule("AllowVnetOutBound", 65000, "Outbound", "Allow", ["VirtualNetwork"], ["VirtualNetwork"]),
        Rule("AllowInternetOutBound", 65001, "Outbound", "Allow", ["*"], ["Internet"]),
        Rule("DenyAllOutBound", 65500, "Outbound", "Deny", ["*"], ["*"]),
    ];

    private static SecurityRule Rule(string name, int prio, string dir, string access, List<string> src, List<string> dst) => new()
    {
        Name = name, Priority = prio, Direction = dir, Access = access, Protocol = "*", IsDefault = true,
        SourceAddressPrefixes = src, DestinationAddressPrefixes = dst, SourcePortRanges = ["*"], DestinationPortRanges = ["*"],
    };

    /// <param name="vnetSpace">Prefixes that make up the VirtualNetwork service tag for this subnet
    /// (own and peered VNets plus on-premises prefixes learned through a gateway).</param>
    public static Verdict Evaluate(NetworkSecurityGroup? nsg, Flow flow, IReadOnlyList<string> vnetSpace)
    {
        var rules = (nsg?.Rules ?? []).Where(r => !r.IsDefault).Concat(DefaultRules)
            .Where(r => r.Direction.Equals(flow.Direction, StringComparison.OrdinalIgnoreCase))
            .OrderBy(r => r.Priority);
        foreach (var r in rules)
        {
            if (!ProtocolMatches(r.Protocol, flow.Protocol)) continue;
            if (!r.DestinationPortRanges.Any(p => PortMatches(p, flow.Port))) continue;
            if (!r.SourceAddressPrefixes.Any(a => AddressMatches(a, flow.SourceIp, flow.SourceIsInternet, vnetSpace)) && !InGroup(r.SourceAsgIds, flow.SourceAsgs)) continue;
            if (!r.DestinationAddressPrefixes.Any(a => AddressMatches(a, flow.DestinationIp, flow.DestinationIsInternet, vnetSpace)) && !InGroup(r.DestinationAsgIds, flow.DestinationAsgs)) continue;
            return new Verdict(r.Access.Equals("Allow", StringComparison.OrdinalIgnoreCase), r);
        }
        return new Verdict(false, DefaultRules[^1]);
    }

    /// <summary>True when the rule names an application security group that this end of the flow is in.</summary>
    private static bool InGroup(List<string> ruleGroups, IReadOnlyCollection<string>? groups) =>
        ruleGroups.Count > 0 && groups is { Count: > 0 } && ruleGroups.Any(g => groups.Contains(g, StringComparer.OrdinalIgnoreCase));

    /// <summary>Effective rules don't carry application security group ids, so take them from the configured rule of the same name.</summary>
    internal static List<SecurityRule> WithGroups(List<SecurityRule> effective, NetworkSecurityGroup? configured)
    {
        var grouped = configured?.Rules.Where(r => r.SourceAsgIds.Count > 0 || r.DestinationAsgIds.Count > 0).ToList();
        if (grouped is not { Count: > 0 }) return effective;
        return effective.Select(r => !r.IsDefault && grouped.FirstOrDefault(c => c.Name.Equals(r.Name, StringComparison.OrdinalIgnoreCase) && c.Direction.Equals(r.Direction, StringComparison.OrdinalIgnoreCase)) is { } c ? c : r).ToList();
    }

    public static bool ProtocolMatches(string rule, string flow) =>
        rule is "*" or "Any" || rule.Equals(flow, StringComparison.OrdinalIgnoreCase);

    public static bool PortMatches(string range, int port)
    {
        if (range is "*" or "Any") return true;
        var dash = range.IndexOf('-');
        if (dash > 0 && int.TryParse(range[..dash], out var lo) && int.TryParse(range[(dash + 1)..], out var hi))
            return port >= lo && port <= hi;
        return int.TryParse(range, out var p) && p == port;
    }

    public static bool AddressMatches(string rule, string ip, bool isInternet, IReadOnlyList<string> vnetSpace)
    {
        if (rule is "*" or "Any") return true;
        if (rule == "0.0.0.0/0") return !ip.Contains(':');   // IPv4 only; IPv6 needs ::/0
        if (rule.Equals("Internet", StringComparison.OrdinalIgnoreCase)) return isInternet;
        // The tag follows the subnet's routes: with a 0.0.0.0/0 UDR or a BGP default it covers the internet too.
        if (rule.Equals("VirtualNetwork", StringComparison.OrdinalIgnoreCase))
            return vnetSpace.Any(p => IpPrefix.TryParse(p, out var pp) && pp.Contains(ip));
        if (IpPrefix.TryParse(rule, out var prefix)) return prefix.Contains(ip);
        return false; // other service tags (Storage, AzureCloud...) are not expanded in v1
    }

    /// <summary>True when the rule names the VirtualNetwork tag on the side that points away from the subnet.</summary>
    public static bool UsesVirtualNetworkTag(SecurityRule r) =>
        (r.Direction.Equals("Outbound", StringComparison.OrdinalIgnoreCase) ? r.DestinationAddressPrefixes : r.SourceAddressPrefixes)
            .Any(a => a.Equals("VirtualNetwork", StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Why the VirtualNetwork tag covers 0.0.0.0/0 for a subnet: the active default route that puts it there
    /// (a UDR, or a default learned from a gateway), or null when the tag doesn't include it.
    /// </summary>
    /// <param name="routeTableId">The subnet's route table, named when the route itself doesn't say (effective routes).</param>
    public static string? TagDefaultReason(IEnumerable<ComputedRoute> routes, string? routeTableId = null)
    {
        var r = routes.FirstOrDefault(x => x.State == "Active" && x.AddressPrefix == "0.0.0.0/0" && (x.Source == "User" || x.NextHopType == "VirtualNetworkGateway"));
        if (r is null) return null;
        return r.Source == "User"
            ? $"UDR {r.RouteName ?? "0.0.0.0/0"}{((r.OriginId ?? routeTableId) is { } rt ? $" in {ResourceIds.NameOf(rt)}" : "")}"
            : $"a 0.0.0.0/0 route learned from the gateway{(r.Note is { Length: > 0 } n ? $" ({n})" : "")}";
    }

    /// <summary>Inbound rules that allow any port, SSH or RDP from anywhere on the internet.</summary>
    public static IEnumerable<SecurityRule> RiskyInbound(NetworkSecurityGroup nsg) =>
        nsg.Rules.Where(r => !r.IsDefault
            && r.Direction.Equals("Inbound", StringComparison.OrdinalIgnoreCase)
            && r.Access.Equals("Allow", StringComparison.OrdinalIgnoreCase)
            && r.SourceAddressPrefixes.Any(s => s is "*" or "Any" or "0.0.0.0/0" || s.Equals("Internet", StringComparison.OrdinalIgnoreCase))
            && r.DestinationPortRanges.Any(p => p is "*" || PortMatches(p, 22) || PortMatches(p, 3389)));

    /// <summary>
    /// Custom rules that can never match because an earlier rule (lower priority number, same direction)
    /// already covers every flow they would match. Maps each shadowed rule to the rule that shadows it.
    /// Service tags other than * are compared by name only, so this errs towards reporting nothing.
    /// </summary>
    public static Dictionary<SecurityRule, SecurityRule> Shadowed(NetworkSecurityGroup nsg)
    {
        var result = new Dictionary<SecurityRule, SecurityRule>(ReferenceEqualityComparer.Instance);
        foreach (var dir in nsg.Rules.Where(r => !r.IsDefault).GroupBy(r => r.Direction, StringComparer.OrdinalIgnoreCase))
        {
            var ordered = dir.OrderBy(r => r.Priority).ToList();
            for (int i = 1; i < ordered.Count; i++)
                for (int j = 0; j < i; j++)
                    if (Covers(ordered[j], ordered[i])) { result[ordered[i]] = ordered[j]; break; }
        }
        return result;
    }

    /// <summary>True when every flow matching <paramref name="inner"/> also matches <paramref name="outer"/>.</summary>
    public static bool Covers(SecurityRule outer, SecurityRule inner) =>
        (outer.Protocol is "*" or "Any" || outer.Protocol.Equals(inner.Protocol, StringComparison.OrdinalIgnoreCase))
        && AllCovered(outer.SourceAddressPrefixes, inner.SourceAddressPrefixes, AddressCovers)
        && AllCovered(outer.DestinationAddressPrefixes, inner.DestinationAddressPrefixes, AddressCovers)
        && AllCovered(outer.SourcePortRanges, inner.SourcePortRanges, PortCovers)
        && AllCovered(outer.DestinationPortRanges, inner.DestinationPortRanges, PortCovers);

    private static bool AllCovered(List<string> outer, List<string> inner, Func<string, string, bool> covers)
    {
        var o = outer.Count == 0 ? ["*"] : outer;
        var n = inner.Count == 0 ? ["*"] : inner;
        return n.All(x => o.Any(y => covers(y, x)));
    }

    private static bool AddressCovers(string outer, string inner)
    {
        if (outer is "*" or "Any" or "0.0.0.0/0") return true;
        if (outer.Equals(inner, StringComparison.OrdinalIgnoreCase)) return true;
        return IpPrefix.TryParse(outer, out var o) && IpPrefix.TryParse(inner, out var n) && o.Contains(n);
    }

    private static bool PortCovers(string outer, string inner)
    {
        if (outer is "*" or "Any") return true;
        if (inner is "*" or "Any") return false;
        return Range(outer) is { } o && Range(inner) is { } n && o.Lo <= n.Lo && n.Hi <= o.Hi;
    }

    private static (int Lo, int Hi)? Range(string r)
    {
        var dash = r.IndexOf('-');
        if (dash > 0) return int.TryParse(r[..dash], out var lo) && int.TryParse(r[(dash + 1)..], out var hi) ? (lo, hi) : null;
        return int.TryParse(r, out var p) ? (p, p) : null;
    }
}
