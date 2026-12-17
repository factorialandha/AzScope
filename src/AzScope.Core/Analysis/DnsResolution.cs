using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

/// <summary>Which DNS servers each VNet uses and which private DNS zones resolve there.</summary>
public sealed record VnetDns(string VnetId, string VnetName, string SubscriptionId, string Servers, string ServedBy, IReadOnlyList<string> Zones, string Note,
    string Forwarding = "");

/// <summary>One DNS forwarding rule: which domain goes where, and the VNets whose queries it applies to.</summary>
public sealed record ForwardingRow(string RulesetId, string Ruleset, string SubscriptionId, string Domain, string Targets, string TargetsWhere, bool Enabled, IReadOnlyList<string> LinkedVnetNames);

public sealed record ZoneLinks(string ZoneId, string ZoneName, string SubscriptionId, IReadOnlyList<string> LinkedVnetNames, int OutsideScope);

public static class DnsResolution
{
    public const string AzureDns = "168.63.129.16";

    public static List<VnetDns> Vnets(NetworkIndex index)
    {
        var inv = index.Inventory;
        var zonesByVnet = inv.PrivateDnsZones
            .SelectMany(z => z.LinkedVnetIds.Select(v => (Vnet: v, Zone: z.Name)))
            .ToLookup(x => x.Vnet, x => x.Zone, StringComparer.OrdinalIgnoreCase);

        var rulesetsByVnet = inv.DnsRulesets
            .SelectMany(r => r.LinkedVnetIds.Select(v => (Vnet: v, Ruleset: r)))
            .ToLookup(x => x.Vnet, x => x.Ruleset, StringComparer.OrdinalIgnoreCase);
        string Forwarding(IEnumerable<string> vnetIds) => string.Join("; ", vnetIds
            .SelectMany(id => rulesetsByVnet[id]).DistinctBy(r => r.Id.ToLowerInvariant())
            .SelectMany(r => r.Rules.Where(x => x.Enabled))
            .OrderBy(x => x.Domain, StringComparer.OrdinalIgnoreCase)
            .Select(x => $"{x.Domain.TrimEnd('.')} → {x.TargetsText}").Distinct());

        var result = new List<VnetDns>();
        foreach (var v in inv.VirtualNetworks.OrderBy(v => v.Name, StringComparer.OrdinalIgnoreCase))
        {
            var own = zonesByVnet[v.Id].OrderBy(z => z).ToList();
            if (v.DnsServers.Count == 0)
            {
                result.Add(new(v.Id, v.Name, v.SubscriptionId, $"Azure-provided ({AzureDns})", "Azure DNS", own,
                    own.Count == 0 && v.Subnets.Any(s => s.PrivateEndpointCount > 0)
                        ? "Has private endpoints but no private DNS zone is linked, so their names resolve to public IPs."
                        : "", Forwarding([v.Id])));
                continue;
            }

            // Custom DNS: the zones that matter are the ones linked to the VNet the DNS server sits in.
            var servedBy = new List<string>();
            var effective = new HashSet<string>(own, StringComparer.OrdinalIgnoreCase);
            bool onPrem = false;
            // With custom DNS servers the VNet's own ruleset links don't apply: only the ruleset of the VNet hosting the server (an inbound endpoint) does.
            var hosts = new List<string>();
            foreach (var ip in v.DnsServers)
            {
                var owner = index.OwnerOf(ip);
                var hostVnet = inv.VirtualNetworks.FirstOrDefault(x => x.AddressPrefixes.Any(p => IpPrefix.TryParse(p, out var pp) && pp.Contains(ip)));
                if (hostVnet is not null) hosts.Add(hostVnet.Id);
                if (ResolverOf(inv, ip) is { } resolver) servedBy.Add($"{ip} DNS Private Resolver {resolver.Name}");
                else if (owner is not null) servedBy.Add($"{ip} {owner.Name}");
                else if (hostVnet is not null) servedBy.Add($"{ip} in {hostVnet.Name}");
                else { servedBy.Add($"{ip} outside Azure VNets"); onPrem = true; }
                if (hostVnet is not null) foreach (var z in zonesByVnet[hostVnet.Id]) effective.Add(z);
            }
            result.Add(new(v.Id, v.Name, v.SubscriptionId, string.Join(", ", v.DnsServers), string.Join("; ", servedBy),
                effective.OrderBy(z => z).ToList(),
                onPrem ? "A DNS server is outside Azure: private zones resolve only if it forwards to Azure DNS." : "",
                Forwarding(hosts)));
        }
        return result;
    }

    /// <summary>The DNS Private Resolver whose inbound endpoint has this IP, if any.</summary>
    public static DnsResolver? ResolverOf(Inventory inv, string ip) =>
        inv.DnsResolvers.FirstOrDefault(r => r.Inbound.Any(e => e.PrivateIp.Equals(ip, StringComparison.OrdinalIgnoreCase)));

    /// <summary>Where a forwarding target sits: in a scanned VNet, a public IP, or a private address outside the scanned VNets (on-premises, usually).</summary>
    public static string TargetWhere(NetworkIndex index, string target)
    {
        var ip = TargetIp(target);
        if (index.Inventory.VirtualNetworks.FirstOrDefault(x => x.AddressPrefixes.Any(p => IpPrefix.TryParse(p, out var pp) && pp.Contains(ip))) is { } v) return $"in {v.Name}";
        return MixedEgress.IsPublic(ip + "/32") ? "public IP" : "outside the scanned VNets";
    }

    /// <summary>The IP of a forwarding target stored as "ip:port" or "[ipv6]:port".</summary>
    public static string TargetIp(string target)
    {
        if (target.StartsWith('[') && target.IndexOf(']') is var end and > 0) return target[1..end];
        return target.Count(c => c == ':') == 1 ? target[..target.IndexOf(':')] : target;
    }

    /// <summary>VNets whose queries actually reach a ruleset: linked VNets on Azure-provided DNS, and VNets whose DNS server sits in a linked VNet.</summary>
    public static List<VirtualNetwork> QueryingVnets(Inventory inv, DnsForwardingRuleset rs)
    {
        var linked = new HashSet<string>(rs.LinkedVnetIds, StringComparer.OrdinalIgnoreCase);
        return inv.VirtualNetworks.Where(v => v.DnsServers.Count == 0
            ? linked.Contains(v.Id)
            : v.DnsServers.Any(ip => inv.VirtualNetworks.Any(h => linked.Contains(h.Id) && h.AddressPrefixes.Any(p => IpPrefix.TryParse(p, out var pp) && pp.Contains(ip)))))
            .ToList();
    }

    public static List<ForwardingRow> Rules(NetworkIndex index) =>
        index.Inventory.DnsRulesets
            .OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase)
            .SelectMany(rs => rs.Rules.OrderBy(x => x.Domain, StringComparer.OrdinalIgnoreCase).Select(x => new ForwardingRow(rs.Id, rs.Name, rs.SubscriptionId, x.Domain.TrimEnd('.'), x.TargetsText,
                string.Join(", ", x.Targets.Select(t => TargetWhere(index, t)).Distinct()), x.Enabled,
                rs.LinkedVnetIds.Select(id => index.Vnets.TryGetValue(id, out var v) ? v.Name : ResourceIds.NameOf(id) + " (outside scope)").OrderBy(n => n).ToList())))
            .ToList();

    /// <summary>DNS-FORWARD-PUBLIC: an enabled forwarding rule sends a domain's queries to a public IP, so they cross the internet in clear text.</summary>
    public static IEnumerable<Finding> Findings(NetworkIndex index)
    {
        foreach (var rs in index.Inventory.DnsRulesets)
            foreach (var rule in rs.Rules.Where(r => r.Enabled))
            {
                var pub = rule.Targets.Where(t => TargetWhere(index, t) == "public IP").ToList();
                if (pub.Count == 0 || rs.LinkedVnetIds.Count == 0) continue;
                var querying = QueryingVnets(index.Inventory, rs).Count;
                yield return new Finding
                {
                    Code = "DNS-FORWARD-PUBLIC", Severity = Severity.Low, ResourceId = rs.Id, SubscriptionId = rs.SubscriptionId,
                    Title = $"DNS for {rule.Domain.TrimEnd('.')} is forwarded to a public IP",
                    Detail = $"Forwarding ruleset {rs.Name} sends queries for {rule.Domain.TrimEnd('.')} to {string.Join(", ", pub)}, a public address, from " +
                             (querying == 0 ? "its linked VNets (none in the scan sends queries through it right now)" : $"{querying} VNet{(querying == 1 ? "" : "s")} whose queries reach it") + ". The queries leave Azure over the internet unencrypted, " +
                             "and the names they ask for show what your workloads talk to. Forward to a DNS server reached over VPN or ExpressRoute instead.",
                };
            }
    }

    public static List<ZoneLinks> Zones(NetworkIndex index) =>
        index.Inventory.PrivateDnsZones
            .OrderBy(z => z.Name, StringComparer.OrdinalIgnoreCase)
            .Select(z => new ZoneLinks(z.Id, z.Name, z.SubscriptionId,
                z.LinkedVnetIds.Select(id => index.Vnets.TryGetValue(id, out var v) ? v.Name : ResourceIds.NameOf(id) + " (outside scope)").OrderBy(n => n).ToList(),
                z.LinkedVnetIds.Count(id => !index.Vnets.ContainsKey(id))))
            .ToList();
}
