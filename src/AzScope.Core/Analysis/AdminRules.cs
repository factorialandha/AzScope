using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

/// <summary>
/// G3: Azure Virtual Network Manager security admin rules. Azure evaluates them before NSGs: the first matching rule
/// (lowest priority number) decides. Deny drops the traffic, AlwaysAllow admits it without asking the NSGs, and
/// Allow hands it on to the NSGs.
/// </summary>
public static class AdminRules
{
    public static AdminRule? Match(VirtualNetwork? vnet, NsgEvaluator.Flow flow, IReadOnlyList<string> vnetSpace)
    {
        if (vnet?.AdminRules is not { Count: > 0 } rules) return null;
        return rules.Where(a => a.Rule.Direction.Equals(flow.Direction, StringComparison.OrdinalIgnoreCase))
            .OrderBy(a => a.Rule.Priority).ThenByDescending(a => a.Deny)
            .FirstOrDefault(a => NsgEvaluator.ProtocolMatches(a.Rule.Protocol, flow.Protocol)
                && a.Rule.DestinationPortRanges.Any(p => NsgEvaluator.PortMatches(p, flow.Port))
                && a.Rule.SourceAddressPrefixes.Any(x => NsgEvaluator.AddressMatches(x, flow.SourceIp, flow.SourceIsInternet, vnetSpace))
                && a.Rule.DestinationAddressPrefixes.Any(x => NsgEvaluator.AddressMatches(x, flow.DestinationIp, flow.DestinationIsInternet, vnetSpace)));
    }

    public static string Label(AdminRule a) => $"Network Manager rule {a.Rule.Name} ({a.Configuration}, priority {a.Rule.Priority})";

    private static bool FromInternet(SecurityRule r) =>
        r.SourceAddressPrefixes.Any(x => x is "*" or "0.0.0.0/0" || x.Equals("Internet", StringComparison.OrdinalIgnoreCase));

    private static readonly int[] Management = [22, 3389, 5985, 5986];

    /// <summary>
    /// Public IPs in the VNet that admin rules reach: on a NIC or a load balancer. Gateway, firewall, Application Gateway and
    /// Bastion subnets are outside admin rules (Microsoft Learn, "Security admin rules"), so their public IPs don't count.
    /// </summary>
    public static List<PublicIpAddress> ReachablePublicIps(NetworkIndex index, VirtualNetwork vnet) =>
        index.Inventory.PublicIps.Where(ip => ip.AttachedToId is { } at
                && (index.Nics.ContainsKey(at) || index.Inventory.LoadBalancers.Any(l => l.Id.Equals(at, StringComparison.OrdinalIgnoreCase)))
                && string.Equals(EdgeProtection.VnetOf(index, ip), vnet.Id, StringComparison.OrdinalIgnoreCase))
            .OrderBy(ip => ip.Name, StringComparer.OrdinalIgnoreCase).ToList();

    /// <summary>Exposure notes: admin rules not read at all, or several network managers on one VNet (order between them assumed).</summary>
    public static IEnumerable<string> Notes(Inventory inv)
    {
        if (inv.VirtualNetworks.Count > 0 && inv.VirtualNetworks.All(v => v.AdminRules is null))
            yield return "Network Manager admin rules weren't read, so an Always Allow rule that opens a port the NSGs close wouldn't show here. Turn on effective state to include them.";
        foreach (var vnet in inv.VirtualNetworks.Where(v => v.AdminRules is { Count: > 0 }).OrderBy(v => v.Name, StringComparer.OrdinalIgnoreCase))
        {
            var managers = vnet.AdminRules!.Select(a => a.NetworkManager).Where(m => m.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (managers.Count > 1)
                yield return $"{vnet.Name}: admin rules come from {managers.Count} network managers ({string.Join(", ", managers)}). Azure lets the higher-scope manager win a conflict; here they are ordered by priority only, so that order is assumed.";
        }
    }

    public static IEnumerable<Finding> Findings(NetworkIndex index)
    {
        foreach (var vnet in index.Inventory.VirtualNetworks.Where(v => v.AdminRules is not null).OrderBy(v => v.Name, StringComparer.OrdinalIgnoreCase))
        {
            var rules = vnet.AdminRules!.Where(a => a.AlwaysAllow && a.Rule.Direction.Equals("Inbound", StringComparison.OrdinalIgnoreCase) && FromInternet(a.Rule)).ToList();
            if (rules.Count == 0) continue;
            // Exposure only: a VNet with nothing reachable from the internet gets no finding.
            var ips = ReachablePublicIps(index, vnet);
            if (ips.Count == 0) continue;
            var ipText = string.Join(", ", ips.Take(5).Select(ip => ip.IpAddress is { Length: > 0 } a ? $"{ip.Name} ({a})" : ip.Name)) + (ips.Count > 5 ? ", …" : "");
            foreach (var a in rules)
            {
                bool wide = a.Rule.DestinationPortRanges.Any(p => p == "*" || Management.Any(m => NsgEvaluator.PortMatches(p, m)));
                yield return new Finding
                {
                    Code = "AVNM-ALWAYS-ALLOW-INTERNET", Severity = wide ? Severity.High : Severity.Medium, ResourceId = vnet.Id,
                    Title = $"{vnet.Name}: Network Manager always allows internet traffic on {string.Join(", ", a.Rule.DestinationPortRanges.Select(p => p == "*" ? "all ports" : p))}",
                    Detail = $"Admin rule {a.Rule.Name} in configuration {a.Configuration} of network manager {a.NetworkManager} is Always Allow from any internet address. "
                        + "Always Allow skips the NSGs, so no NSG in this VNet can block that traffic. Anything here with a public IP, outside gateway, firewall and Bastion subnets, "
                        + $"is reachable on those ports: {ipText}. Change the rule to Allow, so the NSGs still decide, or narrow its sources.",
                };
            }
        }
    }
}
