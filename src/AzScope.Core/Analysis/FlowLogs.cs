using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

/// <summary>
/// G25: Network Watcher flow logs on exposed VNets. When something has a public IP, flow logs are the only record of
/// who connected to it. A resource counts as covered when an enabled flow log targets its NIC, its subnet, its VNet
/// or an NSG on the NIC or subnet. Only VNets with internet-facing resources are flagged. Reads the snapshot only.
/// </summary>
public static class FlowLogs
{
    /// <summary>The enabled flow log covering a NIC or subnet, or null.</summary>
    /// <param name="nsgCounts">False for Application Gateway v2 and VPN/ExpressRoute gateways: NSG flow logs don't record their traffic, only a subnet or VNet flow log does.</param>
    public static FlowLog? Covering(NetworkIndex index, string? nicId, string subnetId, bool nsgCounts = true)
    {
        var targets = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { subnetId, ResourceIds.Parent(subnetId, 2) };
        if (nicId is not null)
        {
            targets.Add(nicId);
            if (nsgCounts && index.Nics.GetValueOrDefault(nicId)?.NetworkSecurityGroupId is { } nicNsg) targets.Add(nicNsg);
        }
        if (nsgCounts && index.Subnets.GetValueOrDefault(subnetId)?.NetworkSecurityGroupId is { } subnetNsg) targets.Add(subnetNsg);
        return index.Inventory.FlowLogs.Where(f => f.Enabled && targets.Contains(f.TargetId))
            .OrderBy(f => f.Name, StringComparer.OrdinalIgnoreCase).FirstOrDefault();
    }

    /// <summary>
    /// The NICs (or null) and subnets that a public IP exposes, and whether an NSG flow log can record them. Azure
    /// Firewall is left out: flow logs don't cover it, its own diagnostic logs are its record of connections.
    /// </summary>
    private static IEnumerable<(string? Nic, string Subnet, bool NsgCounts)> Exposed(NetworkIndex index, PublicIpAddress ip)
    {
        var id = ip.AttachedToId;
        if (id is null || index.Firewalls.ContainsKey(id)) yield break;
        if (index.Nics.TryGetValue(id, out var nic)) { if (nic.SubnetId is { } s) yield return (nic.Id, s, true); }
        else if (index.Gateways.TryGetValue(id, out var gw)) { if (gw.SubnetId is { } s) yield return (null, s, false); }
        else if (index.Inventory.ApplicationGateways.FirstOrDefault(a => a.Id.Equals(id, StringComparison.OrdinalIgnoreCase)) is { } agw) { if (agw.SubnetId is { } s) yield return (null, s, false); }
        else if (index.Inventory.LoadBalancers.FirstOrDefault(l => l.Id.Equals(id, StringComparison.OrdinalIgnoreCase)) is { } lb)
            foreach (var n in lb.BackendNicIds.Select(index.Nics.GetValueOrDefault).OfType<NetworkInterface>())
                if (n.SubnetId is { } s) yield return (n.Id, s, true);
    }

    public static IEnumerable<Finding> Findings(NetworkIndex index)
    {
        if (!index.Inventory.FlowLogsRead) yield break;
        var uncovered = index.Inventory.PublicIps
            .Where(ip => ip.AttachedToId is not null)
            // One entry per (public IP, VNet it exposes uncovered), so a load balancer with backends in two VNets is named under both.
            .SelectMany(ip => Exposed(index, ip).Where(x => Covering(index, x.Nic, x.Subnet, x.NsgCounts) is null)
                .Select(x => ResourceIds.Parent(x.Subnet, 2)).Distinct(StringComparer.OrdinalIgnoreCase).Select(v => (Ip: ip, Vnet: v)))
            .GroupBy(x => x.Vnet, StringComparer.OrdinalIgnoreCase)
            .Where(g => index.Vnets.ContainsKey(g.Key));
        foreach (var g in uncovered.OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase))
        {
            var vnet = index.Vnets[g.Key];
            var names = g.Select(x => ResourceIds.NameOf(x.Ip.AttachedToId!)).Distinct(StringComparer.OrdinalIgnoreCase)
                .Order(StringComparer.OrdinalIgnoreCase).ToList();
            var list = string.Join(", ", names.Take(5)) + (names.Count > 5 ? $" and {names.Count - 5} more" : "");
            yield return new Finding
            {
                Code = "FLOWLOG-MISSING", Severity = Severity.Low, ResourceId = vnet.Id,
                Title = $"Internet-facing resources in {vnet.Name} have no flow logs",
                Detail = $"{list} {(names.Count == 1 ? "has" : "have")} a public IP, but no enabled Network Watcher flow log covers {(names.Count == 1 ? "it" : "them")} " +
                         "(on the VNet, subnet, NIC or NSG), so there's no record of who connected. Turn on a VNet flow log for " + vnet.Name + ".",
            };
        }
    }
}
