using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

/// <summary>
/// Azure Route Server: NVAs that peer with it over BGP can put routes in every subnet of its VNet (and of spokes that
/// use it as their remote gateway) without any route table. When the learned routes weren't read, egress and
/// reachability for those subnets come from route tables only, so say so once per Route Server.
/// </summary>
public static class RouteServers
{
    public static IEnumerable<Finding> Findings(NetworkIndex index)
    {
        foreach (var rs in index.Inventory.VirtualHubs.Where(h => h.IsRouteServer).OrderBy(h => h.Name, StringComparer.OrdinalIgnoreCase))
        {
            var peers = rs.BgpPeers ?? [];
            if (peers.Count == 0) continue;
            var missing = peers.Where(p => !index.Inventory.LearnedRoutes.ContainsKey(p.Id)).ToList();
            if (missing.Count == 0) continue;
            var home = index.VnetOfRouteServer(rs);
            var reached = index.Inventory.VirtualNetworks.Where(v => index.RouteServersFor(v).Any(x => x.Id.Equals(rs.Id, StringComparison.OrdinalIgnoreCase))).ToList();
            yield return new Finding
            {
                Code = "ROUTESERVER-ROUTES-UNKNOWN", Severity = Severity.Low, ResourceId = rs.Id, SubscriptionId = rs.SubscriptionId, Inferred = true,
                Title = $"Routes injected through Route Server {rs.Name} weren't read",
                Detail = $"Route Server {rs.Name}{(home is null ? "" : $" in {home.Name}")} has {peers.Count} BGP peer{(peers.Count == 1 ? "" : "s")} " +
                         $"({string.Join(", ", peers.Select(p => $"{p.Name} {p.PeerIp}{(p.PeerAsn is { } asn ? $" AS {asn}" : "")}"))}). " +
                         $"Routes they advertise reach {reached.Count} VNet{(reached.Count == 1 ? "" : "s")} without any route table, so internet egress and reachability there " +
                         "are worked out from route tables only and could be wrong (an NVA advertising 0.0.0.0/0 changes egress). " +
                         "Scan with effective state (the Network Effective State Reader role or similar) to read the learned routes.",
            };
        }
    }
}
