using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

public enum OrphanKind { PublicIp, Nsg, RouteTable, EmptySubnet, GatewayWithoutConnections, NatGatewayWithoutSubnets }

/// <summary>A resource that nothing uses, as the F5 Orphans and waste table shows it.</summary>
public sealed record Orphan(
    OrphanKind Kind, string Name, string ResourceId, string SubscriptionName, string Why,
    /// <summary>Approximate monthly list price in USD before discounts, or 0 when the resource is free. Region, SKU and agreements change it.</summary>
    decimal MonthlyUsd);

/// <summary>
/// F5 Orphans and waste: unattached public IPs, NSGs and route tables, empty subnets, and gateways with nothing
/// connected, with a rough monthly cost. Reads the snapshot only. It reports; it never deletes or changes anything.
/// </summary>
public sealed class OrphanFinder(NetworkIndex index)
{
    // Rough pay-as-you-go list prices in USD per month (730 hours), to rank waste, not to bill.
    private const decimal StandardPublicIp = 3.65m;
    private const decimal NatGateway = 32.85m;
    private const decimal VpnGatewayBasic = 26.28m;
    private const decimal VpnGateway = 138.70m;        // VpnGw1 and up start here
    private const decimal ExpressRouteGateway = 138.70m; // Standard / ErGw1AZ start here

    public const string PriceNote = "Costs are approximate monthly list prices in USD, before discounts, to rank waste. Region, SKU and agreements change them.";

    public List<Orphan> Run()
    {
        var list = new List<Orphan>();
        list.AddRange(PublicIps());
        list.AddRange(Nsgs());
        list.AddRange(RouteTables());
        list.AddRange(EmptySubnets());
        list.AddRange(Gateways());
        list.AddRange(NatGateways());
        return list.Where(o => index.InScope(o.ResourceId))
            .OrderByDescending(o => o.MonthlyUsd).ThenBy(o => o.Kind).ThenBy(o => o.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>"7 unused resources · about $180 a month".</summary>
    public static string Summary(IReadOnlyCollection<Orphan> list)
    {
        if (list.Count == 0) return "No unused network resources in this snapshot";
        var cost = list.Sum(o => o.MonthlyUsd);
        return $"{list.Count} unused resource{(list.Count == 1 ? "" : "s")}" + (cost > 0 ? $" · about ${cost:0} a month at list price" : "");
    }

    private IEnumerable<Orphan> PublicIps()
    {
        var inv = index.Inventory;
        var used = inv.NatGateways.SelectMany(n => n.PublicIpIds)
            .Concat(inv.Firewalls.SelectMany(f => f.PublicIpIds))
            .Concat(inv.ApplicationGateways.SelectMany(a => a.PublicIpIds))
            .Concat(inv.LoadBalancers.SelectMany(l => l.Frontends).Where(f => f.PublicIpId is not null).Select(f => f.PublicIpId!))
            .Concat(inv.NetworkInterfaces.SelectMany(n => n.PublicIpIds))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var pip in inv.PublicIps.Where(p => p.AttachedToId is null && !used.Contains(p.Id)))
        {
            bool basic = pip.Sku.Equals("Basic", StringComparison.OrdinalIgnoreCase);
            bool allocated = pip.IpAddress is { Length: > 0 };
            yield return new(OrphanKind.PublicIp, pip.Name, pip.Id, Sub(pip.Id),
                $"Not attached to anything{(allocated ? $" ({pip.IpAddress})" : "")}. "
                + (allocated ? "An allocated public IP is billed while it is unused." : "No address is allocated, so it costs nothing.")
                + (basic ? " Basic SKU public IPs were retired on 30 September 2025." : ""),
                allocated ? StandardPublicIp : 0);
        }
    }

    private IEnumerable<Orphan> Nsgs()
    {
        var used = index.Subnets.Values.Select(s => s.NetworkSecurityGroupId)
            .Concat(index.Inventory.NetworkInterfaces.Select(n => n.NetworkSecurityGroupId))
            .Where(x => x is not null).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var nsg in index.Inventory.NetworkSecurityGroups.Where(n => !used.Contains(n.Id)))
            yield return new(OrphanKind.Nsg, nsg.Name, nsg.Id, Sub(nsg.Id),
                $"Not associated with any subnet or NIC{(nsg.Rules.Count > 0 ? $", though it has {nsg.Rules.Count} custom rule{(nsg.Rules.Count == 1 ? "" : "s")}" : "")}. Free, but it is clutter and may be a rule set someone thinks is in force.", 0);
    }

    private IEnumerable<Orphan> RouteTables()
    {
        var used = index.Subnets.Values.Select(s => s.RouteTableId).Where(x => x is not null).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var rt in index.Inventory.RouteTables.Where(r => !used.Contains(r.Id)))
            yield return new(OrphanKind.RouteTable, rt.Name, rt.Id, Sub(rt.Id),
                $"Not associated with any subnet{(rt.Routes.Count > 0 ? $", though it has {rt.Routes.Count} route{(rt.Routes.Count == 1 ? "" : "s")}" : "")}. Free, but the routes it holds aren't in effect anywhere.", 0);
    }

    private IEnumerable<Orphan> EmptySubnets()
    {
        var inv = index.Inventory;
        var busy = inv.ApplicationGateways.Select(a => a.SubnetId)
            .Concat(inv.LoadBalancers.SelectMany(l => l.Frontends).Select(f => f.SubnetId))
            .Concat(inv.Firewalls.Select(f => f.SubnetId))
            .Concat(inv.Gateways.Select(g => g.SubnetId))
            .Where(x => x is not null).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var s in index.Subnets.Values)
        {
            // Only when Azure reported the subnet's IP configurations: VM scale set NICs aren't listed as NICs.
            // Delegations and service links mean a service (App Service, SQL MI, ACI, NetApp, Databricks) uses it without NICs.
            if (s.IpConfigurationCount is not 0 || s.PrivateEndpointCount > 0 || s.ServiceLinkCount > 0) continue;
            if (NetworkIndex.PlatformSubnets.Contains(s.Name) || s.Delegations.Count > 0 || busy.Contains(s.Id) || index.NicsIn(s.Id).Count > 0) continue;
            yield return new(OrphanKind.EmptySubnet, $"{ResourceIds.NameOf(s.VnetId)}/{s.Name}", s.Id, Sub(s.Id),
                $"Azure lists no IP configurations in {s.Prefix}: no NICs, scale set instances, private endpoints, gateways or delegations. Free, but it holds address space; check nothing is about to be deployed there.", 0);
        }
    }

    private IEnumerable<Orphan> Gateways()
    {
        foreach (var gw in index.Inventory.Gateways.Where(g => !index.ConnectionsOf(g).Any()))
        {
            var price = gw.IsExpressRoute ? ExpressRouteGateway : gw.Sku.Equals("Basic", StringComparison.OrdinalIgnoreCase) ? VpnGatewayBasic : VpnGateway;
            yield return new(OrphanKind.GatewayWithoutConnections, gw.Name, gw.Id, Sub(gw.Id),
                gw.IsExpressRoute
                    ? $"ExpressRoute gateway ({gw.Sku}) with no circuit connection in the snapshot. It is billed by the hour either way."
                    : $"VPN gateway ({gw.Sku}) with no site-to-site or VNet-to-VNet connection in the snapshot. Point-to-site clients aren't read, so check before calling it unused. It is billed by the hour either way.",
                price);
        }
    }

    private IEnumerable<Orphan> NatGateways()
    {
        var used = index.Subnets.Values.Select(s => s.NatGatewayId).Where(x => x is not null).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var ng in index.Inventory.NatGateways.Where(n => !used.Contains(n.Id)))
            yield return new(OrphanKind.NatGatewayWithoutSubnets, ng.Name, ng.Id, Sub(ng.Id),
                $"Not associated with any subnet. It is billed by the hour{(ng.PublicIpIds.Count > 0 ? ", and so are its public IPs" : "")}.",
                NatGateway + ng.PublicIpIds.Count * StandardPublicIp);
    }

    private string Sub(string id) => index.SubscriptionName(ResourceIds.SubscriptionOf(id));
}
