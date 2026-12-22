using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

/// <summary>What owns a private IP address that a route points at.</summary>
public enum IpOwnerKind { None, AzureFirewall, HubFirewall, Nva, LoadBalancedNva, LoadBalancer, Nic }

public sealed record IpOwner(IpOwnerKind Kind, string Id, string Name);

/// <summary>Fast id and IP lookups over an <see cref="Inventory"/>.</summary>
public sealed class NetworkIndex
{
    public Inventory Inventory { get; }
    public Dictionary<string, VirtualNetwork> Vnets { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, Subnet> Subnets { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, RouteTable> RouteTables { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, NetworkSecurityGroup> Nsgs { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, AzureFirewall> Firewalls { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, FirewallPolicy> Policies { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, IpGroup> IpGroups { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, VirtualNetworkGateway> Gateways { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, LocalNetworkGateway> LocalGateways { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, ExpressRouteCircuit> Circuits { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, NatGateway> NatGateways { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, PublicIpAddress> PublicIps { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, NetworkInterface> Nics { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, VirtualHub> Hubs { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, ScaleSet> ScaleSets { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, VirtualMachine> Vms { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, SubscriptionInfo> SubscriptionsById { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, ExternalReference> External { get; } = new(StringComparer.OrdinalIgnoreCase);

    private readonly Dictionary<string, IpOwner> _ipOwners = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, List<NetworkInterface>> _nicsBySubnet = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, LoadBalancer> _outboundLb = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, List<AksCluster>> _aksBySubnet = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, List<WebEntry>> _webBySubnet = new(StringComparer.OrdinalIgnoreCase);

    private static void Add<T>(Dictionary<string, List<T>> d, string key, T value)
    {
        if (!d.TryGetValue(key, out var l)) d[key] = l = [];
        l.Add(value);
    }

    /// <summary>AKS clusters with a node pool in the subnet.</summary>
    public IReadOnlyList<AksCluster> AksIn(string subnetId) => _aksBySubnet.TryGetValue(subnetId, out var l) ? l : [];
    /// <summary>App Service apps whose regional VNet integration uses the subnet.</summary>
    public IReadOnlyList<WebEntry> WebAppsIntegratedIn(string subnetId) => _webBySubnet.TryGetValue(subnetId, out var l) ? l : [];

    /// <summary>NICs whose primary IP configuration is in the subnet.</summary>
    public IReadOnlyList<NetworkInterface> NicsIn(string subnetId) => _nicsBySubnet.TryGetValue(subnetId, out var l) ? l : [];

    /// <summary>The load balancer that gives this NIC outbound SNAT, if any.</summary>
    public LoadBalancer? OutboundLoadBalancerFor(string nicId) => _outboundLb.GetValueOrDefault(nicId);

    public NetworkIndex(Inventory inv)
    {
        Inventory = inv;
        foreach (var s in inv.Subscriptions) SubscriptionsById[s.Id] = s;
        foreach (var v in inv.VirtualNetworks)
        {
            Vnets[v.Id] = v;
            foreach (var sn in v.Subnets) Subnets[sn.Id] = sn;
        }
        foreach (var x in inv.RouteTables) RouteTables[x.Id] = x;
        foreach (var x in inv.NetworkSecurityGroups) Nsgs[x.Id] = x;
        foreach (var x in inv.Firewalls) Firewalls[x.Id] = x;
        foreach (var x in inv.FirewallPolicies) Policies[x.Id] = x;
        foreach (var x in inv.IpGroups) IpGroups[x.Id] = x;
        foreach (var x in inv.Gateways) Gateways[x.Id] = x;
        foreach (var x in inv.LocalGateways) LocalGateways[x.Id] = x;
        foreach (var x in inv.Circuits) Circuits[x.Id] = x;
        foreach (var x in inv.NatGateways) NatGateways[x.Id] = x;
        foreach (var x in inv.PublicIps) PublicIps[x.Id] = x;
        foreach (var x in inv.NetworkInterfaces)
        {
            Nics[x.Id] = x;
            if (x.SubnetId is not null)
            {
                if (!_nicsBySubnet.TryGetValue(x.SubnetId, out var l)) _nicsBySubnet[x.SubnetId] = l = [];
                l.Add(x);
            }
        }
        foreach (var lb in inv.LoadBalancers)
            foreach (var nic in lb.OutboundNicIds) _outboundLb.TryAdd(nic, lb);
        foreach (var x in inv.VirtualHubs) Hubs[x.Id] = x;
        foreach (var x in inv.VirtualMachines) Vms[x.Id] = x;
        foreach (var x in inv.ScaleSets) ScaleSets[x.Id] = x;
        foreach (var aks in inv.AksClusters)
            foreach (var s in aks.NodeSubnetIds) Add(_aksBySubnet, s, aks);
        foreach (var w in inv.WebApps.Where(w => w.VnetIntegrationSubnetId is not null)) Add(_webBySubnet, w.VnetIntegrationSubnetId!, w);
        foreach (var x in inv.ExternalReferences) External.TryAdd(x.Id, x);

        // IP owners: firewalls first so they win over the NICs Azure creates for them.
        foreach (var nic in inv.NetworkInterfaces)
            foreach (var ip in nic.PrivateIpAddresses.Append(nic.PrivateIpAddress ?? "").Where(i => i.Length > 0))
                _ipOwners[ip] = new IpOwner(nic.EnableIpForwarding ? IpOwnerKind.Nva : IpOwnerKind.Nic, nic.Id, nic.Name);
        foreach (var lb in inv.LoadBalancers)
        {
            bool nvaPool = lb.BackendNicIds.Any(id => Nics.TryGetValue(id, out var n) && n.EnableIpForwarding);
            foreach (var fe in lb.Frontends.Where(f => !string.IsNullOrEmpty(f.PrivateIpAddress)))
                _ipOwners[fe.PrivateIpAddress!] = new IpOwner(nvaPool ? IpOwnerKind.LoadBalancedNva : IpOwnerKind.LoadBalancer, lb.Id, lb.Name);
        }
        foreach (var fw in inv.Firewalls.Where(f => !string.IsNullOrEmpty(f.PrivateIpAddress)))
            _ipOwners[fw.PrivateIpAddress!] = new IpOwner(fw.VirtualHubId is null ? IpOwnerKind.AzureFirewall : IpOwnerKind.HubFirewall, fw.Id, fw.Name);
    }

    public IpOwner? OwnerOf(string? ip) => ip is not null && _ipOwners.TryGetValue(ip, out var o) ? o : null;

    public VirtualNetwork? VnetOf(Subnet s) => Vnets.GetValueOrDefault(s.VnetId);

    public bool AnyFirewallOrNva =>
        Inventory.Firewalls.Count > 0 || Inventory.NetworkInterfaces.Any(n => n.EnableIpForwarding);

    public string SubscriptionName(string subscriptionId) =>
        SubscriptionsById.TryGetValue(subscriptionId, out var s) && s.Name.Length > 0 ? s.Name : subscriptionId;

    public bool InScope(string resourceId) => SubscriptionsById.ContainsKey(ResourceIds.SubscriptionOf(resourceId));

    /// <summary>Address prefixes of a remote VNet, from the index or, if it is out of scope, from the peering.</summary>
    /// <summary>The remote prefixes this peering routes to: only the peered subnets for subnet peering.</summary>
    public IReadOnlyList<string> RemotePrefixes(VnetPeering p) =>
        !p.PeerCompleteVnets && p.RemoteAddressPrefixes.Count > 0 ? p.RemoteAddressPrefixes
        : Vnets.TryGetValue(p.RemoteVnetId, out var v) ? v.AddressPrefixes : p.RemoteAddressPrefixes;

    /// <summary>The remote VNet's peering back to <paramref name="vnet"/>, when the remote VNet is in scope.</summary>
    public VnetPeering? ReversePeering(VirtualNetwork vnet, VnetPeering p) =>
        Vnets.TryGetValue(p.RemoteVnetId, out var remote)
            ? remote.Peerings.FirstOrDefault(x => x.RemoteVnetId.Equals(vnet.Id, StringComparison.OrdinalIgnoreCase))
            : null;

    /// <summary>
    /// Gateway transit needs useRemoteGateways on this side and allowGatewayTransit on the remote side. The
    /// remote side can only be checked when it is in scope; otherwise this side's setting is trusted.
    /// </summary>
    public bool TransitAllowed(VirtualNetwork vnet, VnetPeering p) =>
        p.UseRemoteGateways && IsConnected(p) && (!Vnets.ContainsKey(p.RemoteVnetId) || ReversePeering(vnet, p)?.AllowGatewayTransit == true);

    /// <summary>The VNet an appliance's private IP lives in (firewall, NVA NIC or load balancer frontend).</summary>
    public string? VnetOfOwner(IpOwner? o)
    {
        if (o is null) return null;
        string? subnet = Firewalls.TryGetValue(o.Id, out var fw) ? fw.SubnetId
            : Nics.TryGetValue(o.Id, out var nic) ? nic.SubnetId
            : Inventory.LoadBalancers.FirstOrDefault(l => l.Id.Equals(o.Id, StringComparison.OrdinalIgnoreCase))?.Frontends.FirstOrDefault(f => f.SubnetId is not null)?.SubnetId;
        return subnet is null ? null : ResourceIds.Parent(subnet, 2);
    }

    /// <summary>True when subnet peering leaves this subnet out of the peering's routes.</summary>
    public static bool SubnetExcluded(VnetPeering p, Subnet s) =>
        !p.PeerCompleteVnets && p.LocalSubnetNames.Count > 0 && !p.LocalSubnetNames.Contains(s.Name, StringComparer.OrdinalIgnoreCase);

    /// <summary>Gateways whose routes reach this VNet: its own, or a peer's via gateway transit.</summary>
    public IEnumerable<(VirtualNetworkGateway Gateway, VnetPeering? Via)> GatewaysFor(VirtualNetwork vnet)
    {
        foreach (var gw in Inventory.Gateways.Where(g => g.VnetId.Equals(vnet.Id, StringComparison.OrdinalIgnoreCase)))
            yield return (gw, null);
        foreach (var p in vnet.Peerings.Where(p => TransitAllowed(vnet, p)))
            foreach (var gw in Inventory.Gateways.Where(g => g.VnetId.Equals(p.RemoteVnetId, StringComparison.OrdinalIgnoreCase)))
                yield return (gw, p);
    }

    /// <summary>The VNet a Route Server sits in: the one whose address space holds its router IPs.</summary>
    public VirtualNetwork? VnetOfRouteServer(VirtualHub rs) =>
        rs.RouterIps.Select(ip => Inventory.VirtualNetworks.FirstOrDefault(v => v.AddressPrefixes.Any(p => IpPrefix.TryParse(p, out var pp) && pp.Contains(ip))))
            .FirstOrDefault(v => v is not null);

    /// <summary>Route Servers whose routes reach this VNet: one in it, or in a VNet it uses as its remote gateway.</summary>
    public IEnumerable<VirtualHub> RouteServersFor(VirtualNetwork vnet)
    {
        foreach (var rs in Inventory.VirtualHubs.Where(h => h.IsRouteServer))
        {
            var home = VnetOfRouteServer(rs);
            if (home is null) continue;
            if (home.Id.Equals(vnet.Id, StringComparison.OrdinalIgnoreCase)
                || vnet.Peerings.Any(p => p.RemoteVnetId.Equals(home.Id, StringComparison.OrdinalIgnoreCase) && TransitAllowed(vnet, p)))
                yield return rs;
        }
    }

    /// <summary>True if this VNet uses a remote gateway that is outside the scan scope.</summary>
    public VnetPeering? ExternalGatewayPeering(VirtualNetwork vnet) =>
        vnet.Peerings.FirstOrDefault(p => p.UseRemoteGateways && IsConnected(p) && !Vnets.ContainsKey(p.RemoteVnetId));

    public static bool IsConnected(VnetPeering p) => p.PeeringState.Equals("Connected", StringComparison.OrdinalIgnoreCase);

    public IEnumerable<GatewayConnection> ConnectionsOf(VirtualNetworkGateway gw) =>
        Inventory.Connections.Where(c => string.Equals(c.GatewayId, gw.Id, StringComparison.OrdinalIgnoreCase));

    public VirtualHub? HubFor(VirtualNetwork vnet) =>
        Inventory.VirtualHubs.FirstOrDefault(h => h.ConnectedVnetIds.Contains(vnet.Id, StringComparer.OrdinalIgnoreCase));

    /// <summary>Which VNet (in scope or a peer's remote prefixes) contains an IP, for out-of-scope next hops.</summary>
    /// <summary>The scanned subnet whose prefix holds this IP, or null (FQDNs and outside addresses).</summary>
    public string? SubnetContaining(string ip)
    {
        if (!IpPrefix.TryParse(ip, out var probe)) return null;
        return Subnets.Values.Where(s => s.AddressPrefixes.Any(p => IpPrefix.TryParse(p, out var pp) && pp.Contains(probe)))
            .Select(s => s.Id).FirstOrDefault();
    }

    public (string VnetId, bool InScope)? VnetContaining(string ip)
    {
        if (!IpPrefix.TryParse(ip, out var probe)) return null;
        foreach (var v in Inventory.VirtualNetworks)
            if (v.AddressPrefixes.Any(p => IpPrefix.TryParse(p, out var pp) && pp.Contains(probe))) return (v.Id, true);
        foreach (var v in Inventory.VirtualNetworks)
            foreach (var peer in v.Peerings.Where(p => !Vnets.ContainsKey(p.RemoteVnetId)))
                if (peer.RemoteAddressPrefixes.Any(p => IpPrefix.TryParse(p, out var pp) && pp.Contains(probe))) return (peer.RemoteVnetId, false);
        return null;
    }

    public static readonly HashSet<string> PlatformSubnets = new(StringComparer.OrdinalIgnoreCase)
    {
        "AzureFirewallSubnet", "AzureFirewallManagementSubnet", "GatewaySubnet", "AzureBastionSubnet", "RouteServerSubnet",
    };
}
