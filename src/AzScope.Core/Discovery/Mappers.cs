using System.Text.Json;
using AzScope.Core.Model;

namespace AzScope.Core.Discovery;

/// <summary>Maps ARM / Resource Graph JSON (id, name, location, properties) onto the inventory model.</summary>
public static class Mappers
{
    // ---- JSON helpers ----
    static JsonElement P(JsonElement e) => e.TryGetProperty("properties", out var p) ? p : default;
    static string S(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
    static string? Sn(JsonElement e, string name) { var s = S(e, name); return s.Length == 0 ? null : s; }
    static bool B(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.True;
    static bool? Bn(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind is JsonValueKind.True or JsonValueKind.False ? v.GetBoolean() : null;
    static int I(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number ? v.GetInt32() : 0;
    static long? L(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number ? v.GetInt64() : null;
    static JsonElement O(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Object ? v : default;
    static IEnumerable<JsonElement> A(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Array ? v.EnumerateArray() : [];
    static List<string> Strs(JsonElement e, string name) => A(e, name).Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!).ToList();
    static string? RefId(JsonElement e, string name) => Sn(O(e, name), "id");

    /// <summary>The object ids of a resource's managed identities: the system-assigned one and every user-assigned one.</summary>
    public static List<string> IdentityPrincipals(JsonElement e)
    {
        var id = O(e, "identity");
        var list = new List<string>();
        if (Sn(id, "principalId") is { } sys) list.Add(sys.ToLowerInvariant());
        var uai = O(id, "userAssignedIdentities");
        if (uai.ValueKind == JsonValueKind.Object)
            foreach (var u in uai.EnumerateObject())
                if (Sn(u.Value, "principalId") is { } pid) list.Add(pid.ToLowerInvariant());
        return list.Distinct().ToList();
    }

    static T Base<T>(JsonElement e, T r) where T : ArmResource
    {
        r.Id = S(e, "id"); r.Name = S(e, "name"); r.Location = S(e, "location");
        return r;
    }

    public static VirtualNetwork Vnet(JsonElement e)
    {
        var p = P(e);
        var v = Base(e, new VirtualNetwork
        {
            AddressPrefixes = Strs(O(p, "addressSpace"), "addressPrefixes"),
            DnsServers = Strs(O(p, "dhcpOptions"), "dnsServers"),
            DdosProtection = Bn(p, "enableDdosProtection") ?? false,
            DdosPlanId = RefId(p, "ddosProtectionPlan"),
        });
        foreach (var s in A(p, "subnets")) v.Subnets.Add(Subnet(s));
        foreach (var pe in A(p, "virtualNetworkPeerings")) v.Peerings.Add(Peering(pe));
        return v;
    }

    public static Subnet Subnet(JsonElement e)
    {
        var p = P(e);
        var prefixes = Strs(p, "addressPrefixes");
        if (prefixes.Count == 0 && Sn(p, "addressPrefix") is { } one) prefixes.Add(one);
        return Base(e, new Subnet
        {
            AddressPrefixes = prefixes,
            NetworkSecurityGroupId = RefId(p, "networkSecurityGroup"),
            RouteTableId = RefId(p, "routeTable"),
            NatGatewayId = RefId(p, "natGateway"),
            Delegations = A(p, "delegations").Select(d => S(P(d), "serviceName")).Where(x => x.Length > 0).ToList(),
            ServiceEndpoints = A(p, "serviceEndpoints").Select(d => S(d, "service")).Where(x => x.Length > 0).ToList(),
            PrivateEndpointCount = A(p, "privateEndpoints").Count(),
            // Azure leaves the arrays out when they are empty, so a missing array counts as none. With no properties
            // block at all, nothing was reported, so it stays unknown rather than empty.
            IpConfigurationCount = p.ValueKind == JsonValueKind.Object
                ? A(p, "ipConfigurations").Count() + A(p, "applicationGatewayIPConfigurations").Count() : null,
            ServiceLinkCount = A(p, "serviceAssociationLinks").Count() + A(p, "resourceNavigationLinks").Count(),
            DefaultOutboundAccess = Bn(p, "defaultOutboundAccess"),
            PrivateEndpointNetworkPolicies = S(p, "privateEndpointNetworkPolicies"),
        });
    }

    public static VnetPeering Peering(JsonElement e)
    {
        var p = P(e);
        return Base(e, new VnetPeering
        {
            RemoteVnetId = RefId(p, "remoteVirtualNetwork") ?? "",
            PeeringState = S(p, "peeringState"),
            AllowVirtualNetworkAccess = Bn(p, "allowVirtualNetworkAccess") ?? true,
            AllowForwardedTraffic = B(p, "allowForwardedTraffic"),
            AllowGatewayTransit = B(p, "allowGatewayTransit"),
            UseRemoteGateways = B(p, "useRemoteGateways"),
            RemoteAddressPrefixes = Strs(O(p, "remoteAddressSpace"), "addressPrefixes"),
            PeeringSyncLevel = S(p, "peeringSyncLevel"),
            PeerCompleteVnets = Bn(p, "peerCompleteVnets") ?? true,
            LocalSubnetNames = A(p, "localSubnetNames").Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!).ToList(),
        });
    }

    public static RouteTable RouteTable(JsonElement e)
    {
        var p = P(e);
        return Base(e, new RouteTable
        {
            DisableBgpRoutePropagation = B(p, "disableBgpRoutePropagation"),
            DisablePeeringRoute = S(p, "disablePeeringRoute").Equals("All", StringComparison.OrdinalIgnoreCase),
            Routes = A(p, "routes").Select(r =>
            {
                var rp = P(r);
                return new RouteEntry { Name = S(r, "name"), AddressPrefix = S(rp, "addressPrefix"), NextHopType = S(rp, "nextHopType"), NextHopIpAddress = Sn(rp, "nextHopIpAddress") };
            }).ToList(),
        });
    }

    public static NetworkSecurityGroup Nsg(JsonElement e)
    {
        var p = P(e);
        return Base(e, new NetworkSecurityGroup { Rules = A(p, "securityRules").Select(r => Rule(r, false)).ToList() });
    }

    static SecurityRule Rule(JsonElement r, bool isDefault)
    {
        var p = P(r);
        List<string> Multi(string single, string plural)
        {
            var l = Strs(p, plural);
            if (l.Count == 0 && Sn(p, single) is { } s) l.Add(s);
            // Application security groups are shown by name.
            return l;
        }
        var src = Multi("sourceAddressPrefix", "sourceAddressPrefixes");
        src.AddRange(A(p, "sourceApplicationSecurityGroups").Select(a => "asg:" + ResourceIds.NameOf(S(a, "id"))));
        var dst = Multi("destinationAddressPrefix", "destinationAddressPrefixes");
        dst.AddRange(A(p, "destinationApplicationSecurityGroups").Select(a => "asg:" + ResourceIds.NameOf(S(a, "id"))));
        return new SecurityRule
        {
            Name = S(r, "name"), Priority = I(p, "priority"), Direction = S(p, "direction"), Access = S(p, "access"),
            Protocol = S(p, "protocol") is { Length: > 0 } proto ? proto : "*",
            SourceAddressPrefixes = src, DestinationAddressPrefixes = dst,
            SourcePortRanges = Multi("sourcePortRange", "sourcePortRanges"),
            DestinationPortRanges = Multi("destinationPortRange", "destinationPortRanges"),
            SourceAsgIds = A(p, "sourceApplicationSecurityGroups").Select(a => S(a, "id")).Where(x => x.Length > 0).ToList(),
            DestinationAsgIds = A(p, "destinationApplicationSecurityGroups").Select(a => S(a, "id")).Where(x => x.Length > 0).ToList(),
            IsDefault = isDefault,
        };
    }

    public static AzureFirewall Firewall(JsonElement e)
    {
        var p = P(e);
        var ipConfigs = A(p, "ipConfigurations").ToList();
        var first = ipConfigs.Select(P).FirstOrDefault(x => RefId(x, "subnet") is not null);
        var fw = Base(e, new AzureFirewall
        {
            SkuTier = S(O(p, "sku"), "tier"),
            PrivateIpAddress = first.ValueKind == JsonValueKind.Object ? Sn(first, "privateIPAddress") : null,
            SubnetId = first.ValueKind == JsonValueKind.Object ? RefId(first, "subnet") : null,
            VirtualHubId = RefId(p, "virtualHub"),
            PublicIpIds = ipConfigs.Select(c => RefId(P(c), "publicIPAddress")).Where(x => x is not null).Select(x => x!).ToList(),
            FirewallPolicyId = RefId(p, "firewallPolicy"),
            ThreatIntelMode = S(p, "threatIntelMode"),
        });
        if (fw.PrivateIpAddress is null && p.ValueKind == JsonValueKind.Object && p.TryGetProperty("hubIPAddresses", out var hub))
            fw.PrivateIpAddress = Sn(hub, "privateIPAddress");

        // Classic rules, normalised into the policy shape.
        var classic = new RuleCollectionGroup { Name = "classic", Priority = 0 };
        foreach (var c in A(p, "natRuleCollections"))
            classic.RuleCollections.Add(new RuleCollection { Name = S(c, "name"), Priority = I(P(c), "priority"), Kind = "Nat", Action = "Dnat",
                Rules = A(P(c), "rules").Select(r => new FirewallRule { Name = S(r, "name"), RuleType = "NatRule", SourceAddresses = Strs(r, "sourceAddresses"), DestinationAddresses = Strs(r, "destinationAddresses"), DestinationPorts = Strs(r, "destinationPorts"), Protocols = Strs(r, "protocols"), TranslatedAddress = Sn(r, "translatedAddress"), TranslatedPort = Sn(r, "translatedPort") }).ToList() });
        foreach (var c in A(p, "networkRuleCollections"))
            classic.RuleCollections.Add(new RuleCollection { Name = S(c, "name"), Priority = I(P(c), "priority"), Kind = "Filter", Action = S(O(P(c), "action"), "type"),
                Rules = A(P(c), "rules").Select(r => new FirewallRule { Name = S(r, "name"), RuleType = "NetworkRule", SourceAddresses = Strs(r, "sourceAddresses"), SourceIpGroups = Strs(r, "sourceIpGroups"), DestinationAddresses = Strs(r, "destinationAddresses"), DestinationIpGroups = Strs(r, "destinationIpGroups"), DestinationFqdns = Strs(r, "destinationFqdns"), DestinationPorts = Strs(r, "destinationPorts"), Protocols = Strs(r, "protocols") }).ToList() });
        foreach (var c in A(p, "applicationRuleCollections"))
            classic.RuleCollections.Add(new RuleCollection { Name = S(c, "name"), Priority = I(P(c), "priority"), Kind = "Filter", Action = S(O(P(c), "action"), "type"),
                Rules = A(P(c), "rules").Select(r => new FirewallRule { Name = S(r, "name"), RuleType = "ApplicationRule", SourceAddresses = Strs(r, "sourceAddresses"), SourceIpGroups = Strs(r, "sourceIpGroups"), TargetFqdns = Strs(r, "targetFqdns"), FqdnTags = Strs(r, "fqdnTags"), Protocols = A(r, "protocols").Select(x => $"{S(x, "protocolType")}:{I(x, "port")}").ToList() }).ToList() });
        if (classic.RuleCollections.Count > 0) fw.ClassicRuleCollections.Add(classic);
        return fw;
    }

    public static FirewallPolicy Policy(JsonElement e)
    {
        var p = P(e);
        return Base(e, new FirewallPolicy
        {
            BasePolicyId = RefId(p, "basePolicy"),
            ThreatIntelMode = S(p, "threatIntelMode"),
            SkuTier = S(O(p, "sku"), "tier"),
            IntrusionDetectionMode = Sn(O(p, "intrusionDetection"), "mode") ?? "Off",   // IDPS is off unless set
        });
    }

    public static RuleCollectionGroup RuleCollectionGroup(JsonElement e)
    {
        var p = P(e);
        var g = new RuleCollectionGroup { Id = S(e, "id"), Name = S(e, "name"), Priority = I(p, "priority") };
        foreach (var c in A(p, "ruleCollections"))
        {
            var type = S(c, "ruleCollectionType");
            var rc = new RuleCollection
            {
                Name = S(c, "name"), Priority = I(c, "priority"),
                Kind = type.Contains("Nat", StringComparison.OrdinalIgnoreCase) ? "Nat" : "Filter",
                Action = S(O(c, "action"), "type"),
            };
            foreach (var r in A(c, "rules"))
                rc.Rules.Add(new FirewallRule
                {
                    Name = S(r, "name"), RuleType = S(r, "ruleType"),
                    SourceAddresses = Strs(r, "sourceAddresses"), SourceIpGroups = Strs(r, "sourceIpGroups"),
                    DestinationAddresses = Strs(r, "destinationAddresses"), DestinationIpGroups = Strs(r, "destinationIpGroups"),
                    DestinationFqdns = Strs(r, "destinationFqdns"), TargetFqdns = Strs(r, "targetFqdns"), FqdnTags = Strs(r, "fqdnTags"),
                    DestinationPorts = Strs(r, "destinationPorts"),
                    Protocols = S(r, "ruleType") == "ApplicationRule"
                        ? A(r, "protocols").Select(x => $"{S(x, "protocolType")}:{I(x, "port")}").ToList()
                        : Strs(r, "ipProtocols"),
                    TranslatedAddress = Sn(r, "translatedAddress"), TranslatedFqdn = Sn(r, "translatedFqdn"), TranslatedPort = Sn(r, "translatedPort"),
                });
            g.RuleCollections.Add(rc);
        }
        return g;
    }

    public static IpGroup IpGroup(JsonElement e) => Base(e, new IpGroup { IpAddresses = Strs(P(e), "ipAddresses") });

    public static VirtualNetworkGateway Gateway(JsonElement e)
    {
        var p = P(e);
        return Base(e, new VirtualNetworkGateway
        {
            GatewayType = S(p, "gatewayType"), VpnType = S(p, "vpnType"), Sku = S(O(p, "sku"), "name"),
            ActiveActive = B(p, "activeActive"), EnableBgp = B(p, "enableBgp"), BgpAsn = L(O(p, "bgpSettings"), "asn"),
            SubnetId = A(p, "ipConfigurations").Select(c => RefId(P(c), "subnet")).FirstOrDefault(x => x is not null),
        });
    }

    public static LocalNetworkGateway LocalGateway(JsonElement e)
    {
        var p = P(e);
        return Base(e, new LocalNetworkGateway
        {
            AddressPrefixes = Strs(O(p, "localNetworkAddressSpace"), "addressPrefixes"),
            GatewayIpAddress = Sn(p, "gatewayIpAddress"), Fqdn = Sn(p, "fqdn"), BgpAsn = L(O(p, "bgpSettings"), "asn"),
        });
    }

    public static GatewayConnection Connection(JsonElement e)
    {
        var p = P(e);
        // sharedKey is never mapped (R-RBAC-4).
        return Base(e, new GatewayConnection
        {
            ConnectionType = S(p, "connectionType"), ConnectionStatus = S(p, "connectionStatus"),
            GatewayId = RefId(p, "virtualNetworkGateway1"), LocalNetworkGatewayId = RefId(p, "localNetworkGateway2"),
            ExpressRouteCircuitId = RefId(p, "peer"), EnableBgp = B(p, "enableBgp"), RoutingWeight = I(p, "routingWeight"),
        });
    }

    public static ExpressRouteCircuit Circuit(JsonElement e)
    {
        var p = P(e);
        var sp = O(p, "serviceProviderProperties");
        return Base(e, new ExpressRouteCircuit
        {
            ServiceProvider = S(sp, "serviceProviderName"), PeeringLocation = S(sp, "peeringLocation"), BandwidthMbps = I(sp, "bandwidthInMbps"),
            CircuitProvisioningState = S(p, "circuitProvisioningState"), ServiceProviderProvisioningState = S(p, "serviceProviderProvisioningState"),
            Peerings = A(p, "peerings").Select(x => S(x, "name")).ToList(),
        });
    }

    public static NatGateway Nat(JsonElement e)
    {
        var p = P(e);
        return Base(e, new NatGateway
        {
            PublicIpIds = A(p, "publicIpAddresses").Select(x => S(x, "id")).ToList(),
            PublicIpPrefixIds = A(p, "publicIpPrefixes").Select(x => S(x, "id")).ToList(),
        });
    }

    public static PublicIpAddress PublicIp(JsonElement e)
    {
        var p = P(e);
        var cfg = RefId(p, "ipConfiguration") ?? RefId(p, "natGateway");
        return Base(e, new PublicIpAddress
        {
            IpAddress = Sn(p, "ipAddress"), Sku = S(O(e, "sku"), "name"),
            AttachedToId = cfg is null ? null : TrimToResource(cfg),
            DdosProtectionMode = S(O(p, "ddosSettings"), "protectionMode"),
            Version = S(p, "publicIPAddressVersion"),
        });
    }

    public static NetworkInterface Nic(JsonElement e)
    {
        var p = P(e);
        var cfgs = A(p, "ipConfigurations").Select(P).ToList();
        return Base(e, new NetworkInterface
        {
            SubnetId = cfgs.Select(c => RefId(c, "subnet")).FirstOrDefault(x => x is not null),
            PrivateIpAddress = cfgs.Select(c => Sn(c, "privateIPAddress")).FirstOrDefault(x => x is not null),
            PrivateIpAddresses = cfgs.Select(c => Sn(c, "privateIPAddress")).Where(x => x is not null).Select(x => x!).ToList(),
            EnableIpForwarding = B(p, "enableIPForwarding"),
            VirtualMachineId = RefId(p, "virtualMachine"),
            NetworkSecurityGroupId = RefId(p, "networkSecurityGroup"),
            PublicIpIds = cfgs.Select(c => RefId(c, "publicIPAddress")).Where(x => x is not null).Select(x => x!).ToList(),
            PrivateEndpointId = RefId(p, "privateEndpoint"),
            AsgIds = Asgs(cfgs),
        });
    }

    private static List<string> Asgs(IEnumerable<JsonElement> ipConfigurations) =>
        ipConfigurations.SelectMany(c => A(c, "applicationSecurityGroups")).Select(a => S(a, "id")).Where(x => x.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    /// <summary>A scale set's network profile, from a full ARM body or the trimmed row the Resource Graph query returns.</summary>
    public static ScaleSet ScaleSet(JsonElement e)
    {
        var p = P(e);
        var profile = O(O(p, "virtualMachineProfile"), "networkProfile");
        if (profile.ValueKind != JsonValueKind.Object) profile = O(p, "networkProfile");
        return Base(e, new ScaleSet
        {
            Nics = A(profile, "networkInterfaceConfigurations").Select(n =>
            {
                var np = P(n);
                var cfgs = A(np, "ipConfigurations").Select(P).ToList();
                return new ScaleSetNic
                {
                    Name = S(n, "name"), SubnetId = cfgs.Select(c => RefId(c, "subnet")).FirstOrDefault(x => x is not null),
                    NetworkSecurityGroupId = RefId(np, "networkSecurityGroup"), AsgIds = Asgs(cfgs),
                };
            }).ToList(),
        });
    }

    /// <summary>
    /// ".../virtualMachineScaleSets/ss/virtualMachines/0/networkInterfaces/nic/ipConfigurations/ip" → ".../virtualMachineScaleSets/ss/networkInterfaces/nic",
    /// or null when the id isn't a scale set instance's.
    /// </summary>
    private static string? ScaleSetNicId(string ipConfigurationId)
    {
        if (!ipConfigurationId.Contains("/virtualMachineScaleSets/", StringComparison.OrdinalIgnoreCase)) return null;
        const string nics = "/networkInterfaces/";
        var at = ipConfigurationId.IndexOf(nics, StringComparison.OrdinalIgnoreCase);
        return at < 0 ? null : TrimToResource(ipConfigurationId) + nics + ipConfigurationId[(at + nics.Length)..].Split('/')[0];
    }

    public static LoadBalancer LoadBalancer(JsonElement e)
    {
        var p = P(e);
        // Backend pool id -> NIC ids, and the frontends that have a public IP.
        var pools = A(p, "backendAddressPools").GroupBy(b => S(b, "id"), StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g
            .SelectMany(b => A(P(b), "backendIPConfigurations")).Select(c => TrimToResource(S(c, "id")))
            .Where(x => x.Contains("/networkInterfaces/", StringComparison.OrdinalIgnoreCase)).ToList(), StringComparer.OrdinalIgnoreCase);
        // Where inbound rules lead: also NICs that an IP-based pool names by address, and VM scale set instances.
        var members = A(p, "backendAddressPools").GroupBy(b => S(b, "id"), StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g
            .SelectMany(b => A(P(b), "backendIPConfigurations").Select(c => S(c, "id"))
                .Concat(A(P(b), "loadBalancerBackendAddresses").Select(a => RefId(P(a), "networkInterfaceIPConfiguration") ?? "")))
            .Where(x => x.Length > 0).ToList(), StringComparer.OrdinalIgnoreCase);
        List<string> RuleNics(JsonElement rp) => PoolIds(rp).SelectMany(id => members.GetValueOrDefault(id) ?? []).Select(TrimToResource)
            .Where(x => x.Contains("/networkInterfaces/", StringComparison.OrdinalIgnoreCase)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        List<string> RuleScaleSets(JsonElement rp) => PoolIds(rp).SelectMany(id => members.GetValueOrDefault(id) ?? []).Select(ScaleSetNicId).OfType<string>()
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        // Pool addresses that Azure hasn't tied to a NIC.
        var ips = A(p, "backendAddressPools").GroupBy(b => S(b, "id"), StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g
            .SelectMany(b => A(P(b), "loadBalancerBackendAddresses").Select(P)
                .Where(a => Sn(a, "ipAddress") is { Length: > 0 } && RefId(a, "networkInterfaceIPConfiguration") is null)
                .Select(a => new LoadBalancerBackendIp
                {
                    IpAddress = S(a, "ipAddress"),
                    VnetId = RefId(a, "virtualNetwork") ?? RefId(P(b), "virtualNetwork") ?? (RefId(a, "subnet") is { } sn ? ResourceIds.Parent(sn, 2) : null),
                })).ToList(), StringComparer.OrdinalIgnoreCase);
        var publicFrontends = A(p, "frontendIPConfigurations").Where(f => RefId(P(f), "publicIPAddress") is not null).Select(f => S(f, "id")).ToHashSet(StringComparer.OrdinalIgnoreCase);
        IEnumerable<string> PoolIds(JsonElement rp) =>
            A(rp, "backendAddressPools").Select(x => S(x, "id")).Append(RefId(rp, "backendAddressPool") ?? "").Where(x => x.Length > 0);
        var outboundPools = A(p, "outboundRules").SelectMany(r => PoolIds(P(r)))
            .Concat(A(p, "loadBalancingRules").Select(P)
                .Where(rp => !B(rp, "disableOutboundSnat") && RefId(rp, "frontendIPConfiguration") is { } fe && publicFrontends.Contains(fe))
                .SelectMany(PoolIds));
        var feNames = A(p, "frontendIPConfigurations").ToDictionary(f => S(f, "id"), f => S(f, "name"), StringComparer.OrdinalIgnoreCase);
        string Fe(JsonElement rp) => RefId(rp, "frontendIPConfiguration") is { } fe ? feNames.GetValueOrDefault(fe) ?? ResourceIds.NameOf(fe) : "";
        var inbound = A(p, "loadBalancingRules").Select(r => (r, rp: P(r))).Select(x => new LoadBalancerInboundRule
        {
            Name = S(x.r, "name"), Kind = "Rule", Protocol = S(x.rp, "protocol"), FrontendPort = I(x.rp, "frontendPort"), BackendPort = I(x.rp, "backendPort"),
            FrontendName = Fe(x.rp), BackendNicIds = RuleNics(x.rp),
            BackendScaleSetNics = RuleScaleSets(x.rp), FloatingIp = B(x.rp, "enableFloatingIP"),
            BackendIps = PoolIds(x.rp).SelectMany(id => ips.GetValueOrDefault(id) ?? []).ToList(),
        }).Concat(A(p, "inboundNatRules").Select(r => (r, rp: P(r))).Select(x => new LoadBalancerInboundRule
        {
            Name = S(x.r, "name"), Kind = "Nat", Protocol = S(x.rp, "protocol"),
            FrontendPort = I(x.rp, "frontendPort") is > 0 and var fp ? fp : I(x.rp, "frontendPortRangeStart"), BackendPort = I(x.rp, "backendPort"),
            FrontendName = Fe(x.rp),
            BackendNicIds = RefId(x.rp, "backendIPConfiguration") is { } cfg ? (ScaleSetNicId(cfg) is null ? [TrimToResource(cfg)] : [])
                : RuleNics(x.rp),
            BackendScaleSetNics = RefId(x.rp, "backendIPConfiguration") is { } inst ? (ScaleSetNicId(inst) is { } sid ? [sid] : [])
                : RuleScaleSets(x.rp),
            FloatingIp = B(x.rp, "enableFloatingIP"),
            BackendIps = PoolIds(x.rp).SelectMany(id => ips.GetValueOrDefault(id) ?? []).ToList(),
        })).ToList();
        return Base(e, new LoadBalancer
        {
            InboundRules = inbound, BackendsRead = true,
            OutboundNicIds = outboundPools.SelectMany(id => pools.GetValueOrDefault(id) ?? []).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            Sku = S(O(e, "sku"), "name"),
            Frontends = A(p, "frontendIPConfigurations").Select(f => new LoadBalancerFrontend
            {
                Name = S(f, "name"), PrivateIpAddress = Sn(P(f), "privateIPAddress"), SubnetId = RefId(P(f), "subnet"), PublicIpId = RefId(P(f), "publicIPAddress"),
            }).ToList(),
            BackendNicIds = A(p, "backendAddressPools").SelectMany(b => A(P(b), "backendIPConfigurations"))
                .Select(c => TrimToResource(S(c, "id"))).Where(x => x.Contains("/networkInterfaces/", StringComparison.OrdinalIgnoreCase)).Distinct().ToList(),
        });
    }

    public static ApplicationGateway AppGateway(JsonElement e)
    {
        var p = P(e);
        var waf = O(p, "webApplicationFirewallConfiguration");
        var pools = A(p, "backendAddressPools").Select(P).ToList();
        var listenerPolicies = A(p, "httpListeners").Concat(A(p, "listeners")).Select(l => RefId(P(l), "firewallPolicy")).ToList();
        var pathPolicies = A(p, "urlPathMaps").SelectMany(m => A(P(m), "pathRules")).Select(r => RefId(P(r), "firewallPolicy"));
        return Base(e, new ApplicationGateway
        {
            Sku = S(O(p, "sku"), "name") is { Length: > 0 } sku ? sku : S(O(e, "sku"), "name"),
            SubnetId = A(p, "gatewayIPConfigurations").Select(g => RefId(P(g), "subnet")).FirstOrDefault(x => x is not null),
            PublicIpIds = A(p, "frontendIPConfigurations").Select(f => RefId(P(f), "publicIPAddress")).OfType<string>().ToList(),
            PrivateIpAddresses = A(p, "frontendIPConfigurations").Select(f => Sn(P(f), "privateIPAddress")).OfType<string>().ToList(),
            BackendNicIds = pools.SelectMany(b => A(b, "backendIPConfigurations")).Select(c => TrimToResource(S(c, "id")))
                .Where(x => x.Contains("/networkInterfaces/", StringComparison.OrdinalIgnoreCase)).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            BackendAddresses = pools.SelectMany(b => A(b, "backendAddresses")).Select(a => Sn(a, "ipAddress") ?? Sn(a, "fqdn")).OfType<string>()
                .Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            ListenerCount = A(p, "httpListeners").Count() + A(p, "listeners").Count(),
            FirewallPolicyId = RefId(p, "firewallPolicy"),
            WafConfigEnabled = B(waf, "enabled"),
            WafMode = S(waf, "firewallMode"),
            OverridePolicyIds = listenerPolicies.Concat(pathPolicies).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            ListenersWithoutPolicy = listenerPolicies.Count(x => x is null),
        });
    }

    public static VirtualHub Hub(JsonElement e)
    {
        var p = P(e);
        return Base(e, new VirtualHub
        {
            AddressPrefix = S(p, "addressPrefix"), VirtualWanId = RefId(p, "virtualWan"), AzureFirewallId = RefId(p, "azureFirewall"),
            VpnGatewayId = RefId(p, "vpnGateway"), ExpressRouteGatewayId = RefId(p, "expressRouteGateway"),
            IsRouteServer = IsRouteServer(p), RouterIps = Strs(p, "virtualRouterIps"), RouterAsn = L(p, "virtualRouterAsn"),
        });
    }

    /// <summary>A Route Server is a virtual hub with no Virtual WAN and no hub address prefix, only router IPs in a VNet.</summary>
    public static bool IsRouteServer(JsonElement p) =>
        RefId(p, "virtualWan") is null && S(p, "addressPrefix").Length == 0 && Strs(p, "virtualRouterIps").Count > 0;

    public static List<BgpPeer> BgpPeers(IEnumerable<JsonElement> connections) =>
        connections.Select(c => new BgpPeer { Id = S(c, "id"), Name = S(c, "name"), PeerIp = S(P(c), "peerIp"), PeerAsn = L(P(c), "peerAsn") })
            .OrderBy(b => b.Name, StringComparer.OrdinalIgnoreCase).ToList();

    /// <summary>
    /// Routes a Route Server learned from one BGP peer. The answer holds one list per router instance
    /// ("RouteServiceRole_IN_0", "RouteServiceRole_IN_1"), or a "value" list; the same route from both instances counts once.
    /// </summary>
    public static List<LearnedRoute> RouteServerLearned(JsonElement doc)
    {
        var routes = new List<LearnedRoute>();
        if (doc.ValueKind != JsonValueKind.Object) return routes;
        foreach (var prop in doc.EnumerateObject())
            if (prop.Value.ValueKind == JsonValueKind.Array)
                foreach (var r in prop.Value.EnumerateArray())
                    routes.Add(new LearnedRoute { Network = S(r, "network"), NextHop = S(r, "nextHop"), Origin = S(r, "origin"), AsPath = Sn(r, "asPath"), SourcePeer = Sn(r, "sourcePeer") });
        return routes.DistinctBy(r => (r.Network, r.NextHop, r.AsPath)).OrderBy(r => r.Network, StringComparer.Ordinal).ToList();
    }

    public static PrivateDnsZone DnsZone(JsonElement e) => Base(e, new PrivateDnsZone());

    /// <summary>The unhealthy assessments in a Defender for Cloud assessment list, as recommendations on Azure resources.</summary>
    public static List<DefenderRecommendation> DefenderRecommendations(IEnumerable<JsonElement> assessments)
    {
        var list = new List<DefenderRecommendation>();
        foreach (var a in assessments)
        {
            var p = P(a);
            if (!S(O(p, "status"), "code").Equals("Unhealthy", StringComparison.OrdinalIgnoreCase)) continue;
            var details = O(p, "resourceDetails");
            if (Sn(details, "Source") is { } source && !source.Equals("Azure", StringComparison.OrdinalIgnoreCase)) continue;
            var id = Sn(details, "Id") ?? Sn(details, "id") ?? Sn(details, "ResourceId") ?? AssessedResource(S(a, "id"));
            if (id is null) continue;
            list.Add(new DefenderRecommendation
            {
                ResourceId = id, Name = S(p, "displayName") is { Length: > 0 } n ? n : S(O(p, "metadata"), "displayName"),
                Severity = S(O(p, "metadata"), "severity"),
            });
        }
        return list;
    }

    /// <summary>
    /// The rows of <see cref="DiscoveryService.DefenderGraphQuery"/> (already only unhealthy assessments on Azure resources),
    /// as recommendations. Same result as <see cref="DefenderRecommendations"/> on the per-subscription lists.
    /// </summary>
    public static List<DefenderRecommendation> DefenderRecommendationsFromGraph(IEnumerable<JsonElement> rows)
    {
        var list = new List<DefenderRecommendation>();
        foreach (var r in rows)
        {
            if ((Sn(r, "resourceId") ?? AssessedResource(S(r, "id"))) is not { } id) continue;
            list.Add(new DefenderRecommendation { ResourceId = id, Name = S(r, "displayName"), Severity = S(r, "severity") });
        }
        return list;
    }

    /// <summary>The resource an assessment is about: its id is "{resource id}/providers/Microsoft.Security/assessments/{name}".</summary>
    static string? AssessedResource(string assessmentId)
    {
        var cut = assessmentId.IndexOf("/providers/Microsoft.Security/assessments/", StringComparison.OrdinalIgnoreCase);
        return cut > 0 ? assessmentId[..cut] : null;
    }

    /// <summary>The initiative (policy set) ids that assignments point at.</summary>
    public static List<string> PolicySetIds(IEnumerable<JsonElement> assignments) =>
        assignments.Select(a => S(P(a), "policyDefinitionId")).Where(IsPolicySet).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    static bool IsPolicySet(string id) => id.Contains("/policySetDefinitions/", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// One row per (assignment, member definition), from the assignments and, for initiatives, their set definitions:
    /// a policy that works perfectly has no non-compliant states and can be missing from the compliance summary, which
    /// supplies only the resolved effect and the non-compliant count. Rows only in the summary are kept too.
    /// </summary>
    public static List<PolicyRuleState> PolicyRules(string subscriptionId, JsonElement summary, IEnumerable<JsonElement> assignments,
        IReadOnlyDictionary<string, JsonElement>? sets = null, IReadOnlyCollection<string>? managementGroups = null)
    {
        static string Key(string a, string d, string r) => $"{a}|{d}|{r}".ToLowerInvariant();
        var compliance = new Dictionary<string, (string Effect, int NonCompliant)>();
        var summaryOnly = new List<(string Assignment, string Definition, string Reference)>();
        foreach (var v in A(summary, "value"))
            foreach (var pa in A(v, "policyAssignments"))
                foreach (var pd in A(pa, "policyDefinitions"))
                {
                    var k = (S(pa, "policyAssignmentId"), S(pd, "policyDefinitionId"), S(pd, "policyDefinitionReferenceId"));
                    compliance[Key(k.Item1, k.Item2, k.Item3)] = (S(pd, "effect").ToLowerInvariant(), I(O(pd, "results"), "nonCompliantResources"));
                    summaryOnly.Add(k);
                }

        var list = new List<PolicyRuleState>();
        var seen = new HashSet<string>();
        var byId = new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase);
        void Add(string aid, JsonElement ap, string def, string reference)
        {
            if (!seen.Add(Key(aid, def, reference))) return;
            var c = compliance.GetValueOrDefault(Key(aid, def, reference));
            list.Add(new PolicyRuleState
            {
                SubscriptionId = subscriptionId.ToLowerInvariant(), AssignmentId = aid,
                AssignmentName = Sn(ap, "displayName") ?? ResourceIds.NameOf(aid),
                EnforcementMode = Sn(ap, "enforcementMode") ?? "Default",
                DefinitionId = def, ReferenceId = reference, Effect = c.Effect ?? "", NonCompliant = c.NonCompliant,
            });
        }

        foreach (var a in assignments)
        {
            var aid = S(a, "id");
            if (aid.Length == 0) continue;
            var ap = P(a);
            if (Excludes(ap, subscriptionId, managementGroups)) continue;   // notScopes leave this subscription (or a management group above it) out
            byId.TryAdd(aid, a);
            var def = S(ap, "policyDefinitionId");
            if (def.Length == 0) continue;
            if (!IsPolicySet(def)) { Add(aid, ap, def, ""); continue; }
            var members = sets is not null && sets.TryGetValue(def, out var set) && set.ValueKind == JsonValueKind.Object ? A(P(set), "policyDefinitions").ToList() : [];
            if (members.Count == 0) { Add(aid, ap, def, ""); continue; }   // the initiative couldn't be read: name it, effect unknown
            foreach (var m in members) Add(aid, ap, S(m, "policyDefinitionId"), S(m, "policyDefinitionReferenceId"));
        }
        foreach (var (aid, def, reference) in summaryOnly)
            Add(aid, byId.TryGetValue(aid, out var a) ? P(a) : default, def, reference);
        return list;
    }

    /// <summary>
    /// True when the assignment's notScopes name this subscription or a management group above it. Without the
    /// subscription's ancestry (an older snapshot or collection), a management-group notScope can't be matched, so the
    /// assignment still counts as applying. A notScope on a resource group or resource leaves only part of the
    /// subscription out, so the assignment still applies too.
    /// </summary>
    static bool Excludes(JsonElement ap, string subscriptionId, IReadOnlyCollection<string>? managementGroups)
    {
        const string MgPrefix = "/providers/Microsoft.Management/managementGroups/";
        var sub = $"/subscriptions/{subscriptionId}";
        foreach (var n in A(ap, "notScopes"))
        {
            var scope = n.ValueKind == JsonValueKind.String ? (n.GetString() ?? "").TrimEnd('/') : "";
            if (scope.Equals(sub, StringComparison.OrdinalIgnoreCase)) return true;
            if (managementGroups is not null && scope.StartsWith(MgPrefix, StringComparison.OrdinalIgnoreCase)
                && scope[MgPrefix.Length..] is { Length: > 0 } mg && !mg.Contains('/')
                && managementGroups.Contains(mg, StringComparer.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    /// <summary>
    /// The management groups above a subscription, nearest first, from a Resource Graph resourcecontainers row
    /// (properties.managementGroupAncestorsChain: [{name, displayName}, …]). Empty when it sits under none it can see.
    /// </summary>
    public static List<string> ManagementGroupChain(JsonElement subscriptionRow) =>
        A(P(subscriptionRow), "managementGroupAncestorsChain").Select(m => S(m, "name")).Where(n => n.Length > 0).ToList();

    /// <summary>
    /// A VM row. The scan's Resource Graph query keeps only properties.imageReference and properties.plan; a full ARM
    /// body (storageProfile.imageReference, top-level plan) maps the same.
    /// </summary>
    public static VirtualMachine VirtualMachine(JsonElement e)
    {
        var p = P(e);
        var image = O(p, "imageReference");
        if (image.ValueKind != JsonValueKind.Object) image = O(O(p, "storageProfile"), "imageReference");
        var plan = O(p, "plan");
        if (plan.ValueKind != JsonValueKind.Object) plan = O(e, "plan");
        return Base(e, new VirtualMachine
        {
            ImagePublisher = S(image, "publisher"), ImageOffer = S(image, "offer"), ImageSku = S(image, "sku"),
            PlanPublisher = S(plan, "publisher"), PlanProduct = S(plan, "product"), IdentityPrincipalIds = IdentityPrincipals(e),
        });
    }

    public static FlowLog FlowLog(JsonElement e)
    {
        var p = P(e);
        var ta = O(O(p, "flowAnalyticsConfiguration"), "networkWatcherFlowAnalyticsConfiguration");
        var retention = O(p, "retentionPolicy");
        return Base(e, new FlowLog
        {
            TargetId = S(p, "targetResourceId"), Enabled = Bn(p, "enabled") ?? false, TrafficAnalytics = Bn(ta, "enabled") ?? false,
            RetentionDays = Bn(retention, "enabled") == true && L(retention, "days") is { } d ? (int)d : null,
        });
    }

    public static DnsResolver DnsResolver(JsonElement e) => Base(e, new DnsResolver { VnetId = RefId(P(e), "virtualNetwork") ?? "" });

    public static DnsForwardingRuleset DnsRuleset(JsonElement e)
    {
        var rs = Base(e, new DnsForwardingRuleset());
        if (P(e).TryGetProperty("dnsResolverOutboundEndpoints", out var eps) && eps.ValueKind == JsonValueKind.Array)
            foreach (var ep in eps.EnumerateArray())
                if (Sn(ep, "id") is { Length: > 0 } id) rs.OutboundEndpointIds.Add(id);
        return rs;
    }

    public static void ApplyInboundEndpoints(DnsResolver r, IEnumerable<JsonElement> endpoints)
    {
        r.Inbound.Clear();
        foreach (var ep in endpoints)
        {
            var p = P(ep);
            if (!p.TryGetProperty("ipConfigurations", out var cfgs) || cfgs.ValueKind != JsonValueKind.Array) continue;
            foreach (var c in cfgs.EnumerateArray())
                r.Inbound.Add(new DnsInboundEndpoint { Name = Sn(ep, "name") ?? "", PrivateIp = Sn(c, "privateIpAddress") ?? "", SubnetId = RefId(c, "subnet") ?? "" });
        }
        r.DetailRead = true;
    }

    public static void ApplyRulesetDetail(DnsForwardingRuleset rs, IEnumerable<JsonElement> rules, IEnumerable<JsonElement> links)
    {
        rs.Rules.Clear(); rs.LinkedVnetIds.Clear();
        foreach (var rule in rules)
        {
            var p = P(rule);
            var targets = new List<string>();
            if (p.TryGetProperty("targetDnsServers", out var ts) && ts.ValueKind == JsonValueKind.Array)
                foreach (var t in ts.EnumerateArray())
                    targets.Add($"{(Sn(t, "ipAddress") is { } a && a.Contains(':') ? $"[{a}]" : Sn(t, "ipAddress"))}:{(t.TryGetProperty("port", out var port) && port.ValueKind == JsonValueKind.Number ? port.GetInt32() : 53)}");
            rs.Rules.Add(new DnsForwardingRule
            {
                Name = Sn(rule, "name") ?? "", Domain = Sn(p, "domainName") ?? "",
                Enabled = !string.Equals(Sn(p, "forwardingRuleState"), "Disabled", StringComparison.OrdinalIgnoreCase), Targets = targets,
            });
        }
        foreach (var l in links)
            if (RefId(P(l), "virtualNetwork") is { Length: > 0 } v) rs.LinkedVnetIds.Add(v);
        rs.DetailRead = true;
    }

    // ---- PaaS public endpoints ----

    /// <summary>The PaaS types whose public network settings a scan reads, with the service firewall's shape.</summary>
    public static readonly string[] PaasTypes =
    [
        "microsoft.storage/storageaccounts", "microsoft.keyvault/vaults", "microsoft.sql/servers",
        "microsoft.dbforpostgresql/flexibleservers", "microsoft.dbformysql/flexibleservers", "microsoft.documentdb/databaseaccounts",
        "microsoft.containerregistry/registries", "microsoft.servicebus/namespaces", "microsoft.eventhub/namespaces",
        "microsoft.cognitiveservices/accounts", "microsoft.search/searchservices",
    ];

    /// <summary>Types whose firewall rules are a separate ARM read: SQL-style firewallRules, or a namespace's networkRuleSets/default.</summary>
    public static bool HasSeparateRules(string type) => SqlStyleRules(type) || NamespaceRules(type);
    public static bool SqlStyleRules(string type) =>
        type is "microsoft.sql/servers" or "microsoft.dbforpostgresql/flexibleservers" or "microsoft.dbformysql/flexibleservers";
    public static bool NamespaceRules(string type) => type is "microsoft.servicebus/namespaces" or "microsoft.eventhub/namespaces";

    public static PaasService Paas(JsonElement e)
    {
        var p = P(e);
        var type = S(e, "type").ToLowerInvariant();
        var sku = O(e, "sku");
        var svc = Base(e, new PaasService
        {
            Type = type, Kind = S(e, "kind"),
            Sku = Sn(sku, "name") ?? Sn(sku, "tier") ?? S(e, "sku"),
            PublicNetworkAccess = S(p, "publicNetworkAccess"),
            PrivateEndpointCount = A(p, "privateEndpointConnections").Count(),
        });
        switch (type)
        {
            case "microsoft.storage/storageaccounts":
            case "microsoft.keyvault/vaults":
            case "microsoft.cognitiveservices/accounts":
                ReadAcl(svc, O(p, "networkAcls"));
                svc.AllowBlobPublicAccess = type == "microsoft.storage/storageaccounts" ? Bn(p, "allowBlobPublicAccess") : null;
                break;
            case "microsoft.containerregistry/registries":
                ReadAcl(svc, O(p, "networkRuleSet"));
                break;
            case "microsoft.search/searchservices":
                svc.IpRules = A(O(p, "networkRuleSet"), "ipRules").Select(r => S(r, "value")).Where(x => x.Length > 0).ToList();
                svc.DefaultAction = svc.IpRules.Count > 0 ? "Deny" : "Allow";
                break;
            case "microsoft.documentdb/databaseaccounts":
                svc.IpRules = A(p, "ipRules").Select(r => S(r, "ipAddressOrRange")).Where(x => x.Length > 0).ToList();
                svc.VirtualNetworkRuleCount = A(p, "virtualNetworkRules").Count();
                bool filtered = svc.IpRules.Count > 0 || B(p, "isVirtualNetworkFilterEnabled");
                svc.AllowsAzureServices = svc.IpRules.Remove("0.0.0.0");
                svc.DefaultAction = filtered ? "Deny" : "Allow";
                break;
            case "microsoft.dbforpostgresql/flexibleservers":
            case "microsoft.dbformysql/flexibleservers":
                var net = O(p, "network");
                if (Sn(net, "publicNetworkAccess") is { } pna) svc.PublicNetworkAccess = pna;
                svc.VnetInjected = Sn(net, "delegatedSubnetResourceId") is not null;
                svc.RulesRead = false;
                break;
            case "microsoft.sql/servers":
            case "microsoft.servicebus/namespaces":
            case "microsoft.eventhub/namespaces":
                svc.RulesRead = false;
                break;
        }
        return svc;
    }

    // networkAcls.bypass "AzureServices" is left out of AllowsAzureServices on purpose: it admits only trusted Microsoft
    // services, not any tenant's resources, unlike the SQL-style 0.0.0.0 rule.
    private static void ReadAcl(PaasService svc, JsonElement acl)
    {
        if (acl.ValueKind != JsonValueKind.Object) { svc.DefaultAction = "Allow"; return; }   // no ACL: every network
        svc.DefaultAction = S(acl, "defaultAction") is { Length: > 0 } d ? d : "Allow";
        svc.IpRules = A(acl, "ipRules").Select(r => S(r, "value") is { Length: > 0 } v ? v : S(r, "ipAddressOrRange")).Where(x => x.Length > 0).ToList();
        svc.VirtualNetworkRuleCount = A(acl, "virtualNetworkRules").Count();
    }

    // ---- Web entry points: App Service, Container Apps, AKS, API Management, Front Door ----

    public static readonly string[] EntryTypes =
    [
        "microsoft.web/sites", "microsoft.web/sites/slots", "microsoft.web/hostingenvironments", "microsoft.app/containerapps", "microsoft.app/managedenvironments", "microsoft.containerservice/managedclusters",
        "microsoft.apimanagement/service", "microsoft.cdn/profiles", "microsoft.network/frontdoors", "microsoft.network/frontdoorwebapplicationfirewallpolicies",
    ];

    public static WebEntry WebApp(JsonElement e)
    {
        var p = P(e);
        var hosts = Strs(p, "hostNames");
        if (Sn(p, "defaultHostName") is { } dh && !hosts.Contains(dh, StringComparer.OrdinalIgnoreCase)) hosts.Add(dh);
        var id = S(e, "id");
        var slotAt = id.IndexOf("/slots/", StringComparison.OrdinalIgnoreCase);
        var w = Base(e, new WebEntry
        {
            Type = slotAt > 0 ? "microsoft.web/sites/slots" : "microsoft.web/sites", Kind = S(e, "kind"), PublicNetworkAccess = S(p, "publicNetworkAccess"), HostNames = hosts,
            // A slot's private endpoint is made on the production site with group id sites-<slot>, so its connection is listed
            // there: it belongs to the slot, not to the site.
            PrivateEndpointCount = A(p, "privateEndpointConnections").Count(c => SlotOfConnection(c) is null), VnetIntegrationSubnetId = Sn(p, "virtualNetworkSubnetId"),
            SlotPrivateEndpoints = A(p, "privateEndpointConnections").Select(SlotOfConnection).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            HostingEnvironmentId = Sn(O(p, "hostingEnvironmentProfile"), "id"),
            RulesRead = false, VnetRouteAll = RouteAll(p), IdentityPrincipalIds = IdentityPrincipals(e),
            ParentSiteId = slotAt > 0 ? id[..slotAt] : null,
        });
        // Resource Graph names a slot app/slot; keep that so the slot reads as part of its app.
        if (slotAt > 0 && !w.Name.Contains('/')) w.Name = $"{ResourceIds.NameOf(w.ParentSiteId!)}/{ResourceIds.NameOf(id)}";
        // Resource Graph sometimes carries siteConfig; use its restrictions only when it lists some. config/web always lists at
        // least the implicit "Allow all" rule, so an empty array here means the value wasn't filled in, not "no restrictions".
        if (O(p, "siteConfig") is { ValueKind: JsonValueKind.Object } sc && sc.TryGetProperty("ipSecurityRestrictions", out var r)
            && r.ValueKind == JsonValueKind.Array && r.GetArrayLength() > 0)
            ApplySiteConfig(w, sc);
        return w;
    }

    /// <summary>The slot a site's private endpoint connection is for (group id sites-&lt;slot&gt;), or null when it's for the site itself (sites, or no group id).</summary>
    static string? SlotOfConnection(JsonElement connection) =>
        Strs(P(connection), "groupIds").FirstOrDefault(g => g.StartsWith("sites-", StringComparison.OrdinalIgnoreCase) && g.Length > 6) is { } g ? g[6..] : null;

    /// <summary>The newer outboundVnetRouting.allTraffic wins over the older vnetRouteAllEnabled.</summary>
    static bool? RouteAll(JsonElement p) => Bn(O(p, "outboundVnetRouting"), "allTraffic") ?? Bn(p, "vnetRouteAllEnabled");

    /// <summary>Applies a site's config/web (only its access restriction settings are read).</summary>
    public static void ApplySiteConfig(WebEntry w, JsonElement config)
    {
        var p = config.TryGetProperty("properties", out var inner) ? inner : config;
        w.Rules = SiteRules(p, "ipSecurityRestrictions");
        w.DefaultAction = S(p, "ipSecurityRestrictionsDefaultAction");
        w.ScmRules = SiteRules(p, "scmIpSecurityRestrictions");
        w.ScmDefaultAction = S(p, "scmIpSecurityRestrictionsDefaultAction");
        w.ScmUseMain = !p.TryGetProperty("scmIpSecurityRestrictionsUseMain", out var um) || um.ValueKind != JsonValueKind.False;
        if (RouteAll(p) is { } all) w.VnetRouteAll ??= all;
        if (Sn(p, "publicNetworkAccess") is { } pna && w.PublicNetworkAccess.Length == 0) w.PublicNetworkAccess = pna;
        w.RulesRead = true;
    }

    private static List<AccessRule> SiteRules(JsonElement p, string name) => A(p, name).Select(r => new AccessRule
    {
        Name = S(r, "name"), Action = S(r, "action") is { Length: > 0 } a ? a : "Allow",
        Source = Sn(r, "ipAddress") ?? Sn(r, "vnetSubnetResourceId") ?? "",
        IsServiceTag = S(r, "tag").Equals("ServiceTag", StringComparison.OrdinalIgnoreCase),
        IsVnet = Sn(r, "vnetSubnetResourceId") is not null,
        HasHeaders = O(r, "headers") is { ValueKind: JsonValueKind.Object } h && h.EnumerateObject().Any(),
    }).ToList();

    /// <summary>An App Service Environment. internalLoadBalancingMode None means external; Web, Publishing or both mean ILB.</summary>
    public static AppServiceEnvironment HostingEnvironment(JsonElement e) => new()
    {
        Id = S(e, "id"),
        Internal = S(P(e), "internalLoadBalancingMode") is { Length: > 0 } mode && !mode.Equals("None", StringComparison.OrdinalIgnoreCase),
    };

    public static WebEntry ContainerApp(JsonElement e)
    {
        var p = P(e);
        var ingress = O(O(p, "configuration"), "ingress");
        return Base(e, new WebEntry
        {
            Type = "microsoft.app/containerapps", Kind = S(e, "kind"),
            ExternalIngress = ingress.ValueKind == JsonValueKind.Object && B(ingress, "external"),
            HostNames = Sn(ingress, "fqdn") is { } f ? [f] : [],
            EnvironmentId = Sn(p, "managedEnvironmentId") ?? Sn(p, "environmentId"), IdentityPrincipalIds = IdentityPrincipals(e),
            Rules = A(ingress, "ipSecurityRestrictions").Select(r => new AccessRule
            {
                Name = S(r, "name"), Action = S(r, "action") is { Length: > 0 } a ? a : "Allow", Source = S(r, "ipAddressRange"),
            }).ToList(),
            // Container Apps: with any Allow rule, everything else is denied; with only Deny rules, everything else is allowed
            // (left empty, the analysis applies the same rule).
        });
    }

    public static ContainerAppsEnvironment ManagedEnvironment(JsonElement e) =>
        new() { Id = S(e, "id"), Internal = B(O(P(e), "vnetConfiguration"), "internal") };

    public static AksCluster Aks(JsonElement e)
    {
        var p = P(e);
        var api = O(p, "apiServerAccessProfile");
        return Base(e, new AksCluster
        {
            PrivateCluster = B(api, "enablePrivateCluster"), AuthorizedIpRanges = Strs(api, "authorizedIPRanges"),
            PublicNetworkAccess = S(p, "publicNetworkAccess"), OutboundType = S(O(p, "networkProfile"), "outboundType"),
            NodeSubnetIds = A(p, "agentPoolProfiles").Select(a => Sn(a, "vnetSubnetID")).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
        });
    }

    public static ApiManagementService Apim(JsonElement e)
    {
        var p = P(e);
        var sku = O(e, "sku");
        return Base(e, new ApiManagementService
        {
            VirtualNetworkType = S(p, "virtualNetworkType"), PublicNetworkAccess = S(p, "publicNetworkAccess"),
            Sku = Sn(sku, "name") ?? "", SubnetId = Sn(O(p, "virtualNetworkConfiguration"), "subnetResourceId"),
            PublicIpAddresses = Strs(p, "publicIPAddresses"),
        });
    }

    /// <summary>A Microsoft.Cdn profile, or null when it isn't a Front Door (classic CDN profiles aren't entry points to Azure workloads here).</summary>
    public static FrontDoorProfile? FrontDoor(JsonElement e)
    {
        var sku = Sn(O(e, "sku"), "name") ?? "";
        if (!sku.EndsWith("AzureFrontDoor", StringComparison.OrdinalIgnoreCase)) return null;
        return Base(e, new FrontDoorProfile { Sku = sku, DetailRead = false });
    }

    public static FrontDoorProfile ClassicFrontDoor(JsonElement e)
    {
        var p = P(e);
        var fe = A(p, "frontendEndpoints").Select(P).ToList();
        var fd = Base(e, new FrontDoorProfile
        {
            Sku = "Classic", Classic = true,
            EndpointHostNames = fe.Select(f => S(f, "hostName")).Where(h => h.Length > 0).ToList(),
            WafPolicyIds = fe.Select(f => RefId(f, "webApplicationFirewallPolicyLink")).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            OriginHostNames = A(p, "backendPools").SelectMany(b => A(P(b), "backends")).Select(b => S(b, "address")).Where(h => h.Length > 0)
                .Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
        });
        // Per frontend endpoint: the routing rules that answer on it, and its own WAF link (classic attaches WAF per frontend).
        var pools = A(p, "backendPools").Where(b => S(b, "id").Length > 0).GroupBy(b => S(b, "id"), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => A(P(g.First()), "backends").Select(b => S(b, "address")).Where(h => h.Length > 0).ToList(), StringComparer.OrdinalIgnoreCase);
        var rules = A(p, "routingRules").ToList();
        foreach (var f in A(p, "frontendEndpoints"))
        {
            var fp = P(f);
            var fid = S(f, "id");
            var host = S(fp, "hostName");
            var ep = new FrontDoorEndpoint { Id = fid, Name = S(f, "name"), HostName = host };
            foreach (var r in rules.Where(r => A(P(r), "frontendEndpoints").Any(x => S(x, "id").Equals(fid, StringComparison.OrdinalIgnoreCase))))
            {
                var rp = P(r);
                var waf = RefId(fp, "webApplicationFirewallPolicyLink");
                ep.Routes.Add(new FrontDoorRoute
                {
                    Id = S(r, "id"), Name = S(r, "name"), Enabled = !S(rp, "enabledState").Equals("Disabled", StringComparison.OrdinalIgnoreCase),
                    Domains = [new FrontDoorDomainWaf { Domain = host, WafPolicyId = waf, Scope = waf is null ? "" : "domain" }],
                    OriginHostNames = RefId(O(rp, "routeConfiguration"), "backendPool") is { } pool && pools.TryGetValue(pool, out var b) ? b : [],
                });
            }
            fd.Endpoints.Add(ep);
        }
        // Without routing rules in the row nothing says what each frontend serves: keep the profile-level view.
        fd.RoutesRead = rules.Count > 0;
        if (!fd.RoutesRead) fd.Endpoints.Clear();
        return fd;
    }

    public static WafPolicy FrontDoorWaf(JsonElement e)
    {
        var ps = O(P(e), "policySettings");
        return new WafPolicy
        {
            Id = S(e, "id"), Name = S(e, "name"), Mode = S(ps, "mode"),
            Enabled = !S(ps, "enabledState").Equals("Disabled", StringComparison.OrdinalIgnoreCase),
        };
    }

    /// <summary>An Application Gateway WAF policy: whether it is on, and whether it blocks or only logs. Rules aren't kept.</summary>
    public static WafPolicy AppGatewayWaf(JsonElement e)
    {
        var ps = O(P(e), "policySettings");
        return new WafPolicy
        {
            Id = S(e, "id"), Name = S(e, "name"), Mode = S(ps, "mode"),
            Enabled = !S(ps, "state").Equals("Disabled", StringComparison.OrdinalIgnoreCase),
        };
    }

    /// <summary>Applies a Front Door Standard/Premium profile's afdEndpoints, securityPolicies and origins lists.</summary>
    public static void ApplyFrontDoorDetail(FrontDoorProfile fd, IEnumerable<JsonElement> endpoints, IEnumerable<JsonElement> securityPolicies, IEnumerable<JsonElement> origins)
    {
        fd.EndpointHostNames = endpoints.Select(x => S(P(x), "hostName")).Where(h => h.Length > 0).ToList();
        fd.WafPolicyIds = securityPolicies.Select(x => O(P(x), "parameters")).Where(x => S(x, "type").Equals("WebApplicationFirewall", StringComparison.OrdinalIgnoreCase))
            .Select(x => RefId(x, "wafPolicy")).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        fd.OriginHostNames = origins.Select(x => S(P(x), "hostName")).Where(h => h.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        fd.DetailRead = true;
    }

    /// <summary>
    /// Applies a Front Door Standard/Premium profile's routes, per endpoint: the domains each route answers on (the endpoint's
    /// own domain when linked, and custom domains), the origins of its origin group, and the WAF policy for each domain.
    /// Security policies attach WAF at route, domain or profile scope, and Front Door uses the most specific one.
    /// </summary>
    public static void ApplyFrontDoorRoutes(FrontDoorProfile fd, IEnumerable<JsonElement> endpoints, IReadOnlyDictionary<string, List<JsonElement>> routesByEndpoint,
        IEnumerable<JsonElement> customDomains, IEnumerable<JsonElement> securityPolicies, IReadOnlyDictionary<string, List<string>> originsByGroup)
    {
        var domainHost = customDomains.Where(d => S(d, "id").Length > 0)
            .ToDictionary(d => S(d, "id"), d => S(P(d), "hostName"), StringComparer.OrdinalIgnoreCase);
        // (policy, paths) by route id and by domain id, and profile-wide.
        var byRoute = new Dictionary<string, (string Policy, List<string> Paths)>(StringComparer.OrdinalIgnoreCase);
        var byDomain = new Dictionary<string, (string Policy, List<string> Paths)>(StringComparer.OrdinalIgnoreCase);
        (string Policy, List<string> Paths)? profile = null;
        foreach (var sp in securityPolicies)
        {
            var par = O(P(sp), "parameters");
            if (!S(par, "type").Equals("WebApplicationFirewall", StringComparison.OrdinalIgnoreCase) || RefId(par, "wafPolicy") is not { } waf) continue;
            if (Bn(par, "isProfileLevel") == true) profile = (waf, new List<string>());
            foreach (var a in A(par, "associations"))
            {
                var paths = Strs(a, "patternsToMatch");
                List<string> only = paths.Count == 0 || paths.Any(x => x.Trim() is "/*" or "/") ? [] : paths;
                foreach (var r in A(a, "routes").Select(x => S(x, "id")).Where(x => x.Length > 0)) byRoute[r] = (waf, only);
                foreach (var d in A(a, "domains").Select(x => S(x, "id")).Where(x => x.Length > 0))
                {
                    // An association with the profile itself as its domain is a profile-wide policy.
                    if (d.Equals(fd.Id, StringComparison.OrdinalIgnoreCase)) profile = (waf, only);
                    else byDomain[d] = (waf, only);
                }
            }
        }
        fd.Endpoints.Clear();
        foreach (var e in endpoints)
        {
            var id = S(e, "id");
            var ep = new FrontDoorEndpoint
            {
                Id = id, Name = S(e, "name"), HostName = S(P(e), "hostName"),
                Enabled = !S(P(e), "enabledState").Equals("Disabled", StringComparison.OrdinalIgnoreCase),
            };
            foreach (var r in routesByEndpoint.TryGetValue(id, out var list) ? list : [])
            {
                var rp = P(r);
                var rid = S(r, "id");
                var route = new FrontDoorRoute
                {
                    Id = rid, Name = S(r, "name"), Enabled = !S(rp, "enabledState").Equals("Disabled", StringComparison.OrdinalIgnoreCase),
                    OriginHostNames = RefId(rp, "originGroup") is { } og && originsByGroup.TryGetValue(og, out var o) ? o : [],
                };
                var domains = new List<(string Id, string Host)>();
                if (S(rp, "linkToDefaultDomain").Equals("Enabled", StringComparison.OrdinalIgnoreCase)) domains.Add((id, ep.HostName));
                foreach (var cd in A(rp, "customDomains").Select(x => S(x, "id")).Where(x => x.Length > 0))
                    domains.Add((cd, domainHost.TryGetValue(cd, out var h) && h.Length > 0 ? h : ResourceIds.NameOf(cd)));
                foreach (var (did, host) in domains)
                {
                    var dom = new FrontDoorDomainWaf { Domain = host };
                    if (byRoute.TryGetValue(rid, out var rw)) (dom.Scope, dom.WafPolicyId, dom.OnlyPaths) = ("route", rw.Policy, rw.Paths);
                    else if (byDomain.TryGetValue(did, out var dw)) (dom.Scope, dom.WafPolicyId, dom.OnlyPaths) = ("domain", dw.Policy, dw.Paths);
                    else if (profile is { } pw) (dom.Scope, dom.WafPolicyId, dom.OnlyPaths) = ("profile", pw.Policy, pw.Paths);
                    route.Domains.Add(dom);
                }
                ep.Routes.Add(route);
            }
            fd.Endpoints.Add(ep);
        }
        fd.RoutesRead = true;
    }

    /// <summary>Applies a SQL-style firewallRules list (SQL, PostgreSQL and MySQL flexible servers).</summary>
    public static void ApplySqlFirewallRules(PaasService svc, IEnumerable<JsonElement> rules)
    {
        svc.IpRules.Clear();
        svc.AllowsAzureServices = false;
        foreach (var r in rules)
        {
            var p = P(r);
            var start = S(p, "startIpAddress"); var end = S(p, "endIpAddress");
            if (start.Length == 0) continue;
            if (start == "0.0.0.0" && end == "0.0.0.0") { svc.AllowsAzureServices = true; continue; }
            svc.IpRules.Add(start == end || end.Length == 0 ? start : $"{start}-{end}");
        }
        svc.DefaultAction = "Deny";   // a SQL-style firewall lets in only what a rule names
        svc.RulesRead = true;
    }

    /// <summary>Applies a Service Bus or Event Hubs namespace's networkRuleSets/default.</summary>
    public static void ApplyNamespaceRules(PaasService svc, JsonElement ruleSet)
    {
        var p = P(ruleSet);
        if (Sn(p, "publicNetworkAccess") is { } pna && svc.PublicNetworkAccess.Length == 0) svc.PublicNetworkAccess = pna;
        svc.DefaultAction = S(p, "defaultAction") is { Length: > 0 } d ? d : "Allow";
        svc.IpRules = A(p, "ipRules").Where(r => S(r, "action") is "" || S(r, "action").Equals("Allow", StringComparison.OrdinalIgnoreCase))
            .Select(r => S(r, "ipMask")).Where(x => x.Length > 0).ToList();
        svc.VirtualNetworkRuleCount = A(p, "virtualNetworkRules").Count();
        // With no IP or VNet rules, a namespace lets all traffic in even when defaultAction is Deny (Microsoft's Service Bus
        // and Event Hubs IP filtering docs). Namespaces made with older API versions often look like that.
        if (svc.IpRules.Count == 0 && svc.VirtualNetworkRuleCount == 0) svc.DefaultAction = "Allow";
        svc.RulesRead = true;
    }

    public static List<EffectiveRoute> EffectiveRoutes(JsonElement doc) =>
        A(doc, "value").Select(r => new EffectiveRoute
        {
            Source = S(r, "source"), State = S(r, "state"), AddressPrefixes = Strs(r, "addressPrefix"),
            NextHopType = S(r, "nextHopType"), NextHopIpAddresses = Strs(r, "nextHopIpAddress"),
        }).ToList();

    /// <summary>The answer of POST {vnet}/listNetworkManagerEffectiveSecurityAdminRules.</summary>
    public static List<AdminRule> AdminRules(JsonElement doc) =>
        A(doc, "value").Select(r =>
        {
            var p = P(r);
            var id = S(r, "id");
            List<string> Addr(string name)
            {
                var l = A(p, name).Select(a => S(a, "addressPrefix")).Where(x => x.Length > 0).ToList();
                return l.Count == 0 ? ["*"] : l;
            }
            List<string> Ports(string name)
            {
                var l = Strs(p, name).Select(x => x == "0-65535" ? "*" : x).ToList();
                return l.Count == 0 ? ["*"] : l;
            }
            var proto = S(p, "protocol");
            return new AdminRule
            {
                Id = id,
                NetworkManager = ResourceIds.SegmentAfter(id, "networkManagers") ?? "",
                Configuration = ResourceIds.SegmentAfter(id, "securityAdminConfigurations") ?? "",
                Kind = S(r, "kind") is { Length: > 0 } k ? k : "Custom",
                Rule = new SecurityRule
                {
                    Name = ResourceIds.NameOf(id) is { Length: > 0 } n ? n : S(r, "name"),
                    Priority = I(p, "priority"), Direction = S(p, "direction"), Access = S(p, "access"),
                    Protocol = proto.Length == 0 || proto.Equals("Any", StringComparison.OrdinalIgnoreCase) ? "*" : proto,
                    SourceAddressPrefixes = Addr("sources"), DestinationAddressPrefixes = Addr("destinations"),
                    SourcePortRanges = Ports("sourcePortRanges"), DestinationPortRanges = Ports("destinationPortRanges"),
                },
            };
        }).ToList();

    /// <summary>Maps networkInterfaces/effectiveNetworkSecurityGroups. Rules sit at the top level, not under properties.</summary>
    public static List<EffectiveNsg> EffectiveNsgs(JsonElement doc) =>
        A(doc, "value").Select(g =>
        {
            var assoc = O(g, "association");
            return new EffectiveNsg
            {
                NsgId = RefId(g, "networkSecurityGroup") ?? "",
                AssociatedSubnetId = RefId(assoc, "subnet"),
                AssociatedNicId = RefId(assoc, "networkInterface"),
                Rules = A(g, "effectiveSecurityRules").Select(EffectiveRule).ToList(),
            };
        }).ToList();

    static SecurityRule EffectiveRule(JsonElement r)
    {
        List<string> Multi(string single, string plural)
        {
            var l = Strs(r, plural);
            if (l.Count == 0 && Sn(r, single) is { } s) l.Add(s);
            return l.Select(x => x == "0-65535" ? "*" : x).ToList();
        }
        var name = S(r, "name");
        var slash = name.LastIndexOf('/');
        var proto = S(r, "protocol");
        return new SecurityRule
        {
            Name = slash >= 0 ? name[(slash + 1)..] : name,
            IsDefault = name.StartsWith("defaultSecurityRules/", StringComparison.OrdinalIgnoreCase),
            Priority = I(r, "priority"), Direction = S(r, "direction"), Access = S(r, "access"),
            Protocol = proto.Length == 0 || proto.Equals("All", StringComparison.OrdinalIgnoreCase) ? "*" : proto,
            SourceAddressPrefixes = Multi("sourceAddressPrefix", "sourceAddressPrefixes"),
            DestinationAddressPrefixes = Multi("destinationAddressPrefix", "destinationAddressPrefixes"),
            SourcePortRanges = Multi("sourcePortRange", "sourcePortRanges"),
            DestinationPortRanges = Multi("destinationPortRange", "destinationPortRanges"),
        };
    }

    public static List<LearnedRoute> LearnedRoutes(JsonElement doc) =>
        A(doc, "value").Select(r => new LearnedRoute
        {
            Network = S(r, "network"), NextHop = S(r, "nextHop"), Origin = S(r, "origin"), AsPath = Sn(r, "asPath"), SourcePeer = Sn(r, "sourcePeer"),
        }).ToList();

    /// <summary>".../networkInterfaces/nic1/ipConfigurations/ipconfig1" → ".../networkInterfaces/nic1".</summary>
    public static string TrimToResource(string childId)
    {
        var parts = childId.Split('/', StringSplitOptions.RemoveEmptyEntries);
        int prov = Array.FindIndex(parts, x => x.Equals("providers", StringComparison.OrdinalIgnoreCase));
        if (prov < 0 || parts.Length < prov + 4) return childId;
        return "/" + string.Join('/', parts[..(prov + 4)]);
    }
}
