using AzScope.Core.Analysis;
using AzScope.Core.Model;

namespace AzScope.Core.Sample;

/// <summary>
/// A small fictional hub-and-spoke estate (the one in the mockup) so the app can be explored offline
/// and the analysis engine has a realistic fixture. All ids and IPs are made up.
/// </summary>
public static class SampleEstate
{
    public const string Tenant = "00000000-0000-4000-8000-00000000a001";
    public const string SubConn = "11111111-1111-4111-8111-111111111111";
    public const string SubApp = "22222222-2222-4222-8222-222222222222";
    public const string SubData = "33333333-3333-4333-8333-333333333333";
    public const string SubDev = "44444444-4444-4444-8444-444444444444";

    static string Rg(string sub, string rg) => $"/subscriptions/{sub}/resourceGroups/{rg}";
    static string Net(string sub, string rg, string type, string name) => $"{Rg(sub, rg)}/providers/Microsoft.Network/{type}/{name}";

    public static readonly string HubVnet = Net(SubConn, "rg-hub-uks", "virtualNetworks", "vnet-hub-uks");
    public static readonly string AppVnet = Net(SubApp, "rg-app-prod", "virtualNetworks", "vnet-app-prod");
    public static readonly string DataVnet = Net(SubData, "rg-data-prod", "virtualNetworks", "vnet-data-prod");
    public static readonly string DevVnet = Net(SubDev, "rg-dev", "virtualNetworks", "vnet-dev-test");
    public static readonly string Firewall = Net(SubConn, "rg-hub-uks", "azureFirewalls", "afw-hub-uks");
    public static readonly string ErGateway = Net(SubConn, "rg-hub-uks", "virtualNetworkGateways", "ergw-hub");
    public static readonly string VpnGateway = Net(SubConn, "rg-hub-uks", "virtualNetworkGateways", "vpngw-hub");

    public static Snapshot Create(bool analyze = true)
    {
        var inv = new Inventory { PaasRead = true, EntryPointsRead = true, FlowLogsRead = true };
        inv.Subscriptions.AddRange([
            new() { Id = SubConn, Name = "sub-connectivity-prod", TenantId = Tenant, Coverage = Coverage.Full },
            new() { Id = SubApp, Name = "sub-app-prod", TenantId = Tenant, Coverage = Coverage.Full },
            new() { Id = SubData, Name = "sub-data-prod", TenantId = Tenant, Coverage = Coverage.ReadOnly },
            new() { Id = SubDev, Name = "sub-dev-test", TenantId = Tenant, Coverage = Coverage.ReadOnly },
        ]);

        // ---- Hub ----
        var rtGateway = Net(SubConn, "rg-hub-uks", "routeTables", "rt-gateway");
        var hub = Vnet(HubVnet, "uksouth", ["10.0.0.0/16"],
            Sn(HubVnet, "AzureFirewallSubnet", "10.0.1.0/26"),
            Sn(HubVnet, "GatewaySubnet", "10.0.2.0/27", rt: rtGateway),
            Sn(HubVnet, "AzureBastionSubnet", "10.0.3.0/26"));
        hub.Peerings.Add(Peer(HubVnet, "peer-hub-to-app", AppVnet, gatewayTransit: true, forwarded: true));
        hub.Peerings.Add(Peer(HubVnet, "peer-hub-to-data", DataVnet, gatewayTransit: true, forwarded: true));
        inv.VirtualNetworks.Add(hub);

        inv.RouteTables.Add(new RouteTable
        {
            Id = rtGateway, Name = "rt-gateway", Location = "uksouth",
            Routes = [
                new() { Name = "to-app-via-fw", AddressPrefix = "10.10.0.0/16", NextHopType = "VirtualAppliance", NextHopIpAddress = "10.0.1.4" },
                new() { Name = "to-data-via-fw", AddressPrefix = "10.20.0.0/16", NextHopType = "VirtualAppliance", NextHopIpAddress = "10.0.1.4" },
            ],
        });

        var pipFw = Net(SubConn, "rg-hub-uks", "publicIPAddresses", "pip-afw-01");
        inv.PublicIps.Add(new() { Id = pipFw, Name = "pip-afw-01", IpAddress = "20.50.1.10", Sku = "Standard", Location = "uksouth", AttachedToId = Firewall });
        inv.FlowLogs.Add(new()
        {
            Id = $"{Rg(SubConn, "NetworkWatcherRG")}/providers/Microsoft.Network/networkWatchers/NetworkWatcher_uksouth/flowLogs/fl-vnet-hub-uks",
            Name = "fl-vnet-hub-uks", Location = "uksouth", TargetId = HubVnet, Enabled = true, TrafficAnalytics = true, RetentionDays = 30,
        });

        var fwpGlobal = Net(SubConn, "rg-hub-uks", "firewallPolicies", "fwp-global");
        var fwpProd = Net(SubConn, "rg-hub-uks", "firewallPolicies", "fwp-prod");
        var ipgSpokes = Net(SubConn, "rg-hub-uks", "ipGroups", "ipg-spokes");
        inv.IpGroups.Add(new() { Id = ipgSpokes, Name = "ipg-spokes", IpAddresses = ["10.10.0.0/16", "10.20.0.0/16"] });

        inv.Firewalls.Add(new AzureFirewall
        {
            Id = Firewall, Name = "afw-hub-uks", Location = "uksouth", SkuTier = "Premium", PrivateIpAddress = "10.0.1.4",
            SubnetId = $"{HubVnet}/subnets/AzureFirewallSubnet", PublicIpIds = [pipFw], FirewallPolicyId = fwpProd, ThreatIntelMode = "Deny",
        });
        inv.FirewallPolicies.Add(new FirewallPolicy
        {
            Id = fwpGlobal, Name = "fwp-global", SkuTier = "Premium", ThreatIntelMode = "Deny", IntrusionDetectionMode = "Deny",
            RuleCollectionGroups = [
                new() { Name = "rcg-platform", Priority = 100, RuleCollections = [
                    new() { Name = "net-platform", Priority = 100, Kind = "Filter", Action = "Allow", Rules = [
                        new() { Name = "allow-dns", RuleType = "NetworkRule", SourceIpGroups = [ipgSpokes], DestinationAddresses = ["168.63.129.16"], DestinationPorts = ["53"], Protocols = ["UDP", "TCP"] },
                        new() { Name = "allow-ntp", RuleType = "NetworkRule", SourceAddresses = ["10.0.0.0/8"], DestinationFqdns = ["time.windows.com"], DestinationPorts = ["123"], Protocols = ["UDP"] },
                    ]},
                    new() { Name = "app-deny-risky", Priority = 150, Kind = "Filter", Action = "Deny", Rules = [
                        new() { Name = "deny-paste-sites", RuleType = "ApplicationRule", SourceAddresses = ["*"], TargetFqdns = ["*.pastebin.com", "pastebin.com"], Protocols = ["Https:443", "Http:80"] },
                    ]},
                ]},
            ],
        });
        inv.FirewallPolicies.Add(new FirewallPolicy
        {
            Id = fwpProd, Name = "fwp-prod", BasePolicyId = fwpGlobal, SkuTier = "Premium", ThreatIntelMode = "Deny", IntrusionDetectionMode = "Alert",
            RuleCollectionGroups = [
                new() { Name = "rcg-prod", Priority = 300, RuleCollections = [
                    new() { Name = "dnat-web", Priority = 100, Kind = "Nat", Action = "Dnat", Rules = [
                        new() { Name = "web-https-in", RuleType = "NatRule", SourceAddresses = ["*"], DestinationAddresses = ["20.50.1.10"], DestinationPorts = ["443"], Protocols = ["TCP"], TranslatedAddress = "10.10.1.4", TranslatedPort = "443" },
                    ]},
                    new() { Name = "net-onprem", Priority = 200, Kind = "Filter", Action = "Allow", Rules = [
                        new() { Name = "spokes-to-dc", RuleType = "NetworkRule", SourceIpGroups = [ipgSpokes], DestinationAddresses = ["10.100.0.0/14"], DestinationPorts = ["*"], Protocols = ["Any"] },
                        new() { Name = "dc-to-spokes", RuleType = "NetworkRule", SourceAddresses = ["10.100.0.0/14"], DestinationIpGroups = [ipgSpokes], DestinationPorts = ["443", "1433"], Protocols = ["TCP"] },
                    ]},
                    new() { Name = "app-egress", Priority = 300, Kind = "Filter", Action = "Allow", Rules = [
                        new() { Name = "os-updates", RuleType = "ApplicationRule", SourceIpGroups = [ipgSpokes], FqdnTags = ["WindowsUpdate"], TargetFqdns = ["*.ubuntu.com"], Protocols = ["Https:443", "Http:80"] },
                        new() { Name = "payments-api", RuleType = "ApplicationRule", SourceAddresses = ["10.10.2.0/24"], TargetFqdns = ["api.payments.example.com"], Protocols = ["Https:443"] },
                    ]},
                ]},
            ],
        });

        inv.Gateways.Add(new() { Id = ErGateway, Name = "ergw-hub", Location = "uksouth", GatewayType = "ExpressRoute", Sku = "ErGw2AZ", SubnetId = $"{HubVnet}/subnets/GatewaySubnet" });
        inv.Gateways.Add(new() { Id = VpnGateway, Name = "vpngw-hub", Location = "uksouth", GatewayType = "Vpn", VpnType = "RouteBased", Sku = "VpnGw2AZ", ActiveActive = true, EnableBgp = true, BgpAsn = 65515, SubnetId = $"{HubVnet}/subnets/GatewaySubnet" });

        var circuit = Net(SubConn, "rg-hub-uks", "expressRouteCircuits", "er-lon-equinix");
        inv.Circuits.Add(new() { Id = circuit, Name = "er-lon-equinix", Location = "uksouth", ServiceProvider = "Equinix", PeeringLocation = "London", BandwidthMbps = 1000, CircuitProvisioningState = "Enabled", ServiceProviderProvisioningState = "Provisioned", Peerings = ["AzurePrivatePeering"] });
        var lng = Net(SubConn, "rg-hub-uks", "localNetworkGateways", "lng-london-dc");
        inv.LocalGateways.Add(new() { Id = lng, Name = "lng-london-dc", Location = "uksouth", AddressPrefixes = ["10.100.0.0/14"], GatewayIpAddress = "203.0.113.10", BgpAsn = 65010 });
        inv.Connections.Add(new() { Id = Net(SubConn, "rg-hub-uks", "connections", "conn-er-lon"), Name = "conn-er-lon", ConnectionType = "ExpressRoute", ConnectionStatus = "Connected", GatewayId = ErGateway, ExpressRouteCircuitId = circuit, RoutingWeight = 10 });
        inv.Connections.Add(new() { Id = Net(SubConn, "rg-hub-uks", "connections", "conn-vpn-lon"), Name = "conn-vpn-lon", ConnectionType = "IPsec", ConnectionStatus = "Connected", GatewayId = VpnGateway, LocalNetworkGatewayId = lng, EnableBgp = true });
        inv.LearnedRoutes[ErGateway] = [new() { Network = "10.100.0.0/14", NextHop = "10.0.2.12", Origin = "EBgp", AsPath = "12076-65010", SourcePeer = "10.0.2.12" }];

        // ---- App spoke ----
        var rtSpoke = Net(SubApp, "rg-app-prod", "routeTables", "rt-spoke");
        var nsgWeb = Net(SubApp, "rg-app-prod", "networkSecurityGroups", "nsg-web");
        var nsgApi = Net(SubApp, "rg-app-prod", "networkSecurityGroups", "nsg-api");
        var app = Vnet(AppVnet, "uksouth", ["10.10.0.0/16"],
            Sn(AppVnet, "snet-web", "10.10.1.0/24", nsgWeb, rtSpoke),
            Sn(AppVnet, "snet-api", "10.10.2.0/24", nsgApi, rtSpoke));
        app.Peerings.Add(Peer(AppVnet, "peer-app-to-hub", HubVnet, useRemote: true, forwarded: true));
        inv.VirtualNetworks.Add(app);
        inv.RouteTables.Add(new RouteTable
        {
            Id = rtSpoke, Name = "rt-spoke", Location = "uksouth", DisableBgpRoutePropagation = true,
            Routes = [
                new() { Name = "default-via-fw", AddressPrefix = "0.0.0.0/0", NextHopType = "VirtualAppliance", NextHopIpAddress = "10.0.1.4" },
                new() { Name = "onprem-via-fw", AddressPrefix = "10.100.0.0/14", NextHopType = "VirtualAppliance", NextHopIpAddress = "10.0.1.4" },
                new() { Name = "data-via-fw", AddressPrefix = "10.20.0.0/16", NextHopType = "VirtualAppliance", NextHopIpAddress = "10.0.1.4" },
            ],
        });
        inv.NetworkSecurityGroups.Add(new() { Id = nsgWeb, Name = "nsg-web", Rules = [
            Rule("allow-https-from-fw", 100, "Inbound", "Allow", "10.0.1.0/26", "10.10.1.0/24", "443"),
            Rule("allow-ssh-any", 300, "Inbound", "Allow", "*", "*", "22"),
        ]});
        inv.NetworkSecurityGroups.Add(new() { Id = nsgApi, Name = "nsg-api", Rules = [
            Rule("allow-web", 100, "Inbound", "Allow", "10.10.1.0/24", "10.10.2.0/24", "8443"),
            Rule("deny-web-legacy", 200, "Inbound", "Deny", "10.10.1.128/25", "10.10.2.0/24", "8443"),
        ]});
        var webNic = Net(SubApp, "rg-app-prod", "networkInterfaces", "vm-web-01-nic");
        inv.NetworkInterfaces.Add(new() { Id = webNic, Name = "vm-web-01-nic", SubnetId = $"{AppVnet}/subnets/snet-web", PrivateIpAddress = "10.10.1.4", PrivateIpAddresses = ["10.10.1.4"], VirtualMachineId = $"{Rg(SubApp, "rg-app-prod")}/providers/Microsoft.Compute/virtualMachines/vm-web-01" });
        // A jump box with its own public IP: drawn as an exposed NIC, and nsg-web lets SSH in from anywhere.
        var pipJump = Net(SubApp, "rg-app-prod", "publicIPAddresses", "pip-vm-jump-01");
        var jumpNic = Net(SubApp, "rg-app-prod", "networkInterfaces", "vm-jump-01-nic");
        inv.PublicIps.Add(new() { Id = pipJump, Name = "pip-vm-jump-01", IpAddress = "20.68.14.7", Sku = "Standard", Location = "uksouth", AttachedToId = jumpNic });
        inv.NetworkInterfaces.Add(new() { Id = jumpNic, Name = "vm-jump-01-nic", SubnetId = $"{AppVnet}/subnets/snet-web", PrivateIpAddress = "10.10.1.10", PrivateIpAddresses = ["10.10.1.10"],
            PublicIpIds = [pipJump], VirtualMachineId = $"{Rg(SubApp, "rg-app-prod")}/providers/Microsoft.Compute/virtualMachines/vm-jump-01" });
        inv.EffectiveRoutes[webNic] = [
            Eff("Default", "10.10.0.0/16", "VnetLocal"),
            Eff("Default", "10.0.0.0/16", "VNetPeering"),
            Eff("Default", "0.0.0.0/0", "Internet", state: "Invalid"),
            Eff("User", "0.0.0.0/0", "VirtualAppliance", "10.0.1.4"),
            Eff("User", "10.100.0.0/14", "VirtualAppliance", "10.0.1.4"),
            Eff("User", "10.20.0.0/16", "VirtualAppliance", "10.0.1.4"),
            Eff("Default", "10.0.0.0/8", "None"),
            Eff("Default", "172.16.0.0/12", "None"),
            Eff("Default", "192.168.0.0/16", "None"),
            Eff("Default", "100.64.0.0/10", "None"),
        ];
        inv.EffectiveNsgs[webNic] = [new()
        {
            NsgId = nsgWeb, AssociatedSubnetId = $"{AppVnet}/subnets/snet-web",
            Rules = [
                Rule("allow-https-from-fw", 100, "Inbound", "Allow", "10.0.1.0/26", "10.10.1.0/24", "443"),
                Rule("allow-ssh-any", 300, "Inbound", "Allow", "*", "*", "22"),
                DefaultRule("AllowVnetInBound", 65000, "Inbound", "Allow", "10.0.0.0/16", "10.10.0.0/16"),
                DefaultRule("AllowAzureLoadBalancerInBound", 65001, "Inbound", "Allow", "168.63.129.16/32", "*"),
                DefaultRule("DenyAllInBound", 65500, "Inbound", "Deny", "*", "*"),
                DefaultRule("AllowVnetOutBound", 65000, "Outbound", "Allow", "10.10.0.0/16", "10.0.0.0/16"),
                DefaultRule("AllowInternetOutBound", 65001, "Outbound", "Allow", "*", "Internet"),
                DefaultRule("DenyAllOutBound", 65500, "Outbound", "Deny", "*", "*"),
            ],
        }];

        // ---- Data spoke ----
        var rtData = Net(SubData, "rg-data-prod", "routeTables", "rt-data");
        var nsgSql = Net(SubData, "rg-data-prod", "networkSecurityGroups", "nsg-sql");
        var nsgBatch = Net(SubData, "rg-data-prod", "networkSecurityGroups", "nsg-batch");
        var ngBatch = Net(SubData, "rg-data-prod", "natGateways", "ng-batch");
        var pipNat = Net(SubData, "rg-data-prod", "publicIPAddresses", "pip-ng-batch");
        var data = Vnet(DataVnet, "uksouth", ["10.20.0.0/16"],
            Sn(DataVnet, "snet-sql", "10.20.1.0/24", nsgSql, rtData),
            Sn(DataVnet, "snet-batch", "10.20.4.0/24", nsgBatch, nat: ngBatch));
        data.Peerings.Add(Peer(DataVnet, "peer-data-to-hub", HubVnet, useRemote: true, forwarded: true));
        inv.VirtualNetworks.Add(data);
        inv.RouteTables.Add(new RouteTable
        {
            Id = rtData, Name = "rt-data", Location = "uksouth", DisableBgpRoutePropagation = true,
            Routes = [
                new() { Name = "default-via-fw", AddressPrefix = "0.0.0.0/0", NextHopType = "VirtualAppliance", NextHopIpAddress = "10.0.1.4" },
                new() { Name = "onprem-via-fw", AddressPrefix = "10.100.0.0/14", NextHopType = "VirtualAppliance", NextHopIpAddress = "10.0.1.4" },
                new() { Name = "app-via-fw", AddressPrefix = "10.10.0.0/16", NextHopType = "VirtualAppliance", NextHopIpAddress = "10.0.1.4" },
            ],
        });
        inv.NetworkSecurityGroups.Add(new() { Id = nsgSql, Name = "nsg-sql", Rules = [
            Rule("allow-sql-from-app", 100, "Inbound", "Allow", "10.10.2.0/24", "10.20.1.0/24", "1433"),
            Rule("deny-internet-out", 4000, "Outbound", "Deny", "*", "Internet", "*"),
        ]});
        inv.NetworkSecurityGroups.Add(new() { Id = nsgBatch, Name = "nsg-batch", Rules = [] });
        inv.PublicIps.Add(new() { Id = pipNat, Name = "pip-ng-batch", IpAddress = "51.140.7.20", Sku = "Standard", AttachedToId = ngBatch });
        inv.NatGateways.Add(new() { Id = ngBatch, Name = "ng-batch", Location = "uksouth", PublicIpIds = [pipNat] });

        // ---- Dev/test: peering left half-done, no NSG, native egress ----
        var dev = Vnet(DevVnet, "uksouth", ["10.30.0.0/16"], Sn(DevVnet, "snet-dev", "10.30.1.0/24"));
        dev.Peerings.Add(Peer(DevVnet, "peer-dev-to-hub", HubVnet, state: "Initiated"));
        inv.VirtualNetworks.Add(dev);

        inv.PrivateDnsZones.Add(new() { Id = Net(SubConn, "rg-dns", "privateDnsZones", "privatelink.database.windows.net"), Name = "privatelink.database.windows.net", LinkedVnetIds = [HubVnet, AppVnet, DataVnet] });
        // DNS Private Resolver in the hub: on-premises names are forwarded to the London DNS servers over the VPN.
        var dnspr = Net(SubConn, "rg-dns", "dnsResolvers", "dnspr-hub-uks");
        inv.DnsResolvers.Add(new() { Id = dnspr, Name = "dnspr-hub-uks", Location = "uksouth", VnetId = HubVnet, DetailRead = true,
            Inbound = [new() { Name = "in-hub", PrivateIp = "10.0.5.4", SubnetId = HubVnet + "/subnets/snet-dns-in" }] });
        inv.DnsRulesets.Add(new() { Id = Net(SubConn, "rg-dns", "dnsForwardingRulesets", "dnsfrs-onprem"), Name = "dnsfrs-onprem", Location = "uksouth", DetailRead = true,
            OutboundEndpointIds = [dnspr + "/outboundEndpoints/out-hub"], LinkedVnetIds = [HubVnet, AppVnet, DataVnet],
            Rules = [new() { Name = "corp", Domain = "corp.contoso.local.", Targets = ["10.100.1.10:53", "10.100.1.11:53"] }] });

        var snap = new Snapshot
        {
            Inventory = inv,
            Meta = new SnapshotMeta
            {
                IsSample = true,
                ScannedBy = "sample@contoso.example",
                AuthMethod = "sample data",
                TakenAt = new DateTimeOffset(2026, 11, 23, 14, 22, 0, TimeSpan.Zero),
                TenantIds = [Tenant],
                Scope = new ScanScope { SubscriptionIds = [SubConn, SubApp, SubData, SubDev] },
                ApiVersions = Discovery.ApiVersions.All,
                EffectiveStateRequested = true,
            },
        };
        if (analyze) Analyzer.Analyze(snap);
        return snap;
    }

    static VirtualNetwork Vnet(string id, string loc, List<string> prefixes, params Subnet[] subnets) =>
        new() { Id = id, Name = ResourceIds.NameOf(id), Location = loc, AddressPrefixes = prefixes, Subnets = [.. subnets] };

    static Subnet Sn(string vnet, string name, string prefix, string? nsg = null, string? rt = null, string? nat = null) =>
        new() { Id = $"{vnet}/subnets/{name}", Name = name, AddressPrefixes = [prefix], NetworkSecurityGroupId = nsg, RouteTableId = rt, NatGatewayId = nat };

    static VnetPeering Peer(string vnet, string name, string remote, bool gatewayTransit = false, bool useRemote = false, bool forwarded = false, string state = "Connected") =>
        new() { Id = $"{vnet}/virtualNetworkPeerings/{name}", Name = name, RemoteVnetId = remote, PeeringState = state, AllowGatewayTransit = gatewayTransit, UseRemoteGateways = useRemote, AllowForwardedTraffic = forwarded };

    static SecurityRule Rule(string name, int prio, string dir, string access, string src, string dst, string port) => new()
    {
        Name = name, Priority = prio, Direction = dir, Access = access, Protocol = "Tcp",
        SourceAddressPrefixes = [src], SourcePortRanges = ["*"], DestinationAddressPrefixes = [dst], DestinationPortRanges = [port],
    };

    static SecurityRule DefaultRule(string name, int prio, string dir, string access, string src, string dst) => new()
    {
        Name = name, Priority = prio, Direction = dir, Access = access, Protocol = "*", IsDefault = true,
        SourceAddressPrefixes = [src], SourcePortRanges = ["*"], DestinationAddressPrefixes = [dst], DestinationPortRanges = ["*"],
    };

    static EffectiveRoute Eff(string source, string prefix, string hop, string? ip = null, string state = "Active") =>
        new() { Source = source, AddressPrefixes = [prefix], NextHopType = hop, NextHopIpAddresses = ip is null ? [] : [ip], State = state };
}
