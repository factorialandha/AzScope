namespace AzScope.Core.Model;

// Normalised Azure network inventory. Every resource keeps its full ARM resource id
// (lower-cased in lookups) so snapshots can be diffed and exports stay traceable.

public sealed class Inventory
{
    public List<SubscriptionInfo> Subscriptions { get; set; } = [];
    public List<VirtualNetwork> VirtualNetworks { get; set; } = [];
    public List<RouteTable> RouteTables { get; set; } = [];
    public List<NetworkSecurityGroup> NetworkSecurityGroups { get; set; } = [];
    public List<AzureFirewall> Firewalls { get; set; } = [];
    public List<FirewallPolicy> FirewallPolicies { get; set; } = [];
    public List<IpGroup> IpGroups { get; set; } = [];
    public List<VirtualNetworkGateway> Gateways { get; set; } = [];
    public List<LocalNetworkGateway> LocalGateways { get; set; } = [];
    public List<GatewayConnection> Connections { get; set; } = [];
    public List<ExpressRouteCircuit> Circuits { get; set; } = [];
    public List<NatGateway> NatGateways { get; set; } = [];
    public List<PublicIpAddress> PublicIps { get; set; } = [];
    public List<NetworkInterface> NetworkInterfaces { get; set; } = [];
    public List<LoadBalancer> LoadBalancers { get; set; } = [];
    public List<ApplicationGateway> ApplicationGateways { get; set; } = [];
    /// <summary>Application Gateway WAF policies, with their mode. Empty in snapshots from before they were read.</summary>
    public List<WafPolicy> AppGatewayWafPolicies { get; set; } = [];
    /// <summary>VM scale sets, with only their network profile: which subnet, NSG and application security groups their instances get.</summary>
    public List<ScaleSet> ScaleSets { get; set; } = [];
    public List<VirtualHub> VirtualHubs { get; set; } = [];
    public List<PrivateDnsZone> PrivateDnsZones { get; set; } = [];
    /// <summary>DNS Private Resolvers, with their inbound endpoints (the IPs other DNS servers forward to).</summary>
    public List<DnsResolver> DnsResolvers { get; set; } = [];
    /// <summary>DNS forwarding rulesets: which domains are forwarded where, and which VNets use them.</summary>
    public List<DnsForwardingRuleset> DnsRulesets { get; set; } = [];

    /// <summary>PaaS resources with a public endpoint of their own (Storage, SQL, Key Vault and the like) and its network settings.</summary>
    public List<PaasService> PaasServices { get; set; } = [];
    /// <summary>True when the scan read PaaS public network access. False in snapshots and collections from before it was read.</summary>
    public bool PaasRead { get; set; }

    /// <summary>App Service and Function apps, and Container Apps: web entry points with their own public endpoint.</summary>
    public List<WebEntry> WebApps { get; set; } = [];
    public List<AksCluster> AksClusters { get; set; } = [];
    public List<ApiManagementService> ApiManagement { get; set; } = [];
    public List<FrontDoorProfile> FrontDoors { get; set; } = [];
    /// <summary>Front Door WAF policies, with their mode, so a Front Door's protection can be judged.</summary>
    public List<WafPolicy> FrontDoorWafPolicies { get; set; } = [];
    public List<ContainerAppsEnvironment> ContainerAppsEnvironments { get; set; } = [];
    /// <summary>App Service Environments: an internal (ILB) one keeps its apps off the internet.</summary>
    public List<AppServiceEnvironment> AppServiceEnvironments { get; set; } = [];
    /// <summary>True when the scan read web apps, AKS, API Management and Front Door. False in older snapshots and collections.</summary>
    public bool EntryPointsRead { get; set; }

    /// <summary>Network Watcher flow logs (VNet, subnet, NIC or NSG), so coverage of exposed VNets can be checked.</summary>
    public List<FlowLog> FlowLogs { get; set; } = [];
    /// <summary>True when the scan read flow logs. False in older snapshots and collections.</summary>
    public bool FlowLogsRead { get; set; }

    /// <summary>
    /// Azure Policy definitions that evaluate network resources in each scanned subscription, with their effect and
    /// how many resources don't comply, so guardrails can say whether a policy enforces them.
    /// </summary>
    public List<PolicyRuleState> PolicyRules { get; set; } = [];
    /// <summary>True when the scan read Azure Policy. False in older snapshots and collections.</summary>
    public bool PoliciesRead { get; set; }

    /// <summary>Open Defender for Cloud recommendations (unhealthy assessments) on resources in the scanned subscriptions.</summary>
    public List<DefenderRecommendation> DefenderRecommendations { get; set; } = [];
    /// <summary>True when the scan read Defender for Cloud. False in older snapshots and collections.</summary>
    public bool DefenderRead { get; set; }

    /// <summary>Virtual machines, with only their image and marketplace plan, so third-party appliances can be named.</summary>
    public List<VirtualMachine> VirtualMachines { get; set; } = [];

    /// <summary>Resources referenced by something in scope but not readable in this scan.</summary>
    public List<ExternalReference> ExternalReferences { get; set; } = [];

    /// <summary>Effective routes per NIC, keyed by NIC id. Present only when the opt-in role allowed it.</summary>
    public Dictionary<string, List<EffectiveRoute>> EffectiveRoutes { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Routes learned over BGP by a gateway, keyed by gateway id (opt-in).</summary>
    public Dictionary<string, List<LearnedRoute>> LearnedRoutes { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Effective NSG rules per NIC, keyed by NIC id: one entry per NSG that applies (subnet and NIC). Opt-in.</summary>
    public Dictionary<string, List<EffectiveNsg>> EffectiveNsgs { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

/// <summary>One NSG as Azure applies it to a NIC, with its rules expanded (service tags resolved to prefixes).</summary>
public sealed class EffectiveNsg
{
    public string NsgId { get; set; } = "";
    /// <summary>The subnet or NIC id the NSG is associated with.</summary>
    public string? AssociatedSubnetId { get; set; }
    public string? AssociatedNicId { get; set; }
    public List<SecurityRule> Rules { get; set; } = [];
}

public enum Coverage { Unknown, Full, ReadOnly, None }

public sealed class SubscriptionInfo
{
    public string Id { get; set; } = "";          // subscription GUID
    public string Name { get; set; } = "";
    public string TenantId { get; set; } = "";
    public Coverage Coverage { get; set; } = Coverage.Unknown;
    /// <summary>How the signed-in user reaches this subscription (P1-9).</summary>
    public SubscriptionAccess Access { get; set; } = SubscriptionAccess.Home;
    /// <summary>The tenant whose sign-in reads this subscription, when it isn't <see cref="TenantId"/> (Azure Lighthouse).</summary>
    public string? AccessTenantId { get; set; }
    /// <summary>The tenant to request tokens from for this subscription.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public string TokenTenantId => AccessTenantId ?? TenantId;
    public string ResourceId => $"/subscriptions/{Id}";
    /// <summary>
    /// The management groups above the subscription, nearest first (their names, which are their ids), from Resource
    /// Graph's managementGroupAncestorsChain. Null when not read (older snapshots and collections).
    /// </summary>
    public List<string>? ManagementGroups { get; set; }
}

/// <summary>Home: the user's own tenant. Guest: the user is a B2B guest there. Lighthouse: delegated to the user's tenant.</summary>
public enum SubscriptionAccess { Home, Guest, Lighthouse }

public abstract class ArmResource
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Location { get; set; } = "";
    public string SubscriptionId => ResourceIds.SubscriptionOf(Id);
    public string ResourceGroup => ResourceIds.ResourceGroupOf(Id);
}

public sealed class VirtualNetwork : ArmResource
{
    public List<string> AddressPrefixes { get; set; } = [];
    public List<string> DnsServers { get; set; } = [];
    public List<Subnet> Subnets { get; set; } = [];
    public List<VnetPeering> Peerings { get; set; } = [];
    /// <summary>enableDdosProtection: true when a DDoS Network Protection plan covers the VNet. null in snapshots taken before it was read.</summary>
    public bool? DdosProtection { get; set; }
    public string? DdosPlanId { get; set; }
    /// <summary>
    /// Azure Virtual Network Manager security admin rules in effect on the VNet, read with the effective state.
    /// null when not read (effective state off, denied, or a snapshot from before they were read).
    /// </summary>
    public List<AdminRule>? AdminRules { get; set; }
}

/// <summary>
/// An Azure Virtual Network Manager security admin rule. Azure evaluates these before NSGs: Deny drops the traffic
/// whatever the NSGs say, AlwaysAllow lets it in and skips the NSGs, and Allow hands it on to the NSGs.
/// </summary>
public sealed class AdminRule
{
    public string Id { get; set; } = "";
    public string NetworkManager { get; set; } = "";
    public string Configuration { get; set; } = "";
    /// <summary>Custom, or Default (rules Azure adds for a default configuration).</summary>
    public string Kind { get; set; } = "Custom";
    /// <summary>The rule in NSG shape, so the same matching applies. Access is Allow, Deny or AlwaysAllow.</summary>
    public SecurityRule Rule { get; set; } = new();
    public bool AlwaysAllow => Rule.Access.Equals("AlwaysAllow", StringComparison.OrdinalIgnoreCase);
    public bool Deny => Rule.Access.Equals("Deny", StringComparison.OrdinalIgnoreCase);
}

public sealed class Subnet : ArmResource
{
    public List<string> AddressPrefixes { get; set; } = [];
    public string? NetworkSecurityGroupId { get; set; }
    public string? RouteTableId { get; set; }
    public string? NatGatewayId { get; set; }
    public List<string> Delegations { get; set; } = [];
    public List<string> ServiceEndpoints { get; set; } = [];
    public int PrivateEndpointCount { get; set; }
    /// <summary>
    /// IP configurations Azure lists on the subnet (NICs including VM scale set NICs, load balancer frontends,
    /// Application Gateway). null in snapshots taken before it was read.
    /// </summary>
    public int? IpConfigurationCount { get; set; }
    /// <summary>serviceAssociationLinks plus resourceNavigationLinks: services such as App Service VNet integration,
    /// SQL Managed Instance or ACI that use the subnet without NICs of their own.</summary>
    public int ServiceLinkCount { get; set; }
    /// <summary>null when Azure did not report it (older API or default).</summary>
    public bool? DefaultOutboundAccess { get; set; }
    /// <summary>privateEndpointNetworkPolicies: Disabled, Enabled, RouteTableEnabled or NetworkSecurityGroupEnabled.</summary>
    public string PrivateEndpointNetworkPolicies { get; set; } = "";
    /// <summary>True when UDRs apply to private endpoints in this subnet (network policies Enabled or RouteTableEnabled).</summary>
    public bool PrivateEndpointRoutePolicies => PrivateEndpointNetworkPolicies is "Enabled" or "RouteTableEnabled";
    public string VnetId => ResourceIds.Parent(Id, 2);
    public string Prefix => AddressPrefixes.FirstOrDefault() ?? "";
}

public sealed class VnetPeering : ArmResource
{
    public string RemoteVnetId { get; set; } = "";
    public string PeeringState { get; set; } = "";   // Connected, Initiated, Disconnected
    public bool AllowVirtualNetworkAccess { get; set; } = true;
    public bool AllowForwardedTraffic { get; set; }
    public bool AllowGatewayTransit { get; set; }
    public bool UseRemoteGateways { get; set; }
    public List<string> RemoteAddressPrefixes { get; set; } = [];
    /// <summary>FullyInSync, LocalNotInSync, RemoteNotInSync or LocalAndRemoteNotInSync; empty when not reported.</summary>
    public string PeeringSyncLevel { get; set; } = "";
    /// <summary>False for subnet peering, where only <see cref="LocalSubnetNames"/> and the remote address space are peered.</summary>
    public bool PeerCompleteVnets { get; set; } = true;
    public List<string> LocalSubnetNames { get; set; } = [];
}

public sealed class RouteTable : ArmResource
{
    public bool DisableBgpRoutePropagation { get; set; }
    /// <summary>disablePeeringRoute "All": subnets using this table get no VNet peering routes.</summary>
    public bool DisablePeeringRoute { get; set; }
    public List<RouteEntry> Routes { get; set; } = [];
}

public sealed class RouteEntry
{
    public string Name { get; set; } = "";
    public string AddressPrefix { get; set; } = "";
    public string NextHopType { get; set; } = "";      // VirtualAppliance, Internet, VnetLocal, VirtualNetworkGateway, None
    public string? NextHopIpAddress { get; set; }
}

public sealed class NetworkSecurityGroup : ArmResource
{
    public List<SecurityRule> Rules { get; set; } = [];
}

public sealed class SecurityRule
{
    public string Name { get; set; } = "";
    public int Priority { get; set; }
    public string Direction { get; set; } = "";        // Inbound, Outbound
    public string Access { get; set; } = "";           // Allow, Deny
    public string Protocol { get; set; } = "*";
    public List<string> SourceAddressPrefixes { get; set; } = [];
    public List<string> SourcePortRanges { get; set; } = [];
    public List<string> DestinationAddressPrefixes { get; set; } = [];
    public List<string> DestinationPortRanges { get; set; } = [];
    /// <summary>Application security groups the rule names, by id. The address prefixes also show each one as "asg:name".</summary>
    public List<string> SourceAsgIds { get; set; } = [];
    public List<string> DestinationAsgIds { get; set; } = [];
    public bool IsDefault { get; set; }
}

public sealed class AzureFirewall : ArmResource
{
    public string SkuTier { get; set; } = "";
    public string? PrivateIpAddress { get; set; }
    public string? SubnetId { get; set; }
    public string? VirtualHubId { get; set; }
    public List<string> PublicIpIds { get; set; } = [];
    public string? FirewallPolicyId { get; set; }
    public string ThreatIntelMode { get; set; } = "";
    /// <summary>Classic (non-policy) rules, already flattened into the policy rule shape.</summary>
    public List<RuleCollectionGroup> ClassicRuleCollections { get; set; } = [];
}

public sealed class FirewallPolicy : ArmResource
{
    public string? BasePolicyId { get; set; }
    public string ThreatIntelMode { get; set; } = "";
    public string SkuTier { get; set; } = "";
    /// <summary>intrusionDetection.mode: Off, Alert or Deny (Premium only; Off when not set). null in snapshots taken before it was read.</summary>
    public string? IntrusionDetectionMode { get; set; }
    public List<RuleCollectionGroup> RuleCollectionGroups { get; set; } = [];
}

public sealed class RuleCollectionGroup
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public int Priority { get; set; }
    public List<RuleCollection> RuleCollections { get; set; } = [];
}

public sealed class RuleCollection
{
    public string Name { get; set; } = "";
    public int Priority { get; set; }
    /// <summary>Nat or Filter.</summary>
    public string Kind { get; set; } = "Filter";
    public string Action { get; set; } = "";            // Allow, Deny, Dnat
    public List<FirewallRule> Rules { get; set; } = [];
}

public sealed class FirewallRule
{
    public string Name { get; set; } = "";
    /// <summary>NatRule, NetworkRule or ApplicationRule.</summary>
    public string RuleType { get; set; } = "";
    public List<string> SourceAddresses { get; set; } = [];
    public List<string> SourceIpGroups { get; set; } = [];
    public List<string> DestinationAddresses { get; set; } = [];
    public List<string> DestinationIpGroups { get; set; } = [];
    public List<string> DestinationFqdns { get; set; } = [];
    public List<string> TargetFqdns { get; set; } = [];
    public List<string> FqdnTags { get; set; } = [];
    public List<string> DestinationPorts { get; set; } = [];
    public List<string> Protocols { get; set; } = [];   // TCP, UDP, ICMP, Any, Http:80, Https:443
    public string? TranslatedAddress { get; set; }
    public string? TranslatedFqdn { get; set; }
    public string? TranslatedPort { get; set; }
}

public sealed class IpGroup : ArmResource
{
    public List<string> IpAddresses { get; set; } = [];
}

public sealed class VirtualNetworkGateway : ArmResource
{
    public string GatewayType { get; set; } = "";       // Vpn, ExpressRoute
    public string VpnType { get; set; } = "";
    public string Sku { get; set; } = "";
    public bool ActiveActive { get; set; }
    public bool EnableBgp { get; set; }
    public long? BgpAsn { get; set; }
    public string? SubnetId { get; set; }
    public string VnetId => SubnetId is null ? "" : ResourceIds.Parent(SubnetId, 2);
    public bool IsExpressRoute => GatewayType.Equals("ExpressRoute", StringComparison.OrdinalIgnoreCase);
}

public sealed class LocalNetworkGateway : ArmResource
{
    public List<string> AddressPrefixes { get; set; } = [];
    public string? GatewayIpAddress { get; set; }
    public string? Fqdn { get; set; }
    public long? BgpAsn { get; set; }
}

public sealed class GatewayConnection : ArmResource
{
    public string ConnectionType { get; set; } = "";    // IPsec, ExpressRoute, Vnet2Vnet
    public string ConnectionStatus { get; set; } = "";
    public string? GatewayId { get; set; }
    public string? LocalNetworkGatewayId { get; set; }
    public string? ExpressRouteCircuitId { get; set; }
    public bool EnableBgp { get; set; }
    public int RoutingWeight { get; set; }
}

public sealed class ExpressRouteCircuit : ArmResource
{
    public string ServiceProvider { get; set; } = "";
    public string PeeringLocation { get; set; } = "";
    public int BandwidthMbps { get; set; }
    public string CircuitProvisioningState { get; set; } = "";
    public string ServiceProviderProvisioningState { get; set; } = "";
    public List<string> Peerings { get; set; } = [];
}

public sealed class NatGateway : ArmResource
{
    public List<string> PublicIpIds { get; set; } = [];
    public List<string> PublicIpPrefixIds { get; set; } = [];
}

public sealed class PublicIpAddress : ArmResource
{
    public string? IpAddress { get; set; }
    public string Sku { get; set; } = "";
    public string? AttachedToId { get; set; }
    /// <summary>ddosSettings.protectionMode: VirtualNetworkInherited, Enabled (DDoS IP Protection) or Disabled. Empty when not read.</summary>
    public string DdosProtectionMode { get; set; } = "";
    /// <summary>publicIPAddressVersion: IPv4 or IPv6. Empty in older snapshots (treated as IPv4 unless the address has a colon).</summary>
    public string Version { get; set; } = "";
    public bool IsV6 => Version.Equals("IPv6", StringComparison.OrdinalIgnoreCase) || (IpAddress?.Contains(':') ?? false);
}

public sealed class NetworkInterface : ArmResource
{
    public string? SubnetId { get; set; }
    public string? PrivateIpAddress { get; set; }
    public List<string> PrivateIpAddresses { get; set; } = [];
    public bool EnableIpForwarding { get; set; }
    public string? VirtualMachineId { get; set; }
    public string? NetworkSecurityGroupId { get; set; }
    public List<string> PublicIpIds { get; set; } = [];
    /// <summary>Application security groups the NIC's IP configurations are in. null in snapshots taken before they were read.</summary>
    public List<string>? AsgIds { get; set; }
    /// <summary>Set on the NIC Azure creates for a private endpoint.</summary>
    public string? PrivateEndpointId { get; set; }
}

public sealed class LoadBalancer : ArmResource
{
    public string Sku { get; set; } = "";
    public List<LoadBalancerFrontend> Frontends { get; set; } = [];
    /// <summary>NIC ids in the backend pools.</summary>
    public List<string> BackendNicIds { get; set; } = [];
    /// <summary>
    /// NIC ids this load balancer gives outbound SNAT: backends of an outbound rule, or of a load-balancing
    /// rule on a public frontend that doesn't set disableOutboundSnat.
    /// </summary>
    public List<string> OutboundNicIds { get; set; } = [];
    /// <summary>Load-balancing rules and inbound NAT rules: what a frontend forwards to which backends.</summary>
    public List<LoadBalancerInboundRule> InboundRules { get; set; } = [];
    /// <summary>False in snapshots from before scale sets and IP addresses in the pools were read.</summary>
    public bool BackendsRead { get; set; }
}

public sealed class LoadBalancerInboundRule
{
    public string Name { get; set; } = "";
    /// <summary>Rule (load-balancing rule) or Nat (inbound NAT rule).</summary>
    public string Kind { get; set; } = "Rule";
    public string Protocol { get; set; } = "";       // Tcp, Udp, All
    /// <summary>Frontend port; 0 with HA ports (all ports).</summary>
    public int FrontendPort { get; set; }
    public int BackendPort { get; set; }
    public string FrontendName { get; set; } = "";
    public List<string> BackendNicIds { get; set; } = [];
    /// <summary>VM scale set backends, one entry per scale set NIC: ".../virtualMachineScaleSets/name/networkInterfaces/nic".</summary>
    public List<string> BackendScaleSetNics { get; set; } = [];
    /// <summary>Backends given as an IP address in a VNet (IP-based pools).</summary>
    public List<LoadBalancerBackendIp> BackendIps { get; set; } = [];
    /// <summary>Floating IP: traffic reaches the backend still addressed to the frontend's IP.</summary>
    public bool FloatingIp { get; set; }
}

public sealed class LoadBalancerBackendIp
{
    public string IpAddress { get; set; } = "";
    public string? VnetId { get; set; }
}

/// <summary>A VM scale set's network profile. Its instances' own NICs (uniform mode) aren't listed by Resource Graph.</summary>
public sealed class ScaleSet : ArmResource
{
    public List<ScaleSetNic> Nics { get; set; } = [];
}

public sealed class ScaleSetNic
{
    public string Name { get; set; } = "";
    public string? SubnetId { get; set; }
    public string? NetworkSecurityGroupId { get; set; }
    public List<string> AsgIds { get; set; } = [];
}

/// <summary>An Application Gateway: the inbound web entry point. Certificates and secrets are never read.</summary>
public sealed class ApplicationGateway : ArmResource
{
    public string? SubnetId { get; set; }
    public string Sku { get; set; } = "";            // Standard_v2, WAF_v2, ...
    public List<string> PublicIpIds { get; set; } = [];
    public List<string> PrivateIpAddresses { get; set; } = [];
    /// <summary>Backend NIC ids (VMs and scale sets).</summary>
    public List<string> BackendNicIds { get; set; } = [];
    /// <summary>Backend addresses given as an IP or FQDN (App Service, external hosts).</summary>
    public List<string> BackendAddresses { get; set; } = [];
    public int ListenerCount { get; set; }
    /// <summary>WAF: a policy id, or the legacy inline configuration.</summary>
    public string? FirewallPolicyId { get; set; }
    public bool WafConfigEnabled { get; set; }
    public string WafMode { get; set; } = "";         // Prevention, Detection (inline config only)
    /// <summary>WAF policies set on single listeners or URL paths, which replace the gateway's own policy there.</summary>
    public List<string> OverridePolicyIds { get; set; } = [];
    /// <summary>Listeners with no WAF policy of their own: they use the gateway's.</summary>
    public int ListenersWithoutPolicy { get; set; }
    public bool HasWaf => FirewallPolicyId is not null || WafConfigEnabled || OverridePolicyIds.Count > 0;
}

public sealed class LoadBalancerFrontend
{
    public string Name { get; set; } = "";
    public string? PrivateIpAddress { get; set; }
    public string? SubnetId { get; set; }
    public string? PublicIpId { get; set; }
}

public sealed class VirtualHub : ArmResource
{
    public string AddressPrefix { get; set; } = "";
    public string? VirtualWanId { get; set; }
    public string? AzureFirewallId { get; set; }
    public bool RoutingIntentInternet { get; set; }
    public bool RoutingIntentPrivate { get; set; }
    public List<string> ConnectedVnetIds { get; set; } = [];
    public string? VpnGatewayId { get; set; }
    public string? ExpressRouteGatewayId { get; set; }
    /// <summary>True for an Azure Route Server: a virtual hub with no Virtual WAN, inside a VNet's RouteServerSubnet.</summary>
    public bool IsRouteServer { get; set; }
    /// <summary>The router's own IPs (Route Server: two addresses in RouteServerSubnet).</summary>
    public List<string> RouterIps { get; set; } = [];
    public long? RouterAsn { get; set; }
    /// <summary>Route Server BGP peers (usually NVAs). Null when they weren't read.</summary>
    public List<BgpPeer>? BgpPeers { get; set; }
}

public sealed class BgpPeer
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string PeerIp { get; set; } = "";
    public long? PeerAsn { get; set; }
}

/// <summary>
/// A PaaS resource's public endpoint settings, read with Reader: whether public network access is on, the service
/// firewall's default action and IP rules, and private endpoints. Keys, connection strings and data are never read.
/// </summary>
public sealed class PaasService : ArmResource
{
    /// <summary>The ARM type, lower case, such as microsoft.storage/storageaccounts.</summary>
    public string Type { get; set; } = "";
    public string Kind { get; set; } = "";
    public string Sku { get; set; } = "";
    /// <summary>Enabled, Disabled, SecuredByPerimeter, or empty when the resource doesn't say (which means enabled).</summary>
    public string PublicNetworkAccess { get; set; } = "";
    /// <summary>The service firewall's default action: Allow, Deny, or empty when the service has none or didn't say.</summary>
    public string DefaultAction { get; set; } = "";
    /// <summary>Allowed public addresses or ranges (CIDR, a single address, or start-end for SQL-style rules).</summary>
    public List<string> IpRules { get; set; } = [];
    public int VirtualNetworkRuleCount { get; set; }
    public int PrivateEndpointCount { get; set; }
    /// <summary>SQL-style firewall: a 0.0.0.0 rule that lets in any Azure resource, in any tenant.</summary>
    public bool AllowsAzureServices { get; set; }
    /// <summary>Storage: allowBlobPublicAccess, so containers can be made anonymous. null when not reported.</summary>
    public bool? AllowBlobPublicAccess { get; set; }
    /// <summary>
    /// For services whose rules are a separate read (SQL, PostgreSQL, MySQL, Service Bus, Event Hubs): true once read,
    /// false when the read failed or wasn't made. null for services whose rules come with the resource.
    /// </summary>
    public bool? RulesRead { get; set; }
    /// <summary>Set by the PaaS mappers when the private network setup makes the public endpoint unreachable (VNet-injected).</summary>
    public bool VnetInjected { get; set; }
}

/// <summary>One access restriction rule on a web app or container app ingress.</summary>
public sealed class AccessRule
{
    public string Name { get; set; } = "";
    /// <summary>Allow or Deny.</summary>
    public string Action { get; set; } = "Allow";
    /// <summary>A CIDR or address, "Any", or a service tag such as AzureFrontDoor.Backend.</summary>
    public string Source { get; set; } = "";
    public bool IsServiceTag { get; set; }
    /// <summary>A VNet (subnet) rule: only traffic from that subnet, never from the internet.</summary>
    public bool IsVnet { get; set; }
    /// <summary>X-Azure-FDID or other header filters, which tie a Front Door tag to one Front Door profile.</summary>
    public bool HasHeaders { get; set; }
}

/// <summary>An App Service or Function app, or a Container App: a web workload with its own public hostname.</summary>
public sealed class WebEntry : ArmResource
{
    /// <summary>microsoft.web/sites or microsoft.app/containerapps.</summary>
    public string Type { get; set; } = "";
    public string Kind { get; set; } = "";
    public string PublicNetworkAccess { get; set; } = "";
    public List<string> HostNames { get; set; } = [];
    /// <summary>Access restrictions' default for traffic no rule matches: Allow or Deny. Empty means Allow.</summary>
    public string DefaultAction { get; set; } = "";
    public List<AccessRule> Rules { get; set; } = [];
    /// <summary>False when the access restrictions are a separate read (App Service) that failed or wasn't made.</summary>
    public bool RulesRead { get; set; } = true;
    public int PrivateEndpointCount { get; set; }
    /// <summary>Container Apps: ingress is external (reachable outside the environment).</summary>
    public bool ExternalIngress { get; set; } = true;
    /// <summary>Container Apps: the managed environment, whose VNet configuration can make it internal.</summary>
    public string? EnvironmentId { get; set; }
    /// <summary>App Service regional VNet integration subnet (outbound only).</summary>
    public string? VnetIntegrationSubnetId { get; set; }
    /// <summary>App Service: the App Service Environment the app runs in, if any.</summary>
    public string? HostingEnvironmentId { get; set; }
    /// <summary>App Service: the advanced tool (Kudu/SCM) site's own access restrictions, from config/web.</summary>
    public List<AccessRule> ScmRules { get; set; } = [];
    public string ScmDefaultAction { get; set; } = "";
    /// <summary>App Service: the SCM site uses the main site's rules (scmIpSecurityRestrictionsUseMain).</summary>
    public bool ScmUseMain { get; set; } = true;
    /// <summary>
    /// App Service "route all" (vnetRouteAllEnabled or outboundVnetRouting.allTraffic): true when all outbound traffic,
    /// internet included, goes through the integration subnet. null when neither the site nor its config said.
    /// </summary>
    public bool? VnetRouteAll { get; set; }
    /// <summary>Object ids of its managed identities (system-assigned and user-assigned).</summary>
    public List<string> IdentityPrincipalIds { get; set; } = [];
    /// <summary>
    /// App Service: slots that have a private endpoint, from this site's connections with group id sites-&lt;slot&gt;. Those
    /// connections are the slots', and don't count toward <see cref="PrivateEndpointCount"/>.
    /// </summary>
    public List<string> SlotPrivateEndpoints { get; set; } = [];
    /// <summary>Deployment slot: the production site it belongs to (null for a production site or a Container App).</summary>
    public string? ParentSiteId { get; set; }
    public bool IsContainerApp => Type == "microsoft.app/containerapps";
    public bool IsSlot => ParentSiteId is not null;
    /// <summary>Deployment slot: its own name (staging), from the id.</summary>
    public string SlotName => IsSlot ? ResourceIds.NameOf(Id) : "";
}

/// <summary>An App Service Environment: internal when its load balancer mode isn't None (an ILB ASE).</summary>
public sealed class AppServiceEnvironment
{
    public string Id { get; set; } = "";
    public bool Internal { get; set; }
}

/// <summary>A Container Apps managed environment: internal when it has no public endpoint.</summary>
public sealed class ContainerAppsEnvironment
{
    public string Id { get; set; } = "";
    public bool Internal { get; set; }
}

public sealed class AksCluster : ArmResource
{
    public bool PrivateCluster { get; set; }
    public string PublicNetworkAccess { get; set; } = "";
    public List<string> AuthorizedIpRanges { get; set; } = [];
    /// <summary>loadBalancer, userDefinedRouting, managedNATGateway, userAssignedNATGateway, none.</summary>
    public string OutboundType { get; set; } = "";
    public List<string> NodeSubnetIds { get; set; } = [];
}

public sealed class ApiManagementService : ArmResource
{
    /// <summary>None, External or Internal.</summary>
    public string VirtualNetworkType { get; set; } = "";
    public string PublicNetworkAccess { get; set; } = "";
    public string Sku { get; set; } = "";
    public string? SubnetId { get; set; }
    public List<string> PublicIpAddresses { get; set; } = [];
}

/// <summary>Azure Front Door: Standard/Premium (a Microsoft.Cdn profile) or classic (Microsoft.Network/frontDoors).</summary>
public sealed class FrontDoorProfile : ArmResource
{
    public string Sku { get; set; } = "";
    public bool Classic { get; set; }
    public List<string> EndpointHostNames { get; set; } = [];
    /// <summary>WAF policies attached through security policies (or classic frontend endpoints).</summary>
    public List<string> WafPolicyIds { get; set; } = [];
    /// <summary>Origin (backend) host names, used to tell whether an origin can also be reached directly.</summary>
    public List<string> OriginHostNames { get; set; } = [];
    /// <summary>False when the profile's endpoints, security policies or origins couldn't be read.</summary>
    public bool DetailRead { get; set; } = true;
    /// <summary>
    /// Endpoints with the domains their routes serve and the WAF policy that applies to each. Only meaningful when
    /// <see cref="RoutesRead"/>; older snapshots and collections have none, and keep the profile-level view.
    /// </summary>
    public List<FrontDoorEndpoint> Endpoints { get; set; } = [];
    /// <summary>True when routes, custom domains and security policy associations were read (or, for classic, mapped from the row).</summary>
    public bool RoutesRead { get; set; }
}

/// <summary>A Front Door endpoint (classic: a frontend endpoint) and what its routes serve.</summary>
public sealed class FrontDoorEndpoint
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string HostName { get; set; } = "";
    public bool Enabled { get; set; } = true;
    public List<FrontDoorRoute> Routes { get; set; } = [];
}

/// <summary>A route (classic: a routing rule): the domains it answers on, and the origins it forwards to.</summary>
public sealed class FrontDoorRoute
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public bool Enabled { get; set; } = true;
    public List<FrontDoorDomainWaf> Domains { get; set; } = [];
    public List<string> OriginHostNames { get; set; } = [];
}

/// <summary>One domain of a route, and the WAF policy Front Door applies to it (route, then domain, then profile scope).</summary>
public sealed class FrontDoorDomainWaf
{
    public string Domain { get; set; } = "";
    /// <summary>The WAF policy that applies, or null when none does.</summary>
    public string? WafPolicyId { get; set; }
    /// <summary>route, domain or profile: where the policy is attached. Empty when none applies.</summary>
    public string Scope { get; set; } = "";
    /// <summary>The paths the association covers when it isn't every path (/*): the other paths have no WAF.</summary>
    public List<string> OnlyPaths { get; set; } = [];
}

public sealed class WafPolicy
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    /// <summary>Prevention or Detection.</summary>
    public string Mode { get; set; } = "";
    public bool Enabled { get; set; } = true;
}

public sealed class PrivateDnsZone : ArmResource
{
    public List<string> LinkedVnetIds { get; set; } = [];
}

/// <summary>An open Defender for Cloud recommendation on one resource.</summary>
public sealed class DefenderRecommendation
{
    public string ResourceId { get; set; } = "";
    public string Name { get; set; } = "";
    /// <summary>High, Medium or Low, from the recommendation's metadata.</summary>
    public string Severity { get; set; } = "";
}

/// <summary>One policy definition, inside one assignment, as it applies to one subscription's network resources.</summary>
public sealed class PolicyRuleState
{
    public string SubscriptionId { get; set; } = "";
    public string AssignmentId { get; set; } = "";
    public string AssignmentName { get; set; } = "";
    /// <summary>Default (enforced) or DoNotEnforce.</summary>
    public string EnforcementMode { get; set; } = "Default";
    public string DefinitionId { get; set; } = "";
    /// <summary>The definition's reference id inside an initiative, often a readable name such as Deny-Subnet-Without-Nsg.</summary>
    public string ReferenceId { get; set; } = "";
    /// <summary>The effect Azure resolved: deny, audit, auditifnotexists, deployifnotexists, modify, disabled.</summary>
    public string Effect { get; set; } = "";
    public int NonCompliant { get; set; }
    public bool Enforced => !EnforcementMode.Equals("DoNotEnforce", StringComparison.OrdinalIgnoreCase);
}

public sealed class VirtualMachine : ArmResource
{
    /// <summary>The marketplace image (storageProfile.imageReference); empty for custom or gallery images.</summary>
    public string ImagePublisher { get; set; } = "";
    public string ImageOffer { get; set; } = "";
    public string ImageSku { get; set; } = "";
    /// <summary>The marketplace plan, which third-party appliances carry even when deployed from a copied image.</summary>
    public string PlanPublisher { get; set; } = "";
    public string PlanProduct { get; set; } = "";
    /// <summary>Object ids of its managed identities (system-assigned and user-assigned).</summary>
    public List<string> IdentityPrincipalIds { get; set; } = [];
}

public sealed class FlowLog : ArmResource
{
    /// <summary>The VNet, subnet, NIC or NSG it logs.</summary>
    public string TargetId { get; set; } = "";
    public bool Enabled { get; set; }
    public bool TrafficAnalytics { get; set; }
    public int? RetentionDays { get; set; }
}

public sealed class DnsResolver : ArmResource
{
    public string VnetId { get; set; } = "";
    public List<DnsInboundEndpoint> Inbound { get; set; } = [];
    /// <summary>False when the inbound endpoints couldn't be read.</summary>
    public bool DetailRead { get; set; }
}

public sealed class DnsInboundEndpoint
{
    public string Name { get; set; } = "";
    public string PrivateIp { get; set; } = "";
    public string SubnetId { get; set; } = "";
}

public sealed class DnsForwardingRuleset : ArmResource
{
    /// <summary>The resolver outbound endpoints the forwarded queries leave from.</summary>
    public List<string> OutboundEndpointIds { get; set; } = [];
    public List<DnsForwardingRule> Rules { get; set; } = [];
    /// <summary>The VNets that use this ruleset (their Azure DNS queries for these domains are forwarded).</summary>
    public List<string> LinkedVnetIds { get; set; } = [];
    /// <summary>False when the rules or links couldn't be read.</summary>
    public bool DetailRead { get; set; }
}

public sealed class DnsForwardingRule
{
    public string Name { get; set; } = "";
    /// <summary>The domain with its trailing dot, as Azure stores it ("contoso.local.").</summary>
    public string Domain { get; set; } = "";
    public bool Enabled { get; set; } = true;
    /// <summary>"ip:port" for each target DNS server.</summary>
    public List<string> Targets { get; set; } = [];
    public string TargetsText => string.Join(", ", Targets.Select(t => !t.EndsWith(":53", StringComparison.Ordinal) ? t : t.StartsWith('[') ? t[1..^4] : t[..^3]));
}

public sealed class ExternalReference
{
    public string Id { get; set; } = "";
    public string Kind { get; set; } = "";              // resource type, e.g. virtualNetworks
    public string ReferencedBy { get; set; } = "";
    public string Reason { get; set; } = "";            // e.g. "outside scan scope", "no read access"
    public bool Followed { get; set; }
    public string Name => ResourceIds.NameOf(Id);
    /// <summary>The scan tried to read it by id and couldn't (no access, another tenant, not found).</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool NotReadable => !Followed && Reason.Length > 0 && Reason is not ("outside scan scope" or "followed by id");
}

public sealed class EffectiveRoute
{
    public string Source { get; set; } = "";             // Default, User, VirtualNetworkGateway
    public string State { get; set; } = "";              // Active, Invalid
    public List<string> AddressPrefixes { get; set; } = [];
    public string NextHopType { get; set; } = "";
    public List<string> NextHopIpAddresses { get; set; } = [];
}

public sealed class LearnedRoute
{
    public string Network { get; set; } = "";
    public string NextHop { get; set; } = "";
    public string Origin { get; set; } = "";             // EBgp, Network, IBgp
    public string? AsPath { get; set; }
    public string? SourcePeer { get; set; }
}
