using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

public enum HopVerdict { Allow, Deny, Forward, Bypass, Drop, Reached, Unknown, Source, Inspect, Translate }

/// <summary>Confirmed: read from Azure's effective routes or effective security rules. Inferred: worked out from configuration.</summary>
public enum Evidence { Confirmed, Inferred }

public enum ReachVerdict { Allowed, AllowedBypassesFirewall, Blocked, Unknown }

public sealed record ReachHop(string Title, string Detail, string Reference, HopVerdict Verdict, Evidence Evidence, string? ResourceId = null);

public sealed record ReachQuery(string SourceSubnetId, string Destination, string Protocol = "Tcp", int Port = 443, string? SourceIp = null)
{
    public bool ToInternet => Destination.Equals("Internet", StringComparison.OrdinalIgnoreCase);
}

public sealed class ReachResult
{
    public ReachVerdict Verdict { get; set; } = ReachVerdict.Unknown;
    public string Headline { get; set; } = "";
    public string Summary { get; set; } = "";
    public List<ReachHop> Hops { get; } = [];
    /// <summary>For a flow to the internet: how it leaves Azure (NAT gateway, instance public IP, load balancer outbound, default outbound access, firewall public IPs), or null.</summary>
    public string? Egress { get; set; }
    public int ConfirmedHops => Hops.Count(h => h.Evidence == Evidence.Confirmed);
    public string EvidenceSummary => $"{ConfirmedHops} of {Hops.Count} hops confirmed";
    public string VerdictText => Verdict switch
    {
        ReachVerdict.Allowed when Egress == ReachabilityChecker.DefaultOutboundName => "Allowed by default outbound",
        ReachVerdict.Allowed => "Allowed",
        ReachVerdict.AllowedBypassesFirewall => Egress == ReachabilityChecker.DefaultOutboundName ? "Allowed by default outbound, bypasses firewall" : "Allowed, bypasses firewall",
        ReachVerdict.Blocked => "Blocked",
        _ => "Can't tell",
    };
}

/// <summary>
/// F1 Reachability: "can this source reach that destination, and what decides it on the way?" Walks one flow
/// hop by hop through the saved snapshot with the same pieces the path classifier uses (RouteResolver,
/// NsgEvaluator, FirewallRules). It reads only the snapshot and never calls Azure.
/// </summary>
public sealed class ReachabilityChecker(NetworkIndex index)
{
    public const string InternetProbe = "8.8.8.8";
    /// <summary>The egress label for Azure's implicit default outbound access, kept apart from explicit methods.</summary>
    public const string DefaultOutboundName = "Default outbound access";
    private const int MaxHops = 8;
    private readonly RouteResolver _resolver = new(index);
    private readonly FirewallRules _fwRules = new(index);

    public ReachResult Check(ReachQuery q)
    {
        var res = new ReachResult();
        if (!index.Subnets.TryGetValue(q.SourceSubnetId, out var source))
        {
            res.Headline = "The source subnet isn't in this snapshot.";
            return res;
        }
        var proto = NormalizeProtocol(q.Protocol);
        var srcIp = q.SourceIp ?? (IpPrefix.TryParse(source.Prefix, out var sp) ? sp.ProbeAddress : "10.0.0.4");
        var dstIp = q.ToInternet ? InternetProbe : q.Destination.Trim();
        if (!IpPrefix.TryParse(dstIp, out _))
        {
            res.Headline = $"\"{q.Destination}\" is not an IP address. Use an IP, or Internet.";
            return res;
        }
        var dstSubnetId = q.ToInternet ? null : index.SubnetContaining(dstIp);
        bool dstPublic = q.ToInternet || (dstSubnetId is null && index.VnetContaining(dstIp) is null && !IsPrivate(dstIp));
        var flowText = $"{(q.ToInternet ? "the internet" : dstIp)} on {ProtoText(proto, q.Port)}";

        // 1. Source NSGs, outbound: the NIC's NSG (when the source IP is a NIC) and the subnet's NSG.
        var srcVnet = index.VnetOf(source)!;
        var srcRoutes = _resolver.Resolve(source);
        var space = PathClassifier.VnetServiceTagSpace(srcVnet, srcRoutes.Routes);
        var outbound = new NsgEvaluator.Flow("Outbound", srcIp, dstIp, q.Port, proto, dstPublic,
            SourceAsgs: NicFor(srcIp)?.AsgIds, DestinationAsgs: q.ToInternet ? null : NicFor(dstIp)?.AsgIds);
        if (!NsgHops(res, source, NicFor(srcIp), outbound, space, "outbound", NsgEvaluator.TagDefaultReason(srcRoutes.Routes, source.RouteTableId)))
            return Finish(res, ReachVerdict.Blocked, $"{source.Name} cannot reach {flowText}: denied by {res.Hops[^1].Title.Replace(", outbound", "")}");

        // 2. Follow routes hop by hop.
        var at = source;
        bool bypass = false;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int step = 0; step < MaxHops; step++)
        {
            if (!seen.Add(at.Id))
                return Finish(res, ReachVerdict.Blocked, $"The route from {source.Name} to {flowText} loops back to {at.Name}.");
            var resolved = step == 0 ? srcRoutes : _resolver.Resolve(at);
            var ev = resolved.Verified ? Evidence.Confirmed : Evidence.Inferred;
            var route = RouteResolver.Match(resolved.Routes, dstIp);
            var routeRef = resolved.Verified ? $"effective route on {ResourceIds.NameOf(resolved.SampleNicId ?? "")}" : $"computed for {at.Name}";
            if (route is null || route.NextHopType == "None")
            {
                res.Hops.Add(new($"No route from {at.Name}", route is null ? $"No route covers {dstIp}" : $"{route.AddressPrefix} has next hop None, so Azure drops it", routeRef, HopVerdict.Drop, ev));
                return Finish(res, ReachVerdict.Blocked, $"{source.Name} cannot reach {flowText}: traffic is dropped at {at.Name}");
            }
            // Effective routes don't say which route table a user route came from; it is the subnet's own table.
            var tableId = route.Source == "User" ? route.OriginId ?? at.RouteTableId : null;
            var title = tableId is not null ? $"Route table {ResourceIds.NameOf(tableId)}" : RouteTitle(route);
            var note = route.Note is { Length: > 0 } n && (tableId is null || !n.Equals(ResourceIds.NameOf(tableId), StringComparison.OrdinalIgnoreCase)) ? $" ({n})" : "";
            res.Hops.Add(new(title, $"{route.AddressPrefix} → {HopText(route)}{note}", routeRef, HopVerdict.Forward, ev, tableId ?? route.OriginId));

            switch (route.NextHopType)
            {
                case "VnetLocal":
                case "VNetPeering":
                    if (route.NextHopType == "VNetPeering" && !PeeringHop(res, at, dstIp))
                        return Finish(res, ReachVerdict.Blocked, $"{source.Name} cannot reach {flowText}: the peering doesn't carry it");
                    return Arrive(res, source, srcIp, dstIp, dstSubnetId, q, proto, bypass, flowText);

                case "VirtualAppliance":
                {
                    var owner = index.OwnerOf(route.NextHopIp);
                    if (owner is null)
                    {
                        res.Hops.Add(new($"Virtual appliance {route.NextHopIp}", "No firewall, NVA or load balancer in the snapshot has this IP", "", HopVerdict.Unknown, Evidence.Inferred));
                        return Finish(res, ReachVerdict.Unknown, $"The path from {source.Name} to {flowText} goes to {route.NextHopIp}, which isn't in this snapshot");
                    }
                    if (owner.Kind is IpOwnerKind.AzureFirewall or IpOwnerKind.HubFirewall && index.Firewalls.TryGetValue(owner.Id, out var fw))
                    {
                        var decided = FirewallHop(res, fw, srcIp, dstIp, q, proto);
                        if (decided == HopVerdict.Deny) return Finish(res, ReachVerdict.Blocked, $"{source.Name} cannot reach {flowText}: denied by {fw.Name}");
                        if (decided == HopVerdict.Unknown) return Finish(res, ReachVerdict.Unknown, $"{fw.Name} decides {source.Name} to {flowText}, and no network rule matches. An application rule might allow it by FQDN.");
                        if (fw.SubnetId is null || !index.Subnets.TryGetValue(fw.SubnetId, out var fwSubnet))
                            return Finish(res, ReachVerdict.Unknown, $"{fw.Name} allows it, but the firewall's own subnet isn't in this snapshot, so the rest of the path is unknown");
                        at = fwSubnet;
                    }
                    else
                    {
                        res.Hops.Add(new($"Network virtual appliance {owner.Name}", "Forwards the traffic. Its own rules aren't visible to Azure, so they aren't checked.", route.NextHopIp ?? "", HopVerdict.Forward, Evidence.Inferred, owner.Id));
                        var applianceSubnet = SubnetOfOwner(owner);
                        if (applianceSubnet is null)
                            return Finish(res, ReachVerdict.Unknown, $"The path from {source.Name} to {flowText} goes through {owner.Name}, whose subnet isn't in this snapshot");
                        at = applianceSubnet;
                    }
                    if (!ForwardedTrafficAllowed(res, at, dstIp))
                        return Finish(res, ReachVerdict.Blocked, $"{source.Name} cannot reach {flowText}: the destination's peering refuses forwarded traffic");
                    continue;
                }

                case "Internet":
                    if (!dstPublic)
                    {
                        res.Hops.Add(new("Sent to the internet", $"{dstIp} is a private address with no route inside Azure, so it never arrives", "", HopVerdict.Drop, ev));
                        return Finish(res, ReachVerdict.Blocked, $"{source.Name} cannot reach {dstIp}: no private route to it");
                    }
                {
                    var egress = InternetEgressHop(res, at, ReferenceEquals(at, source) ? NicFor(srcIp) : null, q.SourceIp is not null);
                    if (egress is null)
                        return Finish(res, ReachVerdict.Blocked, $"{source.Name} has no internet egress for {flowText}: {res.Hops[^1].Detail}");
                    bypass = egress.Value.Bypass;
                    var how = res.Egress == DefaultOutboundName ? " through Azure's default outbound access" : res.Egress is { } e ? $" through {e}" : "";
                    res.Hops.Add(new("Internet", bypass ? "Leaves Azure without passing a firewall" : "Leaves Azure", "", HopVerdict.Reached, Evidence.Inferred));
                    return Finish(res, bypass ? ReachVerdict.AllowedBypassesFirewall : ReachVerdict.Allowed,
                        bypass ? $"{source.Name} reaches {flowText}{how}, without passing the firewall" : $"{source.Name} reaches {flowText}{(Through(res) is { Length: > 0 } t ? t : how)}");
                }

                case "VirtualNetworkGateway":
                {
                    var gw = index.GatewaysFor(index.Vnets[at.VnetId]).Select(g => g.Gateway).FirstOrDefault();
                    res.Hops.Add(new($"Gateway {(gw?.Name ?? "of the VNet")}", $"To on-premises over {(gw?.GatewayType is { Length: > 0 } t ? t : "the gateway")}. What happens on-premises isn't visible.", "", HopVerdict.Reached, Evidence.Inferred, gw?.Id));
                    return Finish(res, ReachVerdict.Allowed, $"{source.Name} reaches {flowText} as far as the gateway to on-premises{Through(res)}");
                }

                case "InterfaceEndpoint":
                    res.Hops.Add(new("Private endpoint", $"{dstIp} is a private endpoint; the PaaS service's own firewall isn't checked", "", HopVerdict.Reached, Evidence.Inferred));
                    return Finish(res, ReachVerdict.Allowed, $"{source.Name} reaches the private endpoint {dstIp}{Through(res)}");

                case "VirtualNetworkServiceEndpoint":
                    res.Hops.Add(new("Service endpoint", "Goes straight to the Azure service over its service endpoint, skipping any 0.0.0.0/0 route", "", HopVerdict.Bypass, ev));
                    return Finish(res, ReachVerdict.AllowedBypassesFirewall, $"{source.Name} reaches {flowText} over a service endpoint, not the firewall");

                default:
                    res.Hops.Add(new($"Next hop {route.NextHopType}", "This kind of next hop isn't traced yet", "", HopVerdict.Unknown, Evidence.Inferred));
                    return Finish(res, ReachVerdict.Unknown, $"The path from {source.Name} to {flowText} reaches a next hop that isn't traced yet");
            }
        }
        return Finish(res, ReachVerdict.Unknown, $"The path from {source.Name} to {flowText} has more than {MaxHops} hops, so it was not followed further");
    }

    // ----- hops -----

    /// <returns>False when an NSG denies the flow.</returns>
    private bool NsgHops(ReachResult res, Subnet subnet, NetworkInterface? nic, NsgEvaluator.Flow flow, IReadOnlyList<string> space, string dir, string? tagDefault)
    {
        // Azure evaluates the subnet NSG first for inbound and the NIC NSG first for outbound.
        var order = new List<(string Kind, string? NsgId, string Ref)>();
        var subnetEntry = ("subnet", subnet.NetworkSecurityGroupId, $"{subnet.Name} · {subnet.Prefix}");
        var nicEntry = ("nic", nic?.NetworkSecurityGroupId, nic is null ? "" : $"{nic.Name} · {nic.PrivateIpAddress}");
        if (dir == "outbound") { if (nic is not null) order.Add(nicEntry); order.Add(subnetEntry); }
        else { order.Add(subnetEntry); if (nic is not null) order.Add(nicEntry); }

        foreach (var (kind, nsgId, reference) in order)
        {
            if (nsgId is null)
            {
                if (kind == "subnet" && (nic is null || nic.NetworkSecurityGroupId is null))
                    res.Hops.Add(new($"No NSG on {subnet.Name}, {dir}", "Nothing filters this hop", reference, HopVerdict.Allow, Evidence.Inferred, subnet.Id));
                continue;
            }
            var (rules, ev) = EffectiveOrConfigured(nsgId, kind == "nic" ? nic?.Id : null, subnet.Id);
            var v = NsgEvaluator.Evaluate(rules, flow, space);
            var name = ResourceIds.NameOf(nsgId);
            // Say so when the VirtualNetwork tag only matched because a default route put 0.0.0.0/0 in it.
            var external = dir == "outbound" ? flow.DestinationIp : flow.SourceIp;
            var tagNote = tagDefault is not null && NsgEvaluator.UsesVirtualNetworkTag(v.Rule)
                && !space.Where(x => x != "0.0.0.0/0").Any(x => IpPrefix.TryParse(x, out var pp) && IpPrefix.TryParse(external, out var e) && pp.Contains(e))
                ? $". VirtualNetwork includes 0.0.0.0/0 because of {tagDefault}" : "";
            res.Hops.Add(new($"NSG {name}, {dir}", $"{(v.Allowed ? "Allowed" : "Denied")} by {v.Rule.Name} (priority {v.Rule.Priority}){tagNote}", reference,
                v.Allowed ? HopVerdict.Allow : HopVerdict.Deny, ev, nsgId));
            if (!v.Allowed) return false;
        }
        return true;
    }

    /// <summary>Effective rules for a NIC in the subnet when the scan read them (Confirmed), else the NSG's configured rules.</summary>
    private (NetworkSecurityGroup? Rules, Evidence Ev) EffectiveOrConfigured(string nsgId, string? nicId, string subnetId)
    {
        var nics = nicId is not null ? [nicId] : index.NicsIn(subnetId).Select(n => n.Id);
        foreach (var id in nics)
            if (index.Inventory.EffectiveNsgs.TryGetValue(id, out var effs)
                && effs.FirstOrDefault(e => e.NsgId.Equals(nsgId, StringComparison.OrdinalIgnoreCase)) is { } eff)
                return (new NetworkSecurityGroup { Id = nsgId, Name = ResourceIds.NameOf(nsgId), Rules = NsgEvaluator.WithGroups(eff.Rules, index.Nsgs.GetValueOrDefault(nsgId)) }, Evidence.Confirmed);
        return (index.Nsgs.GetValueOrDefault(nsgId), Evidence.Inferred);
    }

    private HopVerdict FirewallHop(ReachResult res, AzureFirewall fw, string srcIp, string dstIp, ReachQuery q, string proto)
    {
        var rules = _fwRules.Flatten(fw);
        var policy = fw.FirewallPolicyId is null ? "classic rules" : $"policy {ResourceIds.NameOf(fw.FirewallPolicyId)}";
        var network = rules.Where(r => r.Rule.RuleType == "NetworkRule");
        var hit = _fwRules.FirstMatch(network, new FlowQuery(srcIp, dstIp, q.Port, proto));
        if (hit is not null)
        {
            bool allow = hit.Action.Equals("Allow", StringComparison.OrdinalIgnoreCase);
            res.Hops.Add(new($"Azure Firewall {fw.Name}", $"{(allow ? "Allowed" : "Denied")} by {hit.CollectionName} › {hit.Rule.Name}{(hit.Inherited ? ", inherited" : "")}", policy,
                allow ? HopVerdict.Allow : HopVerdict.Deny, Evidence.Inferred, fw.Id));
            return allow ? HopVerdict.Allow : HopVerdict.Deny;
        }
        bool appMayMatch = q.ToInternet && proto == "Tcp" && rules.Any(r => r.Rule.RuleType == "ApplicationRule"
            && r.Sources.Any(s => FirewallRules.Matches(r with { Destinations = ["*"] }, new FlowQuery(srcIp, null, q.Port, null))));
        if (appMayMatch)
        {
            res.Hops.Add(new($"Azure Firewall {fw.Name}", "No network rule matches. An application rule allows some FQDNs on this port, so it depends on the name the client uses.", policy, HopVerdict.Unknown, Evidence.Inferred, fw.Id));
            return HopVerdict.Unknown;
        }
        res.Hops.Add(new($"Azure Firewall {fw.Name}", "No rule matches, so the firewall's implicit deny applies", policy, HopVerdict.Deny, Evidence.Inferred, fw.Id));
        return HopVerdict.Deny;
    }

    /// <returns>False when the peering to the destination VNet isn't connected or blocks VNet access.</returns>
    private bool PeeringHop(ReachResult res, Subnet at, string dstIp)
    {
        var vnet = index.Vnets[at.VnetId];
        var peer = vnet.Peerings.FirstOrDefault(p => index.RemotePrefixes(p).Any(x => IpPrefix.TryParse(x, out var pp) && IpPrefix.TryParse(dstIp, out var d) && pp.Contains(d)));
        if (peer is null) return true;
        var remote = ResourceIds.NameOf(peer.RemoteVnetId);
        if (!NetworkIndex.IsConnected(peer) || !peer.AllowVirtualNetworkAccess)
        {
            res.Hops.Add(new($"Peering {vnet.Name} → {remote}", !NetworkIndex.IsConnected(peer) ? $"Peering is {peer.PeeringState}, not Connected" : "allowVirtualNetworkAccess is off", peer.Name, HopVerdict.Drop, Evidence.Inferred, peer.Id));
            return false;
        }
        res.Hops.Add(new($"Peering {vnet.Name} → {remote}", "Connected", peer.Name, HopVerdict.Forward, Evidence.Inferred, peer.Id));
        return true;
    }

    /// <summary>An appliance forwards into the destination's VNet; that VNet's peering back to the appliance must allow forwarded traffic.</summary>
    private bool ForwardedTrafficAllowed(ReachResult res, Subnet appliance, string dstIp)
    {
        var dstVnet = index.VnetContaining(dstIp);
        if (dstVnet is not { InScope: true } d || d.VnetId.Equals(appliance.VnetId, StringComparison.OrdinalIgnoreCase)) return true;
        var inbound = index.Vnets[d.VnetId].Peerings.FirstOrDefault(p => p.RemoteVnetId.Equals(appliance.VnetId, StringComparison.OrdinalIgnoreCase));
        if (inbound is null || inbound.AllowForwardedTraffic) return true;
        res.Hops.Add(new($"Peering {ResourceIds.NameOf(d.VnetId)} → {ResourceIds.NameOf(appliance.VnetId)}", "allowForwardedTraffic is off, so traffic forwarded by the appliance is dropped", inbound.Name, HopVerdict.Drop, Evidence.Inferred, inbound.Id));
        return false;
    }

    /// <summary>
    /// Adds the hop that says how the flow leaves Azure, in Azure's order of precedence: the firewall's own public IPs,
    /// a NAT gateway on the subnet, a public IP on the NIC, a load balancer outbound rule, then default outbound access.
    /// Default outbound only applies to VMs in a subnet whose defaultOutboundAccess isn't false (unset on VNets made
    /// with API versions before 31 March 2026, false on newer ones and on subnets marked private). Returns null, after
    /// adding a Drop hop, when nothing gives it a way out; otherwise whether it bypasses a firewall in the estate.
    /// </summary>
    private (bool Bypass, string Method)? InternetEgressHop(ReachResult res, Subnet at, NetworkInterface? nic, bool sourceGiven)
    {
        bool firewall = index.AnyFirewallOrNva;
        var verdict = firewall ? HopVerdict.Bypass : HopVerdict.Forward;
        (bool, string) Out(string method, string title, string detail, string? id, HopVerdict v)
        {
            res.Egress = method;
            res.Hops.Add(new(title, detail, at.Name, v, Evidence.Inferred, id));
            return (v == HopVerdict.Bypass, method);
        }

        if (at.Name == "AzureFirewallSubnet")
            return Out("the firewall's public IPs", "Firewall public IPs", "The firewall sends it out on its own public IPs", null, HopVerdict.Forward);
        if (NetworkIndex.PlatformSubnets.Contains(at.Name))
            return Out("platform-managed public IPs", "Platform public IPs", $"{at.Name} egresses on its service's own public IPs", null, HopVerdict.Forward);
        if (at.NatGatewayId is not null)
        {
            var ng = ResourceIds.NameOf(at.NatGatewayId);
            return Out($"NAT gateway {ng}", $"NAT gateway {ng}", "Source NAT to the NAT gateway's public IPs (a NAT gateway on the subnet takes precedence over every other outbound method)", at.NatGatewayId, verdict);
        }

        // Which machines are we talking about: the source NIC when the source IP names one, else the VMs in the subnet.
        // Private endpoint NICs never start connections, so they don't count.
        if (nic?.PrivateEndpointId is not null) nic = null;
        var vms = nic is not null ? [nic] : index.NicsIn(at.Id).Where(n => n.PrivateEndpointId is null).ToList();
        var withPip = vms.Where(n => n.PublicIpIds.Count > 0).ToList();
        var withLb = vms.Where(n => n.PublicIpIds.Count == 0 && index.OutboundLoadBalancerFor(n.Id) is not null).ToList();
        var bare = vms.Count - withPip.Count - withLb.Count;
        var flag = at.DefaultOutboundAccess switch
        {
            false => "defaultOutboundAccess is false (a private subnet)",
            true => "defaultOutboundAccess is true",
            null => "defaultOutboundAccess isn't set, so the subnet keeps the pre-2026 default of allowing it",
        };

        if (vms.Count > 0 && bare == 0)
        {
            if (withPip.Count > 0 && (withLb.Count == 0 || nic is not null))
            {
                var pips = string.Join(", ", withPip.SelectMany(n => n.PublicIpIds).Select(ResourceIds.NameOf).Distinct().Take(3));
                return Out("an instance public IP", "Instance public IP", nic is not null ? $"{nic.Name} has its own public IP ({pips}) and uses it for outbound"
                    : $"Every VM NIC here has its own public IP ({pips}{(withPip.Count > 3 ? ", …" : "")}){(withLb.Count > 0 ? $"; {withLb.Count} use a load balancer outbound rule" : "")}", withPip[0].PublicIpIds[0], verdict);
            }
            var lb = index.OutboundLoadBalancerFor(withLb[0].Id)!;
            return Out($"load balancer {lb.Name}", $"Load balancer {lb.Name}", $"Outbound rule on {lb.Name} for {(nic is not null ? nic.Name : $"{withLb.Count} NIC{(withLb.Count == 1 ? "" : "s")}")}", lb.Id, verdict);
        }

        var others = withPip.Count + withLb.Count > 0 ? $" ({withPip.Count + withLb.Count} other NIC{(withPip.Count + withLb.Count == 1 ? " has" : "s have")} its own public IP or load balancer outbound rule)" : "";
        if (at.DefaultOutboundAccess == false)
        {
            res.Hops.Add(new("No outbound method", $"No NAT gateway, public IP or load balancer outbound rule, and {flag}, so default outbound access doesn't apply{others}", at.Name, HopVerdict.Drop, Evidence.Inferred, at.Id));
            return null;
        }
        if (vms.Count == 0 && !sourceGiven)
        {
            res.Hops.Add(new("No VMs to egress", $"There's no VM in {at.Name}, and no NAT gateway, public IP or load balancer outbound rule. Only VMs get default outbound access ({flag}), so a VM added here later would get it.",
                at.Name, HopVerdict.Drop, Evidence.Inferred, at.Id));
            return null;
        }
        return Out(DefaultOutboundName, DefaultOutboundName,
            $"No NAT gateway, public IP or load balancer outbound rule, so Azure gives {(nic is not null ? nic.Name : bare == 1 ? "the VM" : $"{bare} VMs")} a Microsoft-owned public IP that can change without notice: {flag}{others}. Microsoft is retiring it; use a NAT gateway or route through the firewall.",
            at.Id, verdict);
    }

    private ReachResult Arrive(ReachResult res, Subnet source, string srcIp, string dstIp, string? dstSubnetId, ReachQuery q, string proto, bool bypass, string flowText)
    {
        if (dstSubnetId is null || !index.Subnets.TryGetValue(dstSubnetId, out var dst))
        {
            res.Hops.Add(new($"{dstIp}", "Outside the scanned subnets, so its NSG isn't checked", "", HopVerdict.Reached, Evidence.Inferred));
            return Finish(res, ReachVerdict.Allowed, $"{source.Name} reaches {dstIp} as far as the scan can see{Through(res)}");
        }
        var dstVnet = index.VnetOf(dst)!;
        var dstRoutes = _resolver.Resolve(dst).Routes;
        var space = PathClassifier.VnetServiceTagSpace(dstVnet, dstRoutes);
        var inbound = new NsgEvaluator.Flow("Inbound", srcIp, dstIp, q.Port, proto, false, SourceAsgs: NicFor(srcIp)?.AsgIds, DestinationAsgs: NicFor(dstIp)?.AsgIds);
        if (!NsgHops(res, dst, NicFor(dstIp), inbound, space, "inbound", NsgEvaluator.TagDefaultReason(dstRoutes, dst.RouteTableId)))
            return Finish(res, ReachVerdict.Blocked, $"{source.Name} cannot reach {flowText}: denied by {res.Hops[^1].Title.Replace(", inbound", "")}");
        res.Hops.Add(new($"{dst.Name}", $"{dstIp} in {dstVnet.Name}", dst.Prefix, HopVerdict.Reached, Evidence.Inferred, dst.Id));
        return Finish(res, bypass ? ReachVerdict.AllowedBypassesFirewall : ReachVerdict.Allowed, $"{source.Name} reaches {flowText}{Through(res)}");
    }

    private static ReachResult Finish(ReachResult res, ReachVerdict v, string headline)
    {
        res.Verdict = v;
        res.Headline = headline;
        var stop = res.Hops.LastOrDefault(h => h.Verdict is HopVerdict.Deny or HopVerdict.Drop);
        res.Summary = v switch
        {
            ReachVerdict.Blocked when stop is not null => $"It stops at {stop.Title}: {stop.Detail}.",
            ReachVerdict.Unknown => "Part of the path can't be read from the snapshot.",
            _ => res.Hops.Any(h => h.Evidence == Evidence.Inferred)
                ? "Inferred hops are worked out from configuration. Scan with effective state (the opt-in role) to confirm more of them."
                : "Every hop was read from Azure's effective state.",
        };
        return res;
    }

    // ----- helpers -----

    private static string Through(ReachResult res) =>
        res.Hops.FirstOrDefault(h => h.Title.StartsWith("Azure Firewall ", StringComparison.Ordinal) && h.Verdict == HopVerdict.Allow) is { } fw
            ? $", through {fw.Title["Azure Firewall ".Length..]}" : "";

    private NetworkInterface? NicFor(string ip) =>
        index.Nics.Values.FirstOrDefault(n => n.PrivateIpAddresses.Contains(ip) || n.PrivateIpAddress == ip);

    private Subnet? SubnetOfOwner(IpOwner o)
    {
        var vnetSubnet = index.Nics.TryGetValue(o.Id, out var nic) ? nic.SubnetId
            : index.Inventory.LoadBalancers.FirstOrDefault(l => l.Id.Equals(o.Id, StringComparison.OrdinalIgnoreCase))?.Frontends.FirstOrDefault(f => f.SubnetId is not null)?.SubnetId;
        return vnetSubnet is not null && index.Subnets.TryGetValue(vnetSubnet, out var s) ? s : null;
    }

    private static string RouteTitle(ComputedRoute r) => r.Source switch
    {
        "User" => "User route",
        "VirtualNetworkGateway" => "Gateway route",
        _ when r.NextHopType == "VNetPeering" => "Peering route",
        _ => $"System route {r.AddressPrefix}",
    };

    private static string HopText(ComputedRoute r) => r.NextHopType switch
    {
        "VirtualAppliance" => $"virtual appliance {r.NextHopIp}",
        "VnetLocal" => "this VNet",
        "VNetPeering" => "peered VNet",
        "VirtualNetworkGateway" => "VNet gateway",
        "Internet" => "Internet",
        "InterfaceEndpoint" => "private endpoint",
        "VirtualNetworkServiceEndpoint" => "service endpoint",
        _ => r.NextHopType,
    };

    private static string NormalizeProtocol(string p) => p.Trim().ToLowerInvariant() switch
    {
        "tcp" => "Tcp", "udp" => "Udp", "icmp" => "Icmp", "any" or "*" or "" => "*", var x => x,
    };

    private static string ProtoText(string proto, int port) => proto switch
    {
        "Icmp" => "ICMP", "*" => $"any protocol, port {port}", _ => $"{proto.ToUpperInvariant()} {port}",
    };

    private static readonly string[] PrivateRanges = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"];

    private static bool IsPrivate(string ip) =>
        IpPrefix.TryParse(ip, out var p) && PrivateRanges.Any(r => IpPrefix.TryParse(r, out var rp) && rp.Contains(p));
}
