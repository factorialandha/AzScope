using AzScope.Core.Model;

namespace AzScope.Core.Analysis;

public enum ExposureKind { InstancePublicIp, LoadBalancer, AppGateway, FirewallDnat, PaasPublic, WebApp, AksApiServer, ApiManagement, FrontDoor }

public enum ExposureRisk { Low, Medium, High }

/// <summary>One inbound path from the internet to a workload, as the F2 Internet exposure table shows it.</summary>
public sealed class ExposureEntry
{
    public ExposureKind Kind { get; set; }
    /// <summary>The public entry point: a public IP, load balancer, Application Gateway or firewall DNAT rule.</summary>
    public string Entry { get; set; } = "";
    public string PublicIp { get; set; } = "";
    public string Target { get; set; } = "";
    public string TargetPrefix { get; set; } = "";
    public string Ports { get; set; } = "";
    /// <summary>What filters it before the NSG: "None", "WAF policy …" or "Azure Firewall DNAT".</summary>
    public string InFront { get; set; } = "None";
    /// <summary>The inbound NSG rule that lets it in, or "not checked".</summary>
    public string NsgRule { get; set; } = "";
    public Evidence Evidence { get; set; } = Evidence.Inferred;
    public ExposureRisk Risk { get; set; }
    /// <summary>True when nothing but an NSG is in front: no firewall and no WAF.</summary>
    public bool Unfiltered { get; set; }
    public string Why { get; set; } = "";
    public List<ReachHop> Hops { get; } = [];
    public string? EntryResourceId { get; set; }
    public string? TargetResourceId { get; set; }
    /// <summary>
    /// G15: the powerful Azure roles the workload's managed identity holds, when an identity file is open next to the
    /// network snapshot. Null when none or not known.
    /// </summary>
    public string? IdentityRoles { get; set; }
    /// <summary>G20: open Defender for Cloud recommendations on the entry point or the workload behind it.</summary>
    public List<DefenderRecommendation> Defender { get; } = [];
    public string DefenderText => Defender.Count == 0 ? "" :
        $"{Defender.Count} open: " + string.Join("; ", Defender.OrderBy(d => d.Severity switch { "High" => 0, "Medium" => 1, _ => 2 }).Take(3).Select(d => d.Severity.Length > 0 ? $"{d.Name} ({d.Severity})" : d.Name))
        + (Defender.Count > 3 ? "; …" : "");
}

/// <summary>
/// F2 Internet exposure: every inbound path from the internet that the snapshot shows (instance public IPs,
/// public load balancer rules, Application Gateways and Azure Firewall DNAT rules), with the NSG rule that
/// admits it. Reads the snapshot only and never calls Azure.
/// </summary>
public sealed class ExposureAnalyzer(NetworkIndex index)
{
    private const string AnyInternetSource = "203.0.113.10";   // documentation range, stands for "any internet address"
    private const string AnyInternetSourceV6 = "2001:db8::10";  // IPv6 documentation range, same meaning
    // A second address in the other half of each address space, to tell "anywhere" from a range that holds the first one.
    private const string OtherInternetSource = "9.200.113.10";
    private const string OtherInternetSourceV6 = "2a00::10";
    private static readonly int[] ManagementPorts = [22, 3389, 5985, 5986];
    private static readonly int[] CommonPorts = [22, 80, 443, 3389, 1433, 3306, 5432, 5985, 5986, 8080, 8443];
    private static readonly int[] CommonUdpPorts = [53, 69, 123, 161, 389, 443, 500, 514, 1194, 1434, 3389, 4500, 5060, 11211, 51820];
    private readonly RouteResolver _resolver = new(index);
    private readonly FirewallRules _fwRules = new(index);

    /// <summary>
    /// Paths that look exposed but are not, with the reason, such as a Standard SKU public IP with no NSG.
    /// Filled by <see cref="Run"/>.
    /// </summary>
    public List<string> Notes { get; } = [];

    public const string StandardNote = "Standard SKU blocks inbound unless an NSG allows it";
    public const string BasicNote = " Basic SKU public IPs and load balancers are open to inbound traffic unless an NSG blocks it, and they were retired on 30 September 2025. Add an NSG or move to Standard.";

    public List<ExposureEntry> Run()
    {
        Notes.Clear();
        var list = new List<ExposureEntry>();
        list.AddRange(InstancePublicIps());
        list.AddRange(LoadBalancers());
        list.AddRange(AppGateways());
        list.AddRange(FirewallDnat());
        list.AddRange(PaasExposure.Entries(index.Inventory, index.SubscriptionName));
        if (!index.Inventory.PaasRead && index.Inventory.VirtualNetworks.Count > 0)
            Notes.Add("PaaS public endpoints (Storage, SQL, Key Vault and others) weren't read in this snapshot, because it was taken or collected by an older version. Scan again, or collect with this version's script, to see them.");
        list.AddRange(EntryExposure.Entries(index.Inventory, index.SubscriptionName));
        if (!index.Inventory.EntryPointsRead && index.Inventory.VirtualNetworks.Count > 0)
            Notes.Add("App Service, Container Apps, AKS API servers, API Management and Front Door weren't read in this snapshot, because it was taken or collected by an older version. Scan again, or collect with this version's script, to see them.");
        if (index.Inventory.NetworkInterfaces.Any(n => n.AsgIds is null && n.PrivateEndpointId is null)
            && index.Inventory.NetworkSecurityGroups.Any(n => n.Rules.Any(r => r.Direction == "Inbound" && r.DestinationAddressPrefixes.Any(a => a.StartsWith("asg:", StringComparison.Ordinal)))))
            Notes.Add("Some NSG rules target application security groups, and this snapshot is from an older version that didn't read which VMs are in them, so those rules weren't matched. Scan again to check them.");
        Notes.AddRange(AdminRules.Notes(index.Inventory));
        AttachDefender(list);
        return list.OrderByDescending(e => e.Risk).ThenByDescending(e => e.Unfiltered).ThenBy(e => e.Entry, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>
    /// G20: lists Defender for Cloud's open recommendations on each path's entry point, target, the target's NIC and
    /// its VM, so what Defender already flagged shows next to the exposure. Doesn't change the risk.
    /// </summary>
    private void AttachDefender(List<ExposureEntry> list)
    {
        var recs = index.Inventory.DefenderRecommendations;
        if (recs.Count == 0) return;
        var byResource = recs.GroupBy(r => r.ResourceId.TrimEnd('/'), StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);
        foreach (var e in list)
        {
            var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var id in new[] { e.EntryResourceId, e.TargetResourceId })
            {
                if (id is null) continue;
                ids.Add(id);
                var cut = id.IndexOf("/ipConfigurations/", StringComparison.OrdinalIgnoreCase);
                var owner = cut > 0 ? id[..cut] : id;
                ids.Add(owner);
                if (index.Nics.TryGetValue(owner, out var nic) && nic.VirtualMachineId is { } vm) ids.Add(vm);
            }
            foreach (var id in ids)
                if (byResource.TryGetValue(id, out var found))
                    foreach (var r in found.Where(r => !e.Defender.Contains(r))) e.Defender.Add(r);
        }
    }

    public static string Summary(IReadOnlyCollection<ExposureEntry> entries)
    {
        if (entries.Count == 0) return "No inbound paths from the internet in this snapshot";
        int unfiltered = entries.Count(e => e.Unfiltered);
        return $"{entries.Count} inbound path{(entries.Count == 1 ? "" : "s")} from the internet · {unfiltered} reach{(unfiltered == 1 ? "es" : "")} a workload with no firewall or WAF in front";
    }

    // ----- entry kinds -----

    private IEnumerable<ExposureEntry> InstancePublicIps()
    {
        // Every public IP on the NIC: a dual-stack VM has an IPv4 and an IPv6 one, and the NSG can treat them differently.
        foreach (var (nic, pipId) in index.Inventory.NetworkInterfaces.Where(n => n.SubnetId is not null).SelectMany(n => n.PublicIpIds.Select(id => (n, id))))
        {
            if (!index.Subnets.TryGetValue(nic.SubnetId!, out var subnet)) continue;
            var pip = index.PublicIps.GetValueOrDefault(pipId);
            bool v6 = pip?.IsV6 == true;
            var name = VmName(nic);
            var ip = v6 ? nic.PrivateIpAddresses.FirstOrDefault(a => a.Contains(':')) : nic.PrivateIpAddress ?? "";
            if (ip is null)
            {
                // An IPv6 public IP needs an IPv6 ipconfig; without its private address there's nothing to check against.
                Notes.Add($"{name}: IPv6 public IP {pip?.Name ?? ResourceIds.NameOf(pipId)} has no IPv6 private address on {nic.Name} in this snapshot, so it wasn't checked.");
                continue;
            }
            var openings = Openings(subnet, nic, [ip], v6, candidatePorts: null, ["Tcp", "Udp"], pip?.Sku ?? "");
            if (openings.Count == 1 && openings[0] is { Closed: true, RuleText: NoNsg })
                Notes.Add($"{name}: public IP {pip?.Name ?? ResourceIds.NameOf(pipId)} with no NSG on {subnet.Name} or the NIC is not exposed. {StandardNote}.");
            foreach (var open in openings.Where(o => !o.Closed))
            {
                var e = new ExposureEntry
                {
                    Kind = ExposureKind.InstancePublicIp, Entry = pip?.Name ?? ResourceIds.NameOf(pipId), PublicIp = pip?.IpAddress ?? (v6 ? "IPv6" : ""),
                    Target = $"{name} · {subnet.Name}", TargetPrefix = ip, Ports = PortsText(open), InFront = "None", NsgRule = open.RuleText,
                    Evidence = open.Evidence, Unfiltered = true, EntryResourceId = pip?.Id, TargetResourceId = nic.Id,
                };
                bool basicOpen = open.RuleText == NoNsg;
                e.Risk = basicOpen ? ExposureRisk.High : Risk(open);
                e.Why = basicOpen
                    ? $"Nothing filters it: there is no NSG on {subnet.Name} or the NIC, and the public IP is {SkuText(pip?.Sku)}, so every port is open to any internet address." + (IsBasic(pip?.Sku) ? BasicNote : "")
                    : open.Ports.Contains(0)
                    ? $"Every port, including RDP and SSH, is open to {FromText(open)}, straight to a VM. Nothing but the NSG is in front of it."
                    : ManagementName(open) is { } management
                    ? $"{management} is open to {FromText(open)}, straight to a VM. Nothing but the NSG is in front of it."
                    : $"The VM has its own public IP and the NSG allows these ports from {(open.From is null ? "the internet" : FromText(open))}. No firewall or WAF is in front of it.";
                e.Why += Asymmetric(subnet);
                e.Hops.Add(Source(open));
                e.Hops.Add(new($"Public IP {e.Entry}", $"Attached to {nic.Name}", e.PublicIp, HopVerdict.Forward, Evidence.Confirmed, pip?.Id));
                e.Hops.AddRange(open.NsgHops);
                e.Hops.Add(new(name, $"{ip}, {index.SubscriptionName(subnet.SubscriptionId)}", subnet.Prefix, HopVerdict.Reached, Evidence.Inferred, nic.Id));
                yield return e;
            }
        }
    }

    /// <summary>One place a load balancer rule sends traffic. For a scale set the NIC stands for the ones its instances get.</summary>
    private sealed record Backend(Subnet Subnet, NetworkInterface? Nic, string Name, string? Ip, string ResourceId);

    /// <summary>Every backend of a rule: NICs, VM scale sets and pool IP addresses. Ones the snapshot can't place go in <paramref name="notRead"/>.</summary>
    private List<Backend> BackendsOf(LoadBalancerInboundRule rule, bool v6, ISet<string> notRead)
    {
        var list = new List<Backend>();
        foreach (var id in rule.BackendNicIds.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (index.Nics.GetValueOrDefault(id) is { SubnetId: { } sid } nic && index.Subnets.TryGetValue(sid, out var subnet))
                list.Add(new(subnet, nic, VmName(nic), v6 ? nic.PrivateIpAddresses.FirstOrDefault(a => a.Contains(':')) : nic.PrivateIpAddress ?? "", nic.Id));
            else notRead.Add($"network interface {ResourceIds.NameOf(id)}");
        }
        foreach (var id in rule.BackendScaleSetNics)
        {
            var (setId, nicName) = (ResourceIds.Parent(id, 2), ResourceIds.NameOf(id));
            var set = index.ScaleSets.GetValueOrDefault(setId);
            var profile = set?.Nics.FirstOrDefault(n => n.Name.Equals(nicName, StringComparison.OrdinalIgnoreCase)) ?? (set?.Nics.Count == 1 ? set.Nics[0] : null);
            if (profile?.SubnetId is not { } sid || !index.Subnets.TryGetValue(sid, out var subnet)) { notRead.Add($"scale set {ResourceIds.NameOf(setId)}"); continue; }
            // Instances get their addresses from the subnet, so any address in it stands for them.
            var ip = subnet.AddressPrefixes.Append(subnet.Prefix).Select(p => IpPrefix.TryParse(p, out var x) && x.IsV6 == v6 ? x.ProbeAddress : null).FirstOrDefault(x => x is not null);
            var nic = new NetworkInterface { Id = id, Name = nicName, SubnetId = sid, NetworkSecurityGroupId = profile.NetworkSecurityGroupId, AsgIds = profile.AsgIds, PrivateIpAddress = ip };
            list.Add(new(subnet, nic, $"scale set {set!.Name}", ip, set.Id));
        }
        foreach (var b in rule.BackendIps.Where(b => b.IpAddress.Contains(':') == v6))
        {
            var nic = index.Nics.Values.FirstOrDefault(n => (n.PrivateIpAddress == b.IpAddress || n.PrivateIpAddresses.Contains(b.IpAddress)) && n.SubnetId is { } s && InVnet(s, b.VnetId));
            var subnet = nic is not null ? index.Subnets.GetValueOrDefault(nic.SubnetId!)
                : IpPrefix.TryParse(b.IpAddress, out var probe)
                ? index.Subnets.Values.FirstOrDefault(s => InVnet(s.Id, b.VnetId) && s.AddressPrefixes.Append(s.Prefix).Any(p => IpPrefix.TryParse(p, out var pp) && pp.Contains(probe))) : null;
            if (subnet is null) { notRead.Add($"address {b.IpAddress}"); continue; }
            list.Add(new(subnet, nic, nic is null ? b.IpAddress : VmName(nic), b.IpAddress, nic?.Id ?? subnet.Id));
        }
        return list;
    }

    private static bool InVnet(string subnetId, string? vnetId) => vnetId is null || ResourceIds.Parent(subnetId, 2).Equals(vnetId, StringComparison.OrdinalIgnoreCase);

    private IEnumerable<ExposureEntry> LoadBalancers()
    {
        foreach (var lb in index.Inventory.LoadBalancers)
        {
            var publicFrontends = lb.Frontends.Where(f => f.PublicIpId is not null).ToDictionary(f => f.Name, StringComparer.OrdinalIgnoreCase);
            var publicRules = lb.InboundRules.Where(r => publicFrontends.ContainsKey(r.FrontendName)).ToList();
            var notRead = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var rule in publicRules)
            {
                var pip = index.PublicIps.GetValueOrDefault(publicFrontends[rule.FrontendName].PublicIpId!);
                var sku = pip?.Sku is { Length: > 0 } ps ? ps : lb.Sku;
                int backendPort = rule.BackendPort == 0 && rule.FrontendPort == 0 ? 0 : rule.BackendPort;
                // An IPv6 frontend reaches the backend's IPv6 address with an IPv6 client source; the NSG treats the families apart.
                bool v6 = pip?.IsV6 == true;
                var all = BackendsOf(rule, v6, notRead);
                if (all.Count == 0) continue;
                if (all.FirstOrDefault(b => b.Ip is null) is { } noV6)
                    Notes.Add($"{lb.Name}: {(v6 ? "IPv6" : "IPv4")} frontend {pip?.Name ?? rule.FrontendName} reaches {noV6.Name}, which has no {(v6 ? "IPv6" : "IPv4")} private address in this snapshot, so it wasn't checked.");
                // Load-balanced traffic keeps the client's address, so the backend NSG sees an internet source. With floating IP
                // it keeps the frontend's address as its destination too (AKS does this, and names that address in its NSG rules).
                string[] protocols = rule.Protocol.ToLowerInvariant() switch { "udp" => ["Udp"], "all" => ["Tcp", "Udp"], _ => ["Tcp"] };
                var checkedBackends = all.Where(b => b.Ip is not null).Select(b => (Backend: b, Openings: Openings(b.Subnet, b.Nic,
                    rule.FloatingIp && pip?.IpAddress is { Length: > 0 } fe ? [fe, b.Ip!] : [b.Ip!], v6, backendPort == 0 ? null : [backendPort], protocols, sku))).ToList();
                var open = checkedBackends.SelectMany(x => x.Openings.Where(o => !o.Closed).Select(o => (x.Backend, Opening: o))).ToList();
                if (open.Count == 0)
                {
                    if (checkedBackends.FirstOrDefault(x => x.Openings.Any(o => o.RuleText == NoNsg)).Backend is { } closed)
                        Notes.Add($"{lb.Name}: rule {rule.Name} reaches {closed.Name} with no NSG on {closed.Subnet.Name} or the NIC, but it is not exposed. {StandardNote}.");
                    continue;
                }
                // One row per rule and kind of source. Its details follow the backend that is most exposed.
                foreach (var group in open.GroupBy(x => x.Opening.From))
                {
                    var (first, opening) = group.OrderByDescending(x => x.Opening.RuleText == NoNsg ? ExposureRisk.High : Risk(x.Opening)).ThenByDescending(x => x.Opening.Ports.Contains(0)).First();
                    var subnet = first.Subnet;
                    int reached = group.Select(x => x.Backend).Distinct().Count();
                    var backends = all.Count == 1 ? first.Name : reached == all.Count ? $"{all.Count} backends" : $"{reached} of {all.Count} backends";
                    var subnets = group.Select(x => x.Backend.Subnet.Name).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                    var e = new ExposureEntry
                    {
                        Kind = ExposureKind.LoadBalancer, Entry = lb.Name, PublicIp = pip?.IpAddress ?? "", TargetPrefix = subnet.Prefix,
                        Target = $"{backends} · {string.Join(", ", subnets.Take(2))}{(subnets.Count > 2 ? ", …" : "")}",
                        Ports = (rule.FrontendPort == 0 ? "all (HA ports)" : rule.FrontendPort == backendPort ? $"{rule.FrontendPort}" : $"{rule.FrontendPort} → {backendPort}")
                            + (protocols is ["Udp"] ? " UDP" : ""),
                        InFront = "None", NsgRule = opening.RuleText, Evidence = opening.Evidence, Unfiltered = true, EntryResourceId = lb.Id, TargetResourceId = first.ResourceId,
                    };
                    bool basicOpen = opening.RuleText == NoNsg;
                    e.Risk = basicOpen ? ExposureRisk.High : Risk(opening);
                    e.Why = $"A public load balancer {(rule.Kind == "Nat" ? "inbound NAT rule" : "rule")} sends port {e.Ports} to {backends}. "
                        + (basicOpen ? $"There is no NSG on {subnet.Name} or the NIC and the load balancer is {SkuText(sku)}, so nothing filters it." + (IsBasic(sku) ? BasicNote : "")
                                     : $"The NSG allows it from {(opening.From is null ? "any source" : FromText(opening))}, and nothing else is in front.")
                        + (reached < all.Count ? $" The path shown is to {first.Name}." : "")
                        + Asymmetric(subnet);
                    e.Hops.Add(Source(opening));
                    e.Hops.Add(new($"Load balancer {lb.Name}", $"{(rule.Kind == "Nat" ? "Inbound NAT rule" : "Rule")} {rule.Name} → {backends}", e.PublicIp, HopVerdict.Forward, Evidence.Inferred, lb.Id));
                    e.Hops.AddRange(opening.NsgHops);
                    e.Hops.Add(new(backends, $"{subnet.Prefix}, {index.SubscriptionName(subnet.SubscriptionId)}", subnet.Name, HopVerdict.Reached, Evidence.Inferred, first.ResourceId));
                    yield return e;
                }
            }
            if (notRead.Count > 0)
                Notes.Add($"{lb.Name}: {string.Join(", ", notRead.Take(3))}{(notRead.Count > 3 ? $" and {notRead.Count - 3} more" : "")} behind its public frontend {(notRead.Count == 1 ? "isn't" : "aren't")} in this snapshot, so the NSG there wasn't checked. Scan again, or widen the scan, to see {(notRead.Count == 1 ? "it" : "them")}.");
            else if (!lb.BackendsRead && publicRules.Any(r => r.BackendNicIds.Count == 0))
                Notes.Add($"{lb.Name}: this snapshot is from an older version, which didn't read scale sets or IP addresses in load balancer pools, so its backends weren't checked. Scan again to see them.");
        }
    }

    private IEnumerable<ExposureEntry> AppGateways()
    {
        foreach (var agw in index.Inventory.ApplicationGateways.Where(a => a.PublicIpIds.Count > 0))
        {
            var pip = index.PublicIps.GetValueOrDefault(agw.PublicIpIds[0]);
            var backendNics = agw.BackendNicIds.Select(id => index.Nics.GetValueOrDefault(id)).Where(n => n?.SubnetId is not null).Select(n => n!).ToList();
            var targetSubnet = backendNics.Select(n => index.Subnets.GetValueOrDefault(n.SubnetId!)).FirstOrDefault(s => s is not null);
            var target = targetSubnet is not null ? $"{targetSubnet.Name} backend pool"
                : agw.BackendAddresses.Count > 0 ? string.Join(", ", agw.BackendAddresses.Take(2)) + (agw.BackendAddresses.Count > 2 ? ", …" : "")
                : "no backends";
            var waf = AppGatewayWaf.Of(agw, index.Inventory);
            var front = waf.InFront;
            var e = new ExposureEntry
            {
                Kind = ExposureKind.AppGateway, Entry = agw.Name, PublicIp = pip?.IpAddress ?? "", Target = target, TargetPrefix = targetSubnet?.Prefix ?? "",
                Ports = $"{agw.ListenerCount} listener{(agw.ListenerCount == 1 ? "" : "s")}", InFront = front,
                // The backend NSG sees the gateway's own subnet as the source; backend ports aren't read, so it isn't evaluated.
                NsgRule = "not checked (backend ports aren't read)", Evidence = Evidence.Inferred,
                Unfiltered = !waf.Inspects, EntryResourceId = agw.Id, TargetResourceId = backendNics.FirstOrDefault()?.Id,
            };
            e.Risk = waf.State is AppGatewayWafState.Prevention or AppGatewayWafState.NotRead ? ExposureRisk.Low : ExposureRisk.Medium;
            e.Why = waf.State switch
            {
                AppGatewayWafState.None => waf.Partial ? "Some listeners on the Application Gateway have no WAF, so nothing inspects their requests."
                    : "Web traffic reaches the backends through Application Gateway with no WAF, so nothing inspects requests.",
                AppGatewayWafState.Off => $"WAF policy {waf.PolicyName} is turned off{(waf.Partial ? " for some listeners or paths" : "")}, so nothing inspects those requests.",
                AppGatewayWafState.Detection => $"The WAF is in detection mode{(waf.Partial ? " for some listeners or paths" : "")}: it logs attacks but lets them through.",
                AppGatewayWafState.NotRead => $"Web traffic reaches the backends through Application Gateway with WAF policy {waf.PolicyName}. The policy isn't in this snapshot, so whether it blocks attacks or only logs them isn't known. Scan again, or include its subscription, to check.",
                _ => $"Web traffic reaches the backends through Application Gateway with {front}.",
            };
            e.Hops.Add(new("Internet, any source", "HTTP(S) to the listeners", "", HopVerdict.Source, Evidence.Inferred));
            e.Hops.Add(new($"Application Gateway {agw.Name}", front == "None" ? "No WAF" : front, e.PublicIp, waf.State is AppGatewayWafState.Prevention or AppGatewayWafState.NotRead ? HopVerdict.Inspect : HopVerdict.Forward, Evidence.Inferred, agw.Id));
            e.Hops.Add(new(target, targetSubnet?.Prefix ?? "", "", HopVerdict.Reached, Evidence.Inferred, targetSubnet?.Id));
            yield return e;
        }
    }

    private IEnumerable<ExposureEntry> FirewallDnat()
    {
        foreach (var fw in index.Inventory.Firewalls)
        {
            foreach (var r in _fwRules.Flatten(fw).Where(r => r.Action == "DNAT" && r.Rule.TranslatedAddress is not null))
            {
                var dst = r.Rule.TranslatedAddress!;
                int.TryParse(r.Rule.TranslatedPort, out var port);
                var publicIp = r.Destinations.FirstOrDefault() ?? "";
                bool anySource = r.Sources.Count == 0 || r.Sources.Any(s => s is "*" or "Any" or "0.0.0.0/0" || s.Equals("Internet", StringComparison.OrdinalIgnoreCase));
                var nic = index.Nics.Values.FirstOrDefault(n => n.PrivateIpAddresses.Contains(dst) || n.PrivateIpAddress == dst);
                var subnetId = nic?.SubnetId ?? index.SubnetContaining(dst);
                var subnet = subnetId is null ? null : index.Subnets.GetValueOrDefault(subnetId);
                // Azure Firewall SNATs DNAT traffic to its own private IP, so the backend NSG sees the firewall as the source.
                var open = subnet is null || port == 0
                    ? new Opening([port], "not checked", Evidence.Inferred, [])
                    : OpenPorts(subnet, nic, dst, fw.PrivateIpAddress ?? "10.0.0.4", null, sourceIsInternet: false, candidatePorts: [port],
                        ProtoOf(r.Rule) == "UDP" ? "Udp" : "Tcp");
                if (open.Ports.Count == 0) continue;
                var target = nic is not null ? $"{VmName(nic)} · {subnet?.Name}" : subnet is not null ? $"{dst} · {subnet.Name}" : dst;
                var e = new ExposureEntry
                {
                    Kind = ExposureKind.FirewallDnat, Entry = $"{fw.Name} DNAT {r.Rule.Name}", PublicIp = publicIp, Target = target, TargetPrefix = dst,
                    Ports = r.Rule.DestinationPorts.FirstOrDefault() is { } fp && fp != r.Rule.TranslatedPort ? $"{fp} → {r.Rule.TranslatedPort}" : r.Rule.TranslatedPort ?? "",
                    InFront = "Azure Firewall DNAT", NsgRule = open.RuleText, Evidence = open.Evidence, Unfiltered = false, EntryResourceId = fw.Id, TargetResourceId = nic?.Id ?? subnet?.Id,
                };
                bool wide = anySource || r.Sources.Any(IsBroad);
                e.Risk = wide && port is int p && IsManagement(p) ? ExposureRisk.Medium : ExposureRisk.Low;
                e.Why = anySource
                    ? $"Firewall DNAT rule {r.Rule.Name} forwards port {e.Ports} to {target}. Its source is any address, so the firewall only translates it."
                    : $"Firewall DNAT rule {r.Rule.Name} forwards port {e.Ports} to {target}, only from {string.Join(", ", r.Sources.Take(3))}.";
                e.Hops.Add(new(anySource ? "Internet, any source" : $"Internet, from {string.Join(", ", r.Sources.Take(2))}", $"{ProtoOf(r.Rule)} {r.Rule.DestinationPorts.FirstOrDefault()}", "", HopVerdict.Source, Evidence.Inferred));
                e.Hops.Add(new($"Azure Firewall {fw.Name}", $"DNAT {r.Rule.Name}: {publicIp}:{r.Rule.DestinationPorts.FirstOrDefault()} → {dst}:{r.Rule.TranslatedPort}", r.PolicyName, HopVerdict.Translate, Evidence.Inferred, fw.Id));
                e.Hops.AddRange(open.NsgHops);
                e.Hops.Add(new(nic is not null ? VmName(nic) : dst, dst, subnet?.Prefix ?? "", HopVerdict.Reached, Evidence.Inferred, nic?.Id ?? subnet?.Id));
                yield return e;
            }
        }
    }

    // ----- NSG evaluation -----

    /// <summary>
    /// What the NSGs let in. <see cref="Ports"/> are TCP and <see cref="Udp"/> are UDP ports that a different rule opens;
    /// 0 means every port. <see cref="From"/> is null when any internet address gets in, or the large public ranges that do.
    /// </summary>
    private sealed record Opening(List<int> Ports, string RuleText, Evidence Evidence, List<ReachHop> NsgHops)
    {
        public List<int> Udp { get; init; } = [];
        public string? From { get; init; }
        /// <summary>The rules that let each port in.</summary>
        public Dictionary<int, string> By { get; init; } = [];
        public bool Closed => Ports.Count == 0 && Udp.Count == 0;
    }

    /// <summary>
    /// Everything open to the internet: first from any address, then from each large public range an allow rule names
    /// (only the ports that aren't open to everyone already). The first entry is always there, closed or not.
    /// </summary>
    private List<Opening> Openings(Subnet subnet, NetworkInterface? nic, string[] dstIps, bool v6, int[]? candidatePorts, string[] protocols, string? entrySku)
    {
        var any = Combined(subnet, nic, dstIps, v6 ? AnyInternetSourceV6 : AnyInternetSource, v6 ? OtherInternetSourceV6 : OtherInternetSource, candidatePorts, protocols, entrySku);
        var result = new List<Opening> { any };
        if (any.RuleText == NoNsg || any.Ports.Contains(0) && any.Udp.Count == 0 && protocols.Length == 1) return result;
        var ranged = new List<Opening>();
        foreach (var range in BroadSources(subnet, nic, v6))
        {
            var best = BroadProbes(range).Select(probe => Combined(subnet, nic, dstIps, probe, null, candidatePorts, protocols, entrySku)).Select(o => Without(o, any))
                .OrderByDescending(o => o.Ports.Contains(0) ? int.MaxValue : o.Ports.Count + o.Udp.Count).FirstOrDefault();
            if (best is { Closed: false }) ranged.Add(best with { From = range.ToString() });
        }
        // Ranges that open the same ports through the same rules are one way in.
        result.AddRange(ranged.GroupBy(o => $"{PortsText(o)}|{o.RuleText}").Select(g => g.First() with { From = string.Join(", ", g.Select(o => o.From).Distinct()) }));
        return result;
    }

    /// <summary>The ports in <paramref name="o"/> that <paramref name="any"/> doesn't already open to everyone.</summary>
    private static Opening Without(Opening o, Opening any)
    {
        List<int> Left(List<int> ports, params List<int>[] known) => known.Any(k => k.Contains(0)) ? [] : ports.Where(p => !known.Any(k => k.Contains(p))).ToList();
        // A rule for every protocol lists its ports under TCP only, so UDP counts as open there when the same rule opens it.
        var udp = o.Udp.Where(p => !(any.Ports.Contains(p) && any.By.GetValueOrDefault(p) == o.By.GetValueOrDefault(-1 - p))).ToList();
        return o with { Ports = Left(o.Ports, any.Ports), Udp = Left(udp, any.Udp) };
    }

    /// <summary>TCP and UDP together, against each address the traffic may arrive with. UDP ports opened by the same rule as TCP aren't repeated.</summary>
    private Opening Combined(Subnet subnet, NetworkInterface? nic, string[] dstIps, string source, string? otherSource, int[]? candidatePorts, string[] protocols, string? entrySku)
    {
        Opening One(string protocol)
        {
            Opening? closed = null;
            foreach (var dst in dstIps)
            {
                var o = OpenPorts(subnet, nic, dst, source, otherSource, sourceIsInternet: true, candidatePorts, protocol, entrySku);
                if (o.Ports.Count > 0) return o;
                closed ??= o;
            }
            return closed!;
        }
        var tcp = protocols.Contains("Tcp") ? One("Tcp") : null;
        if (tcp?.RuleText == NoNsg || !protocols.Contains("Udp")) return tcp!;
        var udp = One("Udp");
        if (tcp is null && udp.RuleText == NoNsg) return udp with { Ports = [], Udp = udp.Ports };
        var extra = udp.Ports.Where(p => tcp is null || !tcp.Ports.Contains(p) || (p != 0 && tcp.By.GetValueOrDefault(p) != udp.By.GetValueOrDefault(p))).ToList();
        var by = new Dictionary<int, string>(tcp?.By ?? []);
        foreach (var p in extra) by[-1 - p] = udp.By.GetValueOrDefault(p, "");   // UDP ports are kept apart from TCP ones
        if (tcp is null) return new([], udp.RuleText, udp.Evidence, udp.NsgHops) { Udp = extra, By = by };
        if (extra.Count == 0) return tcp;
        if (tcp.Ports.Count == 0) return new([], udp.RuleText, udp.Evidence, udp.NsgHops) { Udp = extra, By = by };
        return new(tcp.Ports, string.Join(", ", tcp.RuleText.Split(", ").Concat(extra.SelectMany(p => udp.By.GetValueOrDefault(p, "").Split(", "))).Where(x => x.Length > 0).Distinct()),
            tcp.Evidence == Evidence.Confirmed ? udp.Evidence : tcp.Evidence, tcp.NsgHops) { Udp = extra, By = by };
    }

    /// <summary>Large public ranges (/8 or wider, /16 or wider for IPv6) that an inbound allow rule on this path names as its source.</summary>
    private List<IpPrefix> BroadSources(Subnet subnet, NetworkInterface? nic, bool v6) =>
        new[] { subnet.NetworkSecurityGroupId, nic?.NetworkSecurityGroupId }.OfType<string>().Select(id => index.Nsgs.GetValueOrDefault(id)).OfType<NetworkSecurityGroup>()
            .SelectMany(n => n.Rules).Where(r => r.Access == "Allow")
            .Concat((index.VnetOf(subnet)?.AdminRules ?? []).Where(a => !a.Deny).Select(a => a.Rule))
            .Where(r => r.Direction == "Inbound").SelectMany(r => r.SourceAddressPrefixes).Where(IsBroad)
            .Select(IpPrefix.Parse).Where(p => p.IsV6 == v6).Distinct().ToList();

    private static bool IsBroad(string source) =>
        IpPrefix.TryParse(source, out var p) && p.Length > 0 && p.Length <= (p.IsV6 ? 16 : 8) && BroadProbes(p).Any();

    /// <summary>Public addresses inside a large range to test with: up to four, each in a different /8, so one blocked block doesn't hide the rest.</summary>
    private static IEnumerable<string> BroadProbes(IpPrefix range)
    {
        if (range.IsV6)
            return new[] { AnyInternetSourceV6, OtherInternetSourceV6, "2600::10", range.ProbeAddress }.Where(a => a[0] is '2' or '3' && range.Contains(a)).Distinct();
        int first = int.Parse(range.FirstAddress.Split('.')[0]);
        return Enumerable.Range(first, 1 << (8 - range.Length)).Where(o => o is not (0 or 10 or 127) && o < 224).Select(o => $"{o}.200.113.10").Take(4);
    }

    /// <summary>
    /// Which ports the subnet and NIC NSGs let in from <paramref name="sourceIp"/>. With no candidate ports, it tries the
    /// ports named in inbound allow rules plus common ones, and reports "all" when an allow rule covers every port.
    /// </summary>
    /// <param name="otherSourceIp">A second internet address that must also get in when a rule names address ranges, so a
    /// range that happens to hold the first one isn't taken for the whole internet.</param>
    private Opening OpenPorts(Subnet subnet, NetworkInterface? nic, string dstIp, string sourceIp, string? otherSourceIp, bool sourceIsInternet, int[]? candidatePorts,
        string protocol = "Tcp", string? entrySku = null)
    {
        var nsgIds = new[] { subnet.NetworkSecurityGroupId, nic?.NetworkSecurityGroupId }.Where(x => x is not null).Select(x => x!).ToList();
        // With no NSG, a public IP or load balancer frontend decides by its SKU: Standard is closed to inbound
        // unless an NSG allows it, Basic (retired) is open. An unread SKU is treated as open, so nothing is hidden.
        if (nsgIds.Count == 0 && entrySku is not null)
        {
            if (entrySku.Equals("Standard", StringComparison.OrdinalIgnoreCase))
                return new([], NoNsg, Evidence.Inferred,
                    [new($"No NSG on {subnet.Name}", $"{StandardNote}, so nothing gets in", "", HopVerdict.Deny, Evidence.Inferred, subnet.Id)]);
            return new(candidatePorts?.ToList() ?? [0], NoNsg, Evidence.Inferred,
                [new($"No NSG on {subnet.Name}", $"Nothing filters inbound traffic. The frontend is {SkuText(entrySku)}, which is open by default", "", HopVerdict.Allow, Evidence.Inferred, subnet.Id)]);
        }
        var vnet = index.VnetOf(subnet)!;
        var space = PathClassifier.VnetServiceTagSpace(vnet, _resolver.Resolve(subnet).Routes);

        bool udp = protocol == "Udp";
        var ports = candidatePorts ?? nsgIds.Select(id => index.Nsgs.GetValueOrDefault(id)).Where(n => n is not null)
            .SelectMany(n => n!.Rules.Where(r => r.Direction == "Inbound" && r.Access == "Allow" && (!udp || NsgEvaluator.ProtocolMatches(r.Protocol, protocol))).SelectMany(r => r.DestinationPortRanges))
            .Concat((vnet.AdminRules ?? []).Where(a => !a.Deny && a.Rule.Direction == "Inbound").SelectMany(a => a.Rule.DestinationPortRanges))
            .Select(p => int.TryParse(p.Split('-')[0], out var x) ? x : -1).Where(x => x > 0).Concat(udp ? CommonUdpPorts : CommonPorts).Distinct().Order().ToArray();
        bool allPorts = candidatePorts is null;
        var open = new List<int>();
        var deciding = new List<string>();
        var decidingRules = new List<SecurityRule>();
        var by = new Dictionary<int, string>();
        bool widest = false;
        var routes = _resolver.Resolve(subnet).Routes;
        var tagDefault = NsgEvaluator.TagDefaultReason(routes, subnet.RouteTableId);
        var hops = new List<ReachHop>();
        var ev = Evidence.Confirmed;
        // With application security groups the rule matches by membership, which the NIC's own IP address doesn't show.
        NsgEvaluator.Flow FlowFrom(string source, int port) => new("Inbound", source, dstIp, port, protocol, false, sourceIsInternet, DestinationAsgs: nic?.AsgIds);
        bool GetsIn(string source, int port)
        {
            var flow = FlowFrom(source, port);
            var admin = AdminRules.Match(vnet, flow, space);
            return admin?.Deny != true && (admin?.AlwaysAllow == true || nsgIds.All(id => NsgEvaluator.Evaluate(EffectiveOrConfigured(id, nic?.Id, subnet.Id).Nsg, flow, space).Allowed));
        }
        foreach (var port in ports)
        {
            var flow = FlowFrom(sourceIp, port);
            var portText = udp ? $"UDP port {port}" : $"port {port}";
            bool allowed = true, ranged = false;
            SecurityRule? last = null;
            var portHops = new List<ReachHop>();
            // Network Manager admin rules come before the NSGs: Deny drops it, AlwaysAllow admits it without them.
            var admin = AdminRules.Match(vnet, flow, space);
            if (admin is not null)
            {
                var verdict = admin.Deny ? "Denied" : admin.AlwaysAllow ? "Always allowed, so the NSGs aren't asked" : "Allowed, and the NSGs still decide";
                portHops.Add(new($"Network Manager, inbound", $"{verdict} by {AdminRules.Label(admin)}{SourceText(admin.Rule)}", portText,
                    admin.Deny ? HopVerdict.Deny : HopVerdict.Allow, Evidence.Confirmed, vnet.Id));
                if (admin.Deny) continue;
                if (admin.AlwaysAllow)
                {
                    if (otherSourceIp is not null && ByRange(admin.Rule) && !GetsIn(otherSourceIp, port)) continue;
                    open.Add(port);
                    var adminLabel = by[port] = AdminRules.Label(admin);
                    if (!deciding.Contains(adminLabel)) { deciding.Add(adminLabel); decidingRules.Add(admin.Rule); }
                    if (hops.Count == 0 || (admin.Rule.DestinationPortRanges.Contains("*") && !widest)) { hops = portHops; widest = admin.Rule.DestinationPortRanges.Contains("*"); }
                    continue;
                }
            }
            foreach (var id in nsgIds)   // inbound: subnet NSG first, then NIC NSG
            {
                var (nsg, e) = EffectiveOrConfigured(id, nic?.Id, subnet.Id);
                if (e == Evidence.Inferred) ev = Evidence.Inferred;
                var v = NsgEvaluator.Evaluate(nsg, flow, space);
                var tagNote = sourceIsInternet && tagDefault is not null && NsgEvaluator.UsesVirtualNetworkTag(v.Rule)
                    ? $". VirtualNetwork includes 0.0.0.0/0 because of {tagDefault}, so this rule admits internet sources" : "";
                portHops.Add(new($"NSG {ResourceIds.NameOf(id)}, inbound", $"{(v.Allowed ? "Allowed" : "Denied")} by {v.Rule.Name} (priority {v.Rule.Priority}){SourceText(v.Rule)}{tagNote}",
                    portText, v.Allowed ? HopVerdict.Allow : HopVerdict.Deny, e, id));
                last = v.Rule;
                ranged |= ByRange(v.Rule);
                if (!v.Allowed) { allowed = false; break; }
            }
            if (nsgIds.Count == 0) portHops.Add(new($"No NSG on {subnet.Name}", "Nothing filters inbound traffic", "", HopVerdict.Allow, Evidence.Inferred, subnet.Id));
            if (!allowed || (ranged && otherSourceIp is not null && !GetsIn(otherSourceIp, port))) continue;
            open.Add(port);
            if (last is not null) by[port] = $"{last.Name} ({last.Priority})";
            if (last is not null && $"{last.Name} ({last.Priority})" is var label && !deciding.Contains(label)) { deciding.Add(label); decidingRules.Add(last); }
            // Show the hops for the widest rule: one that opens every port beats a single-port rule.
            if (hops.Count == 0 || (last?.DestinationPortRanges.Contains("*") == true && !widest)) { hops = portHops; widest = last?.DestinationPortRanges.Contains("*") == true; }
        }
        if (nsgIds.Count == 0) ev = Evidence.Inferred;
        // "all ports" when an allow rule with a * port range admits it.
        if (allPorts && decidingRules.Any(r => r.DestinationPortRanges.Contains("*"))) { open = [0]; by[0] = string.Join(", ", deciding); }
        return new(open, deciding.Count == 0 ? (nsgIds.Count == 0 ? NoNsg : "") : string.Join(", ", deciding), ev, hops) { By = by };
    }

    private (NetworkSecurityGroup? Nsg, Evidence Ev) EffectiveOrConfigured(string nsgId, string? nicId, string subnetId)
    {
        var nics = nicId is not null ? [nicId] : index.NicsIn(subnetId).Select(n => n.Id);
        foreach (var id in nics)
            if (index.Inventory.EffectiveNsgs.TryGetValue(id, out var effs)
                && effs.FirstOrDefault(e => e.NsgId.Equals(nsgId, StringComparison.OrdinalIgnoreCase)) is { } eff)
                return (new NetworkSecurityGroup { Id = nsgId, Name = ResourceIds.NameOf(nsgId), Rules = WithGroups(eff.Rules, index.Nsgs.GetValueOrDefault(nsgId)) }, Evidence.Confirmed);
        return (index.Nsgs.GetValueOrDefault(nsgId), Evidence.Inferred);
    }

    /// <summary>Effective rules don't carry application security group ids, so take them from the configured rule of the same name.</summary>
    private static List<SecurityRule> WithGroups(List<SecurityRule> effective, NetworkSecurityGroup? configured)
    {
        var grouped = configured?.Rules.Where(r => r.SourceAsgIds.Count > 0 || r.DestinationAsgIds.Count > 0).ToList();
        if (grouped is not { Count: > 0 }) return effective;
        return effective.Select(r => !r.IsDefault && grouped.FirstOrDefault(c => c.Name.Equals(r.Name, StringComparison.OrdinalIgnoreCase) && c.Direction.Equals(r.Direction, StringComparison.OrdinalIgnoreCase)) is { } c ? c : r).ToList();
    }

    /// <summary>True when only address ranges in the rule let an internet address in, not * or a service tag.</summary>
    private static bool ByRange(SecurityRule r) =>
        !r.SourceAddressPrefixes.Any(s => s is "*" or "Any" or "0.0.0.0/0" or "::/0" || (s.Length > 0 && !IpPrefix.TryParse(s, out _)));

    // ----- helpers -----

    /// <summary>
    /// Replies to a public IP or public load balancer leave by the subnet's 0.0.0.0/0 route. When that points at an
    /// appliance or a gateway, the replies take a different path and stateful devices usually drop them.
    /// </summary>
    private string Asymmetric(Subnet subnet)
    {
        var r = RouteResolver.Match(_resolver.Resolve(subnet).Routes, "203.0.113.10");
        return r?.NextHopType is "VirtualAppliance" or "VirtualNetworkGateway"
            ? $" Replies follow {subnet.Name}'s 0.0.0.0/0 route to {(r.NextHopType == "VirtualAppliance" ? $"the appliance at {r.NextHopIp}" : "the gateway")}, not back out of the public IP, so sessions usually fail (asymmetric routing). The ports are still open to anyone who sends to them."
            : "";
    }

    private const string NoNsg = "No NSG";

    private static bool IsBasic(string? sku) => "Basic".Equals(sku, StringComparison.OrdinalIgnoreCase);

    private static string SkuText(string? sku) => sku is { Length: > 0 } ? $"{sku} SKU" : "of an unknown SKU (treated as open)";

    private static ExposureRisk Risk(Opening o) =>
        o.Ports.Contains(0) || o.Udp.Contains(0) || ManagementName(o) is not null ? ExposureRisk.High : ExposureRisk.Medium;

    private static bool IsManagement(int port) => ManagementPorts.Contains(port);

    /// <summary>The remote management service among the open ports, or null. Over UDP only RDP counts.</summary>
    private static string? ManagementName(Opening o) =>
        o.Ports.Contains(3389) || o.Udp.Contains(3389) ? "RDP" : o.Ports.Contains(22) ? "SSH" : o.Ports.Any(IsManagement) ? "Remote management (WinRM)" : null;

    private static string PortsText(List<int> ports) => ports.Contains(0) ? "all" : string.Join(", ", ports.Take(6)) + (ports.Count > 6 ? ", …" : "");

    private static string PortsText(Opening o) =>
        o.Udp.Count == 0 ? PortsText(o.Ports)
        : string.Join(", ", new[] { o.Ports.Contains(0) ? "all TCP" : PortsText(o.Ports), o.Udp.Contains(0) ? "all UDP" : $"UDP {PortsText(o.Udp)}" }.Where(x => x.Length > 0));

    private static ReachHop Source(Opening o) =>
        new(o.From is null ? "Internet, any source" : $"Internet, from {o.From}",
            o.Udp.Count == 0 && o.Ports.Contains(0) ? "Any port" : o.Ports.Count == 0 || o.Ports.Contains(0) ? PortsText(o) : $"TCP {PortsText(o)}", "", HopVerdict.Source, Evidence.Inferred);

    /// <summary>Who gets in: "any internet address", or the large ranges and how many addresses they hold.</summary>
    private static string FromText(Opening o)
    {
        if (o.From is null) return "any internet address";
        var ranges = o.From.Split(", ").Select(IpPrefix.Parse).ToList();
        if (ranges.Any(r => r.IsV6)) return $"any address in {o.From}";
        var millions = ranges.Where(r => !ranges.Any(x => x != r && x.Contains(r))).Sum(r => Math.Pow(2, 32 - r.Length)) / 1_000_000;
        return $"any address in {o.From} (about {millions.ToString("N0", System.Globalization.CultureInfo.InvariantCulture)} million internet addresses)";
    }

    private static string SourceText(SecurityRule r) =>
        r.SourceAddressPrefixes.Any(s => s is "*" or "Internet" or "0.0.0.0/0") ? ", source any" : $", source {string.Join(", ", r.SourceAddressPrefixes.Take(2))}";

    private static string ProtoOf(FirewallRule r) => r.Protocols.FirstOrDefault() is { } p ? p.ToUpperInvariant() : "TCP";

    private static string VmName(NetworkInterface nic) =>
        nic.VirtualMachineId is not null ? ResourceIds.NameOf(nic.VirtualMachineId) : nic.Name;
}
