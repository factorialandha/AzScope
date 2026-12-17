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
    private static readonly int[] ManagementPorts = [22, 3389, 5985, 5986];
    private static readonly int[] CommonPorts = [22, 80, 443, 3389, 1433, 3306, 5432, 5985, 5986, 8080, 8443];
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
            var open = OpenPorts(subnet, nic, ip, v6 ? AnyInternetSourceV6 : AnyInternetSource, sourceIsInternet: true, candidatePorts: null, entrySku: pip?.Sku ?? "");
            if (open.Ports.Count == 0)
            {
                if (open.RuleText == NoNsg) Notes.Add($"{name}: public IP {pip?.Name ?? ResourceIds.NameOf(pipId)} with no NSG on {subnet.Name} or the NIC is not exposed. {StandardNote}.");
                continue;
            }
            var e = new ExposureEntry
            {
                Kind = ExposureKind.InstancePublicIp, Entry = pip?.Name ?? ResourceIds.NameOf(pipId), PublicIp = pip?.IpAddress ?? (v6 ? "IPv6" : ""),
                Target = $"{name} · {subnet.Name}", TargetPrefix = ip, Ports = PortsText(open.Ports), InFront = "None", NsgRule = open.RuleText,
                Evidence = open.Evidence, Unfiltered = true, EntryResourceId = pip?.Id, TargetResourceId = nic.Id,
            };
            bool basicOpen = open.RuleText == NoNsg;
            e.Risk = basicOpen ? ExposureRisk.High : Risk(open.Ports, filtered: false);
            e.Why = basicOpen
                ? $"Nothing filters it: there is no NSG on {subnet.Name} or the NIC, and the public IP is {SkuText(pip?.Sku)}, so every port is open to any internet address." + (IsBasic(pip?.Sku) ? BasicNote : "")
                : open.Ports.Contains(0)
                ? "Every port, including RDP and SSH, is open to any internet address, straight to a VM. Nothing but the NSG is in front of it."
                : open.Ports.Any(IsManagement)
                ? $"{ManagementName(open.Ports)} is open to any internet address, straight to a VM. Nothing but the NSG is in front of it."
                : "The VM has its own public IP and the NSG allows these ports from the internet. No firewall or WAF is in front of it.";
            e.Why += Asymmetric(subnet);
            e.Hops.Add(Source(open.Ports));
            e.Hops.Add(new($"Public IP {e.Entry}", $"Attached to {nic.Name}", e.PublicIp, HopVerdict.Forward, Evidence.Confirmed, pip?.Id));
            e.Hops.AddRange(open.NsgHops);
            e.Hops.Add(new(name, $"{ip}, {index.SubscriptionName(subnet.SubscriptionId)}", subnet.Prefix, HopVerdict.Reached, Evidence.Inferred, nic.Id));
            yield return e;
        }
    }

    private IEnumerable<ExposureEntry> LoadBalancers()
    {
        foreach (var lb in index.Inventory.LoadBalancers)
        {
            var publicFrontends = lb.Frontends.Where(f => f.PublicIpId is not null).ToDictionary(f => f.Name, StringComparer.OrdinalIgnoreCase);
            foreach (var rule in lb.InboundRules.Where(r => publicFrontends.ContainsKey(r.FrontendName)))
            {
                var nic = rule.BackendNicIds.Select(id => index.Nics.GetValueOrDefault(id)).FirstOrDefault(n => n?.SubnetId is not null);
                if (nic is null || !index.Subnets.TryGetValue(nic.SubnetId!, out var subnet)) continue;
                var pip = index.PublicIps.GetValueOrDefault(publicFrontends[rule.FrontendName].PublicIpId!);
                var sku = pip?.Sku is { Length: > 0 } ps ? ps : lb.Sku;
                int backendPort = rule.BackendPort == 0 && rule.FrontendPort == 0 ? 0 : rule.BackendPort;
                // An IPv6 frontend reaches the backend's IPv6 address with an IPv6 client source; the NSG treats the families apart.
                bool v6 = pip?.IsV6 == true;
                var backendIp = v6 ? nic.PrivateIpAddresses.FirstOrDefault(a => a.Contains(':')) : nic.PrivateIpAddress ?? "";
                if (backendIp is null)
                {
                    Notes.Add($"{lb.Name}: IPv6 frontend {pip?.Name ?? rule.FrontendName} reaches {VmName(nic)}, which has no IPv6 private address in this snapshot, so it wasn't checked.");
                    continue;
                }
                // Load-balanced traffic keeps the client's address, so the backend NSG sees an internet source.
                var open = OpenPorts(subnet, nic, backendIp, v6 ? AnyInternetSourceV6 : AnyInternetSource, sourceIsInternet: true,
                    candidatePorts: backendPort == 0 ? null : [backendPort], protocol: rule.Protocol is "Udp" ? "Udp" : "Tcp", entrySku: sku);
                if (open.Ports.Count == 0)
                {
                    if (open.RuleText == NoNsg) Notes.Add($"{lb.Name}: rule {rule.Name} reaches {VmName(nic)} with no NSG on {subnet.Name} or the NIC, but it is not exposed. {StandardNote}.");
                    continue;
                }
                var backends = rule.BackendNicIds.Count == 1 ? VmName(nic) : $"{rule.BackendNicIds.Count} backends";
                var e = new ExposureEntry
                {
                    Kind = ExposureKind.LoadBalancer, Entry = lb.Name, PublicIp = pip?.IpAddress ?? "", Target = $"{backends} · {subnet.Name}", TargetPrefix = subnet.Prefix,
                    Ports = rule.FrontendPort == 0 ? "all (HA ports)" : rule.FrontendPort == backendPort ? $"{rule.FrontendPort}" : $"{rule.FrontendPort} → {backendPort}",
                    InFront = "None", NsgRule = open.RuleText, Evidence = open.Evidence, Unfiltered = true, EntryResourceId = lb.Id, TargetResourceId = nic.Id,
                };
                bool basicOpen = open.RuleText == NoNsg;
                e.Risk = basicOpen ? ExposureRisk.High : Risk(open.Ports, filtered: false);
                e.Why = $"A public load balancer {(rule.Kind == "Nat" ? "inbound NAT rule" : "rule")} sends port {e.Ports} to {backends}. "
                    + (basicOpen ? $"There is no NSG on {subnet.Name} or the NIC and the load balancer is {SkuText(sku)}, so nothing filters it." + (IsBasic(sku) ? BasicNote : "")
                                 : "The NSG allows it from any source, and nothing else is in front.")
                    + Asymmetric(subnet);
                e.Hops.Add(Source(open.Ports));
                e.Hops.Add(new($"Load balancer {lb.Name}", $"{(rule.Kind == "Nat" ? "Inbound NAT rule" : "Rule")} {rule.Name} → {backends}", e.PublicIp, HopVerdict.Forward, Evidence.Inferred, lb.Id));
                e.Hops.AddRange(open.NsgHops);
                e.Hops.Add(new(backends, $"{subnet.Prefix}, {index.SubscriptionName(subnet.SubscriptionId)}", subnet.Name, HopVerdict.Reached, Evidence.Inferred, nic.Id));
                yield return e;
            }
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
            bool detection = agw.WafConfigEnabled && agw.WafMode.Equals("Detection", StringComparison.OrdinalIgnoreCase);
            var front = agw.FirewallPolicyId is not null ? $"WAF policy {ResourceIds.NameOf(agw.FirewallPolicyId)}"
                : agw.WafConfigEnabled ? $"WAF, {(detection ? "detection" : "prevention")} mode" : "None";
            var e = new ExposureEntry
            {
                Kind = ExposureKind.AppGateway, Entry = agw.Name, PublicIp = pip?.IpAddress ?? "", Target = target, TargetPrefix = targetSubnet?.Prefix ?? "",
                Ports = $"{agw.ListenerCount} listener{(agw.ListenerCount == 1 ? "" : "s")}", InFront = front,
                // The backend NSG sees the gateway's own subnet as the source; backend ports aren't read, so it isn't evaluated.
                NsgRule = "not checked (backend ports aren't read)", Evidence = Evidence.Inferred,
                Unfiltered = !agw.HasWaf, EntryResourceId = agw.Id, TargetResourceId = backendNics.FirstOrDefault()?.Id,
            };
            e.Risk = !agw.HasWaf ? ExposureRisk.Medium : detection ? ExposureRisk.Medium : ExposureRisk.Low;
            e.Why = !agw.HasWaf ? "Web traffic reaches the backends through Application Gateway with no WAF, so nothing inspects requests."
                : detection ? "The WAF is in detection mode: it logs attacks but lets them through."
                : $"Web traffic reaches the backends through Application Gateway with {front}.";
            e.Hops.Add(new("Internet, any source", "HTTP(S) to the listeners", "", HopVerdict.Source, Evidence.Inferred));
            e.Hops.Add(new($"Application Gateway {agw.Name}", front == "None" ? "No WAF" : front, e.PublicIp, agw.HasWaf && !detection ? HopVerdict.Inspect : HopVerdict.Forward, Evidence.Inferred, agw.Id));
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
                (List<int> Ports, string RuleText, Evidence Evidence, List<ReachHop> NsgHops) open = subnet is null || port == 0
                    ? ([port], "not checked", Evidence.Inferred, [])
                    : OpenPorts(subnet, nic, dst, fw.PrivateIpAddress ?? "10.0.0.4", sourceIsInternet: false, candidatePorts: [port]);
                if (open.Ports.Count == 0) continue;
                var target = nic is not null ? $"{VmName(nic)} · {subnet?.Name}" : subnet is not null ? $"{dst} · {subnet.Name}" : dst;
                var e = new ExposureEntry
                {
                    Kind = ExposureKind.FirewallDnat, Entry = $"{fw.Name} DNAT {r.Rule.Name}", PublicIp = publicIp, Target = target, TargetPrefix = dst,
                    Ports = r.Rule.DestinationPorts.FirstOrDefault() is { } fp && fp != r.Rule.TranslatedPort ? $"{fp} → {r.Rule.TranslatedPort}" : r.Rule.TranslatedPort ?? "",
                    InFront = "Azure Firewall DNAT", NsgRule = open.RuleText, Evidence = open.Evidence, Unfiltered = false, EntryResourceId = fw.Id, TargetResourceId = nic?.Id ?? subnet?.Id,
                };
                e.Risk = anySource && port is int p && IsManagement(p) ? ExposureRisk.Medium : ExposureRisk.Low;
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
    /// Which ports the subnet and NIC NSGs let in from <paramref name="sourceIp"/>. With no candidate ports, it tries the
    /// ports named in inbound allow rules plus common ones, and reports "all" when an allow rule covers every port.
    /// </summary>
    private (List<int> Ports, string RuleText, Evidence Evidence, List<ReachHop> NsgHops) OpenPorts(
        Subnet subnet, NetworkInterface? nic, string dstIp, string sourceIp, bool sourceIsInternet, int[]? candidatePorts, string protocol = "Tcp",
        string? entrySku = null)
    {
        var nsgIds = new[] { subnet.NetworkSecurityGroupId, nic?.NetworkSecurityGroupId }.Where(x => x is not null).Select(x => x!).ToList();
        // With no NSG, a public IP or load balancer frontend decides by its SKU: Standard is closed to inbound
        // unless an NSG allows it, Basic (retired) is open. An unread SKU is treated as open, so nothing is hidden.
        if (nsgIds.Count == 0 && entrySku is not null)
        {
            if (entrySku.Equals("Standard", StringComparison.OrdinalIgnoreCase))
                return ([], NoNsg, Evidence.Inferred,
                    [new($"No NSG on {subnet.Name}", $"{StandardNote}, so nothing gets in", "", HopVerdict.Deny, Evidence.Inferred, subnet.Id)]);
            return (candidatePorts?.ToList() ?? [0], NoNsg, Evidence.Inferred,
                [new($"No NSG on {subnet.Name}", $"Nothing filters inbound traffic. The frontend is {SkuText(entrySku)}, which is open by default", "", HopVerdict.Allow, Evidence.Inferred, subnet.Id)]);
        }
        var vnet = index.VnetOf(subnet)!;
        var space = PathClassifier.VnetServiceTagSpace(vnet, _resolver.Resolve(subnet).Routes);

        var ports = candidatePorts ?? nsgIds.Select(id => index.Nsgs.GetValueOrDefault(id)).Where(n => n is not null)
            .SelectMany(n => n!.Rules.Where(r => r.Direction == "Inbound" && r.Access == "Allow").SelectMany(r => r.DestinationPortRanges))
            .Concat((vnet.AdminRules ?? []).Where(a => !a.Deny && a.Rule.Direction == "Inbound").SelectMany(a => a.Rule.DestinationPortRanges))
            .Select(p => int.TryParse(p.Split('-')[0], out var x) ? x : -1).Where(x => x > 0).Concat(CommonPorts).Distinct().Order().ToArray();
        bool allPorts = candidatePorts is null;
        var open = new List<int>();
        var deciding = new List<string>();
        var decidingRules = new List<SecurityRule>();
        bool widest = false;
        var routes = _resolver.Resolve(subnet).Routes;
        var tagDefault = NsgEvaluator.TagDefaultReason(routes, subnet.RouteTableId);
        var hops = new List<ReachHop>();
        var ev = Evidence.Confirmed;
        foreach (var port in ports)
        {
            var flow = new NsgEvaluator.Flow("Inbound", sourceIp, dstIp, port, protocol, false, sourceIsInternet);
            bool allowed = true;
            SecurityRule? last = null;
            var portHops = new List<ReachHop>();
            // Network Manager admin rules come before the NSGs: Deny drops it, AlwaysAllow admits it without them.
            var admin = AdminRules.Match(vnet, flow, space);
            if (admin is not null)
            {
                var verdict = admin.Deny ? "Denied" : admin.AlwaysAllow ? "Always allowed, so the NSGs aren't asked" : "Allowed, and the NSGs still decide";
                portHops.Add(new($"Network Manager, inbound", $"{verdict} by {AdminRules.Label(admin)}{SourceText(admin.Rule)}", $"port {port}",
                    admin.Deny ? HopVerdict.Deny : HopVerdict.Allow, Evidence.Confirmed, vnet.Id));
                if (admin.Deny) continue;
                if (admin.AlwaysAllow)
                {
                    open.Add(port);
                    var adminLabel = AdminRules.Label(admin);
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
                    $"port {port}", v.Allowed ? HopVerdict.Allow : HopVerdict.Deny, e, id));
                last = v.Rule;
                if (!v.Allowed) { allowed = false; break; }
            }
            if (nsgIds.Count == 0) portHops.Add(new($"No NSG on {subnet.Name}", "Nothing filters inbound traffic", "", HopVerdict.Allow, Evidence.Inferred, subnet.Id));
            if (!allowed) continue;
            open.Add(port);
            if (last is not null && $"{last.Name} ({last.Priority})" is var label && !deciding.Contains(label)) { deciding.Add(label); decidingRules.Add(last); }
            // Show the hops for the widest rule: one that opens every port beats a single-port rule.
            if (hops.Count == 0 || (last?.DestinationPortRanges.Contains("*") == true && !widest)) { hops = portHops; widest = last?.DestinationPortRanges.Contains("*") == true; }
        }
        if (nsgIds.Count == 0) ev = Evidence.Inferred;
        // "all ports" when an allow rule with a * port range admits it.
        if (allPorts && decidingRules.Any(r => r.DestinationPortRanges.Contains("*"))) open = [0];
        return (open, deciding.Count == 0 ? (nsgIds.Count == 0 ? NoNsg : "") : string.Join(", ", deciding), ev, hops);
    }

    private (NetworkSecurityGroup? Nsg, Evidence Ev) EffectiveOrConfigured(string nsgId, string? nicId, string subnetId)
    {
        var nics = nicId is not null ? [nicId] : index.NicsIn(subnetId).Select(n => n.Id);
        foreach (var id in nics)
            if (index.Inventory.EffectiveNsgs.TryGetValue(id, out var effs)
                && effs.FirstOrDefault(e => e.NsgId.Equals(nsgId, StringComparison.OrdinalIgnoreCase)) is { } eff)
                return (new NetworkSecurityGroup { Id = nsgId, Name = ResourceIds.NameOf(nsgId), Rules = eff.Rules }, Evidence.Confirmed);
        return (index.Nsgs.GetValueOrDefault(nsgId), Evidence.Inferred);
    }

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

    private static ExposureRisk Risk(List<int> open, bool filtered) =>
        open.Contains(0) || open.Any(IsManagement) ? ExposureRisk.High : filtered ? ExposureRisk.Low : ExposureRisk.Medium;

    private static bool IsManagement(int port) => ManagementPorts.Contains(port);

    private static string ManagementName(List<int> ports) =>
        ports.Contains(3389) ? "RDP" : ports.Contains(22) ? "SSH" : "Remote management (WinRM)";

    private static string PortsText(List<int> ports) => ports.Contains(0) ? "all" : string.Join(", ", ports.Take(6)) + (ports.Count > 6 ? ", …" : "");

    private static ReachHop Source(List<int> ports) =>
        new("Internet, any source", ports.Contains(0) ? "Any port" : $"TCP {PortsText(ports)}", "", HopVerdict.Source, Evidence.Inferred);

    private static string SourceText(SecurityRule r) =>
        r.SourceAddressPrefixes.Any(s => s is "*" or "Internet" or "0.0.0.0/0") ? ", source any" : $", source {string.Join(", ", r.SourceAddressPrefixes.Take(2))}";

    private static string ProtoOf(FirewallRule r) => r.Protocols.FirstOrDefault() is { } p ? p.ToUpperInvariant() : "TCP";

    private static string VmName(NetworkInterface nic) =>
        nic.VirtualMachineId is not null ? ResourceIds.NameOf(nic.VirtualMachineId) : nic.Name;
}
